#!/usr/bin/env python3
"""Generate the pre-registered broad-pool I2 follow-up conditions.

The primary arm is frozen design B (`local-penalized` cost, global HMAC
selection).  Exploratory arms use the same covers, packet, key and parity
equations and are labelled as such.  Each condition has its own evidence
file and at most six reported sources.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
import hashlib
import json
import subprocess
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from videoprocessing.crypto import (  # noqa: E402
    AeadKey,
    ReceiverSession,
    ReplayError,
    SenderSession,
    TagProfile,
    derive_scss264_subkeys,
)
from videoprocessing.syndrome import (  # noqa: E402
    BLOCK_COUNT,
    COST_MODE_LOCAL,
    COST_MODE_PENALIZED,
    COST_MODE_UNIFORM,
    PAYLOAD_BITS,
    SELECTOR_MODE_HMAC,
    SELECTOR_MODE_SLICE_STRATIFIED,
    bits_from_bytes,
    bytes_from_bits,
    embed_adaptive,
    parity_columns,
    recover_adaptive,
)


HOLDOUT = ROOT / "outputs" / "i2_broad_followup" / "holdout"
COVERS = HOLDOUT / "streams"
HOLDOUT_MANIFEST = HOLDOUT / "evidence" / "holdout_build_manifest.json"
PROTOCOL = ROOT / "docs" / "i2_broad_followup_protocol.md"
EXPECTED_PROTOCOL_SHA = "fd13252b4fe8c3ebf8881617b1850a419339c9590e18582e2fff22d97277e84d"
OUT = ROOT / "outputs" / "i2_broad_followup" / "conditions"
STEGO = OUT / "stego"
EVIDENCE = OUT / "evidence"
WORK = OUT / "work"
LOGS = EVIDENCE / "logs"
RESULT = EVIDENCE / "embedding_evidence.json"
FFMPEG = "ffmpeg"
OPENH264_EXE = ROOT / "tools" / "bin" / "openh264_decode.exe"
OPENH264_DLL = ROOT / "tools" / "bin" / "openh264-2.5.0-win64.dll"
CLIPS = (
    "fourpeople",
    "johnny",
    "vidyo1",
    "ducks",
    "in_to_tree",
    "sintel",
)
CONDITIONS = {
    "local-penalized": {
        "cost_mode": COST_MODE_PENALIZED,
        "selector_mode": SELECTOR_MODE_HMAC,
        "design": "B",
        "primary": True,
        "role": "primary-confirmation",
    },
    "uniform-control": {
        "cost_mode": COST_MODE_UNIFORM,
        "selector_mode": SELECTOR_MODE_HMAC,
        "design": "A",
        "primary": False,
        "role": "exploratory-cost-ablation",
    },
    "local-consistency": {
        "cost_mode": COST_MODE_LOCAL,
        "selector_mode": SELECTOR_MODE_HMAC,
        "design": "A",
        "primary": False,
        "role": "exploratory-cost-ablation",
    },
    "local-penalized-slice-stratified": {
        "cost_mode": COST_MODE_PENALIZED,
        "selector_mode": SELECTOR_MODE_SLICE_STRATIFIED,
        "design": "B",
        "primary": False,
        "role": "exploratory-selector-ablation",
    },
}
PLAINTEXT = b"I2 adaptive pkt!"
PROFILE = "p64-30b"


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def rel(path: Path) -> str:
    return path.resolve().relative_to(ROOT.resolve()).as_posix()


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def clip_key(clip: str) -> tuple[AeadKey, bytes, dict]:
    """Fresh independent confirmation key material from OS randomness."""

    domain = f"SCSS-264/I2-broad-followup/v1/{clip}/{PROFILE}"
    master = secrets.token_bytes(16)
    epoch = int.from_bytes(secrets.token_bytes(8), "little")
    key = AeadKey.generate(TagProfile.BITS_64, master_key=master, epoch=epoch)
    encryption_key, scheduling_key = derive_scss264_subkeys(master)
    if len(encryption_key) != 16 or len(scheduling_key) != 16:
        raise RuntimeError("unexpected SCSS-264 subkey length")
    material = {
        "domain": domain,
        "fresh_random_key": True,
        "random_source": "Python secrets.token_bytes (operating-system CSPRNG)",
        "master_key_hex": master.hex(),
        "epoch": epoch,
        "key_id": key.key_id,
        "scheduling_key_sha256": sha256_bytes(scheduling_key),
        "encryption_key_sha256": sha256_bytes(encryption_key),
    }
    return key, scheduling_key, material


def decode_ffmpeg(stream: Path, log_path: Path) -> dict:
    done = subprocess.run(
        [FFMPEG, "-hide_banner", "-nostdin", "-v", "error", "-i", str(stream),
         "-f", "null", "-"],
        capture_output=True,
        timeout=600,
    )
    log_path.write_bytes(done.stdout + done.stderr)
    clean = done.returncode == 0 and done.stderr == b""
    result = {
        "decoder": "ffmpeg",
        "returncode": done.returncode,
        "stderr_empty": done.stderr == b"",
        "clean": clean,
        "log": rel(log_path),
    }
    if not clean:
        raise RuntimeError(f"{stream.name}: FFmpeg decode failed: {result}")
    return result


def decode_openh264(
    stream: Path, output: Path, record: dict, log_path: Path
) -> dict:
    if output.exists():
        output.unlink()
    done = subprocess.run(
        [str(OPENH264_EXE), str(OPENH264_DLL), str(stream), str(output)],
        capture_output=True,
        timeout=600,
    )
    log_path.write_bytes(done.stdout + done.stderr)
    frames = None
    reported_bytes = None
    if done.returncode == 0:
        try:
            parsed = json.loads(done.stdout.decode("utf-8").strip().splitlines()[-1])
            frames = int(parsed["frames"])
            reported_bytes = int(parsed["bytes"])
        except (ValueError, KeyError, IndexError):
            pass
    expected_bytes = int(record["width"]) * int(record["height"]) * 3 // 2 * int(record["frames"])
    actual_bytes = output.stat().st_size if output.exists() else None
    clean = (
        done.returncode == 0
        and done.stderr == b""
        and frames == int(record["frames"])
        and reported_bytes == expected_bytes
        and actual_bytes == expected_bytes
    )
    if output.exists():
        output.unlink()
    result = {
        "decoder": "openh264",
        "returncode": done.returncode,
        "stderr_empty": done.stderr == b"",
        "decoded_frames": frames,
        "reported_bytes": reported_bytes,
        "output_bytes": actual_bytes,
        "expected_frames": int(record["frames"]),
        "expected_bytes": expected_bytes,
        "clean": clean,
        "log": rel(log_path),
    }
    if not clean:
        raise RuntimeError(f"{stream.name}: OpenH264 decode failed: {result}")
    return result



def configure_condition(condition: str) -> None:
    """Give each arm its own evidence tree; common covers remain in HOLDOUT."""
    global STEGO, EVIDENCE, WORK, LOGS, RESULT
    condition_dir = OUT / condition
    STEGO = condition_dir / "stego"
    EVIDENCE = condition_dir / "evidence"
    WORK = condition_dir / "work"
    LOGS = EVIDENCE / "logs"
    RESULT = EVIDENCE / "embedding_evidence.json"
    for directory in (STEGO, EVIDENCE, WORK, LOGS):
        directory.mkdir(parents=True, exist_ok=True)


def run_condition(clip: str, record: dict, condition: str, packet: bytes, key: AeadKey,
                  scheduling_key: bytes, material: dict) -> dict:
    spec = CONDITIONS[condition]
    cost_mode = spec["cost_mode"]
    selector_mode = spec["selector_mode"]
    cover_path = COVERS / f"{clip}.h264"
    stego_path = STEGO / f"{clip}__{PROFILE}-{condition}.h264"
    cover = cover_path.read_bytes()
    bits = bits_from_bytes(packet)
    if len(bits) != PAYLOAD_BITS:
        raise RuntimeError("packet did not fill the fixed adaptive payload")
    print(f"[{clip}] {condition}: embedding {record['frames']} frames ...", flush=True)
    started = perf_counter()
    embedding = embed_adaptive(
        cover, bits, scheduling_key, cost_mode=cost_mode, selector_mode=selector_mode
    )
    elapsed = perf_counter() - started
    stego = embedding.stego
    if len(stego) != len(cover):
        raise RuntimeError(f"{clip}: file length changed")
    stego_path.write_bytes(stego)

    recovered = recover_adaptive(
        stego, scheduling_key, cost_mode=cost_mode, selector_mode=selector_mode
    )
    if recovered.packet_bits != bits:
        raise RuntimeError(f"{clip}: recovered syndrome bits differ")
    recovered_packet = bytes_from_bits(recovered.packet_bits)
    if recovered_packet != packet:
        raise RuntimeError(f"{clip}: recovered packet bytes differ")
    receiver = ReceiverSession(key)
    if receiver.decrypt(recovered_packet) != PLAINTEXT:
        raise RuntimeError(f"{clip}: receiver did not recover exact plaintext")
    try:
        receiver.decrypt(recovered_packet)
    except ReplayError:
        replay_rejected = True
    else:
        replay_rejected = False
        raise RuntimeError(f"{clip}: replay was not rejected")

    ffmpeg = decode_ffmpeg(stego_path, LOGS / f"{clip}__{condition}.ffmpeg.log")
    openh264 = decode_openh264(
        stego_path,
        WORK / f"{clip}__{condition}.yuv",
        record,
        LOGS / f"{clip}__{condition}.openh264.log",
    )
    changed_bytes = sum(a != b for a, b in zip(cover, stego))
    selected_bytes = b"".join(
        index.to_bytes(4, "big") for index in embedding.selected_candidate_indices
    )
    flip_bytes = b"".join(
        index.to_bytes(4, "big") for index in embedding.flip_candidate_indices
    )
    parity_payload = b"".join(
        column.to_bytes(2, "big")
        for block in range(BLOCK_COUNT)
        for column in parity_columns(block, embedding.sites_per_block)
    )
    weight_histogram: dict[str, int] = {}
    for weight in embedding.weights:
        weight_histogram[str(weight)] = weight_histogram.get(str(weight), 0) + 1
    blocks = []
    for block in embedding.blocks:
        blocks.append({
            "block_index": block.block_index,
            "target_syndrome": block.target_syndrome,
            "cover_syndrome": block.cover_syndrome,
            "delta_syndrome": block.target_syndrome ^ block.cover_syndrome,
            "chosen_positions": list(block.chosen_positions),
            "total_weight_quarters": block.total_weight,
            "syndrome_recovered": recovered.block_syndromes[block.block_index],
        })
    result = {
        "clip": clip,
        "condition": condition,
        "design": spec["design"],
        "role": spec["role"],
        "profile": PROFILE,
        "cover": {"path": rel(cover_path), "bytes": len(cover), "sha256": sha256_bytes(cover)},
        "stego": {"path": rel(stego_path), "bytes": len(stego), "sha256": sha256_bytes(stego)},
        "key_material": material,
        "plaintext_hex": PLAINTEXT.hex(),
        "packet_hex": packet.hex(),
        "packet_bytes": len(packet),
        "packet_bits": PAYLOAD_BITS,
        "eligible_sites": embedding.eligible_count,
        "sites_per_block": embedding.sites_per_block,
        "selected_sites": len(embedding.selected_candidate_indices),
        "selected_sha256": sha256_bytes(selected_bytes),
        "parity_columns_sha256": sha256_bytes(parity_payload),
        "flipped_sites": len(embedding.flip_candidate_indices),
        "flipped_candidate_indices_sha256": sha256_bytes(flip_bytes),
        "block_trace": blocks,
        "weight_quarters_histogram": weight_histogram,
        "cost_mode": embedding.cost_mode,
        "selector_mode": selector_mode,
        "checks": {
            "exact_packet_bits_recovered": recovered.packet_bits == bits,
            "exact_plaintext_authenticated": True,
            "immediate_replay_rejected": replay_rejected,
            "file_byte_length_unchanged": len(stego) == len(cover),
            "changed_bytes": changed_bytes,
            "changed_bytes_not_more_than_flips": changed_bytes <= len(embedding.flip_candidate_indices),
            "eligible_sites_unchanged": recovered.eligible_count == embedding.eligible_count,
            "ffmpeg_decode": ffmpeg,
            "openh264_decode": openh264,
        },
        "prototype_embed_and_check_seconds": round(elapsed, 3),
    }
    print(
        f"[{clip}] {condition}: PASS n={embedding.eligible_count} n_b={embedding.sites_per_block} "
        f"selected={len(embedding.selected_candidate_indices)} flips={len(embedding.flip_candidate_indices)} "
        f"changed_bytes={changed_bytes} seconds={elapsed:.1f}",
        flush=True,
    )
    return result


def _condition_worker(
    condition: str,
    clips: list[str],
    key_inputs: dict[str, dict],
    by_clip: dict[str, dict],
    protocol_sha: str,
    manifest_sha: str,
) -> tuple[str, int]:
    """Run one condition in its own process with the parent's paired keys."""
    configure_condition(condition)
    records: list[dict] = []
    started = now_utc()
    for clip in clips:
        inputs = key_inputs[clip]
        key = AeadKey.generate(
            TagProfile.BITS_64,
            master_key=bytes.fromhex(inputs["master_key_hex"]),
            epoch=int(inputs["epoch"]),
        )
        scheduling_key = bytes.fromhex(inputs["scheduling_key_hex"])
        packet = bytes.fromhex(inputs["packet_hex"])
        records.append(run_condition(
            clip, by_clip[clip], condition, packet, key, scheduling_key, inputs["material"]
        ))
        result = {
            "schema": "scss264.i2.broad_followup_embedding_evidence.v1",
            "status": "partial" if len(records) < len(CLIPS) else "complete",
            "started_at_utc": started,
            "updated_at_utc": now_utc(),
            "condition": condition,
            "condition_definition": CONDITIONS[condition],
            "design_label_is_historical_only": True,
            "protocol": rel(PROTOCOL),
            "protocol_sha256": protocol_sha,
            "holdout_manifest": rel(HOLDOUT_MANIFEST),
            "holdout_manifest_sha256": manifest_sha,
            "generator": rel(Path(__file__).resolve()),
            "generator_sha256": sha256_file(Path(__file__).resolve()),
            "module_sha256": sha256_file(ROOT / "src" / "videoprocessing" / "syndrome.py"),
            "primary_confirmation": CONDITIONS[condition]["primary"],
            "common_six_clips_shared_across_conditions": True,
            "same_clip_key_reused_across_conditions": True,
            "warning": (
                "Primary arm only is confirmation; other conditions are exploratory. "
                "No protocol or threshold substitution after seeing outcomes."
            ),
            "records": records,
        }
        write_json(RESULT, result)
        print(f"[{condition}] checkpoint {len(records)} rows -> {rel(RESULT)}", flush=True)
    return condition, len(records)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--conditions", nargs="+", choices=tuple(CONDITIONS), default=tuple(CONDITIONS)
    )
    parser.add_argument("--clips", nargs="+", choices=CLIPS, default=CLIPS)
    parser.add_argument(
        "--sequential", action="store_true",
        help="debugging only; default runs independent conditions in parallel processes",
    )
    args = parser.parse_args()
    protocol_sha = sha256_file(PROTOCOL)
    if protocol_sha != EXPECTED_PROTOCOL_SHA:
        raise RuntimeError("frozen broad follow-up protocol hash changed")
    manifest = json.loads(HOLDOUT_MANIFEST.read_text(encoding="utf-8"))
    by_clip = {entry["clip"]: dict(entry) for entry in manifest["records"]}
    if set(by_clip) != set(CLIPS):
        raise RuntimeError(f"unexpected broad holdout clips: {sorted(by_clip)}")
    for clip in args.clips:
        cover_path = COVERS / f"{clip}.h264"
        if sha256_file(cover_path) != by_clip[clip]["stream_sha256"]:
            raise RuntimeError(f"{clip}: holdout cover hash differs from frozen manifest")
        by_clip[clip]["width"] = 1280
        by_clip[clip]["height"] = 720

    for condition in args.conditions:
        configure_condition(condition)
        if RESULT.exists():
            raise RuntimeError(
                f"refusing to overwrite embedded evidence: {rel(RESULT)}; "
                "use a fresh worktree/output tree for a new run"
            )

    key_inputs: dict[str, dict] = {}
    for clip in args.clips:
        # Generate once here; every condition receives the same clip key/packet.
        key, scheduling_key, material = clip_key(clip)
        packet = SenderSession(key).encrypt(PLAINTEXT)
        if len(packet) != 30:
            raise RuntimeError("primary profile did not produce a 30-byte packet")
        key_inputs[clip] = {
            "master_key_hex": material["master_key_hex"],
            "epoch": material["epoch"],
            "scheduling_key_hex": scheduling_key.hex(),
            "packet_hex": packet.hex(),
            "material": material,
        }
    manifest_sha = sha256_file(HOLDOUT_MANIFEST)
    if args.sequential:
        for condition in args.conditions:
            _condition_worker(
                condition, args.clips, key_inputs, by_clip, protocol_sha, manifest_sha
            )
    else:
        with ProcessPoolExecutor(max_workers=len(args.conditions)) as executor:
            jobs = [
                executor.submit(
                    _condition_worker,
                    condition, args.clips, key_inputs, by_clip, protocol_sha, manifest_sha,
                )
                for condition in args.conditions
            ]
            for job in as_completed(jobs):
                condition, count = job.result()
                print(f"[{condition}] finished {count} rows", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

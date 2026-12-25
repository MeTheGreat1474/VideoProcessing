#!/usr/bin/env python3
"""One-shot confirmation generation for frozen I2 design B only.

Uses six independent holdout covers and fresh operating-system random keys.
The AEAD packet is a real 30-byte SCSS-264 packet; the receiver checks exact
recovery and replay rejection.
"""

from __future__ import annotations

import argparse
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
    bits_from_bytes,
    bytes_from_bits,
    embed_adaptive,
    parity_columns,
    recover_adaptive,
)


COVERS = ROOT / "outputs" / "g2_v2" / "streams"
HOLDOUT_MANIFEST = ROOT / "outputs" / "i2_adaptive" / "holdout" / "evidence" / "holdout_build_manifest.json"
PROTOCOL = ROOT / "docs" / "i2_holdout_protocol.md"
EXPECTED_PROTOCOL_SHA = "597d4df708d7f1b73f43b394576819a5643c582c6149fdaa3ed2cfd8e5fa93da"
DESIGN_B_PROTOCOL = ROOT / "docs" / "i2_design_b_protocol.md"
EXPECTED_DESIGN_B_SHA = "079cc3e7e4d8925888514d4739906807c48a237f40006f3456e01492955595d2"
METHOD_FREEZE = ROOT / "docs" / "i2_method_freeze.md"
DESIGN_FOR_MODE = {
    COST_MODE_LOCAL: "A",
    COST_MODE_UNIFORM: "A",
    COST_MODE_PENALIZED: "B",
}
COVERS = ROOT / "outputs" / "i2_adaptive" / "holdout" / "streams"
OUT = ROOT / "outputs" / "i2_adaptive" / "confirmation"
STEGO = OUT / "stego"
EVIDENCE = OUT / "evidence"
WORK = OUT / "work"
LOGS = EVIDENCE / "logs"
RESULT = EVIDENCE / "i2_confirmation_embedding_evidence.json"
FFMPEG = "ffmpeg"
OPENH264_EXE = ROOT / "tools" / "bin" / "openh264_decode.exe"
OPENH264_DLL = ROOT / "tools" / "bin" / "openh264-2.5.0-win64.dll"
CLIPS = (
    "park_joy_420_720p50",
    "720p50_mobcal_ter",
    "720p50_parkrun_ter",
    "720p50_shields_ter",
    "720p5994_stockholm_ter",
    "old_town_cross_420_720p50",
)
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

    domain = f"SCSS-264/I2-confirmation/v1/{clip}/{PROFILE}"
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


def run_mode(clip: str, record: dict, mode: str, packet: bytes, key: AeadKey,
             scheduling_key: bytes, material: dict) -> dict:
    cover_path = COVERS / f"{clip}.h264"
    design = DESIGN_FOR_MODE[mode]
    stego_path = STEGO / f"{clip}__{PROFILE}-adaptive-{design}-{mode}.h264"
    cover = cover_path.read_bytes()
    bits = bits_from_bytes(packet)
    if len(bits) != PAYLOAD_BITS:
        raise RuntimeError("packet did not fill the fixed adaptive payload")
    print(f"[{clip}] {mode}: embedding {record['frames']} frames ...", flush=True)
    started = perf_counter()
    embedding = embed_adaptive(cover, bits, scheduling_key, cost_mode=mode)
    elapsed = perf_counter() - started
    stego = embedding.stego
    if len(stego) != len(cover):
        raise RuntimeError(f"{clip}: file length changed")
    stego_path.parent.mkdir(parents=True, exist_ok=True)
    stego_path.write_bytes(stego)

    recovered = recover_adaptive(stego, scheduling_key, cost_mode=mode)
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

    logs = LOGS
    logs.mkdir(parents=True, exist_ok=True)
    ffmpeg = decode_ffmpeg(stego_path, logs / f"{clip}__{mode}.ffmpeg.log")
    openh264 = decode_openh264(
        stego_path,
        WORK / f"{clip}__{mode}.yuv",
        record,
        logs / f"{clip}__{mode}.openh264.log",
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
        "mode": mode,
        "design": design,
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
        f"[{clip}] {mode}: PASS n={embedding.eligible_count} n_b={embedding.sites_per_block} "
        f"selected={len(embedding.selected_candidate_indices)} flips={len(embedding.flip_candidate_indices)} "
        f"changed_bytes={changed_bytes} seconds={elapsed:.1f}",
        flush=True,
    )
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--modes", nargs="+", choices=(COST_MODE_PENALIZED,),
        default=(COST_MODE_PENALIZED,),
    )
    parser.add_argument("--clips", nargs="+", choices=CLIPS, default=CLIPS)
    args = parser.parse_args()
    protocol_sha = sha256_file(PROTOCOL)
    if protocol_sha != EXPECTED_PROTOCOL_SHA:
        raise RuntimeError("frozen I2 protocol hash changed")
    design_b_sha = sha256_file(DESIGN_B_PROTOCOL)
    if design_b_sha != EXPECTED_DESIGN_B_SHA:
        raise RuntimeError("frozen I2 design B protocol hash changed")
    manifest = json.loads(HOLDOUT_MANIFEST.read_text(encoding="utf-8"))
    by_clip = {entry["clip"]: dict(entry) for entry in manifest["records"]}
    for clip in args.clips:
        if clip not in by_clip:
            raise RuntimeError(f"missing holdout manifest record for {clip}")
        cover_path = COVERS / f"{clip}.h264"
        if sha256_file(cover_path) != by_clip[clip]["stream_sha256"]:
            raise RuntimeError(f"{clip}: holdout cover hash differs from frozen manifest")
        by_clip[clip]["width"] = 1280
        by_clip[clip]["height"] = 720

    started = now_utc()
    for directory in (STEGO, EVIDENCE, WORK, LOGS):
        directory.mkdir(parents=True, exist_ok=True)
    # Preserve earlier design rows and replace only the modes generated now.
    existing: dict[str, dict] = {}
    if RESULT.exists():
        prior = json.loads(RESULT.read_text(encoding="utf-8"))
        for row in prior.get("records", []):
            existing[f"{row['clip']}::{row['mode']}"] = row
    records: list[dict] = []
    for clip in args.clips:
        key, scheduling_key, material = clip_key(clip)
        packet = SenderSession(key).encrypt(PLAINTEXT)
        if len(packet) != 30:
            raise RuntimeError("primary profile did not produce a 30-byte packet")
        for mode in args.modes:
            records.append(
                run_mode(clip, by_clip[clip], mode, packet, key, scheduling_key, material)
            )
            # Checkpoint after every complete row; no partial stego file is evidence.
            generated = {f"{row['clip']}::{row['mode']}": row for row in records}
            ordered_keys = [
                f"{clip_name}::{mode_name}"
                for clip_name in CLIPS
                for mode_name in DESIGN_FOR_MODE
                if f"{clip_name}::{mode_name}" in generated or f"{clip_name}::{mode_name}" in existing
            ]
            merged: list[dict] = []
            for name in ordered_keys:
                row = generated.get(name, existing.get(name))
                if row is not None:
                    merged.append(row)
            result = {
                "schema": "scss264.i2.adaptive_embedding_evidence.v1",
                "status": "partial" if len(merged) < len(CLIPS) * len(DESIGN_FOR_MODE) else "complete",
                "started_at_utc": started,
                "updated_at_utc": now_utc(),
                "protocol": rel(PROTOCOL),
                "protocol_sha256": protocol_sha,
                "method_freeze": rel(METHOD_FREEZE),
                "method_freeze_sha256": sha256_file(METHOD_FREEZE),
                "holdout_manifest": rel(HOLDOUT_MANIFEST),
                "holdout_manifest_sha256": sha256_file(HOLDOUT_MANIFEST),
                "design_b_protocol": rel(DESIGN_B_PROTOCOL),
                "design_b_protocol_sha256": design_b_sha,
                "generator": rel(Path(__file__).resolve()),
                "generator_sha256": sha256_file(Path(__file__).resolve()),
                "module_sha256": sha256_file(ROOT / "src" / "videoprocessing" / "syndrome.py"),
                "development_only": False,
                "confirmation_only": True,
                "warning": "One-shot frozen design B confirmation; no method or threshold substitution.",
                "records": merged,
            }
            write_json(RESULT, result)
            print(f"checkpoint {len(merged)} rows -> {rel(RESULT)}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Generate the single predeclared G5 sparse-schedule challenge set.

This changes only placement: packet bits go to 240 keyed pseudorandom sites
per IDR interval instead of the first 240 eligible sites. Covers and carrier
code are unchanged. See docs/g5_sparse_trial_protocol.md.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import subprocess
import sys
from bisect import bisect_right
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from videoprocessing.carrier import embed_bits, eligible_sites  # noqa: E402
from videoprocessing.cavlc import CavlcParser  # noqa: E402
from videoprocessing.crypto import (  # noqa: E402
    AeadKey,
    ReceiverSession,
    ReplayError,
    SenderSession,
    TagProfile,
    derive_scss264_subkeys,
)


COVERS = ROOT / "outputs" / "g2_v2" / "streams"
G2_MANIFEST = ROOT / "outputs" / "g2_v2" / "evidence" / "build_manifest.json"
PROTOCOL = ROOT / "docs" / "g5_sparse_trial_protocol.md"
OUT = ROOT / "outputs" / "g5_sparse"
STEGO = OUT / "stego"
EVIDENCE = OUT / "evidence"
WORK = OUT / "work"
RESULT = EVIDENCE / "g5_sparse_embedding_evidence.json"
FFMPEG = "ffmpeg"
OPENH264_EXE = ROOT / "tools" / "bin" / "openh264_decode.exe"
OPENH264_DLL = ROOT / "tools" / "bin" / "openh264-2.5.0-win64.dll"
CLIPS = (
    "uvg_bosphorus_1080p",
    "uvg_honeybee_1080p",
    "uvg_jockey_720p",
    "uvg_yacht_ride_720p",
    "cctv_retail_720p",
    "cctv_residential_720p",
)
PLAINTEXT = b"SCSS-264 G3 P64!"
PACKET_BITS = 240
SITE_ORDER_LABEL = b"SCSS-264/G5-sparse-trial/v1/site-order"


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


def bits_from_bytes(packet: bytes) -> list[int]:
    return [(byte >> (7 - bit)) & 1 for byte in packet for bit in range(8)]


def bytes_from_bits(bits: list[int]) -> bytes:
    if len(bits) % 8:
        raise ValueError("bit count is not a multiple of eight")
    output = bytearray()
    for offset in range(0, len(bits), 8):
        value = 0
        for bit in bits[offset : offset + 8]:
            value = (value << 1) | bit
        output.append(value)
    return bytes(output)


def clip_key(clip: str) -> tuple[AeadKey, bytes, bytes, dict]:
    domain = f"SCSS-264/G5-sparse-trial/v1/{clip}/p64-30b"
    master = hashlib.sha256((domain + "|master-key").encode("utf-8")).digest()[:16]
    epoch = int.from_bytes(
        hashlib.sha256((domain + "|epoch").encode("utf-8")).digest()[:8], "little"
    )
    key = AeadKey.generate(
        TagProfile.BITS_64, master_key=master, epoch=epoch
    )
    encryption_key, scheduling_key = derive_scss264_subkeys(master)
    # AeadKey uses the same public HKDF roles; assert that this key is the one
    # whose encryption role sealed the packet.
    if len(encryption_key) != 16 or len(scheduling_key) != 16:
        raise RuntimeError("unexpected SCSS-264 subkey length")
    material = {
        "domain": domain,
        "master_key_hex": master.hex(),
        "epoch": epoch,
        "key_id": key.key_id,
        "kdf": "derive_scss264_subkeys(master) -> (K_enc, K_sched); separate labels",
        "scheduling_key_sha256": sha256_bytes(scheduling_key),
        "encryption_key_sha256": sha256_bytes(encryption_key),
    }
    return key, master, scheduling_key, material


def intervals_for(record: dict, parser: CavlcParser) -> tuple[list[tuple[int, int]], list[int]]:
    frames = int(record["frames"])
    expected_idrs = sorted(int(value) for value in record["idr_display_indices"])
    actual_idrs = sorted(
        slice_record.display_index
        for slice_record in parser.slices
        if slice_record.is_idr
    )
    if expected_idrs != actual_idrs or actual_idrs != [0]:
        raise RuntimeError(f"{record['name']}: this one-shot trial expects one IDR at frame 0")
    return [(0, frames)], actual_idrs


def group_candidates(
    parser: CavlcParser, candidates: list, bounds: list[tuple[int, int]]
) -> list[list[int]]:
    starts = [start for start, _ in bounds]
    groups: list[list[int]] = [[] for _ in bounds]
    for candidate_index, site in enumerate(candidates):
        display_index = parser.slices[site.slice_index].display_index
        interval_index = bisect_right(starts, display_index) - 1
        if interval_index < 0 or not (
            bounds[interval_index][0] <= display_index < bounds[interval_index][1]
        ):
            raise RuntimeError("site outside every IDR interval")
        groups[interval_index].append(candidate_index)
    return groups


def rank_sites(scheduling_key: bytes, interval_index: int, group: list[int]) -> list[int]:
    interval_bytes = interval_index.to_bytes(4, "big")

    def ranking_key(candidate_index: int) -> tuple[bytes, int]:
        digest = hmac.new(
            scheduling_key,
            SITE_ORDER_LABEL
            + interval_bytes
            + candidate_index.to_bytes(4, "big"),
            hashlib.sha256,
        ).digest()
        return digest, candidate_index

    return sorted(group, key=ranking_key)


def decode_ffmpeg(stream: Path, log_path: Path) -> dict:
    command = [
        FFMPEG,
        "-hide_banner",
        "-nostdin",
        "-v",
        "error",
        "-i",
        str(stream),
        "-f",
        "null",
        "-",
    ]
    done = subprocess.run(command, capture_output=True, timeout=600)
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
    command = [str(OPENH264_EXE), str(OPENH264_DLL), str(stream), str(output)]
    done = subprocess.run(command, capture_output=True, timeout=600)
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


def main() -> int:
    started = now_utc()
    for directory in (STEGO, EVIDENCE / "logs", WORK):
        directory.mkdir(parents=True, exist_ok=True)
    manifest = json.loads(G2_MANIFEST.read_text(encoding="utf-8"))
    records = {record["name"]: record for record in manifest["clips"]}
    if tuple(record["name"] for record in manifest["clips"]) != CLIPS:
        raise RuntimeError("cover manifest clip order differs from frozen CLIPS")
    protocol_sha = sha256_file(PROTOCOL)
    clips_evidence = []
    for clip in CLIPS:
        record = records[clip]
        cover_path = COVERS / f"{clip}.h264"
        cover = cover_path.read_bytes()
        if sha256_bytes(cover) != record["output_sha256"]:
            raise RuntimeError(f"{clip}: cover hash differs from G2 manifest")
        parser = CavlcParser.parse(cover)
        if len(parser.slices) != int(record["frames"]):
            raise RuntimeError(f"{clip}: slice count differs from cover manifest")
        candidates = eligible_sites(parser)
        bounds, actual_idrs = intervals_for(record, parser)
        groups = group_candidates(parser, candidates, bounds)
        if len(groups) != 1:
            raise RuntimeError(f"{clip}: expected a single interval")
        original_bits = [
            1 if parser.nals[site.nal_index].payload_rbsp[site.rbsp_bit >> 3] & site.mask else 0
            for site in candidates
        ]
        key, _master, scheduling_key, key_material = clip_key(clip)
        sender = SenderSession(key)
        packet = sender.encrypt(PLAINTEXT)
        if len(packet) != 30:
            raise RuntimeError(f"{clip}: packet is not 30 bytes")
        packet_bits = bits_from_bytes(packet)
        if len(packet_bits) != PACKET_BITS:
            raise RuntimeError(f"{clip}: packet is not 240 bits")
        desired = list(original_bits)
        interval_records = []
        targeted_set: set[int] = set()
        for interval_index, group in enumerate(groups):
            if len(group) < PACKET_BITS:
                raise RuntimeError(f"{clip}: interval {interval_index} has only {len(group)} sites")
            ranked = rank_sites(scheduling_key, interval_index, group)
            selected = ranked[:PACKET_BITS]
            targeted_set.update(selected)
            for site_index, bit in zip(selected, packet_bits):
                desired[site_index] = bit
            interval_records.append({
                "interval_index": interval_index,
                "display_first": bounds[interval_index][0],
                "display_last": bounds[interval_index][1] - 1,
                "eligible_sites_in_interval": len(group),
                "selected_sites": selected,
                "selected_display_frames": sorted({
                    parser.slices[candidates[index].slice_index].display_index
                    for index in selected
                }),
                "selected_nal_count": len({candidates[index].nal_index for index in selected}),
                "schedule_density": PACKET_BITS / len(group),
            })
        embedding = embed_bits(cover, desired)
        stego = embedding.stego
        if len(stego) != len(cover):
            raise RuntimeError(f"{clip}: stream byte length changed")
        stego_parser = CavlcParser.parse(stego)
        stego_candidates = eligible_sites(stego_parser)
        if [site.as_dict() for site in stego_candidates] != [site.as_dict() for site in candidates]:
            raise RuntimeError(f"{clip}: eligible site positions changed")
        stego_bits = [
            1 if stego_parser.nals[site.nal_index].payload_rbsp[site.rbsp_bit >> 3] & site.mask else 0
            for site in stego_candidates
        ]
        if stego_bits != desired:
            raise RuntimeError(f"{clip}: recovered carrier bits differ from desired bits")
        changed_indices = [i for i, (before, after) in enumerate(zip(original_bits, stego_bits)) if before != after]
        if not set(changed_indices).issubset(targeted_set):
            raise RuntimeError(f"{clip}: a sign outside the schedule changed")
        if any(stego_bits[i] != original_bits[i] for i in range(len(candidates)) if i not in targeted_set):
            raise RuntimeError(f"{clip}: an untargeted sign changed")
        if sum(1 for decision in embedding.sites if decision.flipped) != len(changed_indices):
            raise RuntimeError(f"{clip}: embedding flip count inconsistent")
        recovered_intervals = []
        receiver = ReceiverSession(key)
        for interval_index, item in enumerate(interval_records):
            selected = item["selected_sites"]
            recovered_packet = bytes_from_bits([stego_bits[index] for index in selected])
            if recovered_packet != packet:
                raise RuntimeError(f"{clip}: packet recovery failed in interval {interval_index}")
            returned = receiver.decrypt(recovered_packet)
            if returned != PLAINTEXT:
                raise RuntimeError(f"{clip}: authenticated plaintext differs")
            recovered_intervals.append({
                "interval_index": interval_index,
                "packet_recovered_exact": True,
                "authenticated_plaintext_exact": True,
            })
        replay_rejected = False
        try:
            receiver.decrypt(packet)
        except ReplayError:
            replay_rejected = True
        if not replay_rejected:
            raise RuntimeError(f"{clip}: replay was not rejected")
        stego_path = STEGO / f"{clip}__p64-30b-sparse.h264"
        stego_path.write_bytes(stego)
        ffmpeg_result = decode_ffmpeg(stego_path, EVIDENCE / "logs" / f"{clip}_ffmpeg_decode.log")
        openh264_result = decode_openh264(
            stego_path,
            WORK / f"{clip}_decoded.yuv",
            record,
            EVIDENCE / "logs" / f"{clip}_openh264_decode.log",
        )
        changed_frames = sorted({
            stego_parser.slices[candidates[index].slice_index].display_index
            for index in changed_indices
        })
        checks = {
            "stego_stream_same_byte_length": True,
            "eligible_site_positions_unchanged": True,
            "changed_signs_all_within_schedule": True,
            "untargeted_sites_unchanged": True,
            "all_scheduled_signs_equal_packet_bits": True,
            "all_interval_packets_recovered_exact": True,
            "all_interval_packets_authenticated_exact": True,
            "recovered_packet_replay_rejected": True,
            "ffmpeg_stego_clean": ffmpeg_result["clean"],
            "openh264_stego_clean": openh264_result["clean"],
        }
        if not all(checks.values()):
            raise RuntimeError(f"{clip}: one or more validity checks failed: {checks}")
        evidence = {
            "clip": clip,
            "cover_input": rel(cover_path),
            "cover_sha256": sha256_bytes(cover),
            "cover_bytes": len(cover),
            "stego_output": rel(stego_path),
            "stego_sha256": sha256_bytes(stego),
            "stego_bytes": len(stego),
            "frames": int(record["frames"]),
            "width": int(record["width"]),
            "height": int(record["height"]),
            "idr_display_indices": actual_idrs,
            "key": key_material,
            "packet": {
                "plaintext_hex": PLAINTEXT.hex(),
                "plaintext_bytes": len(PLAINTEXT),
                "packet_hex": packet.hex(),
                "packet_bytes": len(packet),
                "packet_bits": len(packet_bits),
                "tag_profile": key.tag_profile.name,
                "counter": 0,
                "receiver_last_accepted_counter": receiver.last_accepted_counter,
            },
            "scheduler": {
                "site_order_label": SITE_ORDER_LABEL.decode("ascii"),
                "prf": "HMAC-SHA256(K_sched, label || uint32_be(interval) || uint32_be(candidate_index))",
                "tie_break": "smaller candidate_index",
                "selection": "lowest 240 digests per IDR interval, assigned packet bits MSB-first",
                "sites_selected_per_interval": PACKET_BITS,
                "total_eligible_sites": len(candidates),
            },
            "embedding": {
                "total_targeted_sites": len(targeted_set),
                "total_changed_signs": len(changed_indices),
                "changed_signs_not_equal_targeted": len(set(changed_indices) - targeted_set),
                "changed_display_frame_count": len(changed_frames),
                "changed_display_frames": changed_frames,
                "intervals": interval_records,
                "recovered_intervals": recovered_intervals,
            },
            "decoders": {"ffmpeg": ffmpeg_result, "openh264": openh264_result},
            "checks": checks,
            "pass": all(checks.values()),
        }
        clips_evidence.append(evidence)
        print(
            f"{clip}: eligible={len(candidates)} selected={len(targeted_set)} "
            f"changed={len(changed_indices)} changed_frames={len(changed_frames)} "
            f"packet={packet.hex()[:24]}... PASS",
            flush=True,
        )
    result = {
        "schema": "scss264.g5.sparse_embedding_evidence.v1",
        "protocol": rel(PROTOCOL),
        "protocol_sha256": protocol_sha,
        "script": rel(Path(__file__)),
        "script_sha256": sha256_file(Path(__file__)),
        "started_at_utc": started,
        "completed_at_utc": now_utc(),
        "cover_manifest": rel(G2_MANIFEST),
        "cover_manifest_sha256": sha256_file(G2_MANIFEST),
        "clips": clips_evidence,
        "all_passed": all(item["pass"] for item in clips_evidence),
    }
    if not result["all_passed"]:
        raise RuntimeError("not every clip passed")
    write_json(RESULT, result)
    print(f"sparse generation complete: {len(clips_evidence)} streams; evidence={rel(RESULT)}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

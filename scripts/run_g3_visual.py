#!/usr/bin/env python3
"""Run the frozen G3 visual-quality protocol on the G2 v2 streams.

This is both a real embedding/authentication test and a decoded-picture
quality measurement. It never changes the G2 inputs or the G1 carrier code.

Run from the project root:
    PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python scripts/run_g3_visual.py
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import re
import statistics
import subprocess
import sys
import time
from bisect import bisect_right
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from PIL import Image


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
)


G2 = ROOT / "outputs" / "g2_v2"
G2_STREAMS = G2 / "streams"
G2_EVIDENCE = G2 / "evidence"
MANIFEST = G2_EVIDENCE / "build_manifest.json"
CAPACITY = G2_EVIDENCE / "g2_capacity.json"
MANIFEST_SHA256 = "ff782cb673b03744037b7c7a94bf69608851f7082ce47677b5688a6c4d867b85"
CAPACITY_SHA256 = "82fe752cf4057ae98cde636f45b5903c8630deef1fc6d7efdc74cf59d7ecb827"

G3 = ROOT / "outputs" / "g3"
STEGO = G3 / "stego"
WORK = G3 / "work"
EVIDENCE = G3 / "evidence"
LOGS = EVIDENCE / "logs"
VISUAL = G3 / "visual"
DIFF_MAPS = VISUAL / "diff_maps"
PROTOCOL = ROOT / "docs" / "g3_visual_protocol.md"
RESULT_PATH = EVIDENCE / "g3_visual_quality.json"
MAPPING_PATH = VISUAL / "blind_mapping.json"

FFMPEG = "ffmpeg"
OPENH264_DLL = ROOT / "tools" / "bin" / "openh264-2.5.0-win64.dll"
OPENH264_EXE = ROOT / "tools" / "bin" / "openh264_decode.exe"
FPS = 30

CLIP_ORDER = (
    "uvg_bosphorus_1080p",
    "uvg_honeybee_1080p",
    "uvg_jockey_720p",
    "uvg_yacht_ride_720p",
    "cctv_retail_720p",
    "cctv_residential_720p",
)

PRIMARY_PLAINTEXT = b"SCSS-264 G3 P64!"
SECONDARY_PLAINTEXT = (
    b"SCSS-264 G3 P128 secondary visual-quality test packet. " * 2
)[:64]
assert len(PRIMARY_PLAINTEXT) == 16
assert len(SECONDARY_PLAINTEXT) == 64

PROFILES = (
    {
        "id": "primary_default_30b",
        "gate_deciding": True,
        "label": "p64-30b",
        "tag_profile": TagProfile.BITS_64,
        "plaintext": PRIMARY_PLAINTEXT,
        "packet_bytes": 30,
        "packet_bits": 240,
        "clips": list(CLIP_ORDER),
    },
    {
        "id": "secondary_optional_86b",
        "gate_deciding": False,
        "label": "p128-86b",
        "tag_profile": TagProfile.BITS_128,
        "plaintext": SECONDARY_PLAINTEXT,
        "packet_bytes": 86,
        "packet_bits": 688,
        # Retail has 298 eligible sites, below 688, and is not attempted.
        "clips": [name for name in CLIP_ORDER if name != "cctv_retail_720p"],
    },
)

PSNR_MIN_DB = 45.0
SSIM_MIN = 0.995
PANEL_W = 640
PANEL_H = 360
PANEL_GAP = 8


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def rel(path: Path) -> str:
    return path.resolve().relative_to(ROOT.resolve()).as_posix()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_text(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest()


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
        raise ValueError("carrier bit count is not a multiple of eight")
    out = bytearray()
    for offset in range(0, len(bits), 8):
        value = 0
        for bit in bits[offset : offset + 8]:
            value = (value << 1) | bit
        out.append(value)
    return bytes(out)


def bit_at(parser: CavlcParser, site: object) -> int:
    nal = parser.nals[site.nal_index]
    return 1 if nal.payload_rbsp[site.rbsp_bit >> 3] & site.mask else 0


def percentiles(values: list[float]) -> dict:
    ordered = sorted(values)
    if not ordered:
        return {}

    def at(percent: float) -> float:
        position = (len(ordered) - 1) * percent / 100.0
        lower = int(math.floor(position))
        upper = int(math.ceil(position))
        if lower == upper:
            return ordered[lower]
        weight = position - lower
        return ordered[lower] * (1.0 - weight) + ordered[upper] * weight

    return {
        "count": len(ordered),
        "min": ordered[0],
        "p05": at(5.0),
        "p25": at(25.0),
        "median": at(50.0),
        "mean": statistics.fmean(ordered),
        "p75": at(75.0),
        "p95": at(95.0),
        "max": ordered[-1],
    }


def round_or_none(value: float, digits: int) -> float | None:
    if not math.isfinite(value):
        return None
    return round(value, digits)


def key_for(clip: str, profile_label: str) -> tuple[AeadKey, dict]:
    domain = f"SCSS-264/G3/v1/{clip}/{profile_label}"
    master = sha256_text(domain + "|master-key")[:16]
    epoch = int.from_bytes(sha256_text(domain + "|epoch")[:8], "little")
    profile = TagProfile.BITS_64 if profile_label == "p64-30b" else TagProfile.BITS_128
    key = AeadKey.generate(profile, master_key=master, epoch=epoch)
    return key, {
        "domain": domain,
        "master_key_hex": master.hex(),
        "master_key_bytes": len(master),
        "epoch": epoch,
        "key_id": key.key_id,
    }


def intervals_for(record: dict, parser: CavlcParser) -> list[tuple[int, int]]:
    frames = int(record["frames"])
    manifest_idrs = sorted(int(value) for value in record["idr_display_indices"])
    actual_idrs = sorted(
        slice_record.display_index for slice_record in parser.slices if slice_record.is_idr
    )
    if manifest_idrs != actual_idrs:
        raise RuntimeError(f"{record['name']}: manifest IDR display indices differ from parser")
    if not actual_idrs or actual_idrs[0] != 0:
        raise RuntimeError(f"{record['name']}: stream does not start at an IDR display frame")
    if len(set(actual_idrs)) != len(actual_idrs):
        raise RuntimeError(f"{record['name']}: duplicate IDR display index")
    ends = actual_idrs[1:] + [frames]
    return list(zip(actual_idrs, ends))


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
            raise RuntimeError(f"display frame {display_index} is outside every interval")
        groups[interval_index].append(candidate_index)
    return groups


def seal_and_embed(
    clip: str, record: dict, profile: dict, cover: bytes
) -> tuple[bytes, dict, list[int], list[int]]:
    """Return stego bytes, evidence, changed display frames, sample frames."""
    tag_name = TagProfile(profile["tag_profile"]).name
    key, key_evidence = key_for(clip, profile["label"])
    sender = SenderSession(key)
    packet = sender.encrypt(profile["plaintext"])
    if len(packet) != profile["packet_bytes"]:
        raise RuntimeError(f"{clip}: packet length {len(packet)} != {profile['packet_bytes']}")
    packet_bits = bits_from_bytes(packet)
    if len(packet_bits) != profile["packet_bits"]:
        raise RuntimeError(f"{clip}: packet bit count mismatch")

    parser = CavlcParser.parse(cover)
    if len(parser.slices) != int(record["frames"]):
        raise RuntimeError(f"{clip}: parsed slice count differs from manifest frame count")
    candidates = eligible_sites(parser)
    bounds = intervals_for(record, parser)
    groups = group_candidates(parser, candidates, bounds)
    desired = [bit_at(parser, site) for site in candidates]
    targets: list[list[int]] = []
    for interval_index, group in enumerate(groups):
        if len(group) < len(packet_bits):
            raise RuntimeError(
                f"{clip}/{profile['label']} interval {interval_index}: "
                f"{len(group)} sites cannot hold {len(packet_bits)} packet bits"
            )
        selected = group[: len(packet_bits)]
        targets.append(selected)
        for site_index, bit in zip(selected, packet_bits):
            desired[site_index] = bit

    embedding = embed_bits(cover, desired)
    if len(embedding.stego) != len(cover):
        raise RuntimeError(f"{clip}: carrier changed total stream length")
    targeted_set = {i for group in targets for i in group}
    for site_index, decision in enumerate(embedding.sites):
        if site_index in targeted_set:
            if decision.payload_bit != desired[site_index]:
                raise RuntimeError(f"{clip}: embedding decision mismatch at {site_index}")
        elif decision.flipped or decision.payload_bit != desired[site_index]:
            raise RuntimeError(f"{clip}: untargeted carrier site changed at {site_index}")

    recovered_parser = CavlcParser.parse(embedding.stego)
    recovered_candidates = eligible_sites(recovered_parser)
    if len(recovered_candidates) != len(candidates):
        raise RuntimeError(f"{clip}: eligible-site count changed after embedding")
    recovered_by_index = {nal.index: nal for nal in recovered_parser.nals}
    recovered_bits = [
        int(
            bool(
                recovered_by_index[site.nal_index].payload_rbsp[site.rbsp_bit >> 3]
                & site.mask
            )
        )
        for site in recovered_candidates
    ]
    if recovered_bits != desired:
        raise RuntimeError(f"{clip}: recovered carrier bits differ from desired bits")

    interval_evidence = []
    recovered_exact = 0
    decrypt_exact = 0
    replay_rejected_first = False
    for interval_index, ((display_first, display_until), group, selected) in enumerate(
        zip(bounds, groups, targets)
    ):
        extracted_packet = bytes_from_bits([recovered_bits[i] for i in selected])
        exact = extracted_packet == packet
        if exact:
            recovered_exact += 1
        fresh_receiver = ReceiverSession(key)
        returned = fresh_receiver.decrypt(extracted_packet)
        if returned != profile["plaintext"]:
            raise RuntimeError(f"{clip}: authenticated plaintext mismatch")
        decrypt_exact += 1
        if interval_index == 0:
            try:
                fresh_receiver.decrypt(extracted_packet)
            except ReplayError:
                replay_rejected_first = True
            else:
                raise RuntimeError(f"{clip}: replay of recovered packet was accepted")
        first_slice = min(
            parser.slices[candidates[i].slice_index].index for i in selected
        )
        last_slice = max(
            parser.slices[candidates[i].slice_index].index for i in selected
        )
        interval_evidence.append(
            {
                "interval_index": interval_index,
                "display_first": display_first,
                "display_last": display_until - 1,
                "eligible_sites_in_interval": len(group),
                "packet_bits_embedded": len(selected),
                "sites_flipped": sum(1 for i in selected if embedding.sites[i].flipped),
                "packet_recovered_exact": exact,
                "authenticated_plaintext_exact": True,
                "idr_slice_index": first_slice,
                "packet_last_touched_decode_slice_index": last_slice,
            }
        )
    if recovered_exact != len(bounds) or decrypt_exact != len(bounds) or not replay_rejected_first:
        raise RuntimeError(f"{clip}: not every interval passed the packet checks")

    flipped_displays = sorted(
        {
            parser.slices[candidates[i].slice_index].display_index
            for i in targeted_set
            if embedding.sites[i].flipped
        }
    )
    sample_displays: list[int] = []
    if profile["gate_deciding"]:
        if not flipped_displays:
            raise RuntimeError(f"{clip}: no display frame contains a flipped sign")
        seed_bytes = hashlib.sha256(
            f"SCSS-264/G3/v1/visual-sample/{clip}".encode("utf-8")
        ).digest()[:8]
        rng = random.Random(int.from_bytes(seed_bytes, "big"))
        sample_displays = (
            sorted(flipped_displays)
            if len(flipped_displays) <= 5
            else sorted(rng.sample(flipped_displays, 5))
        )
        if not sample_displays or len(sample_displays) != min(5, len(flipped_displays)):
            raise RuntimeError(f"{clip}: visual sample selection failed")

    evidence = {
        "key": key_evidence,
        "tag_profile_name": tag_name,
        "tag_bits": int(profile["tag_profile"]),
        "sender": {
            "plaintext_hex": profile["plaintext"].hex(),
            "packet_hex": packet.hex(),
            "plaintext_bytes": len(profile["plaintext"]),
            "packet_bytes": len(packet),
            "packet_bits": len(packet_bits),
            "counter_started_at": 0,
        },
        "embedding": {
            "cover_bytes": len(cover),
            "stego_bytes": len(embedding.stego),
            "total_eligible_sites": embedding.eligible_count,
            "interval_count": len(bounds),
            "packet_bits_per_interval": len(packet_bits),
            "total_targeted_sites": len(targeted_set),
            "total_flipped_sites": sum(1 for i in targeted_set if embedding.sites[i].flipped),
            "flipped_display_frame_count": len(flipped_displays),
            "flipped_display_frames": flipped_displays,
            "visual_sample_policy": "all_flipped_if_at_most_five_else_seeded_five",
            "visual_sample_includes_all_flipped_frames": len(sample_displays)
            == len(flipped_displays),
            "untargeted_sites_unchanged": True,
            "recovered_all_intervals_exact": recovered_exact == len(bounds),
            "authenticated_all_intervals_exact": decrypt_exact == len(bounds),
            "first_recovered_packet_replay_rejected": replay_rejected_first,
            "intervals": interval_evidence,
        },
        "visual_sample_display_indices": sample_displays,
    }
    return embedding.stego, evidence, flipped_displays, sample_displays


def relpath_for_ffmpeg(path: Path) -> str:
    return path.resolve().relative_to(ROOT.resolve()).as_posix()


def run_logged(log_path: Path, command: list[str], label: str) -> subprocess.CompletedProcess:
    started = time.monotonic()
    completed = subprocess.run(
        command,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=600,
    )
    elapsed = time.monotonic() - started
    out = completed.stdout.decode("utf-8", errors="replace")
    err = completed.stderr.decode("utf-8", errors="replace")
    log_path.parent.mkdir(parents=True, exist_ok=True)
    quoted = subprocess.list2cmdline(command)
    log_path.write_text(
        f"[{label}] $ {quoted}\n[exit code: {completed.returncode}]\n"
        f"[elapsed seconds: {elapsed:.3f}]\n[stdout]\n{out}\n[stderr]\n{err}",
        encoding="utf-8",
    )
    return completed


def expected_raw_bytes(record: dict) -> int:
    return int(record["width"]) * int(record["height"]) * 3 // 2 * int(record["frames"])


def decode_ffmpeg(
    stream: Path, output: Path, record: dict, role: str, log_path: Path
) -> dict:
    if output.exists():
        output.unlink()
    command = [
        FFMPEG,
        "-hide_banner",
        "-nostats",
        "-v",
        "error",
        "-xerror",
        "-err_detect",
        "explode",
        "-i",
        relpath_for_ffmpeg(stream),
        "-map",
        "0:v:0",
        "-an",
        "-pix_fmt",
        "yuv420p",
        "-fps_mode",
        "passthrough",
        "-f",
        "rawvideo",
        "-y",
        relpath_for_ffmpeg(output),
    ]
    completed = run_logged(log_path, command, role)
    err = completed.stderr.decode("utf-8", errors="replace")
    actual = output.stat().st_size if output.exists() else None
    expected = expected_raw_bytes(record)
    clean = completed.returncode == 0 and err == "" and actual == expected
    result = {
        "decoder": "ffmpeg",
        "role": role,
        "returncode": completed.returncode,
        "stderr_empty": err == "",
        "decoded_bytes": actual,
        "expected_bytes": expected,
        "expected_frames": int(record["frames"]),
        "log": rel(log_path),
        "clean": clean,
    }
    if not clean:
        raise RuntimeError(f"{record['name']} {role}: FFmpeg decode failed: {result}")
    return result


def decode_openh264(stream: Path, output: Path, record: dict, log_path: Path) -> dict:
    if output.exists():
        output.unlink()
    command = [
        str(OPENH264_EXE),
        str(OPENH264_DLL),
        relpath_for_ffmpeg(stream),
        relpath_for_ffmpeg(output),
    ]
    completed = run_logged(log_path, command, "openh264 stego")
    err = completed.stderr.decode("utf-8", errors="replace")
    out = completed.stdout.decode("utf-8", errors="replace")
    frames = None
    reported_bytes = None
    parse_error = None
    if completed.returncode == 0:
        try:
            parsed = json.loads(out.strip().splitlines()[-1])
            frames = int(parsed["frames"])
            reported_bytes = int(parsed["bytes"])
        except (ValueError, KeyError, IndexError) as exc:
            parse_error = str(exc)
    expected = expected_raw_bytes(record)
    actual = output.stat().st_size if output.exists() else None
    clean = (
        completed.returncode == 0
        and err == ""
        and parse_error is None
        and frames == int(record["frames"])
        and reported_bytes == expected
        and actual == expected
    )
    if output.exists():
        output.unlink()
    result = {
        "decoder": "openh264",
        "role": "stego",
        "returncode": completed.returncode,
        "stderr_empty": err == "",
        "decoded_frames": frames,
        "reported_bytes": reported_bytes,
        "output_bytes": actual,
        "expected_frames": int(record["frames"]),
        "expected_bytes": expected,
        "parse_error": parse_error,
        "log": rel(log_path),
        "clean": clean,
    }
    if not clean:
        raise RuntimeError(f"{record['name']}: OpenH264 validation failed: {result}")
    return result


def parse_psnr_stats(path: Path, expected_frames: int) -> tuple[list[float], list[float]]:
    psnr_values: list[float] = []
    mse_values: list[float] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        fields = dict(token.split(":", 1) for token in line.split() if ":" in token)
        frame_number = int(fields["n"])
        if frame_number != len(psnr_values) + 1:
            raise RuntimeError(f"{path}: nonsequential PSNR frame {frame_number}")
        psnr_values.append(float(fields["psnr_y"]))
        mse_values.append(float(fields["mse_y"]))
    if len(psnr_values) != expected_frames:
        raise RuntimeError(f"{path}: {len(psnr_values)} PSNR rows != {expected_frames} frames")
    return psnr_values, mse_values


def parse_ssim_stats(path: Path, expected_frames: int) -> list[float]:
    values: list[float] = []
    pattern_n = re.compile(r"(?:^|\s)n:(\d+)")
    pattern_y = re.compile(r"(?:^|\s)Y:([^\s]+)")
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        match_n = pattern_n.search(line)
        match_y = pattern_y.search(line)
        if not match_n or not match_y:
            raise RuntimeError(f"{path}: unparseable SSIM line: {line!r}")
        frame_number = int(match_n.group(1))
        if frame_number != len(values) + 1:
            raise RuntimeError(f"{path}: nonsequential SSIM frame {frame_number}")
        values.append(float(match_y.group(1)))
    if len(values) != expected_frames:
        raise RuntimeError(f"{path}: {len(values)} SSIM rows != {expected_frames} frames")
    return values


def run_ffmpeg_metric(
    clip: str,
    label: str,
    metric: str,
    cover_raw: Path,
    stego_raw: Path,
    record: dict,
) -> tuple[Path, dict]:
    stats_path = LOGS / f"metrics_{clip}_{label}_{metric}.log"
    if stats_path.exists():
        stats_path.unlink()
    stats_option = f"{metric}=stats_file={relpath_for_ffmpeg(stats_path)}:shortest=1"
    width = int(record["width"])
    height = int(record["height"])
    command = [
        FFMPEG,
        "-hide_banner",
        "-nostats",
        "-v",
        "error",
        "-f",
        "rawvideo",
        "-pix_fmt",
        "yuv420p",
        "-video_size",
        f"{width}x{height}",
        "-framerate",
        str(FPS),
        "-i",
        relpath_for_ffmpeg(cover_raw),
        "-f",
        "rawvideo",
        "-pix_fmt",
        "yuv420p",
        "-video_size",
        f"{width}x{height}",
        "-framerate",
        str(FPS),
        "-i",
        relpath_for_ffmpeg(stego_raw),
        "-lavfi",
        f"[0:v][1:v]{stats_option}",
        "-f",
        "null",
        "-",
    ]
    log_path = LOGS / f"metrics_{clip}_{label}_{metric}_command.log"
    completed = run_logged(log_path, command, f"metrics {metric}")
    err = completed.stderr.decode("utf-8", errors="replace")
    if completed.returncode != 0 or err != "":
        raise RuntimeError(
            f"{clip}/{label}/{metric}: FFmpeg metric failed rc={completed.returncode} stderr={err!r}"
        )
    if not stats_path.exists():
        raise RuntimeError(f"{clip}/{label}/{metric}: stats file was not written")
    return stats_path, {"log": rel(log_path), "returncode": completed.returncode, "stderr_empty": True}


def yuv420_to_rgb(frame: bytes, width: int, height: int) -> np.ndarray:
    y_size = width * height
    chroma_size = y_size // 4
    y = np.frombuffer(frame, dtype=np.uint8, count=y_size).reshape(height, width).astype(np.float32)
    u = (
        np.frombuffer(frame, dtype=np.uint8, count=chroma_size, offset=y_size)
        .reshape(height // 2, width // 2)
        .astype(np.float32)
    )
    v = (
        np.frombuffer(
            frame, dtype=np.uint8, count=chroma_size, offset=y_size + chroma_size
        )
        .reshape(height // 2, width // 2)
        .astype(np.float32)
    )
    u = np.repeat(np.repeat(u, 2, axis=0), 2, axis=1) - 128.0
    v = np.repeat(np.repeat(v, 2, axis=0), 2, axis=1) - 128.0
    y = 1.164383 * (y - 16.0)
    red = y + 1.596027 * v
    green = y - 0.391762 * u - 0.812968 * v
    blue = y + 2.017232 * u
    rgb = np.stack((red, green, blue), axis=-1)
    return np.clip(np.rint(rgb), 0, 255).astype(np.uint8)


def analyze_luma_and_render(
    clip: str,
    cover_raw: Path,
    stego_raw: Path,
    record: dict,
    sample_displays: list[int],
) -> tuple[dict, dict | None]:
    width = int(record["width"])
    height = int(record["height"])
    frames = int(record["frames"])
    y_size = width * height
    frame_size = y_size * 3 // 2
    sample_set = set(sample_displays)
    stored_frames: dict[int, tuple[bytes, bytes]] = {}
    changed_frames = 0
    changed_samples = 0
    chroma_changed_frames = 0
    chroma_changed_bytes = 0
    max_abs = 0
    total_squared_error = 0

    with cover_raw.open("rb") as cover_file, stego_raw.open("rb") as stego_file:
        for frame_index in range(frames):
            cover_frame = cover_file.read(frame_size)
            stego_frame = stego_file.read(frame_size)
            if len(cover_frame) != frame_size or len(stego_frame) != frame_size:
                raise RuntimeError(f"{clip}: short raw frame at {frame_index}")
            yc = np.frombuffer(cover_frame, dtype=np.uint8, count=y_size)
            ys = np.frombuffer(stego_frame, dtype=np.uint8, count=y_size)
            diff = np.abs(yc.astype(np.int16) - ys.astype(np.int16))
            nonzero = int(np.count_nonzero(diff))
            if nonzero:
                changed_frames += 1
                changed_samples += nonzero
                max_abs = max(max_abs, int(diff.max()))
                total_squared_error += int(np.sum(diff.astype(np.int64) ** 2))
            if cover_frame[y_size:] != stego_frame[y_size:]:
                chroma_changed_frames += 1
                chroma_changed_bytes += sum(
                    1 for a, b in zip(cover_frame[y_size:], stego_frame[y_size:]) if a != b
                )
            if frame_index in sample_set:
                stored_frames[frame_index] = (cover_frame, stego_frame)
        if cover_file.read(1) or stego_file.read(1):
            raise RuntimeError(f"{clip}: raw files contain more than {frames} frames")

    if set(stored_frames) != sample_set:
        raise RuntimeError(f"{clip}: did not retain every visual sample frame")
    pooled_mse = total_squared_error / (y_size * frames)
    pooled_psnr = (
        10.0 * math.log10((255.0 * 255.0) / pooled_mse) if pooled_mse > 0 else math.inf
    )
    exact = {
        "changed_frames": changed_frames,
        "unchanged_frames": frames - changed_frames,
        "changed_luma_samples": changed_samples,
        "total_luma_samples": y_size * frames,
        "changed_luma_fraction": changed_samples / (y_size * frames),
        "max_absolute_luma_difference": max_abs,
        "pooled_luma_mse": pooled_mse,
        "pooled_luma_psnr_db": round_or_none(pooled_psnr, 6),
        "chroma_changed_frames": chroma_changed_frames,
        "chroma_changed_bytes": chroma_changed_bytes,
        "chroma_byte_identical": chroma_changed_frames == 0,
    }
    if not sample_displays:
        return exact, None

    mapping_rows = []
    sheet = Image.new(
        "RGB",
        (PANEL_W * 2 + PANEL_GAP, len(sample_displays) * (PANEL_H + PANEL_GAP) - PANEL_GAP),
        (24, 24, 24),
    )
    for row_index, display_index in enumerate(sample_displays):
        cover_frame, stego_frame = stored_frames[display_index]
        cover_image = Image.fromarray(
            yuv420_to_rgb(cover_frame, width, height), mode="RGB"
        ).resize((PANEL_W, PANEL_H), Image.Resampling.LANCZOS)
        stego_image = Image.fromarray(
            yuv420_to_rgb(stego_frame, width, height), mode="RGB"
        ).resize((PANEL_W, PANEL_H), Image.Resampling.LANCZOS)
        side_bit = hashlib.sha256(
            f"SCSS-264/G3/v1/visual-side/{clip}/{display_index}".encode("utf-8")
        ).digest()[0] & 1
        if side_bit == 0:
            left, right = "cover", "stego"
            left_image, right_image = cover_image, stego_image
        else:
            left, right = "stego", "cover"
            left_image, right_image = stego_image, cover_image
        y_position = row_index * (PANEL_H + PANEL_GAP)
        sheet.paste(left_image, (0, y_position))
        sheet.paste(right_image, (PANEL_W + PANEL_GAP, y_position))
        mapping_rows.append(
            {"display_index": display_index, "left": left, "right": right}
        )

        yc = np.frombuffer(cover_frame, dtype=np.uint8, count=y_size).reshape(height, width)
        ys = np.frombuffer(stego_frame, dtype=np.uint8, count=y_size).reshape(height, width)
        diff_image = np.minimum(
            255, np.abs(yc.astype(np.int16) - ys.astype(np.int16)).astype(np.int32) * 32
        ).astype(np.uint8)
        diff_map = Image.fromarray(diff_image, mode="L").resize(
            (PANEL_W, PANEL_H), Image.Resampling.LANCZOS
        )
        diff_map.save(DIFF_MAPS / f"{clip}__{display_index:04d}__diff_x32.png")

    sheet_path = VISUAL / f"{clip}__blind_sheet.png"
    sheet.save(sheet_path)
    return exact, {
        "sheet": rel(sheet_path),
        "sample_display_indices": sample_displays,
        "rows": mapping_rows,
    }


def summarize_metrics(
    psnr_values: list[float], ssim_values: list[float]
) -> tuple[dict, dict]:
    finite_psnr = [value for value in psnr_values if math.isfinite(value)]
    psnr_summary = {
        "per_frame_y_db": [round_or_none(value, 4) for value in psnr_values],
        "frames": len(psnr_values),
        "finite_frames": len(finite_psnr),
        "infinite_or_unchanged_frames": len(psnr_values) - len(finite_psnr),
        "finite_distribution": (
            {k: round(v, 4) for k, v in percentiles(finite_psnr).items()
             if k != "count"}
            if finite_psnr
            else {}
        ),
        "minimum_finite_db": round(min(finite_psnr), 4) if finite_psnr else None,
        "threshold_db": PSNR_MIN_DB,
    }
    psnr_summary["pass"] = (
        True if not finite_psnr else psnr_summary["minimum_finite_db"] >= PSNR_MIN_DB
    )
    ssim_distribution = percentiles(ssim_values)
    ssim_summary = {
        "per_frame_y": [round(value, 8) for value in ssim_values],
        "frames": len(ssim_values),
        "distribution": {
            k: (round(v, 8) if k != "count" else v)
            for k, v in ssim_distribution.items()
        },
        "minimum": round(min(ssim_values), 8),
        "threshold": SSIM_MIN,
        "pass": min(ssim_values) >= SSIM_MIN,
    }
    return psnr_summary, ssim_summary


def run_profile_clip(
    clip: str,
    profile: dict,
    record: dict,
    cover: bytes,
) -> tuple[dict, dict | None]:
    label = profile["label"]
    print(f"[{profile['id']}] {clip}: sealing and embedding", flush=True)
    started = time.monotonic()
    stego_bytes, embedding_evidence, _flipped, samples = seal_and_embed(
        clip, record, profile, cover
    )
    stego_path = STEGO / f"{clip}__{label}.h264"
    stego_path.write_bytes(stego_bytes)
    if sha256_file(stego_path) != hashlib.sha256(stego_bytes).hexdigest():
        raise RuntimeError(f"{clip}/{label}: stego file hash mismatch")

    cover_raw = WORK / f"{clip}__{label}__cover.yuv"
    stego_raw = WORK / f"{clip}__{label}__stego.yuv"
    frames = int(record["frames"])
    decoders = {}
    print(f"[{profile['id']}] {clip}: FFmpeg decodes", flush=True)
    decoders["ffmpeg_cover"] = decode_ffmpeg(
        G2_STREAMS / f"{clip}.h264",
        cover_raw,
        record,
        "cover",
        LOGS / f"decode_ffmpeg_{clip}_{label}_cover.log",
    )
    decoders["ffmpeg_stego"] = decode_ffmpeg(
        stego_path,
        stego_raw,
        record,
        "stego",
        LOGS / f"decode_ffmpeg_{clip}_{label}_stego.log",
    )
    print(f"[{profile['id']}] {clip}: OpenH264 decode", flush=True)
    decoders["openh264_stego"] = decode_openh264(
        stego_path,
        WORK / f"{clip}__{label}__stego_openh264.yuv",
        record,
        LOGS / f"decode_openh264_{clip}_{label}_stego.log",
    )

    print(f"[{profile['id']}] {clip}: luma PSNR and SSIM", flush=True)
    psnr_stats, psnr_meta = run_ffmpeg_metric(
        clip, label, "psnr", cover_raw, stego_raw, record
    )
    ssim_stats, ssim_meta = run_ffmpeg_metric(
        clip, label, "ssim", cover_raw, stego_raw, record
    )
    psnr_values, mse_values = parse_psnr_stats(psnr_stats, frames)
    ssim_values = parse_ssim_stats(ssim_stats, frames)
    psnr_summary, ssim_summary = summarize_metrics(psnr_values, ssim_values)

    print(f"[{profile['id']}] {clip}: exact pixel comparison and visual render", flush=True)
    exact, visual = analyze_luma_and_render(
        clip, cover_raw, stego_raw, record, samples
    )
    for raw_path in (cover_raw, stego_raw):
        if raw_path.exists():
            raw_path.unlink()

    ffmpeg_mse_mean = statistics.fmean(mse_values)
    psnr_mse_consistent = (
        psnr_summary["infinite_or_unchanged_frames"] == exact["unchanged_frames"]
    )
    embedding_checks = embedding_evidence["embedding"]
    checks = {
        "stego_stream_same_byte_length": embedding_checks["cover_bytes"]
        == embedding_checks["stego_bytes"],
        "all_interval_packets_recovered_exact": embedding_checks[
            "recovered_all_intervals_exact"
        ],
        "all_interval_packets_authenticated_exact": embedding_checks[
            "authenticated_all_intervals_exact"
        ],
        "recovered_packet_replay_rejected": embedding_checks[
            "first_recovered_packet_replay_rejected"
        ],
        "untargeted_sites_unchanged": embedding_checks["untargeted_sites_unchanged"],
        "ffmpeg_cover_and_stego_clean": decoders["ffmpeg_cover"]["clean"]
        and decoders["ffmpeg_stego"]["clean"],
        "openh264_stego_clean": decoders["openh264_stego"]["clean"],
        "psnr_every_frame_at_least_45db": psnr_summary["pass"],
        "ssim_every_frame_at_least_0_995": ssim_summary["pass"],
        "psnr_infinite_count_matches_exact_unchanged_frames": psnr_mse_consistent,
        "chroma_byte_identical": exact["chroma_byte_identical"],
    }
    passed = all(checks.values())
    result = {
        "clip": clip,
        "width": int(record["width"]),
        "height": int(record["height"]),
        "frames": frames,
        "fps": FPS,
        "cover_input": {
            "path": rel(G2_STREAMS / f"{clip}.h264"),
            "sha256": record["output_sha256"],
            "bytes": int(record["output_bytes"]),
        },
        "stego_output": {
            "path": rel(stego_path),
            "sha256": sha256_file(stego_path),
            "bytes": len(stego_bytes),
        },
        "packet": embedding_evidence,
        "decoders": decoders,
        "metrics": {
            "psnr": psnr_summary,
            "ssim": ssim_summary,
            "exact_pixels": exact,
            "ffmpeg_mse_y_mean_from_filter": round(ffmpeg_mse_mean, 8),
            "psnr_infinite_count_matches_exact_unchanged_frames": psnr_mse_consistent,
            "ffmpeg_metric_commands": {"psnr": psnr_meta, "ssim": ssim_meta},
        },
        "checks": checks,
        "pass": passed,
        "elapsed_seconds": round(time.monotonic() - started, 3),
    }
    if visual is not None:
        result["visual_sheet"] = visual["sheet"]
        result["visual_sample_display_indices"] = visual["sample_display_indices"]
    print(
        f"[{profile['id']}] {clip}: pass={passed} "
        f"PSNR min={psnr_summary['minimum_finite_db']} SSIM min={ssim_summary['minimum']}",
        flush=True,
    )
    mapping = (
        {
            "clip": clip,
            "sheet": visual["sheet"],
            "width": width_of(record),
            "height": height_of(record),
            "rows": visual["rows"],
        }
        if visual is not None
        else None
    )
    return result, mapping


def width_of(record: dict) -> int:
    return int(record["width"])


def height_of(record: dict) -> int:
    return int(record["height"])


def validate_inputs() -> tuple[dict, dict]:
    STEGO.mkdir(parents=True, exist_ok=True)
    WORK.mkdir(parents=True, exist_ok=True)
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    VISUAL.mkdir(parents=True, exist_ok=True)
    DIFF_MAPS.mkdir(parents=True, exist_ok=True)
    if not MANIFEST.exists() or not CAPACITY.exists():
        raise FileNotFoundError("run the G2 v2 build and measurement before G3")
    manifest_sha = sha256_file(MANIFEST)
    capacity_sha = sha256_file(CAPACITY)
    if manifest_sha != MANIFEST_SHA256:
        raise RuntimeError(f"G2 manifest hash differs: {manifest_sha}")
    if capacity_sha != CAPACITY_SHA256:
        raise RuntimeError(f"G2 capacity evidence hash differs: {capacity_sha}")
    capacity_document = json.loads(CAPACITY.read_text(encoding="utf-8"))
    if capacity_document.get("verdict", {}).get("g2_pass") is not True:
        raise RuntimeError("G2 v2 did not pass; G3 is not authorized by the plan")
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    records = {record["name"]: record for record in manifest["clips"]}
    if set(records) != set(CLIP_ORDER):
        raise RuntimeError("manifest clips differ from frozen G3 six-clip set")
    for clip in CLIP_ORDER:
        record = records[clip]
        path = G2_STREAMS / f"{clip}.h264"
        if not path.exists():
            raise FileNotFoundError(path)
        if sha256_file(path) != record["output_sha256"]:
            raise RuntimeError(f"{clip}: frozen G2 v2 stream hash mismatch")
    if not PROTOCOL.exists():
        raise FileNotFoundError(PROTOCOL)
    return manifest, records


def write_progress(document: dict) -> None:
    write_json(RESULT_PATH, document)


def main() -> int:
    manifest, records = validate_inputs()
    protocol_sha = sha256_file(PROTOCOL)
    started_at = now_utc()
    document: dict = {
        "schema": "scss264.g3.visual_quality.v1",
        "gate": "G3 - decoded visual quality against the frozen CAVLC cover",
        "protocol": rel(PROTOCOL),
        "protocol_sha256": protocol_sha,
        "started_at_utc": started_at,
        "inputs": {
            "g2_v2_manifest": rel(MANIFEST),
            "g2_v2_manifest_sha256": MANIFEST_SHA256,
            "g2_v2_capacity": rel(CAPACITY),
            "g2_v2_capacity_sha256": CAPACITY_SHA256,
            "clips": {
                clip: {
                    "path": rel(G2_STREAMS / f"{clip}.h264"),
                    "sha256": records[clip]["output_sha256"],
                    "width": int(records[clip]["width"]),
                    "height": int(records[clip]["height"]),
                    "frames": int(records[clip]["frames"]),
                    "idr_display_indices": records[clip]["idr_display_indices"],
                }
                for clip in CLIP_ORDER
            },
        },
        "thresholds": {
            "psnr_y_db_min_every_frame": PSNR_MIN_DB,
            "ssim_y_min_every_frame": SSIM_MIN,
            "primary": "30-byte real packet (16-byte plaintext + 64-bit tag + 6-byte header), every IDR interval",
            "secondary_optional": "86-byte real packet (64-byte plaintext + 128-bit tag + 6-byte header), every IDR interval on five eligible clips",
        },
        "tooling": {
            "ffmpeg": FFMPEG,
            "openh264_exe": rel(OPENH264_EXE),
            "openh264_exe_sha256": sha256_file(OPENH264_EXE),
            "openh264_dll": rel(OPENH264_DLL),
            "openh264_dll_sha256": sha256_file(OPENH264_DLL),
        },
        "profiles": {},
        "status": "running",
    }
    for profile in PROFILES:
        document["profiles"][profile["id"]] = {
            "gate_deciding": profile["gate_deciding"],
            "packet_bytes": profile["packet_bytes"],
            "packet_bits": profile["packet_bits"],
            "plaintext_bytes": len(profile["plaintext"]),
            "plaintext_ascii": profile["plaintext"].decode("ascii"),
            "tested_clips": profile["clips"],
            "not_tested": (
                [
                    {
                        "clip": "cctv_retail_720p",
                        "reason": "G2 v2 measured 298 eligible sites; optional profile needs 688 bits per interval",
                    }
                ]
                if not profile["gate_deciding"]
                else []
            ),
            "clips": [],
        }
    write_progress(document)
    mapping_document: dict = {
        "schema": "scss264.g3.blind_mapping.v1",
        "protocol": rel(PROTOCOL),
        "protocol_sha256": protocol_sha,
        "reviewer_must_not_open_before_recording_review": True,
        "sheets": {},
    }
    try:
        for profile in PROFILES:
            profile_doc = document["profiles"][profile["id"]]
            label = profile["label"]
            for clip in profile["clips"]:
                record = records[clip]
                cover = (G2_STREAMS / f"{clip}.h264").read_bytes()
                result, mapping = run_profile_clip(clip, profile, record, cover)
                profile_doc["clips"].append(result)
                if mapping is not None:
                    mapping_document["sheets"][clip] = mapping
                write_progress(document)
        primary = document["profiles"]["primary_default_30b"]["clips"]
        primary_all = len(primary) == 6 and all(result["pass"] for result in primary)
        secondary = document["profiles"]["secondary_optional_86b"]["clips"]
        secondary_all = len(secondary) == 5 and all(
            result["pass"] for result in secondary
        )
        document["summary"] = {
            "primary": {
                "clips_tested": len(primary),
                "clips_passed": sum(1 for result in primary if result["pass"]),
                "all_passed": primary_all,
                "all_decoders_clean": all(
                    result["checks"]["ffmpeg_cover_and_stego_clean"]
                    and result["checks"]["openh264_stego_clean"]
                    for result in primary
                ),
                "all_packets_recovered_authenticated": all(
                    result["checks"]["all_interval_packets_recovered_exact"]
                    and result["checks"]["all_interval_packets_authenticated_exact"]
                    for result in primary
                ),
            },
            "secondary_optional": {
                "clips_tested": len(secondary),
                "clips_passed": sum(1 for result in secondary if result["pass"]),
                "all_passed": secondary_all,
            },
        }
        document["automatic_verdict"] = (
            "PASS_PENDING_BLINDED_VISUAL_REVIEW" if primary_all else "FAIL"
        )
        document["automatic_verdict_scope"] = (
            "technical thresholds and packet/decoder checks only; final G3 requires "
            "the separate blinded reviewer record and interpretation in the report"
        )
        document["status"] = "complete"
        document["completed_at_utc"] = now_utc()
        write_progress(document)
        write_json(MAPPING_PATH, mapping_document)
        print(
            f"All runs complete: primary={document['summary']['primary']} "
            f"secondary={document['summary']['secondary_optional']} "
            f"automatic_verdict={document['automatic_verdict']}",
            flush=True,
        )
        print(f"Evidence: {RESULT_PATH}", flush=True)
        print(f"Blind mapping (do not open until review is recorded): {MAPPING_PATH}", flush=True)
        return 0
    except Exception as exc:
        document["status"] = "failed"
        document["error"] = f"{type(exc).__name__}: {exc}"
        document["failed_at_utc"] = now_utc()
        write_progress(document)
        raise


if __name__ == "__main__":
    raise SystemExit(main())

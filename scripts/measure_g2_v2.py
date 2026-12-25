"""Measure G2 v2 capacity after the pre-registered interval-length pivot.

Run from the project root after build_g2_v2_streams.py:
    PYTHONPATH=src python scripts/measure_g2_v2.py

This is a measurement only: no embedding and no cryptographic payload are
used. The four UVG streams are the unchanged v1 streams; both CCTV streams use
the revised 900-frame interval. Every selected interval is reported. The
primary v1 result under outputs/g2/ is never modified.
"""

from __future__ import annotations

import hashlib
import json
import statistics
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from videoprocessing.carrier import eligible_sites  # noqa: E402
from videoprocessing.cavlc import CavlcParser  # noqa: E402


G2 = ROOT / "outputs" / "g2_v2"
EVIDENCE = G2 / "evidence"
LOGS = EVIDENCE / "logs"
WORK = G2 / "work"
STREAMS = G2 / "streams"
FFMPEG = "ffmpeg"
FFPROBE = "ffprobe"
OPENH264_DLL = ROOT / "tools" / "bin" / "openh264-2.5.0-win64.dll"
OPENH264_EXE = ROOT / "tools" / "bin" / "openh264_decode.exe"
MIN_PACKET_BITS = 240
STRETCH_PACKET_BITS = 688


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, document: dict) -> None:
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def run_capture(command: list[str]) -> tuple[int, str, str]:
    process = subprocess.run(
        command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace", check=False,
    )
    return process.returncode, process.stdout, process.stderr


def ffmpeg_version() -> str:
    rc, out, err = run_capture([FFMPEG, "-version"])
    if rc:
        raise RuntimeError(f"ffmpeg -version failed: {err}")
    return out.splitlines()[0]


def count_intervals(record: dict, parser: CavlcParser, eligible: list) -> list[dict]:
    width = record["width"]
    height = record["height"]
    if len(parser.slices) != record["frames"]:
        raise RuntimeError(
            f"{record['name']}: parsed {len(parser.slices)} slices, expected {record['frames']}"
        )
    for rec in parser.slices:
        pps = parser.pps_by_id[rec.pps_id]
        sps = parser.sps_by_id[pps.sps_id]
        if rec.mb_count != sps.width_mbs * sps.height_mbs:
            raise RuntimeError(
                f"{record['name']}: slice {rec.index} has {rec.mb_count} macroblocks; "
                f"a single slice per frame requires {sps.width_mbs * sps.height_mbs}"
            )
    if not parser.slices or not parser.slices[0].is_idr:
        raise RuntimeError(f"{record['name']}: stream does not start with an IDR slice")

    raw_by_slice = Counter(site.slice_index for site in parser.sites)
    eligible_by_slice = Counter(site.slice_index for site in eligible)
    groups: list[list] = []
    current: list = []
    for rec in parser.slices:
        if rec.is_idr and current:
            groups.append(current)
            current = []
        current.append(rec)
    if current:
        groups.append(current)

    intervals = []
    for interval_index, group in enumerate(groups):
        display_indices = sorted(rec.display_index for rec in group)
        if display_indices != list(range(display_indices[0], display_indices[0] + len(group))):
            raise RuntimeError(
                f"{record['name']} interval {interval_index}: non-contiguous display frames"
            )
        capacity = sum(eligible_by_slice[rec.index] for rec in group)
        raw_sites = sum(raw_by_slice[rec.index] for rec in group)
        group_slice_indices = {rec.index for rec in group}
        group_eligible_categories = Counter(
            site.category for site in eligible if site.slice_index in group_slice_indices
        )
        by_frame = []
        for rec in sorted(group, key=lambda r: r.display_index):
            by_frame.append({
                "display_index": rec.display_index,
                "decode_slice_index": rec.index,
                "slice_type": rec.slice_type_name,
                "nal_ref_idc": rec.nal_ref_idc,
                "is_nonref_b": rec.is_nonref_b,
                "poc_lsb": rec.poc_lsb,
                "raw_sites": raw_by_slice[rec.index],
                "eligible_sites": eligible_by_slice[rec.index],
            })
        intervals.append({
            "interval_index": interval_index,
            "idr_slice_index": group[0].index,
            "idr_nal_index": group[0].nal_index,
            "idr_display_index": group[0].display_index,
            "display_first": display_indices[0],
            "display_last": display_indices[-1],
            "slice_count": len(group),
            "nonref_b_slices": sum(1 for rec in group if rec.is_nonref_b),
            "raw_sites": raw_sites,
            "eligible_sites": capacity,
            "eligible_per_raw_fraction": capacity / raw_sites if raw_sites else None,
            "eligible_by_category": dict(sorted(group_eligible_categories.items())),
            "packet_30_byte_capacity": capacity // MIN_PACKET_BITS,
            "pass_240_bits": capacity >= MIN_PACKET_BITS,
            "stretch_688_bits": capacity >= STRETCH_PACKET_BITS,
            "per_display_frame": by_frame,
        })

    # Check that no site was attributed outside the groups or to an unknown slice.
    if sum(i["raw_sites"] for i in intervals) != len(parser.sites):
        raise RuntimeError("raw site count does not equal sum over intervals")
    if sum(i["eligible_sites"] for i in intervals) != len(eligible):
        raise RuntimeError("eligible site count does not equal sum over intervals")
    return intervals


def validate_ffmpeg(record: dict) -> dict:
    name = record["name"]
    stream = STREAMS / (name + ".h264")
    command = [
        FFMPEG, "-hide_banner", "-v", "error", "-xerror", "-err_detect", "explode",
        "-i", str(stream), "-map", "0:v:0", "-f", "null", "-",
    ]
    started = time.time()
    rc, out, err = run_capture(command)
    log = (
        "$ " + subprocess.list2cmdline(command) + "\n"
        + f"[exit code: {rc}]\n[stdout]\n{out}[stderr]\n{err}"
    )
    (LOGS / f"decode_ffmpeg_{name}.log").write_text(log, encoding="utf-8")
    frames = int(record["ffprobe"].get("nb_read_frames", 0))
    return {
        "returncode": rc,
        "stderr_empty": err == "",
        "log": f"outputs/g2_v2/evidence/logs/decode_ffmpeg_{name}.log",
        "decoded_frames": frames,
        "expected_frames": record["frames"],
        "clean": rc == 0 and err == "" and frames == record["frames"],
        "elapsed_seconds": round(time.time() - started, 3),
    }


def validate_openh264(record: dict) -> dict:
    name = record["name"]
    stream = STREAMS / (name + ".h264")
    output = WORK / (name + "_openh264.yuv")
    if output.exists():
        output.unlink()
    command = [str(OPENH264_EXE), str(OPENH264_DLL), str(stream), str(output)]
    started = time.time()
    rc, out, err = run_capture(command)
    log = (
        "$ " + subprocess.list2cmdline(command) + "\n"
        + f"[exit code: {rc}]\n[stdout]\n{out}[stderr]\n{err}"
    )
    (LOGS / f"decode_openh264_{name}.log").write_text(log, encoding="utf-8")
    frames = None
    byte_count = None
    if rc == 0:
        try:
            result = json.loads(out.strip().splitlines()[-1])
            frames = int(result["frames"])
            byte_count = int(result["bytes"])
        except (ValueError, KeyError, IndexError) as exc:
            err += f"unparseable decoder output: {exc}\n"
    expected_bytes = record["width"] * record["height"] * 3 // 2 * record["frames"]
    actual_bytes = output.stat().st_size if output.exists() else None
    clean = (
        rc == 0 and err == "" and frames == record["frames"]
        and byte_count == expected_bytes and actual_bytes == expected_bytes
    )
    if output.exists():
        output.unlink()
    return {
        "returncode": rc,
        "stderr_empty": err == "",
        "log": f"outputs/g2_v2/evidence/logs/decode_openh264_{name}.log",
        "decoded_frames": frames,
        "expected_frames": record["frames"],
        "reported_bytes": byte_count,
        "output_bytes": actual_bytes,
        "expected_bytes": expected_bytes,
        "clean": clean,
        "elapsed_seconds": round(time.time() - started, 3),
    }


def main() -> int:
    for directory in (EVIDENCE, LOGS, WORK):
        directory.mkdir(parents=True, exist_ok=True)
    manifest_path = EVIDENCE / "build_manifest.json"
    manifest_hash_file = EVIDENCE / "build_manifest.sha256"
    if not manifest_path.exists() or not manifest_hash_file.exists():
        raise FileNotFoundError("run scripts/build_g2_v2_streams.py successfully first")
    manifest_sha = sha256(manifest_path)
    if manifest_hash_file.read_text(encoding="utf-8").strip() != manifest_sha:
        raise RuntimeError("build_manifest.sha256 does not match build_manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    records = manifest["clips"]
    document: dict = {
        "schema": "scss264.g2.v2.capacity",
        "gate": "G2 (protocol v2, permitted interval-length pivot)",
        "protocol": "docs/g2_protocol_v2.md",
        "protocol_sha256": sha256(ROOT / "docs" / "g2_protocol_v2.md"),
        "primary_v1_protocol": "docs/g2_protocol.md",
        "primary_v1_protocol_sha256": sha256(ROOT / "docs" / "g2_protocol.md"),
        "primary_v1_result": "outputs/g2/evidence/g2_capacity.json",
        "build_manifest_sha256": manifest_sha,
        "thresholds": {
            "pass_bits_per_interval": MIN_PACKET_BITS,
            "stretch_bits_per_interval": STRETCH_PACKET_BITS,
            "packet_sizes": "30 bytes = 16-byte plaintext + 64-bit tag; 86 bytes = 64-byte plaintext + 128-bit tag",
        },
        "tooling": {
            "ffmpeg": ffmpeg_version(),
            "openh264_exe_sha256": sha256(OPENH264_EXE),
            "openh264_dll_sha256": sha256(OPENH264_DLL),
        },
        "clips": [],
        "status": "running",
    }
    write_json(EVIDENCE / "g2_capacity.json", document)
    for record in records:
        started = time.time()
        stream = STREAMS / (record["name"] + ".h264")
        actual_sha = sha256(stream)
        if actual_sha != record["output_sha256"]:
            raise RuntimeError(f"{stream}: hash differs from build manifest")
        data = stream.read_bytes()
        parser = CavlcParser.parse(data)
        eligible = eligible_sites(parser)
        intervals = count_intervals(record, parser, eligible)
        print(f"[{record['name']}] measuring decoders ...", flush=True)
        ffmpeg_validation = validate_ffmpeg(record)
        openh264_validation = validate_openh264(record)
        if not ffmpeg_validation["clean"]:
            raise RuntimeError(f"{record['name']}: FFmpeg validation failed: {ffmpeg_validation}")
        if not openh264_validation["clean"]:
            raise RuntimeError(f"{record['name']}: OpenH264 validation failed: {openh264_validation}")
        raw_sites = len(parser.sites)
        clip_result = {
            "name": record["name"],
            "kind": record["kind"],
            "scene": record["scene"],
            "source": record["source"],
            "source_sha256": record["source_sha256"],
            "licence": record["licence"],
            "width": record["width"],
            "height": record["height"],
            "frames": record["frames"],
            "fps": 30,
            "duration_seconds": record["frames"] / 30,
            "gop_frames": record.get("gop_frames", 150),
            "output_bytes": stream.stat().st_size,
            "output_sha256": actual_sha,
            "entropy_mode": "CAVLC",
            "profile_idc": 77,
            "slices": len(parser.slices),
            "raw_sites_total": raw_sites,
            "eligible_sites_total": len(eligible),
            "eligible_by_category": dict(sorted(Counter(site.category for site in eligible).items())),
            "intervals": intervals,
            "interval_count": len(intervals),
            "minimum_interval_capacity": min(i["eligible_sites"] for i in intervals),
            "maximum_interval_capacity": max(i["eligible_sites"] for i in intervals),
            "all_intervals_pass_240": all(i["pass_240_bits"] for i in intervals),
            "all_intervals_stretch_688": all(i["stretch_688_bits"] for i in intervals),
            "decoder_validation": {
                "ffmpeg": ffmpeg_validation,
                "openh264": openh264_validation,
                "all_clean": ffmpeg_validation["clean"] and openh264_validation["clean"],
            },
            "elapsed_seconds": round(time.time() - started, 3),
        }
        if not clip_result["decoder_validation"]["all_clean"]:
            raise RuntimeError(f"{record['name']}: a required decoder failed validation")
        document["clips"].append(clip_result)
        write_json(EVIDENCE / "g2_capacity.json", document)
        print(
            f"[{record['name']}] raw={raw_sites} eligible={len(eligible)} "
            f"intervals={[i['eligible_sites'] for i in intervals]} "
            f"pass={clip_result['all_intervals_pass_240']} "
            f"stretch={clip_result['all_intervals_stretch_688']} "
            f"({clip_result['elapsed_seconds']}s)",
            flush=True,
        )

    all_intervals = [interval for clip in document["clips"] for interval in clip["intervals"]]
    capacities = [interval["eligible_sites"] for interval in all_intervals]
    total_raw = sum(clip["raw_sites_total"] for clip in document["clips"])
    total_eligible = sum(clip["eligible_sites_total"] for clip in document["clips"])
    document["summary"] = {
        "clips": len(document["clips"]),
        "intervals": len(all_intervals),
        "total_frames": sum(clip["frames"] for clip in document["clips"]),
        "total_nonref_b_frames": sum(
            interval["nonref_b_slices"] for interval in all_intervals
        ),
        "total_raw_sites": total_raw,
        "total_eligible_sites": total_eligible,
        "interval_capacity_min": min(capacities),
        "interval_capacity_max": max(capacities),
        "interval_capacity_mean": statistics.mean(capacities),
        "interval_capacity_median": statistics.median(capacities),
        "intervals_pass_240": sum(i["pass_240_bits"] for i in all_intervals),
        "intervals_stretch_688": sum(i["stretch_688_bits"] for i in all_intervals),
        "clips_all_intervals_pass_240": sum(
            clip["all_intervals_pass_240"] for clip in document["clips"]
        ),
        "clips_all_intervals_stretch_688": sum(
            clip["all_intervals_stretch_688"] for clip in document["clips"]
        ),
        "all_decoders_clean": all(
            clip["decoder_validation"]["all_clean"] for clip in document["clips"]
        ),
    }
    category_totals: Counter = Counter()
    for interval in all_intervals:
        category_totals.update(interval["eligible_by_category"])
    document["summary"]["eligible_by_category"] = dict(sorted(category_totals.items()))
    document["verdict"] = {
        "g2_pass": len(all_intervals) > 0 and all(i["pass_240_bits"] for i in all_intervals),
        "rule": "every selected IDR interval has at least 240 eligible sites; no embedding; primary v1 FAIL retained separately",
    }
    document["status"] = "complete"
    write_json(EVIDENCE / "g2_capacity.json", document)
    print(json.dumps(document["summary"], indent=2), flush=True)
    print("G2 verdict:", document["verdict"], flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

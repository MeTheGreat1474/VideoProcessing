#!/usr/bin/env python3
"""Run the G1 carrier validation across the frozen 20-stream corpus.

For each stream this script embeds a deterministic payload into every
eligible carrier, checks the carrier invariants, decodes cover and stego with
both FFmpeg and the separate OpenH264 decoder, and compares decoded frames.

Exit status is zero only when every stream passes every check.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from videoprocessing.carrier import embed_bits, eligible_sites, recover_bits  # noqa: E402
from videoprocessing.cavlc import CavlcParser  # noqa: E402

FFMPEG = shutil.which("ffmpeg") or "ffmpeg"
OPENH264_CLI = ROOT / "tools" / "bin" / "openh264_decode.exe"
OPENH264_DLL = ROOT / "tools" / "bin" / "openh264-2.5.0-win64.dll"
MANIFEST = ROOT / "outputs" / "g1" / "corpus" / "manifest.json"
STEGO_DIR = ROOT / "outputs" / "g1" / "stego"
VALIDATION_DIR = ROOT / "outputs" / "g1" / "validation"
EVIDENCE_DIR = ROOT / "outputs" / "g1" / "evidence"
LOGS = EVIDENCE_DIR / "logs"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_ffmpeg(input_path: Path, output_path: Path, log_path: Path) -> tuple[list[str], int, str]:
    """Decode to raw planar yuv420p with strict error handling."""
    cmd = [
        FFMPEG, "-hide_banner", "-nostdin", "-y", "-loglevel", "warning",
        "-xerror", "-err_detect", "explode", "-i", str(input_path),
        "-map", "0:v:0", "-fps_mode", "passthrough", "-f", "rawvideo",
        "-pix_fmt", "yuv420p", str(output_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    log_path.write_text(
        "command: " + subprocess.list2cmdline(cmd) + "\n" +
        f"exit_code: {proc.returncode}\n--- stderr ---\n{proc.stderr}",
        encoding="utf-8",
    )
    return cmd, proc.returncode, proc.stderr.strip()


def run_openh264(input_path: Path, output_path: Path, log_path: Path) -> tuple[list[str], int, str, dict]:
    cmd = [str(OPENH264_CLI), str(OPENH264_DLL), str(input_path), str(output_path)]
    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    log_path.write_text(
        "command: " + subprocess.list2cmdline(cmd) + "\n" +
        f"exit_code: {proc.returncode}\n--- stdout ---\n{proc.stdout}--- stderr ---\n{proc.stderr}",
        encoding="utf-8",
    )
    meta: dict = {}
    if proc.stdout.strip():
        try:
            meta = json.loads(proc.stdout)
        except json.JSONDecodeError:
            meta = {"unparsed_stdout": proc.stdout.strip()}
    return cmd, proc.returncode, proc.stderr.strip(), meta


def differing_frames(a: bytes, b: bytes, frame_size: int) -> list[int]:
    if len(a) != len(b):
        raise ValueError(f"decoded lengths differ: {len(a)} vs {len(b)}")
    if len(a) % frame_size:
        raise ValueError(f"decoded length {len(a)} is not a multiple of frame size {frame_size}")
    return [
        index for index in range(len(a) // frame_size)
        if a[index * frame_size:(index + 1) * frame_size]
        != b[index * frame_size:(index + 1) * frame_size]
    ]


def validate_stream(entry: dict, out_root: Path) -> dict:
    name = entry["name"]
    cover_path = ROOT / entry["path"]
    cover = cover_path.read_bytes()
    checks: dict[str, bool] = {}
    checks["manifest_sha256"] = sha256_bytes(cover) == entry["sha256"]
    checks["manifest_bytes"] = len(cover) == entry["bytes"]

    parser = CavlcParser.parse(cover)
    candidates = eligible_sites(parser)
    checks["eligible_count_matches_manifest"] = len(candidates) == entry["eligible_sites"]
    checks["all_eligible_sites_nonref_b"] = all(
        parser.slices[site.slice_index].is_nonref_b is True for site in candidates
    )
    target_indices = sorted({parser.slices[site.slice_index].display_index for site in candidates})
    checks["target_indices_within_nonref_b"] = set(target_indices) <= set(entry["nonref_b_display_indices"])

    bits = [ord(char) - ord("0") for char in entry["payload_bits"]]
    checks["payload_length_matches"] = len(bits) == len(candidates)
    embedding = embed_bits(cover, bits)
    stego = embedding.stego
    checks["length_equal_cover_stego"] = len(stego) == len(cover)
    STEGO_DIR.mkdir(parents=True, exist_ok=True)
    stego_path = STEGO_DIR / f"{name}.h264"
    stego_path.write_bytes(stego)
    checks["stego_sha256_changed_from_cover"] = sha256_bytes(stego) != entry["sha256"]

    stego_parser = CavlcParser.parse(stego)
    stego_eligible = eligible_sites(stego_parser)
    checks["eligible_sites_survive_reparse"] = len(stego_eligible) == len(candidates)
    cover_key = [
        (s.nal_index, s.rbsp_bit, s.file_offset, s.mask, s.slice_index, s.mb_index, s.block, s.category)
        for s in candidates
    ]
    stego_key = [
        (s.nal_index, s.rbsp_bit, s.file_offset, s.mask, s.slice_index, s.mb_index, s.block, s.category)
        for s in stego_eligible
    ]
    checks["eligible_site_positions_identical"] = cover_key == stego_key
    checks["nal_framing_identical"] = (
        [(n.header_offset, n.end_offset, len(n.payload_ebsp)) for n in parser.nals]
        == [(n.header_offset, n.end_offset, len(n.payload_ebsp)) for n in stego_parser.nals]
    )
    checks["recovered_all_bits"] = recover_bits(stego, len(bits)) == bits

    allowed_byte_positions = {s.file_offset for s in candidates}
    changed_positions = {i for i, (a, b) in enumerate(zip(cover, stego)) if a != b}
    checks["changed_bytes_only_at_carriers"] = changed_positions <= allowed_byte_positions
    checks["all_flipped_bytes_changed"] = changed_positions == {
        d.site.file_offset for d in embedding.sites if d.flipped
    }

    flipped_display = sorted({
        parser.slices[d.site.slice_index].display_index
        for d in embedding.sites if d.flipped
    })
    checks["expected_changes_only_nonref_b"] = set(flipped_display) <= set(target_indices)
    flips_per_frame = Counter(
        parser.slices[d.site.slice_index].display_index for d in embedding.sites if d.flipped
    )
    targeted_frames_without_a_flip = [
        index for index in target_indices if flips_per_frame[index] == 0
    ]

    frame_size = entry["width"] * entry["height"] * 3 // 2
    stream_dir = out_root / name
    stream_dir.mkdir(parents=True, exist_ok=True)
    decoded: dict[str, bytes] = {}

    # FFmpeg: strict clean decode of cover and stego, then bytewise frame checks.
    for label, path in (("cover", cover_path), ("stego", stego_path)):
        out_yuv = stream_dir / f"ffmpeg_{label}.yuv"
        cmd, rc, err = run_ffmpeg(path, out_yuv, LOGS / f"{name}.ffmpeg_{label}.log")
        checks[f"ffmpeg_{label}_exit0"] = rc == 0
        checks[f"ffmpeg_{label}_no_warnings_or_errors"] = err == ""
        decoded[f"ffmpeg_{label}"] = out_yuv.read_bytes() if out_yuv.exists() else b""
    for label in ("cover", "stego"):
        checks[f"ffmpeg_{label}_frame_count"] = (
            len(decoded[f"ffmpeg_{label}"]) == entry["frame_count"] * frame_size
        )
    ffmpeg_changed = differing_frames(decoded["ffmpeg_cover"], decoded["ffmpeg_stego"], frame_size)
    checks["ffmpeg_only_expected_frames_changed"] = ffmpeg_changed == flipped_display

    # Independent OpenH264 decoder: same bytewise frame checks.
    for label, path in (("cover", cover_path), ("stego", stego_path)):
        out_yuv = stream_dir / f"openh264_{label}.yuv"
        cmd, rc, err, meta = run_openh264(path, out_yuv, LOGS / f"{name}.openh264_{label}.log")
        decoded[f"openh264_{label}"] = out_yuv.read_bytes() if out_yuv.exists() else b""
        checks[f"openh264_{label}_exit0"] = rc == 0
        checks[f"openh264_{label}_no_stderr"] = err == ""
        checks[f"openh264_{label}_json_frames"] = (
            meta.get("decoder") == "OpenH264"
            and meta.get("frames") == entry["frame_count"]
            and meta.get("bytes") == entry["frame_count"] * frame_size
        )
    for label in ("cover", "stego"):
        checks[f"openh264_{label}_frame_count"] = (
            len(decoded[f"openh264_{label}"]) == entry["frame_count"] * frame_size
        )
    openh264_changed = differing_frames(
        decoded["openh264_cover"], decoded["openh264_stego"], frame_size
    )
    checks["openh264_only_expected_frames_changed"] = openh264_changed == flipped_display

    # All byte-level framing and decode invariants must hold.
    failed = sorted(key for key, ok in checks.items() if not ok)
    result = {
        "name": name,
        "passed": not failed,
        "failed_checks": failed,
        "cover": {"path": entry["path"], "bytes": len(cover), "sha256": entry["sha256"]},
        "stego": {
            "path": str(stego_path.relative_to(ROOT)).replace("\\", "/"),
            "bytes": len(stego),
            "sha256": sha256_bytes(stego),
        },
        "geometry": {"width": entry["width"], "height": entry["height"], "frame_size_yuv420": frame_size},
        "frames": entry["frame_count"],
        "slice_counts": entry["slice_counts"],
        "nonref_b_frames": entry["nonref_b_count"],
        "nonref_b_display_indices": entry["nonref_b_display_indices"],
        "raw_carrier_sites": entry["raw_carrier_sites"],
        "eligible_sites": len(candidates),
        "eligible_categories": entry["eligible_categories"],
        "payload_bits_embedded": len(bits),
        "payload_bits_recovered": len(bits) if checks["recovered_all_bits"] else None,
        "flipped_signs": sum(d.flipped for d in embedding.sites),
        "unchanged_signs": sum(not d.flipped for d in embedding.sites),
        "changed_bytes": len(changed_positions),
        "targeted_nonref_b_display_indices": target_indices,
        "flipped_display_indices": flipped_display,
        "targeted_frames_without_a_flip": targeted_frames_without_a_flip,
        "ffmpeg_changed_display_indices": ffmpeg_changed,
        "openh264_changed_display_indices": openh264_changed,
        "decoded_sha256": {
            key: sha256_bytes(value) for key, value in decoded.items()
        },
        "checks": checks,
    }
    return result


def main() -> int:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    VALIDATION_DIR.mkdir(parents=True, exist_ok=True)
    STEGO_DIR.mkdir(parents=True, exist_ok=True)
    streams = manifest["streams"]
    errors: list[str] = []
    if len(streams) != 20:
        errors.append(f"manifest has {len(streams)} streams, expected 20")
    if not OPENH264_CLI.exists() or not OPENH264_DLL.exists():
        errors.append("OpenH264 decoder tools are missing")
    results: list[dict] = []
    for entry in streams:
        try:
            result = validate_stream(entry, VALIDATION_DIR)
        except Exception as exc:  # keep validating the remaining streams
            result = {"name": entry["name"], "passed": False, "error": f"{type(exc).__name__}: {exc}"}
        results.append(result)
        detail = "PASS" if result.get("passed") else (
            "ERROR " + result["error"] if "error" in result
            else "FAIL " + ", ".join(result.get("failed_checks", []))
        )
        print(
            f"{entry['name']:30} frames={entry['frame_count']:2} "
            f"eligible={entry['eligible_sites']:5} "
            f"changed_frames={len(result.get('ffmpeg_changed_display_indices', [])):2}  {detail}",
            flush=True,
        )
    ok = all(result.get("passed", False) for result in results) and not errors
    completed = [r for r in results if "eligible_sites" in r]
    categories = Counter()
    for r in completed:
        categories.update(r["eligible_categories"])
    aggregate = {
        "streams_total": len(streams),
        "streams_passed": sum(bool(r.get("passed")) for r in results),
        "streams_failed": sum(not bool(r.get("passed")) for r in results),
        "cover_bytes_total": sum(r["cover"]["bytes"] for r in completed),
        "stego_bytes_total": sum(r["stego"]["bytes"] for r in completed),
        "decoded_frames_per_decoder": sum(r["frames"] for r in completed),
        "nonref_b_frames_total": sum(r["nonref_b_frames"] for r in completed),
        "raw_carrier_sites_total": sum(r["raw_carrier_sites"] for r in completed),
        "eligible_sites_total": sum(r["eligible_sites"] for r in completed),
        "eligible_categories_total": dict(sorted(categories.items())),
        "payload_bits_embedded_total": sum(r["payload_bits_embedded"] for r in completed),
        "payload_bits_recovered_total": sum(r["payload_bits_recovered"] or 0 for r in completed),
        "flipped_signs_total": sum(r["flipped_signs"] for r in completed),
        "changed_bytes_total": sum(r["changed_bytes"] for r in completed),
        "changed_display_frames_ffmpeg_total": sum(len(r["ffmpeg_changed_display_indices"]) for r in completed),
        "changed_display_frames_openh264_total": sum(len(r["openh264_changed_display_indices"]) for r in completed),
        "min_eligible_sites_per_stream": min((r["eligible_sites"] for r in completed), default=0),
        "max_eligible_sites_per_stream": max((r["eligible_sites"] for r in completed), default=0),
        "all_streams_have_20": len(streams) == 20,
    }
    ffmpeg_version = subprocess.run([FFMPEG, "-version"], capture_output=True, text=True, check=True).stdout.splitlines()[0]
    evidence = {
        "schema": "scss264.g1.validation.v1",
        "gate": "G1",
        "verdict": "PASS" if ok else "FAIL",
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "environment": {
            "ffmpeg": ffmpeg_version,
            "second_decoder": "OpenH264 2.5.0 (vendored win64 DLL; independent decoder CLI)",
            "ffmpeg_strict_flags": ["-loglevel warning", "-xerror", "-err_detect explode"],
            "openh264_cli": "tools/bin/openh264_decode.exe",
            "payload": "every eligible carrier in each frozen stream; deterministic per-stream SHA-256 expansion",
            "crypto_enabled": False,
            "corpus_manifest": "outputs/g1/corpus/manifest.json",
            "corpus_manifest_sha256": sha256_bytes(MANIFEST.read_bytes()),
        },
        "aggregate": aggregate,
        "errors": errors,
        "streams": results,
    }
    out_path = EVIDENCE_DIR / "g1_validation.json"
    out_path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("\n" + json.dumps({"verdict": evidence["verdict"], "aggregate": aggregate, "errors": errors}, indent=2))
    print(f"wrote {out_path}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

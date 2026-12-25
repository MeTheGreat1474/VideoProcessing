#!/usr/bin/env python3
"""Read-only feasibility assessment of additional CAVLC trailing-sign sites.

This is deliberately separate from the registered I2 experiment.  It does
not alter a cover, a registered stego stream, the frozen carrier, or any
detector result.  It asks how many raw CAVLC trailing-sign bits lie outside
the frozen scope and also meet the existing EBSP-safe byte condition.

For each requested cover the script records counts by CAVLC block category
and by slice type/reference status.  It then flips a deterministic stratified
sample of only the *additional* EBSP-safe signs in an in-memory copy and
checks that both FFmpeg and OpenH264 still decode the original frame count.
The counts are a feasibility upper bound, not measured payload capacity or a
stealth result; no adaptive selector, packet, or quality trial is run here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from videoprocessing.cavlc import CavlcParser
from videoprocessing.carrier import site_ebsp_safe

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "outputs/i2_broad_followup/holdout/evidence/holdout_build_manifest.json"
OUT = ROOT / "outputs/i2_broad_followup/expanded_sites_feasibility"
LOGS = OUT / "logs"
WORK = OUT / "work"
OUT_JSON = OUT / "expanded_sign_sites_feasibility.json"
FFMPEG = "ffmpeg"
OPENH264_EXE = ROOT / "tools/bin/openh264_decode.exe"
OPENH264_DLL = ROOT / "tools/bin/openh264-2.5.0-win64.dll"
WIDTH = 1280
HEIGHT = 720
MAX_PER_STRATUM = 16
SCRIPT_REL = "scripts/assess_i2_expanded_sign_sites.py"
SCHEMA = "scss264.i2.expanded_sign_sites_feasibility.v1"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def scope_name(parser: CavlcParser, site) -> str:
    sl = parser.slices[site.slice_index]
    return f"{sl.slice_type_name}_{'ref' if sl.nal_ref_idc else 'nonref'}"


def materialize(site) -> dict:
    return site.as_dict()


def decode_ffmpeg(stream: Path, log_path: Path) -> dict:
    done = subprocess.run(
        [FFMPEG, "-hide_banner", "-nostdin", "-v", "error", "-i", str(stream), "-f", "null", "-"],
        capture_output=True,
        timeout=600,
    )
    log_path.write_bytes(done.stdout + done.stderr)
    clean = done.returncode == 0 and done.stderr == b""
    if not clean:
        raise RuntimeError(f"{stream.name}: FFmpeg decode failed: {done.returncode}, stderr={done.stderr!r}")
    return {
        "decoder": "ffmpeg",
        "returncode": done.returncode,
        "stderr_empty": done.stderr == b"",
        "clean": clean,
        "log": rel(log_path),
    }


def decode_openh264(stream: Path, output: Path, expected_frames: int, clip: str, log_path: Path) -> dict:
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
    expected_bytes = WIDTH * HEIGHT * 3 // 2 * expected_frames
    actual_bytes = output.stat().st_size if output.exists() else None
    clean = (
        done.returncode == 0
        and done.stderr == b""
        and frames == expected_frames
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
        "expected_frames": expected_frames,
        "expected_bytes": expected_bytes,
        "clean": clean,
        "log": rel(log_path),
    }
    if not clean:
        raise RuntimeError(f"{clip} expanded sample: OpenH264 decode failed: {result}")
    return result


def choose_sample(parser: CavlcParser, new_safe: list) -> tuple[list, dict]:
    groups = defaultdict(list)
    for site in new_safe:
        groups[(scope_name(parser, site), site.category)].append(site)
    selected = []
    strata = {}
    for key in sorted(groups):
        g = groups[key]
        k = min(len(g), MAX_PER_STRATUM)
        if k == 1:
            picks = [g[len(g) // 2]]
        else:
            picks = [g[round(i * (len(g) - 1) / (k - 1))] for i in range(k)]
        selected.extend(picks)
        strata["|".join(key)] = {
            "population": len(g),
            "selected": len(picks),
        }
    selected.sort(key=lambda s: (s.nal_index, s.rbsp_bit))
    return selected, strata


def process_clip(record: dict) -> dict:
    clip = record["clip"]
    cover = ROOT / record["stream"]
    started = utc_now()
    print(f"[{clip}] verify cover hash and parse all trailing signs", flush=True)
    actual_sha = sha256_file(cover)
    if actual_sha != record["stream_sha256"]:
        raise RuntimeError(f"{clip}: cover SHA mismatch")
    data = cover.read_bytes()
    if len(data) != record["stream_bytes"]:
        raise RuntimeError(f"{clip}: cover byte count mismatch")
    parser = CavlcParser.parse(data, collect_all_trailing_signs=True)
    print(f"[{clip}] parsed {len(parser.sites)} trailing signs", flush=True)

    legacy_key = {
        (s.nal_index, s.rbsp_bit)
        for s in parser.sites
        if parser.slices[s.slice_index].slice_type_name == "B"
        and parser.slices[s.slice_index].nal_ref_idc == 0
        and s.category in ("luma_ac", "luma_dc")
    }
    safe = [s for s in parser.sites if site_ebsp_safe(parser.nals[s.nal_index], s)]
    legacy_safe = [s for s in safe if (s.nal_index, s.rbsp_bit) in legacy_key]
    new_safe = [s for s in safe if (s.nal_index, s.rbsp_bit) not in legacy_key]
    if len(legacy_safe) != int(record["eligible_sites"]):
        raise RuntimeError(
            f"{clip}: legacy-scope safe count {len(legacy_safe)} != manifest {record['eligible_sites']}"
        )

    scopes = Counter(scope_name(parser, s) for s in parser.sites)
    safe_scopes = Counter(scope_name(parser, s) for s in safe)
    new_scopes = Counter(scope_name(parser, s) for s in new_safe)
    cats = Counter(s.category for s in parser.sites)
    safe_cats = Counter(s.category for s in safe)
    new_cats = Counter(s.category for s in new_safe)

    selected, strata = choose_sample(parser, new_safe)
    print(f"[{clip}] selected {len(selected)} additional safe signs for decode check", flush=True)
    mutated = bytearray(data)
    for s in selected:
        if not site_ebsp_safe(parser.nals[s.nal_index], s):
            raise RuntimeError(f"{clip}: selected unsafe site")
        if s.file_offset < 0 or s.file_offset >= len(mutated) or not (s.mask & 0x0F):
            raise RuntimeError(f"{clip}: bad selected file offset")
        mutated[s.file_offset] ^= s.mask
    changed_bytes = sum(a != b for a, b in zip(data, mutated))
    if len(mutated) != len(data):
        raise RuntimeError(f"{clip}: sample changed length")
    test_stream = WORK / f"{clip}.expanded_sample.h264"
    test_stream.write_bytes(mutated)
    expected_frames = int(record["frames"])
    out_yuv = WORK / f"{clip}.openh264.yuv"
    try:
        base_ff = decode_ffmpeg(cover, LOGS / f"{clip}.cover.ffmpeg.log")
        base_oh = decode_openh264(cover, out_yuv, expected_frames, clip, LOGS / f"{clip}.cover.openh264.log")
        test_ff = decode_ffmpeg(test_stream, LOGS / f"{clip}.sample.ffmpeg.log")
        test_oh = decode_openh264(test_stream, out_yuv, expected_frames, clip, LOGS / f"{clip}.sample.openh264.log")
    finally:
        if test_stream.exists():
            test_stream.unlink()
        if out_yuv.exists():
            out_yuv.unlink()

    print(f"[{clip}] decode check passed (FFmpeg + OpenH264)", flush=True)
    return {
        "clip": clip,
        "cover": rel(cover),
        "cover_sha256": actual_sha,
        "cover_bytes": len(data),
        "frames": expected_frames,
        "parse_counts": {
            "all_cavlc_trailing_sign_sites": len(parser.sites),
            "all_ebsp_safe_trailing_sign_sites": len(safe),
            "frozen_scope_ebsp_safe_sites_from_expanded_parse": len(legacy_safe),
            "manifest_frozen_scope_eligible_sites": int(record["eligible_sites"]),
            "additional_ebsp_safe_sites": len(new_safe),
            "ratio_all_safe_to_frozen_scope": len(safe) / len(legacy_safe),
            "ratio_additional_to_frozen_scope": len(new_safe) / len(legacy_safe),
        },
        "by_slice_scope": {
            k: {"all": v, "all_ebsp_safe": safe_scopes.get(k, 0), "additional_safe": new_scopes.get(k, 0)}
            for k, v in sorted(scopes.items())
        },
        "by_category": {
            k: {"all": v, "all_ebsp_safe": safe_cats.get(k, 0), "additional_safe": new_cats.get(k, 0)}
            for k, v in sorted(cats.items())
        },
        "sample_decode_test": {
            "purpose": "Empirical legality check only; not a carrier capacity measurement, payload trial, or detector result.",
            "population": "additional_ebsp_safe_sites only (outside frozen luma/non-reference-B scope)",
            "selection": "deterministic evenly spaced sample within each slice-scope x block-category stratum; up to 16 per stratum",
            "sample_size": len(selected),
            "sample_strata": strata,
            "bytes_changed": changed_bytes,
            "file_length_unchanged": len(mutated) == len(data),
            "sample_sha256": hashlib.sha256(mutated).hexdigest(),
            "selected_sites": [materialize(s) for s in selected],
            "cover_ffmpeg": base_ff,
            "cover_openh264": base_oh,
            "sample_ffmpeg": test_ff,
            "sample_openh264": test_oh,
            "all_pass": base_ff["clean"] and base_oh["clean"] and test_ff["clean"] and test_oh["clean"],
        },
        "started_at_utc": started,
        "completed_at_utc": utc_now(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--clips", nargs="+", help="Clip names (default: all six holdout covers)")
    args = ap.parse_args()
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    by_clip = {r["clip"]: r for r in manifest["records"]}
    names = args.clips or list(by_clip)
    missing = [n for n in names if n not in by_clip]
    if missing:
        raise SystemExit(f"unknown clips: {missing}")
    LOGS.mkdir(parents=True, exist_ok=True)
    WORK.mkdir(parents=True, exist_ok=True)
    for name in names:
        rec = process_clip(by_clip[name])
        write_json(OUT / f"{name}.expanded_sites_feasibility.json", rec)
    records = []
    for name in by_clip:
        path = OUT / f"{name}.expanded_sites_feasibility.json"
        if path.exists():
            records.append(json.loads(path.read_text(encoding="utf-8")))
    payload = {
        "schema": SCHEMA,
        "created_at_utc": utc_now(),
        "role": "post-registration read-only feasibility assessment; separate from registered I2 arms",
        "protocol": rel(ROOT / "docs/i2_broad_followup_protocol.md"),
        "protocol_sha256": sha256_file(ROOT / "docs/i2_broad_followup_protocol.md"),
        "script": SCRIPT_REL,
        "script_sha256": sha256_file(ROOT / SCRIPT_REL),
        "cavlc_source": "src/videoprocessing/cavlc.py",
        "cavlc_source_sha256": sha256_file(ROOT / "src/videoprocessing/cavlc.py"),
        "holdout_manifest": rel(MANIFEST),
        "holdout_manifest_sha256": sha256_file(MANIFEST),
        "scope_note": (
            "Counts identify all raw CAVLC trailing_ones signs reachable with the opt-in "
            "collect_all_trailing_signs parser option, then apply the unchanged EBSP-safe "
            "byte test. Frozen-scope counts are cross-checked against each holdout manifest. "
            "No registered embedding, carrier selection, payload or detector output is changed. "
            "Counts are an upper bound for further carrier work, not measured throughput, "
            "capacity under a selector, visual quality or stealth improvement."
        ),
        "all_six_holdout_clips_present": [r["clip"] for r in records] == list(by_clip),
        "clips_present": [r["clip"] for r in records],
        "records": records,
    }
    write_json(OUT_JSON, payload)
    print(f"wrote {rel(OUT_JSON)}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

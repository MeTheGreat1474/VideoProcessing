#!/usr/bin/env python3
"""Measure broad-pool I2 follow-up stream quality without changing inputs.

This completes the visual-quality engineering-acceptance check required by
``docs/i2_broad_followup_protocol.md``.  It measures the six frozen stego
streams and covers for each selected condition and writes that condition's
result only under its own ``conditions/<condition>/visual`` tree.  The
primary arm is ``local-penalized``; the other three conditions are
exploratory comparisons, reported separately and never pooled with the
primary evidence.  It does not embed, score a detector, retune a method, or
modify frozen evidence, streams, or stego bytes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from run_g3_visual import (  # noqa: E402
    parse_psnr_stats,
    parse_ssim_stats,
    summarize_metrics,
)


CONDITIONS_DIR = ROOT / "outputs" / "i2_broad_followup" / "conditions"
CONDITIONS = {
    "local-penalized": {
        "primary": True,
        "role": "primary-confirmation",
        "evidence_class": "primary",
        "interpretation": (
            "Primary pre-registered confirmation arm; its visual-quality "
            "engineering acceptance applies directly to the primary verdict."
        ),
    },
    "uniform-control": {
        "primary": False,
        "role": "exploratory-cost-ablation",
        "evidence_class": "exploratory",
        "interpretation": (
            "Exploratory cost-ablation comparison only; reported alongside "
            "the primary arm and does not change the primary verdict."
        ),
    },
    "local-consistency": {
        "primary": False,
        "role": "exploratory-cost-ablation",
        "evidence_class": "exploratory",
        "interpretation": (
            "Exploratory cost-ablation comparison only; reported alongside "
            "the primary arm and does not change the primary verdict."
        ),
    },
    "local-penalized-slice-stratified": {
        "primary": False,
        "role": "exploratory-selector-ablation",
        "evidence_class": "exploratory",
        "interpretation": (
            "Exploratory selector-ablation comparison only; reported alongside "
            "the primary arm and does not change the primary verdict."
        ),
    },
}
EXPECTED_CLIPS = (
    "fourpeople",
    "johnny",
    "vidyo1",
    "ducks",
    "in_to_tree",
    "sintel",
)

WIDTH = 1280
HEIGHT = 720
FPS = 30
FFMPEG = "ffmpeg"

# These per-condition locations are set by configure_condition().
STEGO_DIR = CONDITIONS_DIR / "local-penalized" / "stego"
VISUAL = CONDITIONS_DIR / "local-penalized" / "visual"
WORK = VISUAL / "work"
LOGS = VISUAL / "evidence" / "logs"
RESULT = VISUAL / "evidence" / "i2_broad_followup_visual_quality.json"
CURRENT_CONDITION = "local-penalized"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def rel(path: Path) -> str:
    return path.resolve().relative_to(ROOT.resolve()).as_posix()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(
        json.dumps(value, indent=2, ensure_ascii=True, allow_nan=True) + "\n",
        encoding="utf-8",
    )
    tmp.replace(path)


def evidence_path(condition: str) -> Path:
    return CONDITIONS_DIR / condition / "evidence" / "embedding_evidence.json"


def configure_condition(condition: str) -> None:
    """Point all outputs at this condition's own visual evidence tree."""
    global STEGO_DIR, VISUAL, WORK, LOGS, RESULT, CURRENT_CONDITION
    condition_dir = CONDITIONS_DIR / condition
    STEGO_DIR = condition_dir / "stego"
    VISUAL = condition_dir / "visual"
    WORK = VISUAL / "work"
    LOGS = VISUAL / "evidence" / "logs"
    RESULT = VISUAL / "evidence" / "i2_broad_followup_visual_quality.json"
    CURRENT_CONDITION = condition


def select_conditions(requested: list[str] | None) -> tuple[list[str], list[str], list[str]]:
    """Select requested conditions, or all existing conditions by default."""
    if requested is not None and "all" in requested:
        if len(requested) != 1:
            raise RuntimeError("'all' cannot be combined with named conditions")
        requested = None
    if requested is None:
        auto = True
        candidates = list(CONDITIONS)
    else:
        auto = False
        unknown = [name for name in requested if name not in CONDITIONS]
        if unknown:
            raise RuntimeError(
                f"unknown condition(s) {unknown}; expected {tuple(CONDITIONS)} or 'all'"
            )
        candidates = list(dict.fromkeys(requested))

    existing = [name for name in candidates if evidence_path(name).is_file()]
    missing = [name for name in candidates if not evidence_path(name).is_file()]
    if auto:
        unselected: list[str] = []
        if not existing:
            raise RuntimeError(
                "no broad follow-up embedding evidence exists yet under "
                f"{CONDITIONS_DIR}; expected one of: "
                + ", ".join(str(evidence_path(name)) for name in candidates)
            )
    else:
        if missing:
            raise RuntimeError(
                "requested condition evidence file(s) missing: "
                + ", ".join(str(evidence_path(name)) for name in missing)
            )
        unselected = [name for name in CONDITIONS if name not in candidates]
    return existing, missing, unselected


def _is_within(path: Path, directory: Path) -> bool:
    try:
        path.resolve().relative_to(directory.resolve())
    except ValueError:
        return False
    return True


def validate_evidence(embedding: dict, condition: str) -> list[dict]:
    """Validate condition isolation, primary/exploratory flags, and six clips."""
    spec = CONDITIONS[condition]
    primary = bool(spec["primary"])
    if embedding.get("condition") != condition:
        raise RuntimeError(
            f"embedding evidence condition {embedding.get('condition')!r} "
            f"does not match requested condition {condition!r}"
        )
    if "primary_confirmation" in embedding and bool(embedding["primary_confirmation"]) != primary:
        raise RuntimeError(
            f"{condition}: evidence primary_confirmation={embedding['primary_confirmation']!r} "
            f"does not match registered value {primary!r}"
        )
    definition = embedding.get("condition_definition")
    if isinstance(definition, dict):
        if "primary" in definition and bool(definition["primary"]) != primary:
            raise RuntimeError(
                f"{condition}: condition_definition.primary={definition['primary']!r} "
                f"does not match registered value {primary!r}"
            )
        if "role" in definition and definition["role"] != spec["role"]:
            raise RuntimeError(
                f"{condition}: condition_definition.role={definition['role']!r} "
                f"does not match registered role {spec['role']!r}"
            )
    records = embedding.get("records")
    if not isinstance(records, list):
        raise RuntimeError(f"{condition}: embedding records must be a list")
    if len(records) != len(EXPECTED_CLIPS):
        raise RuntimeError(
            f"{condition}: expected {len(EXPECTED_CLIPS)} confirmation records, got {len(records)}"
        )
    expected_stego_dir = CONDITIONS_DIR / condition / "stego"
    seen: set[str] = set()
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise RuntimeError(f"{condition}: record {index} is not an object")
        clip = record.get("clip")
        if not isinstance(clip, str) or clip not in EXPECTED_CLIPS:
            raise RuntimeError(f"{condition}: unexpected clip in record {index}: {clip!r}")
        if clip in seen:
            raise RuntimeError(f"{condition}: duplicate clip record: {clip}")
        seen.add(clip)
        if record.get("condition") != condition:
            raise RuntimeError(
                f"{condition}/{clip}: record condition {record.get('condition')!r} "
                f"does not match requested condition"
            )
        if record.get("role") != spec["role"]:
            raise RuntimeError(
                f"{condition}/{clip}: record role {record.get('role')!r} "
                f"does not match registered role {spec['role']!r}"
            )
        if not isinstance(record.get("cover"), dict) or not isinstance(record.get("stego"), dict):
            raise RuntimeError(f"{condition}/{clip}: missing cover/stego descriptors")
        for label, descriptor in (("cover", record["cover"]), ("stego", record["stego"])):
            if not descriptor.get("path") or not descriptor.get("sha256"):
                raise RuntimeError(f"{condition}/{clip}: incomplete {label} descriptor")
        cover_path = ROOT / record["cover"]["path"]
        stego_path = ROOT / record["stego"]["path"]
        if not _is_within(cover_path, ROOT):
            raise RuntimeError(f"{condition}/{clip}: cover path is outside the workspace")
        if not _is_within(stego_path, expected_stego_dir):
            raise RuntimeError(
                f"{condition}/{clip}: stego path {record['stego']['path']!r} is not under "
                f"{rel(expected_stego_dir)}"
            )
        if not cover_path.is_file():
            raise RuntimeError(f"{condition}/{clip}: cover stream is missing: {cover_path}")
        if not stego_path.is_file():
            raise RuntimeError(f"{condition}/{clip}: stego stream is missing: {stego_path}")
        try:
            frames = int(record["checks"]["openh264_decode"]["decoded_frames"])
        except (KeyError, TypeError, ValueError) as exc:
            raise RuntimeError(
                f"{condition}/{clip}: missing recorded decoded frame count"
            ) from exc
        if frames <= 0:
            raise RuntimeError(f"{condition}/{clip}: recorded decoded frame count is not positive")
    if seen != set(EXPECTED_CLIPS):
        raise RuntimeError(
            f"{condition}: clip coverage mismatch: got {sorted(seen)}, expected {sorted(EXPECTED_CLIPS)}"
        )
    return records


def verify_input_hashes(records: list[dict], condition: str) -> None:
    """Refuse to measure if any frozen cover or stego differs from its record."""
    for record in records:
        clip = record["clip"]
        cover_path = ROOT / record["cover"]["path"]
        stego_path = ROOT / record["stego"]["path"]
        if sha256_file(cover_path) != record["cover"]["sha256"]:
            raise RuntimeError(f"{condition}/{clip}: cover changed")
        if sha256_file(stego_path) != record["stego"]["sha256"]:
            raise RuntimeError(f"{condition}/{clip}: stego changed")


def run_logged(label: str, command: list[str], log_path: Path) -> subprocess.CompletedProcess:
    completed = subprocess.run(
        command,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=600,
    )
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(
        f"[{label}] $ {subprocess.list2cmdline(command)}\n"
        f"[exit code: {completed.returncode}]\n"
        "[stdout]\n" + completed.stdout.decode("utf-8", errors="replace") +
        "\n[stderr]\n" + completed.stderr.decode("utf-8", errors="replace"),
        encoding="utf-8",
    )
    return completed


def ff(path: Path) -> str:
    return rel(path)


def decode(stream: Path, raw: Path, expected_frames: int, label: str) -> dict:
    if raw.exists():
        raw.unlink()
    log_path = LOGS / f"{label}.decode.log"
    command = [
        FFMPEG, "-hide_banner", "-nostats", "-v", "error", "-xerror",
        "-err_detect", "explode", "-i", ff(stream), "-map", "0:v:0", "-an",
        "-pix_fmt", "yuv420p", "-fps_mode", "passthrough", "-f", "rawvideo",
        "-y", ff(raw),
    ]
    completed = run_logged(label, command, log_path)
    stderr = completed.stderr.decode("utf-8", errors="replace")
    actual = raw.stat().st_size if raw.exists() else None
    expected = WIDTH * HEIGHT * 3 // 2 * expected_frames
    clean = completed.returncode == 0 and stderr == "" and actual == expected
    if not clean:
        raise RuntimeError(
            f"{label}: decode failed: rc={completed.returncode}, "
            f"stderr={stderr!r}, bytes={actual}/{expected}"
        )
    return {
        "returncode": completed.returncode,
        "stderr_empty": stderr == "",
        "decoded_bytes": actual,
        "expected_bytes": expected,
        "decoded_frames": actual // (WIDTH * HEIGHT * 3 // 2),
        "clean": clean,
        "log": rel(log_path),
    }


def measure(cover_raw: Path, stego_raw: Path, metric: str, label: str) -> tuple[Path, dict]:
    stats_path = LOGS / f"{label}.{metric}.stats"
    if stats_path.exists():
        stats_path.unlink()
    filter_text = f"[0:v][1:v]{metric}=stats_file={ff(stats_path)}:shortest=1"
    command = [
        FFMPEG, "-hide_banner", "-nostats", "-v", "error",
        "-f", "rawvideo", "-pix_fmt", "yuv420p",
        "-video_size", f"{WIDTH}x{HEIGHT}", "-framerate", str(FPS), "-i", ff(cover_raw),
        "-f", "rawvideo", "-pix_fmt", "yuv420p",
        "-video_size", f"{WIDTH}x{HEIGHT}", "-framerate", str(FPS), "-i", ff(stego_raw),
        "-lavfi", filter_text, "-f", "null", "-",
    ]
    log_path = LOGS / f"{label}.{metric}.command.log"
    completed = run_logged(label, command, log_path)
    stderr = completed.stderr.decode("utf-8", errors="replace")
    if completed.returncode != 0 or stderr != "" or not stats_path.exists():
        raise RuntimeError(
            f"{label}/{metric}: rc={completed.returncode}, stderr={stderr!r}, "
            f"stats={stats_path.exists()}"
        )
    return stats_path, {"log": rel(log_path), "returncode": completed.returncode, "stderr_empty": True}


def run_condition(condition: str) -> dict:
    """Measure one condition and write only its own per-condition evidence."""
    spec = CONDITIONS[condition]
    primary = bool(spec["primary"])
    configure_condition(condition)
    started = utc_now()
    source = evidence_path(condition)
    embed_bytes = source.read_bytes()
    embedding = json.loads(embed_bytes)
    records = validate_evidence(embedding, condition)
    verify_input_hashes(records, condition)

    WORK.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    rows = []
    for record in records:
        clip = record["clip"]
        frames = int(record["checks"]["openh264_decode"]["decoded_frames"])
        cover_path = ROOT / record["cover"]["path"]
        stego_path = ROOT / record["stego"]["path"]
        cover_raw = WORK / f"{clip}.cover.yuv"
        stego_raw = WORK / f"{clip}.stego.yuv"
        try:
            cover_decode = decode(cover_path, cover_raw, frames, f"{clip}.cover")
            stego_decode = decode(stego_path, stego_raw, frames, f"{clip}.stego")
            psnr_path, psnr_meta = measure(cover_raw, stego_raw, "psnr", f"{clip}.cover-vs-stego")
            ssim_path, ssim_meta = measure(cover_raw, stego_raw, "ssim", f"{clip}.cover-vs-stego")
            psnr_values, mse_values = parse_psnr_stats(psnr_path, frames)
            ssim_values = parse_ssim_stats(ssim_path, frames)
            psnr_summary, ssim_summary = summarize_metrics(psnr_values, ssim_values)
            row = {
                "clip": clip,
                "cover": record["cover"],
                "stego": record["stego"],
                "frames": frames,
                "cover_decode": cover_decode,
                "stego_decode": stego_decode,
                "psnr": psnr_summary,
                "ssim": ssim_summary,
                "psnr_mse_consistent": (
                    psnr_summary["finite_frames"] + psnr_summary["infinite_or_unchanged_frames"] == frames
                    and all(m == 0.0 for p, m in zip(psnr_values, mse_values) if p == float("inf") or p == float("inf") * -1)
                ),
                "pass": bool(psnr_summary["pass"] and ssim_summary["pass"]),
                "ffmpeg_metric_commands": {"psnr": psnr_meta, "ssim": ssim_meta},
            }
            rows.append(row)
            print(
                f"[{condition}] {clip}: PSNR min {psnr_summary['minimum_finite_db']} dB, "
                f"SSIM min {ssim_summary['minimum']}, pass={row['pass']}",
                flush=True,
            )
        finally:
            for raw in (cover_raw, stego_raw):
                if raw.exists():
                    raw.unlink()

    # Read-only guarantee: frozen inputs and embedding evidence are unchanged.
    verify_input_hashes(records, condition)
    if source.read_bytes() != embed_bytes:
        raise RuntimeError(f"{condition}: embedding evidence changed during measurement")
    if len(rows) != len(EXPECTED_CLIPS):
        raise RuntimeError(f"{condition}: measured {len(rows)} clips, expected 6")

    worst_psnr = min(
        row["psnr"]["minimum_finite_db"]
        for row in rows
        if row["psnr"]["minimum_finite_db"] is not None
    )
    worst_ssim = min(row["ssim"]["minimum"] for row in rows)
    result = {
        "schema": "scss264.i2.broad_followup_visual_quality.v1",
        "condition": condition,
        "primary": primary,
        "primary_confirmation": primary,
        "role": spec["role"],
        "evidence_class": spec["evidence_class"],
        "engineering_acceptance_applies": primary,
        "interpretation": spec["interpretation"],
        "started_at_utc": started,
        "completed_at_utc": utc_now(),
        "status": "complete" if len(rows) == 6 else "partial",
        "acceptance_requirement": (
            "docs/i2_broad_followup_protocol.md (Engineering acceptance, "
            "visual-quality component)"
        ),
        "measurement_timing_note": (
            "Read-only visual measurement of the already-frozen broad follow-up "
            "stego streams. Each condition is reported only in its own tree; the "
            "six clips are shared across conditions and exploratory results do "
            "not change the primary verdict. Streams, keys, detectors, thresholds "
            "and embedding evidence were not modified."
        ),
        "separate_condition_evidence": True,
        "pooled_across_conditions": False,
        "embedding_evidence": rel(source),
        "embedding_evidence_sha256": hashlib.sha256(embed_bytes).hexdigest(),
        "script": "scripts/measure_i2_broad_followup_visual.py",
        "script_sha256": sha256_file(Path(__file__)),
        "parser_source": "scripts/run_g3_visual.py",
        "parser_sha256": sha256_file(ROOT / "scripts" / "run_g3_visual.py"),
        "ffmpeg_version": subprocess.run(
            ["ffmpeg", "-version"], capture_output=True, text=True
        ).stdout.splitlines()[0],
        "thresholds": {"luma_psnr_y_db_every_frame": 45.0, "ssim_y_every_frame": 0.995},
        "summary": {
            "clips": len(rows),
            "frames": sum(row["frames"] for row in rows),
            "worst_per_frame_luma_psnr_y_db": worst_psnr,
            "worst_per_frame_ssim_y": worst_ssim,
            "all_clips_pass": all(row["pass"] for row in rows) and len(rows) == 6,
        },
        "records": rows,
    }
    write_json(RESULT, result)
    print(f"[{condition}] wrote {rel(RESULT)}", flush=True)
    print(json.dumps(result["summary"], indent=2), flush=True)
    return result["summary"]


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Measure broad-pool I2 follow-up visual quality per condition, "
            "writing each condition only under its own visual/evidence tree."
        ),
        epilog=(
            "Available conditions: " + ", ".join(CONDITIONS) + ". "
            "With no --conditions argument (or --conditions all), every "
            "condition whose embedding evidence file exists is measured."
        ),
    )
    parser.add_argument(
        "--conditions",
        "--condition",
        dest="conditions",
        nargs="+",
        metavar="CONDITION",
        help="One or more condition names, or 'all'; defaults to all existing conditions.",
    )
    args = parser.parse_args()
    try:
        selected, missing, unselected = select_conditions(args.conditions)
    except RuntimeError as exc:
        parser.error(str(exc))
    if missing:
        print(
            "[info] embedding evidence not yet generated, not measured: "
            + ", ".join(missing),
            flush=True,
        )
    if unselected:
        print("[info] not selected for this run: " + ", ".join(unselected), flush=True)
    print("[info] selected conditions: " + ", ".join(selected), flush=True)

    overall_pass = True
    failures: list[str] = []
    summaries: dict[str, dict] = {}
    for condition in selected:
        try:
            summaries[condition] = run_condition(condition)
        except Exception as exc:  # keep measuring every other selected condition
            overall_pass = False
            message = f"{condition}: {type(exc).__name__}: {exc}"
            failures.append(message)
            print(f"[{condition}] ERROR: {message}", file=sys.stderr, flush=True)
            continue
        if not summaries[condition]["all_clips_pass"]:
            overall_pass = False

    print("[summary] separate per-condition results (never pooled):", flush=True)
    for condition in selected:
        if condition in summaries:
            summary = summaries[condition]
            print(
                f"  {condition} [{CONDITIONS[condition]['evidence_class']}]: "
                f"clips={summary['clips']} frames={summary['frames']} "
                f"pass={summary['all_clips_pass']}",
                flush=True,
            )
        else:
            print(f"  {condition}: ERROR", flush=True)
    if failures:
        print("[failures] " + " | ".join(failures), file=sys.stderr, flush=True)
    return 0 if overall_pass and not failures and len(summaries) == len(selected) else 1


if __name__ == "__main__":
    raise SystemExit(main())

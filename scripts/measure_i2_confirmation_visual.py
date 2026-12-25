#!/usr/bin/env python3
"""Measure the I2 confirmation streams' luma quality without changing them.

This completes the visual-quality acceptance check already required by
docs/i2_holdout_protocol.md. It is a read-only measurement of the six
confirmation stego streams and their covers. It does not embed, score a
detector, retune a method, or modify frozen evidence.
"""

from __future__ import annotations

import hashlib
import json
import re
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


CONFIRMATION = ROOT / "outputs" / "i2_adaptive" / "confirmation"
EMBEDDING_EVIDENCE = CONFIRMATION / "evidence" / "i2_confirmation_embedding_evidence.json"
VISUAL = CONFIRMATION / "visual"
WORK = VISUAL / "work"
LOGS = VISUAL / "evidence" / "logs"
RESULT = VISUAL / "evidence" / "i2_confirmation_visual_quality.json"
WIDTH = 1280
HEIGHT = 720
FPS = 30
FFMPEG = "ffmpeg"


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
    tmp.write_text(json.dumps(value, indent=2, allow_nan=True) + "\n", encoding="utf-8")
    tmp.replace(path)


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
        raise RuntimeError(f"{label}: decode failed: rc={completed.returncode}, stderr={stderr!r}, bytes={actual}/{expected}")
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
        raise RuntimeError(f"{label}/{metric}: rc={completed.returncode}, stderr={stderr!r}, stats={stats_path.exists()}")
    return stats_path, {"log": rel(log_path), "returncode": completed.returncode, "stderr_empty": True}


def main() -> int:
    started = utc_now()
    embed_bytes = EMBEDDING_EVIDENCE.read_bytes()
    embedding = json.loads(embed_bytes)
    if len(embedding["records"]) != 6:
        raise RuntimeError("expected six confirmation records")
    WORK.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    rows = []
    for record in embedding["records"]:
        clip = record["clip"]
        frames = int(record["checks"]["openh264_decode"]["decoded_frames"])
        cover_path = ROOT / record["cover"]["path"]
        stego_path = ROOT / record["stego"]["path"]
        if sha256_file(cover_path) != record["cover"]["sha256"]:
            raise RuntimeError(f"{clip}: cover changed")
        if sha256_file(stego_path) != record["stego"]["sha256"]:
            raise RuntimeError(f"{clip}: stego changed")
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
                f"{clip}: PSNR min {psnr_summary['minimum_finite_db']} dB, "
                f"SSIM min {ssim_summary['minimum']}, pass={row['pass']}",
                flush=True,
            )
        finally:
            for raw in (cover_raw, stego_raw):
                if raw.exists():
                    raw.unlink()
    worst_psnr = min(row["psnr"]["minimum_finite_db"] for row in rows if row["psnr"]["minimum_finite_db"] is not None)
    worst_ssim = min(row["ssim"]["minimum"] for row in rows)
    result = {
        "schema": "scss264.i2.confirmation_visual_quality.v1",
        "started_at_utc": started,
        "completed_at_utc": utc_now(),
        "status": "complete" if len(rows) == 6 else "partial",
        "acceptance_requirement": "docs/i2_holdout_protocol.md and docs/i2_adaptive_detection_protocol.md section 2 target 4",
        "measurement_timing_note": "Post-confirmation, post-detector measurement of already-frozen streams to complete the protocol's required visual check; streams, keys, detectors, thresholds and frozen evidence were not modified.",
        "script": "scripts/measure_i2_confirmation_visual.py",
        "script_sha256": sha256_file(Path(__file__)),
        "confirmation_embedding_evidence_sha256": hashlib.sha256(embed_bytes).hexdigest(),
        "parser_source": "scripts/run_g3_visual.py",
        "parser_sha256": sha256_file(ROOT / "scripts" / "run_g3_visual.py"),
        "ffmpeg_version": subprocess.run(["ffmpeg", "-version"], capture_output=True, text=True).stdout.splitlines()[0],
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
    print(json.dumps(result["summary"], indent=2))
    return 0 if result["summary"]["all_clips_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

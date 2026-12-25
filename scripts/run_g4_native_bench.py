#!/usr/bin/env python3
"""Benchmark the compiled sender/receiver on every registered broad-pool arm.

The native executable is run as a real process for each round, so the timing
includes process startup, cover/stego file I/O, CAVLC parsing, selection,
syndrome coding, Ascon-AEAD128 authentication and writing the output file.

Every arm uses its own registered master key and reference stego from the
broad-pool evidence.  The benchmark checks byte-for-byte parity against that
reference, exact plaintext recovery, unchanged file length and replay
rejection.  It never modifies the registered reference files.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import time

import psutil

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BINARY = ROOT / "native" / "zig-out" / "bin" / ("vp_native.exe" if os.name == "nt" else "vp_native")
DEFAULT_EVIDENCE = ROOT / "outputs" / "i2_broad_followup" / "conditions"
DEFAULT_OUT = ROOT / "outputs" / "i2_adaptive" / "native_broad_g4" / "g4_native_bench.json"
DEFAULT_WORK = ROOT / "outputs" / "i2_adaptive" / "native_broad_g4" / "work"
DEFAULT_ARMS = (
    "local-penalized",
    "uniform-control",
    "local-consistency",
    "local-penalized-slice-stratified",
)
TARGET_FPS = 30.0
MAX_RSS_MIB = 256.0
EXPECTED_PLAINTEXT_HEX = b"I2 adaptive pkt!".hex()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def relative(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path)


def load_json(path: Path) -> tuple[dict, str]:
    raw = path.read_bytes()
    return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()


def run_timed(cmd: list[str], sample_interval_s: float) -> dict:
    start = time.perf_counter()
    proc = subprocess.Popen(cmd, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    peak_rss = 0
    rss_samples = 0
    ps = psutil.Process(proc.pid)
    while True:
        try:
            rss = ps.memory_info().rss
        except psutil.Error:
            rss = None
        if rss is not None:
            rss_samples += 1
            peak_rss = max(peak_rss, rss)
        if proc.poll() is not None:
            break
        time.sleep(sample_interval_s)
    stdout_b, stderr_b = proc.communicate()
    elapsed = time.perf_counter() - start
    return {
        "seconds": elapsed,
        "peak_rss_bytes": peak_rss,
        "rss_samples": rss_samples,
        "exit_code": proc.returncode,
        "stdout": stdout_b.decode("utf-8", errors="replace"),
        "stderr": stderr_b.decode("utf-8", errors="replace"),
    }


def parse_summary(stdout: str) -> dict | None:
    lines = stdout.strip().splitlines()
    if not lines:
        return None
    try:
        return json.loads(lines[-1])
    except json.JSONDecodeError:
        return None


def summarize(rounds: list[dict], frames: int) -> dict:
    seconds = [r["seconds"] for r in rounds]
    fps_values = [r["fps"] for r in rounds]
    peak_rss = [r["peak_rss_bytes"] for r in rounds]
    median_seconds = statistics.median(seconds)
    median_fps = frames / median_seconds
    all_rounds_ok = all(r["ok"] for r in rounds)
    return {
        "rounds": len(rounds),
        "seconds_values": seconds,
        "fps_values": fps_values,
        "median_seconds": median_seconds,
        "median_fps": median_fps,
        "min_fps": min(fps_values),
        "max_seconds": max(seconds),
        "peak_rss_bytes_values": peak_rss,
        "peak_rss_bytes": max(peak_rss),
        "peak_rss_mib": max(peak_rss) / (1024 * 1024),
        "target_fps": TARGET_FPS,
        "target_fps_pass": median_fps >= TARGET_FPS,
        "max_rss_mib": MAX_RSS_MIB,
        "target_rss_pass": max(peak_rss) <= int(MAX_RSS_MIB * 1024 * 1024),
        "all_rounds_ok": all_rounds_ok,
        "pass": all_rounds_ok and median_fps >= TARGET_FPS,
    }


def run_round(cmd: list[str], frames: int, sample_interval_s: float) -> dict:
    timed = run_timed(cmd, sample_interval_s)
    summary = parse_summary(timed["stdout"])
    return {
        "seconds": timed["seconds"],
        "fps": frames / timed["seconds"],
        "peak_rss_bytes": timed["peak_rss_bytes"],
        "rss_samples": timed["rss_samples"],
        "exit_code": timed["exit_code"],
        "stdout_summary": summary,
        "stderr": timed["stderr"].strip()[-1000:],
        "ok": timed["exit_code"] == 0,
    }


def validate_key(record: dict) -> tuple[str, str]:
    clip = record["clip"]
    master = record["key_material"]["master_key_hex"]
    epoch = str(record["key_material"]["epoch"])
    if len(bytes.fromhex(master)) != 16:
        raise RuntimeError(f"{clip}: master key is not 16 bytes")
    return master, epoch


def benchmark_pair(
    *,
    binary: Path,
    arm: str,
    evidence_path: Path,
    record: dict,
    frames: int,
    work_root: Path,
    rounds: int,
    warmup: int,
    interval_s: float,
) -> dict:
    clip = record["clip"]
    cover = ROOT / record["cover"]["path"]
    master, epoch = validate_key(record)
    reference = ROOT / record["stego"]["path"]
    bindir = work_root / arm / clip
    bindir.mkdir(parents=True, exist_ok=True)
    stego = bindir / "stego.h264"
    plaintext = bindir / "plaintext.bin"

    embed = [
        str(binary), "embed", "--cover", str(cover), "--out", str(stego),
        "--master-key-hex", master, "--epoch", epoch, "--mode", arm,
    ]
    recover = [
        str(binary), "recover", "--cover", str(stego), "--master-key-hex", master,
        "--epoch", epoch, "--mode", arm, "--out", str(plaintext),
    ]
    result: dict = {
        "arm": arm,
        "clip": clip,
        "frames": frames,
        "cover": relative(cover),
        "cover_sha256": record["cover"]["sha256"],
        "expected_packet_hex": record["packet_hex"],
        "expected_plaintext_hex": record["plaintext_hex"],
        "reference_stego": relative(reference),
        "reference_stego_sha256": record["stego"]["sha256"],
        "key_material": {
            "master_key_hex": master,
            "epoch": int(epoch),
            "key_id": record["key_material"].get("key_id"),
        },
        "key_evidence": relative(evidence_path),
    }

    for direction, command in (("sender", embed), ("receiver", recover)):
        for index in range(warmup):
            if direction == "sender" and stego.exists():
                stego.unlink()
            if direction == "receiver" and plaintext.exists():
                plaintext.unlink()
            warm = run_round(command, frames, interval_s)
            expected = record["stego"]["sha256"] if direction == "sender" else record["plaintext_hex"]
            actual = sha256_file(stego) if direction == "sender" and stego.exists() else (
                plaintext.read_bytes().hex() if direction == "receiver" and plaintext.exists() else None
            )
            if not warm["ok"] or actual != expected:
                raise RuntimeError(f"{arm}/{clip}/{direction} warmup failed: {warm}")
            result[f"{direction}_warmup"] = warm

    sender_rounds = []
    for index in range(rounds):
        if stego.exists():
            stego.unlink()
        row = run_round(embed, frames, interval_s)
        summary = row["stdout_summary"]
        row["round"] = index
        row["ok"] = bool(
            row["ok"] and summary and summary.get("ok")
            and summary.get("packet_hex") == record["packet_hex"]
            and stego.exists()
            and sha256_file(stego) == record["stego"]["sha256"]
        )
        if not row["ok"]:
            row["error"] = "sender validation failed"
            raise RuntimeError(f"{arm}/{clip} sender round {index} failed: {row}")
        sender_rounds.append(row)
    result["sender"] = summarize(sender_rounds, frames)
    result["sender"]["peak_rss_mib_values"] = [x / (1024 * 1024) for x in result["sender"]["peak_rss_bytes_values"]]

    receiver_rounds = []
    for index in range(rounds):
        if plaintext.exists():
            plaintext.unlink()
        row = run_round(recover, frames, interval_s)
        summary = row["stdout_summary"]
        row["round"] = index
        row["ok"] = bool(
            row["ok"] and summary and summary.get("ok")
            and summary.get("plaintext_hex") == EXPECTED_PLAINTEXT_HEX
            and summary.get("packet_hex") == record["packet_hex"]
            and plaintext.exists()
            and plaintext.read_bytes().hex() == record["plaintext_hex"]
        )
        if not row["ok"]:
            row["error"] = "receiver validation failed"
            raise RuntimeError(f"{arm}/{clip} receiver round {index} failed: {row}")
        receiver_rounds.append(row)
    result["receiver"] = summarize(receiver_rounds, frames)
    result["receiver"]["peak_rss_mib_values"] = [x / (1024 * 1024) for x in result["receiver"]["peak_rss_bytes_values"]]

    replay = subprocess.run(
        [*recover, "--last-accepted-counter", "0"],
        cwd=str(ROOT), capture_output=True, text=True, timeout=120,
    )
    replay_summary = parse_summary(replay.stdout)
    result["replay_probe"] = {
        "exit_code": replay.returncode,
        "summary": replay_summary,
        "stderr": replay.stderr.strip()[-1000:],
        "rejected": replay.returncode == 3 and bool(replay_summary) and replay_summary.get("error") == "Replay",
    }
    result["sender_sha256"] = sha256_file(stego)
    result["sender_parity_with_python_reference"] = result["sender_sha256"] == record["stego"]["sha256"]
    result["file_byte_length_unchanged"] = stego.stat().st_size == cover.stat().st_size
    result["receiver_plaintext_file_matches"] = plaintext.exists() and plaintext.read_bytes().hex() == record["plaintext_hex"]
    result["g4_pass"] = (
        result["sender"]["pass"]
        and result["receiver"]["pass"]
        and result["sender"]["target_rss_pass"]
        and result["receiver"]["target_rss_pass"]
        and result["sender_parity_with_python_reference"]
        and result["file_byte_length_unchanged"]
        and result["receiver_plaintext_file_matches"]
        and result["replay_probe"]["rejected"]
    )
    if not result["g4_pass"]:
        raise RuntimeError(f"{arm}/{clip} did not pass all G4 checks: {result}")
    return result


def render_markdown(evidence: dict) -> str:
    lines = [
        "# Broad-pool native G4 benchmark",
        "",
        f"- Timestamp (UTC): `{evidence['timestamp_utc']}`",
        f"- Binary: `{evidence['binary']}`; SHA-256 `{evidence['binary_sha256']}`; {evidence['binary_bytes']} bytes",
        f"- Platform: {evidence['platform']}; CPU count {evidence['cpu_count']}; Python {evidence['python']}",
        f"- Warmup pairs per clip/arm: {evidence['warmup']}; measured rounds: {evidence['rounds']}",
        f"- Thresholds: median sender **and** receiver ≥ {evidence['target_fps']} fps; peak sampled RSS ≤ {evidence['max_rss_mib']} MiB.",
        f"- Measured medians: {evidence['summary']['directions']} sender/receiver directions over "
        f"{evidence['summary']['clip_arm_pairs']} clip × arm pairs.",
        "",
        "| arm | clip | frames | sender fps | sender RSS MiB | receiver fps | receiver RSS MiB | parity | replay rejected | G4 |",
        "|---|---|---:|---:|---:|---:|---:|:---:|:---:|:---:|",
    ]
    for row in evidence["results"]:
        lines.append(
            f"| {row['arm']} | {row['clip']} | {row['frames']} | "
            f"{row['sender']['median_fps']:.2f} | {row['sender']['peak_rss_mib']:.2f} | "
            f"{row['receiver']['median_fps']:.2f} | {row['receiver']['peak_rss_mib']:.2f} | "
            f"{'MATCH' if row['sender_parity_with_python_reference'] else 'DIFF'} | "
            f"{'YES' if row['replay_probe']['rejected'] else 'NO'} | "
            f"{'PASS' if row['g4_pass'] else 'FAIL'} |"
        )
    summary = evidence["summary"]
    lines += [
        "",
        "## Summary",
        "",
        f"- Worst sender median: **{summary['worst_sender_median_fps']:.2f} fps**",
        f"- Worst receiver median: **{summary['worst_receiver_median_fps']:.2f} fps**",
        f"- Maximum sampled RSS: **{summary['max_peak_rss_mib']:.2f} MiB**",
        f"- Byte-for-byte parity: {summary['parity_pairs']}/{summary['clip_arm_pairs']} pairs",
        f"- Replay rejected: {summary['replay_rejected_pairs']}/{summary['clip_arm_pairs']} pairs",
        f"- G4 throughput pass: **{summary['throughput_pass']}**",
        f"- Memory bound pass: **{summary['memory_pass']}**",
        f"- Overall G4: **{summary['g4_pass']}**",
        "",
        "Sender and receiver timings include process startup, file I/O, parsing, embedding or recovery,",
        "authentication and output writing. They are wall-clock measurements on this Windows host.",
        "The original Python prototype result remains in the historical G4 record.",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--evidence-root", type=Path, default=DEFAULT_EVIDENCE)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--markdown", type=Path, default=None)
    parser.add_argument("--work-dir", type=Path, default=DEFAULT_WORK)
    parser.add_argument("--arms", default=",".join(DEFAULT_ARMS))
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--sample-interval-ms", type=float, default=5.0)
    args = parser.parse_args(argv)

    if not args.binary.exists():
        parser.error(f"native binary not found: {args.binary}")
    if args.rounds < 1 or args.warmup < 1:
        parser.error("--rounds and --warmup must be >= 1")
    arms = [arm.strip() for arm in args.arms.split(",") if arm.strip()]
    if not arms:
        parser.error("--arms must not be empty")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.work_dir.mkdir(parents=True, exist_ok=True)
    markdown = args.markdown or args.out.with_suffix(".md")
    interval_s = args.sample_interval_ms / 1000.0
    evidence_sources: list[dict] = []
    results: list[dict] = []
    conditions: list[dict] = []
    clips: dict[str, dict] = {}

    for arm in arms:
        evidence_path = args.evidence_root / arm / "evidence" / "embedding_evidence.json"
        payload, evidence_sha = load_json(evidence_path)
        definition = payload["condition_definition"]
        condition = {
            "arm": arm,
            "cost_mode": definition["cost_mode"],
            "selector_mode": definition["selector_mode"],
            "evidence_path": relative(evidence_path),
            "evidence_sha256": evidence_sha,
            "record_count": len(payload["records"]),
        }
        conditions.append(condition)
        evidence_sources.append({"arm": arm, "path": relative(evidence_path), "sha256": evidence_sha})
        manifest_path = ROOT / payload["holdout_manifest"]
        manifest, manifest_sha = load_json(manifest_path)
        frame_counts = {r["clip"]: r["frames"] for r in manifest["records"]}
        for record in sorted(payload["records"], key=lambda item: item["clip"]):
            clip = record["clip"]
            frames = frame_counts[clip]
            if clip not in clips:
                clips[clip] = {
                    "clip": clip,
                    "frames": frames,
                    "cover": record["cover"]["path"],
                    "cover_sha256": record["cover"]["sha256"],
                    "source_manifest": relative(manifest_path),
                    "source_manifest_sha256": manifest_sha,
                }
            print(f"[g4] {arm} {clip} frames={frames}", flush=True)
            row = benchmark_pair(
                binary=args.binary,
                arm=arm,
                evidence_path=evidence_path,
                record=record,
                frames=frames,
                work_root=args.work_dir,
                rounds=args.rounds,
                warmup=args.warmup,
                interval_s=interval_s,
            )
            results.append(row)
            print(
                f"     sender {row['sender']['median_fps']:.1f} fps, receiver "
                f"{row['receiver']['median_fps']:.1f} fps, parity={row['sender_parity_with_python_reference']}",
                flush=True,
            )

    pairs = len(results)
    summary = {
        "clip_arm_pairs": pairs,
        "directions": pairs * 2,
        "measurements": pairs * 2 * args.rounds,
        "all_clip_arm_pairs_pass": all(row["g4_pass"] for row in results),
        "throughput_pass": all(row["sender"]["pass"] and row["receiver"]["pass"] for row in results),
        "memory_pass": all(row["sender"]["target_rss_pass"] and row["receiver"]["target_rss_pass"] for row in results),
        "worst_sender_median_fps": min(row["sender"]["median_fps"] for row in results),
        "worst_receiver_median_fps": min(row["receiver"]["median_fps"] for row in results),
        "max_peak_rss_mib": max(max(row["sender"]["peak_rss_mib"], row["receiver"]["peak_rss_mib"]) for row in results),
        "parity_pairs": sum(row["sender_parity_with_python_reference"] for row in results),
        "unchanged_length_pairs": sum(row["file_byte_length_unchanged"] for row in results),
        "replay_rejected_pairs": sum(row["replay_probe"]["rejected"] for row in results),
        "g4_pass": None,
        "by_arm": {},
    }
    for arm in arms:
        rows = [row for row in results if row["arm"] == arm]
        summary["by_arm"][arm] = {
            "clips": len(rows),
            "sender_min_median_fps": min(row["sender"]["median_fps"] for row in rows),
            "receiver_min_median_fps": min(row["receiver"]["median_fps"] for row in rows),
            "max_peak_rss_mib": max(max(row["sender"]["peak_rss_mib"], row["receiver"]["peak_rss_mib"]) for row in rows),
            "parity_pairs": sum(row["sender_parity_with_python_reference"] for row in rows),
            "throughput_pass": all(row["sender"]["pass"] and row["receiver"]["pass"] for row in rows),
            "g4_pass": all(row["g4_pass"] for row in rows),
        }
    summary["g4_pass"] = (
        summary["all_clip_arm_pairs_pass"]
        and summary["throughput_pass"]
        and summary["memory_pass"]
        and summary["parity_pairs"] == pairs
        and summary["replay_rejected_pairs"] == pairs
    )

    evidence = {
        "schema": "scss264.i2.g4_native_benchmark.v1",
        "status": "complete",
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "binary": relative(args.binary),
        "binary_sha256": sha256_file(args.binary),
        "binary_bytes": args.binary.stat().st_size,
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "cpu_count": os.cpu_count(),
        "warmup": args.warmup,
        "rounds": args.rounds,
        "sample_interval_ms": args.sample_interval_ms,
        "target_fps": TARGET_FPS,
        "max_rss_mib": MAX_RSS_MIB,
        "conditions": conditions,
        "evidence_sources": evidence_sources,
        "clips": list(clips.values()),
        "results": results,
        "summary": summary,
    }
    args.out.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    markdown.write_text(render_markdown(evidence), encoding="utf-8")
    print(
        f"G4 pass={summary['g4_pass']} throughput={summary['throughput_pass']} "
        f"worst sender={summary['worst_sender_median_fps']:.2f} fps "
        f"worst receiver={summary['worst_receiver_median_fps']:.2f} fps "
        f"max RSS={summary['max_peak_rss_mib']:.2f} MiB",
        flush=True,
    )
    return 0 if summary["g4_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

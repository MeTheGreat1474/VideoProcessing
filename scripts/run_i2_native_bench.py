#!/usr/bin/env python3
"""Honest end-to-end benchmark for the compiled (native) SCSS-264 I2 core.

For every clip and cost mode it runs the real executable for:

* sender: ``vp_native embed --cover <v2 cover> --out <stego> --key <clip> --mode <mode>``
* receiver: ``vp_native recover --cover <stego> --key <clip> --out <plaintext>``

covering file I/O, CAVLC parsing, adaptive weight/syndrome DP, packet
AEAD/AEAD authentication and writing the output file inside the timed
process. One warmup pair is excluded; ``--rounds`` measured rounds are kept
and the median wall-clock time gives the reported frames per second. Peak
RSS is sampled from the live process with psutil every ``--sample-interval-ms``
milliseconds (Windows does not expose ``ru_maxrss``).

Usage (from the repository root)::

    python scripts/run_i2_native_bench.py

Raw evidence is written to ``outputs/i2_adaptive/native/i2_native_bench.json``
and a readable table to ``outputs/i2_adaptive/native/i2_native_bench.md``.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path

try:
    import psutil
except ImportError:  # pragma: no cover - psutil is available in this project env
    psutil = None

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BINARY = ROOT / "native" / "zig-out" / "bin" / ("vp_native.exe" if os.name == "nt" else "vp_native")
DEFAULT_COVERS = ROOT / "outputs" / "g2_v2" / "streams"
DEFAULT_OUT = ROOT / "outputs" / "i2_adaptive" / "native" / "i2_native_bench.json"
DEFAULT_WORK = ROOT / "outputs" / "i2_adaptive" / "native" / "work" / "bench"
DEFAULT_MODES = "local-consistency,uniform-control,local-penalized"
DEFAULT_CLIPS = (
    ("uvg_jockey_720p", 150),
    ("uvg_yacht_ride_720p", 150),
    ("cctv_retail_720p", 900),
    ("cctv_residential_720p", 900),
)
TARGET_FPS = 30.0
MAX_RSS_MIB = 256.0
MAX_RSS_BYTES = int(MAX_RSS_MIB * 1024 * 1024)
EXPECTED_PLAINTEXT = b"I2 adaptive pkt!"
EXPECTED_PLAINTEXT_HEX = EXPECTED_PLAINTEXT.hex()
PACKET_HEX = "111000000000c8679e4ed31e2a24ca8c11ca0da11c2ec643bbc234415248"

MODE_REFERENCE = {
    "local-consistency": "A-local-consistency",
    "uniform-control": "A-uniform-control",
    "local-penalized": "B-local-penalized",
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_timed(cmd: list[str], sample_interval_s: float) -> dict:
    """Run ``cmd`` and sample its RSS until it exits.

    Wall time is measured around the process lifetime including interpreter
    startup and file output flush. RSS sampling starts immediately after
    Popen returns and stops once poll() reports the exit status.
    """
    if psutil is None:
        raise RuntimeError("psutil is required to sample peak RSS")
    start = time.perf_counter()
    proc = subprocess.Popen(
        cmd,
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    peak_rss = 0
    samples = 0
    ps = psutil.Process(proc.pid)
    while True:
        try:
            rss = ps.memory_info().rss
        except psutil.Error:
            rss = None
        if rss is not None:
            samples += 1
            if rss > peak_rss:
                peak_rss = rss
        if proc.poll() is not None:
            break
        time.sleep(sample_interval_s)
    # One last non-blocking attempt: usually NoSuchProcess on Windows once the
    # exit code is reaped, but on some platforms the accounting survives.
    try:
        rss = ps.memory_info().rss
        if rss > peak_rss:
            peak_rss = rss
        samples += 1
    except psutil.Error:
        pass
    stdout_b, stderr_b = proc.communicate()
    elapsed = time.perf_counter() - start
    return {
        "seconds": elapsed,
        "peak_rss_bytes": peak_rss,
        "rss_samples": samples,
        "exit_code": proc.returncode,
        "stdout": stdout_b.decode("utf-8", errors="replace"),
        "stderr": stderr_b.decode("utf-8", errors="replace"),
    }


def parse_json_stdout(text: str) -> dict | None:
    text = text.strip()
    if not text:
        return None
    try:
        return json.loads(text.splitlines()[-1])
    except json.JSONDecodeError:
        return None


def measure_round(
    cmd: list[str],
    frames: int,
    sample_interval_s: float,
    *,
    expect_key: str | None = None,
) -> dict:
    timed = run_timed(cmd, sample_interval_s)
    summary = parse_json_stdout(timed["stdout"])
    record = {
        "seconds": timed["seconds"],
        "fps": frames / timed["seconds"] if timed["seconds"] > 0 else None,
        "peak_rss_bytes": timed["peak_rss_bytes"],
        "peak_rss_mib": timed["peak_rss_bytes"] / (1024 * 1024),
        "rss_samples": timed["rss_samples"],
        "exit_code": timed["exit_code"],
        "summary": summary,
        "stderr": timed["stderr"].strip()[-1000:],
        "command": cmd,
    }
    if timed["exit_code"] != 0:
        record["error"] = "non-zero exit"
    elif not summary or not summary.get("ok"):
        record["error"] = "missing ok summary"
    elif expect_key == "plaintext_hex":
        if summary.get("plaintext_hex") != EXPECTED_PLAINTEXT_HEX:
            record["error"] = "plaintext mismatch"
        else:
            # The 30-byte packet is keyed per clip, so only its framing is
            # fixed: version/flags 0x11, payload length 0x10, counter 0 and a
            # 60-hex-character (240-bit) packet.
            packet_hex = str(summary.get("packet_hex", ""))
            if len(packet_hex) != 60 or not packet_hex.startswith("111000000000"):
                record["error"] = "packet framing mismatch"
    return record


def summarize(rounds: list[dict], frames: int) -> dict:
    seconds = [r["seconds"] for r in rounds]
    fps_values = [r["fps"] for r in rounds]
    peak_rss = [r["peak_rss_bytes"] for r in rounds]
    median_seconds = statistics.median(seconds)
    median_fps = frames / median_seconds
    return {
        "rounds": len(rounds),
        "seconds_values": seconds,
        "fps_values": fps_values,
        "median_seconds": median_seconds,
        "median_fps": median_fps,
        "min_fps": min(fps_values),
        "max_fps": max(fps_values),
        "peak_rss_bytes_values": peak_rss,
        "peak_rss_bytes": max(peak_rss),
        "peak_rss_mib": max(peak_rss) / (1024 * 1024),
        "median_peak_rss_bytes": statistics.median(peak_rss),
        "target_fps": TARGET_FPS,
        "target_fps_pass": median_fps >= TARGET_FPS,
        "max_rss_mib": MAX_RSS_MIB,
        "target_rss_pass": max(peak_rss) <= MAX_RSS_BYTES,
        "pass": median_fps >= TARGET_FPS and max(peak_rss) <= MAX_RSS_BYTES,
        "all_rounds_ok": all("error" not in r for r in rounds),
    }


def benchmark_clip_mode(
    *,
    binary: Path,
    covers_dir: Path,
    stego_dir: Path,
    work_dir: Path,
    clip: str,
    frames: int,
    mode: str,
    rounds: int,
    warmup: int,
    interval_s: float,
) -> dict:
    cover = covers_dir / f"{clip}.h264"
    if not cover.exists():
        raise FileNotFoundError(f"cover not found: {cover}")
    work_dir.mkdir(parents=True, exist_ok=True)
    stego = work_dir / f"{clip}__{mode}.h264"
    plaintext = work_dir / f"{clip}__{mode}.plaintext.bin"

    embed_cmd = [
        str(binary), "embed",
        "--cover", str(cover),
        "--out", str(stego),
        "--key", clip,
        "--mode", mode,
    ]
    recover_cmd = [
        str(binary), "recover",
        "--cover", str(stego),
        "--key", clip,
        "--out", str(plaintext),
    ]

    result: dict = {
        "clip": clip,
        "frames": frames,
        "mode": mode,
        "cover": str(cover.relative_to(ROOT)) if cover.is_relative_to(ROOT) else str(cover),
        "cover_bytes": cover.stat().st_size,
        "cover_sha256": sha256_file(cover),
        "work_stego": str(stego.relative_to(ROOT)) if stego.is_relative_to(ROOT) else str(stego),
        "work_plaintext": str(plaintext.relative_to(ROOT)) if plaintext.is_relative_to(ROOT) else str(plaintext),
    }

    # Warmup pair (excluded from statistics, used to validate the pipeline).
    sender_warmup = []
    receiver_warmup = []
    for _ in range(warmup):
        rec = measure_round(embed_cmd, frames, interval_s)
        sender_warmup.append(rec)
        rec = measure_round(recover_cmd, frames, interval_s, expect_key="plaintext_hex")
        receiver_warmup.append(rec)
    result["sender_warmup"] = sender_warmup
    result["receiver_warmup"] = receiver_warmup

    sender_rounds = []
    for r in range(rounds):
        if stego.exists():
            stego.unlink()
        rec = measure_round(embed_cmd, frames, interval_s)
        rec["round"] = r
        sender_rounds.append(rec)
    result["sender_rounds"] = sender_rounds

    receiver_rounds = []
    for r in range(rounds):
        if plaintext.exists():
            plaintext.unlink()
        rec = measure_round(recover_cmd, frames, interval_s, expect_key="plaintext_hex")
        rec["round"] = r
        if plaintext.exists():
            recovered = plaintext.read_bytes()
            rec["plaintext_file_hex"] = recovered.hex()
            rec["plaintext_file_matches"] = recovered == EXPECTED_PLAINTEXT
            if recovered != EXPECTED_PLAINTEXT:
                rec["error"] = "plaintext file mismatch"
        else:
            rec["plaintext_file_matches"] = False
            rec["error"] = "plaintext file missing"
        receiver_rounds.append(rec)
    result["receiver_rounds"] = receiver_rounds

    result["sender"] = summarize(sender_rounds, frames)
    result["receiver"] = summarize(receiver_rounds, frames)
    result["packet_hex_expected"] = PACKET_HEX if clip == "uvg_bosphorus_1080p" else None
    result["packet_hex_recovered"] = receiver_rounds[-1]["summary"].get("packet_hex") if receiver_rounds and receiver_rounds[-1]["summary"] else None
    if clip == "uvg_bosphorus_1080p":
        result["packet_hex_matches_python_reference"] = result["packet_hex_recovered"] == PACKET_HEX
    result["plaintext_hex_expected"] = EXPECTED_PLAINTEXT_HEX
    result["plaintext_hex_recovered"] = receiver_rounds[-1]["summary"]["plaintext_hex"] if receiver_rounds and receiver_rounds[-1]["summary"] else None

    if stego.exists():
        result["stego_bytes"] = stego.stat().st_size
        result["stego_sha256"] = sha256_file(stego)
        result["file_byte_length_unchanged"] = result["stego_bytes"] == result["cover_bytes"]
        reference = stego_dir / f"{clip}__p64-30b-adaptive-{MODE_REFERENCE[mode]}.h264"
        if reference.exists():
            result["python_reference"] = str(reference.relative_to(ROOT)) if reference.is_relative_to(ROOT) else str(reference)
            result["parity_vs_python_reference"] = (
                reference.stat().st_size == stego.stat().st_size and sha256_file(reference) == result["stego_sha256"]
            )
        else:
            result["python_reference"] = None
            result["parity_vs_python_reference"] = None
    else:
        result["stego_bytes"] = None
        result["stego_sha256"] = None
    return result


def render_markdown(evidence: dict) -> str:
    lines = [
        "# Native compiled-core I2 benchmark",
        "",
        f"- Timestamp (UTC): {evidence['timestamp_utc']}",
        f"- Binary: `{evidence['binary']}` (sha256 `{evidence['binary_sha256'][:16]}…`, {evidence['binary_bytes']} bytes)",
        f"- Platform: {evidence['platform']}; CPU count: {evidence['cpu_count']}",
        f"- Warmup pairs per clip/mode: {evidence['warmup']}; measured rounds: {evidence['rounds']}",
        f"- RSS sampling interval: {evidence['sample_interval_ms']} ms; target: median ≥ {evidence['target_fps']} fps and sampled peak RSS ≤ {evidence['max_rss_mib']} MiB",
        "",
        "| clip | frames | mode | sender median fps | sender peak RSS MiB | receiver median fps | receiver peak RSS MiB | fps pass | RSS pass | parity vs Python |",
        "|---|---:|---|---:|---:|---:|---:|:---:|:---:|:---:|",
    ]
    for r in evidence["results"]:
        parity = r.get("parity_vs_python_reference")
        lines.append(
            f"| {r['clip']} | {r['frames']} | {r['mode']} | {r['sender']['median_fps']:.2f} | "
            f"{r['sender']['peak_rss_mib']:.2f} | {r['receiver']['median_fps']:.2f} | "
            f"{r['receiver']['peak_rss_mib']:.2f} | "
            f"{'PASS' if r['sender']['target_fps_pass'] and r['receiver']['target_fps_pass'] else 'FAIL'} | "
            f"{'PASS' if r['sender']['target_rss_pass'] and r['receiver']['target_rss_pass'] else 'FAIL'} | "
            f"{'MATCH' if parity else ('DIFF' if parity is False else 'n/a')} |"
        )
    lines += ["", "Per-mode summary (all clips must pass both sender and receiver):", ""]
    for mode, summary in evidence["summary"]["by_mode"].items():
        lines.append(
            f"- `{mode}`: fps pass={summary['fps_pass']}, RSS pass={summary['rss_pass']}, "
            f"overall pass={summary['pass']}"
        )
    lines += ["", "Sender and receiver both include process startup, cover/stego file I/O, CAVLC parsing,"]
    lines += ["syndrome coding, Ascon-AEAD128 authentication and output-file writing."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--covers-dir", type=Path, default=DEFAULT_COVERS)
    parser.add_argument("--stego-dir", type=Path, default=ROOT / "outputs" / "i2_adaptive" / "stego")
    parser.add_argument("--work-dir", type=Path, default=DEFAULT_WORK)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--markdown", type=Path, default=None)
    parser.add_argument("--modes", default=DEFAULT_MODES, help="comma-separated cost modes")
    parser.add_argument("--clips", default=None, help="comma-separated clip:frames entries overriding the defaults")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--sample-interval-ms", type=float, default=5.0)
    parser.add_argument("--skip-headroom-check", action="store_true", help="do not warn about other python.exe load")
    args = parser.parse_args(argv)

    if not args.binary.exists():
        parser.error(f"native binary not found: {args.binary} (build with: cd native && zig build -Doptimize=ReleaseFast)")
    if args.rounds < 1:
        parser.error("--rounds must be >= 1")

    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    for mode in modes:
        if mode not in MODE_REFERENCE:
            parser.error(f"unknown mode: {mode}")
    if args.clips:
        clips = []
        for entry in args.clips.split(","):
            clip, frames = entry.rsplit(":", 1)
            clips.append((clip.strip(), int(frames)))
    else:
        clips = list(DEFAULT_CLIPS)

    other_python = []
    if psutil is not None and not args.skip_headroom_check:
        for proc in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                name = (proc.info["name"] or "").lower()
                cmdline = " ".join(proc.info["cmdline"] or [])
                if "python" in name and proc.info["pid"] != os.getpid() and cmdline:
                    other_python.append({"pid": proc.info["pid"], "cmdline": cmdline[:300]})
            except psutil.Error:
                continue

    interval_s = max(args.sample_interval_ms, 0.1) / 1000.0
    started_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
    evidence: dict = {
        "timestamp_utc": started_utc,
        "binary": str(args.binary.relative_to(ROOT)) if args.binary.is_relative_to(ROOT) else str(args.binary),
        "binary_sha256": sha256_file(args.binary),
        "binary_bytes": args.binary.stat().st_size,
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "psutil": getattr(psutil, "__version__", None),
        "cpu_count": os.cpu_count(),
        "warmup": args.warmup,
        "rounds": args.rounds,
        "sample_interval_ms": args.sample_interval_ms,
        "target_fps": TARGET_FPS,
        "max_rss_mib": MAX_RSS_MIB,
        "modes": modes,
        "clips": [{"clip": c, "frames": f} for c, f in clips],
        "other_python_processes_at_start": other_python,
        "results": [],
    }

    for clip, frames in clips:
        for mode in modes:
            print(f"[bench] {clip} frames={frames} mode={mode} warmup={args.warmup} rounds={args.rounds}", flush=True)
            result = benchmark_clip_mode(
                binary=args.binary,
                covers_dir=args.covers_dir,
                stego_dir=args.stego_dir,
                work_dir=args.work_dir,
                clip=clip,
                frames=frames,
                mode=mode,
                rounds=args.rounds,
                warmup=args.warmup,
                interval_s=interval_s,
            )
            evidence["results"].append(result)
            print(
                f"        sender median {result['sender']['median_fps']:.2f} fps "
                f"peak {result['sender']['peak_rss_mib']:.1f} MiB | "
                f"receiver median {result['receiver']['median_fps']:.2f} fps "
                f"peak {result['receiver']['peak_rss_mib']:.1f} MiB | "
                f"parity={result.get('parity_vs_python_reference')}",
                flush=True,
            )

    by_mode: dict[str, dict] = {}
    for mode in modes:
        mode_results = [r for r in evidence["results"] if r["mode"] == mode]
        fps_pass = all(
            r["sender"]["target_fps_pass"] and r["receiver"]["target_fps_pass"] and r["sender"]["all_rounds_ok"] and r["receiver"]["all_rounds_ok"]
            for r in mode_results
        )
        rss_pass = all(
            r["sender"]["target_rss_pass"] and r["receiver"]["target_rss_pass"] for r in mode_results
        )
        parity_values = [r.get("parity_vs_python_reference") for r in mode_results]
        by_mode[mode] = {
            "clips": len(mode_results),
            "fps_pass": fps_pass,
            "rss_pass": rss_pass,
            "pass": fps_pass and rss_pass,
            "all_rounds_ok": all(r["sender"]["all_rounds_ok"] and r["receiver"]["all_rounds_ok"] for r in mode_results),
            "parity_all_match": all(v is True for v in parity_values) and len(parity_values) > 0,
            "parity_compared": sum(1 for v in parity_values if v is not None),
            "worst_sender_median_fps": min(r["sender"]["median_fps"] for r in mode_results),
            "worst_receiver_median_fps": min(r["receiver"]["median_fps"] for r in mode_results),
            "max_sender_peak_rss_mib": max(r["sender"]["peak_rss_mib"] for r in mode_results),
            "max_receiver_peak_rss_mib": max(r["receiver"]["peak_rss_mib"] for r in mode_results),
        }
    evidence["summary"] = {
        "by_mode": by_mode,
        "finished_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "other_python_processes_at_end": [],
    }
    if psutil is not None:
        for proc in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                cmdline = " ".join(proc.info["cmdline"] or [])
                if "python" in (proc.info["name"] or "").lower() and cmdline and proc.info["pid"] != os.getpid():
                    evidence["summary"]["other_python_processes_at_end"].append({"pid": proc.info["pid"], "cmdline": cmdline[:300]})
            except psutil.Error:
                continue

    args.out.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = args.out.with_name(args.out.name + ".tmp")
    tmp_out.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_out, args.out)
    markdown_path = args.markdown or args.out.with_suffix(".md")
    markdown_path.write_text(render_markdown(evidence), encoding="utf-8")
    print(f"[bench] wrote {args.out}")
    print(f"[bench] wrote {markdown_path}")
    for mode, summary in by_mode.items():
        print(f"[bench] {mode}: pass={summary['pass']} fps_pass={summary['fps_pass']} rss_pass={summary['rss_pass']} parity_all_match={summary['parity_all_match']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

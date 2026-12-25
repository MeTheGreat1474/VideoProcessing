#!/usr/bin/env python3
"""G4: CPU timing of the existing pure-Python SCSS-264 sender and receiver."""

from __future__ import annotations

import csv
import hashlib
import json
import math
import os
import platform
import statistics
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from videoprocessing.carrier import eligible_sites, embed_bits, recover_bits
from videoprocessing.cavlc import CavlcParser
from videoprocessing.crypto.scss264 import AeadKey, ReceiverSession, SenderSession, TagProfile

PROTOCOL = ROOT / "docs" / "g4_cpu_protocol.md"
STREAMS = ROOT / "outputs" / "g2_v2" / "streams"
G4 = ROOT / "outputs" / "g4"
EVIDENCE = G4 / "evidence"
WORK = G4 / "work"
RESULT = EVIDENCE / "g4_cpu_timing.json"
PARTIAL_RESULT = EVIDENCE / "g4_cpu_timing.partial.json"
CSV_RESULT = EVIDENCE / "g4_cpu_timing.csv"
FFMPEG = "ffmpeg"
PLAINTEXT = b"SCSS-264 G4 P64!"
PACKET_BYTES = 30
PACKET_BITS = 240
THRESHOLD_FPS = 30.0
ROUNDS = 3
CLIPS = (
    ("uvg_jockey_720p", 150),
    ("uvg_yacht_ride_720p", 150),
    ("cctv_retail_720p", 900),
    ("cctv_residential_720p", 900),
)
MEMORY_INTERVAL_SECONDS = 0.020


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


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


def key_for(clip: str) -> tuple[AeadKey, dict]:
    domain = f"SCSS-264/G4/v1/{clip}/p64-30b"
    master = hashlib.sha256((domain + "|master-key").encode("utf-8")).digest()[:16]
    epoch = int.from_bytes(
        hashlib.sha256((domain + "|epoch").encode("utf-8")).digest()[:8], "little"
    )
    key = AeadKey.generate(
        TagProfile.BITS_64, master_key=master, epoch=epoch
    )
    return key, {
        "domain": domain,
        "master_key_sha256": hashlib.sha256(master).hexdigest(),
        "master_key_bytes": len(master),
        "epoch": epoch,
        "key_id": key.key_id,
        "tag_profile_name": key.tag_profile.name,
        "tag_bits": int(key.tag_profile),
    }


class RssPeakSampler:
    """Sample process RSS in a daemon thread; start/stop happen outside timing."""

    def __init__(self) -> None:
        self.process = psutil.Process()
        self.baseline = int(self.process.memory_info().rss)
        self.peak = self.baseline
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        while not self.stop_event.wait(MEMORY_INTERVAL_SECONDS):
            rss = int(self.process.memory_info().rss)
            if rss > self.peak:
                self.peak = rss

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> dict:
        self.stop_event.set()
        self.thread.join(timeout=5.0)
        rss = int(self.process.memory_info().rss)
        if rss > self.peak:
            self.peak = rss
        return {
            "rss_before_bytes": self.baseline,
            "rss_after_bytes": rss,
            "peak_rss_sampled_bytes": self.peak,
            "peak_rss_increase_bytes": max(0, self.peak - self.baseline),
            "sample_interval_ms": MEMORY_INTERVAL_SECONDS * 1000.0,
        }


def timed(function):
    sampler = RssPeakSampler()
    sampler.start()
    started = time.perf_counter_ns()
    try:
        value = function()
    finally:
        elapsed_ns = time.perf_counter_ns() - started
        memory = sampler.stop()
    return elapsed_ns / 1_000_000_000.0, value, memory


def baseline_parse(cover_path: Path) -> int:
    cover = cover_path.read_bytes()
    parser = CavlcParser.parse(cover)
    return len(parser.slices)


def sender_operation(
    cover_path: Path, stego_path: Path, key: AeadKey, expected_frames: int
) -> dict:
    cover = cover_path.read_bytes()
    parser = CavlcParser.parse(cover)
    if len(parser.slices) != expected_frames:
        raise RuntimeError(
            f"{cover_path.name}: parsed {len(parser.slices)} slices, expected {expected_frames}"
        )
    candidates = eligible_sites(parser)
    sender = SenderSession(key)
    packet = sender.encrypt(PLAINTEXT)
    if len(packet) != PACKET_BYTES:
        raise RuntimeError(f"packet is {len(packet)} bytes, expected {PACKET_BYTES}")
    packet_bits = bits_from_bytes(packet)
    if len(packet_bits) != PACKET_BITS:
        raise RuntimeError(f"packet is {len(packet_bits)} bits, expected {PACKET_BITS}")
    if len(candidates) < len(packet_bits):
        raise RuntimeError(
            f"{cover_path.name}: only {len(candidates)} eligible sites for {len(packet_bits)} bits"
        )
    embedding = embed_bits(cover, packet_bits)
    if embedding.eligible_count != len(candidates):
        raise RuntimeError("eligible-site count changed between analysis and embedding")
    if len(embedding.stego) != len(cover):
        raise RuntimeError("stego byte length differs from cover")
    stego_path.write_bytes(embedding.stego)
    return {
        "packet": packet,
        "packet_bytes": len(packet),
        "packet_bits": len(packet_bits),
        "eligible_sites": len(candidates),
        "flipped_sites": sum(1 for decision in embedding.sites if decision.flipped),
        "cover_bytes": len(cover),
        "stego_bytes": len(embedding.stego),
    }


def receiver_operation(
    stego_path: Path, key: AeadKey, expected_packet: bytes
) -> bytes:
    stego = stego_path.read_bytes()
    bits = recover_bits(stego, PACKET_BITS)
    packet = bytes_from_bits(bits)
    if packet != expected_packet:
        raise RuntimeError("recovered packet differs from sent packet")
    receiver = ReceiverSession(key)
    plaintext = receiver.decrypt(packet)
    if plaintext != PLAINTEXT:
        raise RuntimeError("authenticated plaintext differs from sent plaintext")
    return packet


def describe(values: list[float]) -> dict:
    return {
        "n": len(values),
        "min": min(values),
        "median": statistics.median(values),
        "max": max(values),
        "mean": statistics.fmean(values),
        "stdev": statistics.pstdev(values) if len(values) > 1 else 0.0,
    }


def rounded(value: object) -> object:
    if isinstance(value, float):
        return round(value, 9)
    if isinstance(value, dict):
        return {key: rounded(item) for key, item in value.items()}
    if isinstance(value, list):
        return [rounded(item) for item in value]
    return value


def environment() -> dict:
    process = psutil.Process()
    info = process.memory_info()
    frequency = psutil.cpu_freq()
    return {
        "os_platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python_version": sys.version,
        "python_executable": sys.executable,
        "python_implementation": platform.python_implementation(),
        "logical_cpus": os.cpu_count(),
        "cpu_model_recorded_from_windows": "11th Gen Intel(R) Core(TM) i5-11400H @ 2.70GHz",
        "cpu_cores_recorded_from_windows": 6,
        "logical_cpus_recorded_from_windows": 12,
        "psutil_version": psutil.__version__,
        "psutil_cpu_freq_mhz": None if frequency is None else frequency.current,
        "process_pid": process.pid,
        "process_peak_working_set_bytes_start": getattr(info, "peak_wset", None),
    }


def write_csv(rounds: list[dict]) -> None:
    cases = ("baseline_parse", "sender", "receiver", "combined")
    fields = ["clip", "frames", "case", "n", "seconds_min", "seconds_median",
              "seconds_max", "seconds_mean", "fps_min", "fps_median",
              "fps_max", "fps_mean", "sampled_peak_rss_bytes_max"]
    CSV_RESULT.parent.mkdir(parents=True, exist_ok=True)
    with CSV_RESULT.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for clip, frames in CLIPS:
            clip_rows = [row for row in rounds if row["clip"] == clip]
            for case in cases:
                seconds = [row[f"{case}_seconds"] for row in clip_rows]
                fps = [row[f"{case}_fps"] for row in clip_rows]
                peaks = [row["memory"][case]["peak_rss_sampled_bytes"] for row in clip_rows]
                writer.writerow({
                    "clip": clip,
                    "frames": frames,
                    "case": case,
                    "n": len(seconds),
                    "seconds_min": f"{min(seconds):.9f}",
                    "seconds_median": f"{statistics.median(seconds):.9f}",
                    "seconds_max": f"{max(seconds):.9f}",
                    "seconds_mean": f"{statistics.fmean(seconds):.9f}",
                    "fps_min": f"{min(fps):.6f}",
                    "fps_median": f"{statistics.median(fps):.6f}",
                    "fps_max": f"{max(fps):.6f}",
                    "fps_mean": f"{statistics.fmean(fps):.6f}",
                    "sampled_peak_rss_bytes_max": max(peaks),
                })


def main() -> int:
    started_at = now_utc()
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    WORK.mkdir(parents=True, exist_ok=True)
    proc = psutil.Process()
    initial_memory = proc.memory_info()
    result = {
        "schema": "scss264.g4.cpu_timing.v1",
        "gate": "G4 - CPU timing of the existing pure-Python implementation",
        "protocol": "docs/g4_cpu_protocol.md",
        "protocol_sha256": sha256_file(PROTOCOL),
        "script": "scripts/benchmark_g4.py",
        "script_sha256": sha256_file(Path(__file__).resolve()),
        "started_at_utc": started_at,
        "rounds_per_clip": ROUNDS,
        "warmup_policy": "one untimed baseline parse per clip before any timed round",
        "threshold_fps": THRESHOLD_FPS,
        "payload": {
            "plaintext_ascii": PLAINTEXT.decode("ascii"),
            "plaintext_bytes": len(PLAINTEXT),
            "packet_bytes": PACKET_BYTES,
            "packet_bits": PACKET_BITS,
            "tag_bits": 64,
        },
        "environment": environment(),
        "clips": [],
        "rounds": [],
        "status": "running",
    }
    print(f"G4 start {started_at}; warm-up: one baseline parse per clip", flush=True)
    keys: dict[str, AeadKey] = {}
    clip_metadata: dict[str, dict] = {}
    for clip, frames in CLIPS:
        cover_path = STREAMS / f"{clip}.h264"
        if not cover_path.is_file():
            raise FileNotFoundError(cover_path)
        key, key_evidence = key_for(clip)
        keys[clip] = key
        warm = time.perf_counter()
        observed_frames = baseline_parse(cover_path)
        warm_elapsed = time.perf_counter() - warm
        if observed_frames != frames:
            raise RuntimeError(f"{clip}: parsed {observed_frames} slices, expected {frames}")
        clip_metadata[clip] = {
            "clip": clip,
            "frames": frames,
            "cover_path": cover_path.relative_to(ROOT).as_posix(),
            "cover_bytes": cover_path.stat().st_size,
            "cover_sha256": sha256_file(cover_path),
            "key": key_evidence,
            "untimed_warmup_parse_seconds": warm_elapsed,
            "warmup_parsed_slices": observed_frames,
        }
        result["clips"].append(clip_metadata[clip])
        print(
            f"warmup {clip}: {observed_frames} frames in {warm_elapsed:.3f}s",
            flush=True,
        )

    for round_number in range(1, ROUNDS + 1):
        for clip, frames in CLIPS:
            cover_path = STREAMS / f"{clip}.h264"
            stego_path = WORK / f"{clip}__g4_stego.h264"
            key = keys[clip]

            baseline_seconds, baseline_frames, baseline_memory = timed(
                lambda: baseline_parse(cover_path)
            )
            if baseline_frames != frames:
                raise RuntimeError("baseline slice count mismatch")

            sender_seconds, sender_info, sender_memory = timed(
                lambda: sender_operation(cover_path, stego_path, key, frames)
            )
            packet = sender_info["packet"]
            expected_packet = bytes_from_bits(bits_from_bytes(packet))
            if expected_packet != packet:
                raise RuntimeError("test packet bit conversion is not reversible")

            receiver_seconds, recovered_packet, receiver_memory = timed(
                lambda: receiver_operation(stego_path, key, packet)
            )
            if recovered_packet != packet:
                raise RuntimeError("receiver returned a different packet")
            stego_hash = sha256_file(stego_path)
            combined_seconds = sender_seconds + receiver_seconds
            row = {
                "round": round_number,
                "clip": clip,
                "frames": frames,
                "baseline_parse_seconds": baseline_seconds,
                "sender_seconds": sender_seconds,
                "receiver_seconds": receiver_seconds,
                "combined_seconds": combined_seconds,
                "baseline_parse_fps": frames / baseline_seconds,
                "sender_fps": frames / sender_seconds,
                "receiver_fps": frames / receiver_seconds,
                "combined_fps": frames / combined_seconds,
                "memory": {
                    "baseline_parse": baseline_memory,
                    "sender": sender_memory,
                    "receiver": receiver_memory,
                    "combined": {
                        "derived_from_adjacent_stages": True,
                        "peak_rss_sampled_bytes": max(
                            sender_memory["peak_rss_sampled_bytes"],
                            receiver_memory["peak_rss_sampled_bytes"],
                        ),
                        "peak_rss_increase_bytes": max(
                            sender_memory["peak_rss_increase_bytes"],
                            receiver_memory["peak_rss_increase_bytes"],
                        ),
                        "note": "Combined is not a third execution; its peak is the larger of the immediately adjacent sender and receiver samples.",
                    },
                },
                "sender_evidence": {
                    "eligible_sites": sender_info["eligible_sites"],
                    "flipped_sites": sender_info["flipped_sites"],
                    "cover_bytes": sender_info["cover_bytes"],
                    "stego_bytes": sender_info["stego_bytes"],
                    "stego_sha256": stego_hash,
                    "packet_sha256": hashlib.sha256(packet).hexdigest(),
                },
                "receiver_verified_exact_plaintext": True,
            }
            result["rounds"].append(row)
            # Preserve completed measurements if post-processing fails later.
            result["partial"] = True
            write_json(PARTIAL_RESULT, rounded(result))
            print(
                f"round {round_number} {clip}: baseline={baseline_seconds:.3f}s "
                f"sender={sender_seconds:.3f}s ({frames / sender_seconds:.2f} fps) "
                f"receiver={receiver_seconds:.3f}s ({frames / receiver_seconds:.2f} fps) "
                f"combined={combined_seconds:.3f}s",
                flush=True,
            )

    cases = ("baseline_parse", "sender", "receiver", "combined")
    summaries = []
    for clip, frames in CLIPS:
        rows = [row for row in result["rounds"] if row["clip"] == clip]
        summary = {"clip": clip, "frames": frames, "cases": {}}
        for case in cases:
            seconds = [row[f"{case}_seconds"] for row in rows]
            fps = [row[f"{case}_fps"] for row in rows]
            summary["cases"][case] = {
                "seconds": describe(seconds),
                "fps": describe(fps),
                "sampled_peak_rss_bytes_max": max(
                    row["memory"][case]["peak_rss_sampled_bytes"] for row in rows
                ),
                "sampled_rss_increase_bytes_max": max(
                    row["memory"][case]["peak_rss_increase_bytes"] for row in rows
                ),
            }
        summary["meets_30fps_sender"] = (
            summary["cases"]["sender"]["fps"]["median"] >= THRESHOLD_FPS
        )
        summary["meets_30fps_receiver"] = (
            summary["cases"]["receiver"]["fps"]["median"] >= THRESHOLD_FPS
        )
        summaries.append(summary)

    required_values = [
        summary["cases"][case]["fps"]["median"]
        for summary in summaries
        for case in ("sender", "receiver")
    ]
    slowest_median = min(required_values)
    gate_pass = all(
        summary["meets_30fps_sender"] and summary["meets_30fps_receiver"]
        for summary in summaries
    )
    if gate_pass:
        verdict = "PASS"
        classification = "AT_LEAST_30FPS_BOTH_REQUIRED_OPERATIONS_ALL_CLIPS"
    elif slowest_median < 10.0:
        verdict = "FAIL"
        classification = "BELOW_10_FPS_REJECTS_LIGHTWEIGHT_CLAIM"
    elif slowest_median < 15.0:
        verdict = "FAIL"
        classification = "BETWEEN_10_AND_15_FPS_OUTSIDE_BOTH_PLAN_BANDS"
    else:
        verdict = "FAIL"
        classification = "NEAR_REAL_TIME_15_TO_30_FPS_BUT_BELOW_30_TARGET"
    assert (verdict == "PASS") == gate_pass
    final_memory = proc.memory_info()
    result["summary"] = summaries
    result["gate"] = {
        "gate_deciding_metrics": "per-clip median fps of sender and receiver",
        "threshold_fps": THRESHOLD_FPS,
        "required_values_fps": required_values,
        "slowest_required_median_fps": slowest_median,
        "all_clips_sender_and_receiver_at_least_30fps": gate_pass,
        "verdict": verdict,
        "classification": classification,
    }
    result["environment"]["process_peak_working_set_bytes_end"] = getattr(
        final_memory, "peak_wset", None
    )
    result["environment"]["process_rss_bytes_end"] = final_memory.rss
    result["completed_at_utc"] = now_utc()
    result["status"] = "complete"
    result["partial"] = False
    result["attempt_note"] = (
        "An earlier execution of this frozen protocol completed all 12 timed rows "
        "but the reporting step raised KeyError('combined') because derived "
        "combined memory had not been recorded. No JSON was persisted from that "
        "attempt. The reporting-only bug was fixed from the formula already in "
        "the protocol (combined = sender + receiver) and all rounds were rerun "
        "from scratch; this file contains only the rerun's rows."
    )
    write_csv(result["rounds"])
    write_json(RESULT, rounded(result))
    if PARTIAL_RESULT.exists():
        PARTIAL_RESULT.unlink()
    print(
        f"G4 complete: verdict={verdict}; classification={classification}; "
        f"slowest required median={slowest_median:.3f} fps; evidence={RESULT}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

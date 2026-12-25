"""Run the G0 nonce-uniqueness audit and write reproducible evidence.

Default run: 100,000 packets for each fixed tag profile (200,000 total), with
varied 16-64 byte plaintexts. Every nonce is reconstructed from the wire
counter and the fixed epoch, checked for uniqueness, and recorded in the JSON.
The fixed master keys here are public test vectors, never production secrets.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC = str(PROJECT_ROOT / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from videoprocessing.crypto.scss264 import (  # noqa: E402
    HEADER_BYTES,
    MAX_PAYLOAD_BYTES,
    MIN_PAYLOAD_BYTES,
    AeadKey,
    ReceiverSession,
    SenderSession,
    TagProfile,
)

DEFAULT_OUTPUT = (
    PROJECT_ROOT / "outputs" / "reports" / "g0" / "g0_nonce_uniqueness.json"
)
PROFILE_RUNS = (
    (TagProfile.BITS_128, bytes(range(0x00, 0x10)), 0x0123456789ABCDEF),
    (TagProfile.BITS_64, bytes(range(0x10, 0x20)), 0xFEDCBA9876543210),
)


def _plaintext(index: int, length: int) -> bytes:
    return bytes((index * 131 + offset * 17 + 5) & 0xFF for offset in range(length))


def _run_profile(
    profile: TagProfile, master_key: bytes, epoch: int, packets: int
) -> dict[str, object]:
    started = time.perf_counter()
    key = AeadKey.generate(profile, master_key=master_key, epoch=epoch)
    sender = SenderSession(key)
    receiver = ReceiverSession(key)
    seen_nonces: set[bytes] = set()
    nonces_hex: list[str] = []
    epoch_bytes = epoch.to_bytes(8, "little")
    expected_flags = 0x10 | profile.selector
    expected_tag_bytes = profile.tag_bytes

    for index in range(packets):
        length = MIN_PAYLOAD_BYTES + (index % (MAX_PAYLOAD_BYTES - MIN_PAYLOAD_BYTES + 1))
        plaintext = _plaintext(index, length)
        packet = sender.encrypt(plaintext)
        if len(packet) != HEADER_BYTES + length + expected_tag_bytes:
            raise AssertionError(f"unexpected wire size at packet {index}")
        if packet[0] != expected_flags or packet[1] != length:
            raise AssertionError(f"unexpected header fields at packet {index}")
        counter_bytes = packet[2:6]
        if int.from_bytes(counter_bytes, "little") != index:
            raise AssertionError(f"unexpected counter at packet {index}")
        nonce = epoch_bytes + counter_bytes + b"\x00" * 4
        if len(nonce) != 16:
            raise AssertionError("nonce is not 16 bytes")
        if nonce in seen_nonces:
            raise AssertionError(f"duplicate nonce detected at packet {index}")
        seen_nonces.add(nonce)
        nonces_hex.append(nonce.hex())
        if receiver.decrypt(packet) != plaintext:
            raise AssertionError(f"round-trip mismatch at packet {index}")

    if sender.next_counter != packets:
        raise AssertionError("sender counter did not advance once per packet")
    if receiver.last_accepted_counter != packets - 1:
        raise AssertionError("receiver did not accept the final sequential counter")
    if len(seen_nonces) != packets or len(set(nonces_hex)) != packets:
        raise AssertionError("nonce uniqueness count check failed")

    nonce_digest = hashlib.sha256()
    for nonce_hex in nonces_hex:
        nonce_digest.update(bytes.fromhex(nonce_hex))
    elapsed = time.perf_counter() - started
    return {
        "profile": profile.name,
        "tag_bits": int(profile),
        "tag_bytes": expected_tag_bytes,
        "master_key_hex_test_only": master_key.hex(),
        "epoch_decimal": epoch,
        "epoch_hex": f"0x{epoch:016x}",
        "packets": packets,
        "unique_nonces": len(seen_nonces),
        "duplicate_nonces": packets - len(seen_nonces),
        "all_nonces_unique": len(seen_nonces) == packets,
        "counter_first": 0,
        "counter_last": packets - 1,
        "sender_next_counter": sender.next_counter,
        "receiver_last_accepted_counter": receiver.last_accepted_counter,
        "round_trip_verified_packets": packets,
        "plaintext_length_rule": "16 + (index % 49) bytes; covers 16..64",
        "plaintext_bytes_rule": "byte[j] = (index * 131 + j * 17 + 5) & 0xff",
        "nonce_bytes": 16,
        "nonce_construction": "epoch_le64 || packet header counter_le32 || 0x00000000",
        "nonce_sha256_concat_hex": nonce_digest.hexdigest(),
        "elapsed_seconds": round(elapsed, 3),
        "nonces_hex": nonces_hex,
    }


def build_evidence(packets: int) -> dict[str, object]:
    if packets < 1:
        raise ValueError("packets must be positive")
    runs = [
        _run_profile(profile, master, epoch, packets)
        for profile, master, epoch in PROFILE_RUNS
    ]
    total_packets = sum(int(run["packets"]) for run in runs)
    total_unique = sum(int(run["unique_nonces"]) for run in runs)
    return {
        "gate": "G0",
        "audit": "SCSS-264 sender nonce uniqueness and sequential round trip",
        "test_only_warning": (
            "Fixed master keys in this file are public test vectors for "
            "reproduction, not secrets and not for production use."
        ),
        "generated_at_utc": datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z"),
        "python": platform.python_version(),
        "packets_per_profile": packets,
        "profiles_tested": len(runs),
        "total_packets": total_packets,
        "total_unique_nonces": total_unique,
        "total_duplicates": total_packets - total_unique,
        "all_profiles_zero_duplicates": all(
            bool(run["all_nonces_unique"]) for run in runs
        ),
        "all_packets_round_trip_verified": all(
            int(run["round_trip_verified_packets"]) == packets for run in runs
        ),
        "criteria": {
            "minimum_total_packets": 100_000,
            "required_duplicate_nonces": 0,
            "met": total_packets >= 100_000
            and total_packets == total_unique
            and all(bool(run["all_nonces_unique"]) for run in runs),
        },
        "profile_runs": runs,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packets", type=int, default=100_000, help="packets per profile")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    arguments = parser.parse_args(argv)

    evidence = build_evidence(arguments.packets)
    output: Path = arguments.output
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(output.name + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(evidence, handle, indent=2)
        handle.write("\n")
    temporary.replace(output)
    print(
        f"G0 nonce audit: {evidence['profiles_tested']} profiles, "
        f"{evidence['total_packets']} total packets, "
        f"{evidence['total_duplicates']} duplicate nonces, "
        f"criteria_met={evidence['criteria']['met']}"
    )
    for run in evidence["profile_runs"]:
        print(
            f"  {run['profile']}: {run['packets']} packets, "
            f"{run['unique_nonces']} unique nonces, "
            f"last_counter={run['counter_last']}, "
            f"elapsed={run['elapsed_seconds']}s"
        )
    print(f"  evidence: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

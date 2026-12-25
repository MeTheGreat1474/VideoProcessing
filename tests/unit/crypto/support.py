"""Shared helpers for G0 test modules (no execution at import time)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[3]
KAT_PATH = PROJECT_ROOT / "tests" / "data" / "asconaead128" / "LWC_AEAD_KAT_128_128.txt"
KAT_SHA256 = "bbbc34692fe05e5fda0a3b025585622ab3e3747495e5e3655b29aae8c2a4bd33"
EXPECTED_KAT_COUNT = 1089


def parse_kat(raw: str) -> list[dict[str, str]]:
    """Parse KAT records whose values may be empty, e.g. ``PT = ``."""
    records: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            if current:
                records.append(current)
                current = {}
            continue
        name, separator, value = stripped.partition("=")
        if not separator:
            raise ValueError(f"malformed KAT line: {line!r}")
        if name.strip() in current:
            raise ValueError(f"duplicate KAT field: {name.strip()!r}")
        current[name.strip()] = value.strip()
    if current:
        records.append(current)
    return records


def load_kat() -> list[dict[str, Any]]:
    """Load, hash-check, count-check, and hex-decode the pinned KAT file."""
    raw_bytes = KAT_PATH.read_bytes()
    if hashlib.sha256(raw_bytes).hexdigest() != KAT_SHA256:
        raise AssertionError("official KAT file hash does not match pinned provenance")
    records = parse_kat(raw_bytes.decode("utf-8"))
    if len(records) != EXPECTED_KAT_COUNT:
        raise AssertionError(f"expected {EXPECTED_KAT_COUNT} KAT records, got {len(records)}")
    decoded: list[dict[str, Any]] = []
    for index, record in enumerate(records, start=1):
        if record.get("Count") != str(index):
            raise AssertionError(f"unexpected KAT count at record {index}: {record.get('Count')!r}")
        decoded.append(
            {
                "count": index,
                "key": bytes.fromhex(record["Key"]),
                "nonce": bytes.fromhex(record["Nonce"]),
                "pt": bytes.fromhex(record["PT"]),
                "ad": bytes.fromhex(record["AD"]),
                "ct": bytes.fromhex(record["CT"]),
            }
        )
    return decoded

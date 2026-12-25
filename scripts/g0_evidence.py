"""Summarize the G0 unit-test log, KAT file, and nonce audit into one JSON."""

from __future__ import annotations

import hashlib
import json
import platform
import re
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
REPORT_DIR = PROJECT_ROOT / "outputs" / "reports" / "g0"
KAT_PATH = (
    PROJECT_ROOT
    / "tests"
    / "data"
    / "asconaead128"
    / "LWC_AEAD_KAT_128_128.txt"
)
KAT_SHA256 = "bbbc34692fe05e5fda0a3b025585622ab3e3747495e5e3655b29aae8c2a4bd33"
EXPECTED_KAT_VECTORS = 1089
EXPECTED_TESTS = 52
UNIT_COMMAND = (
    "PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python -m unittest "
    "discover -s tests/unit -t . -v"
)
AUDIT_COMMAND = "PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python scripts/g0_nonce_audit.py"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _parse_count(path: Path) -> int:
    counts = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            match = re.fullmatch(r"Count = (\d+)\s*", line)
            if match:
                counts.append(int(match.group(1)))
    if counts != list(range(1, EXPECTED_KAT_VECTORS + 1)):
        raise AssertionError(
            f"unexpected KAT Count sequence: {len(counts)} records, "
            f"first={counts[:1]}, last={counts[-1:]}"
        )
    return len(counts)


def main() -> int:
    kat_hash = _sha256(KAT_PATH)
    if kat_hash != KAT_SHA256:
        raise AssertionError(f"KAT hash mismatch: {kat_hash}")
    vector_count = _parse_count(KAT_PATH)

    log_path = REPORT_DIR / "g0_unittest.log"
    log_text = log_path.read_text(encoding="utf-8")
    run_match = re.search(r"^Ran (\d+) tests in ([\d.]+)s$", log_text, re.MULTILINE)
    if run_match is None or not re.search(r"^OK$", log_text, re.MULTILINE):
        raise AssertionError("unit-test log has no successful run summary")
    test_count = int(run_match.group(1))
    if test_count != EXPECTED_TESTS:
        raise AssertionError(f"expected {EXPECTED_TESTS} tests, saw {test_count}")
    result_lines = re.findall(r"^test_\S+ \(.+\) \.\.\. ok$", log_text, re.MULTILINE)
    if len(result_lines) != test_count:
        raise AssertionError(
            f"expected {test_count} passing verbose test lines, saw {len(result_lines)}"
        )
    kat_tests = [
        line.split(" (", 1)[0]
        for line in result_lines
        if "test_official_kat_provenance_and_count" in line
        or "test_all_1089_official_vectors_" in line
    ]
    if len(kat_tests) != 4:
        raise AssertionError(f"expected four KAT test methods, saw {kat_tests!r}")

    audit_path = REPORT_DIR / "g0_nonce_uniqueness.json"
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    if not audit["criteria"]["met"]:
        raise AssertionError("nonce audit criteria not met")
    if audit["total_duplicates"] != 0 or not audit["all_profiles_zero_duplicates"]:
        raise AssertionError("nonce audit reported duplicates")
    if not audit["all_packets_round_trip_verified"]:
        raise AssertionError("nonce audit round trip was not complete")
    profiles = []
    for run in audit["profile_runs"]:
        profiles.append(
            {
                "profile": run["profile"],
                "tag_bits": run["tag_bits"],
                "packets": run["packets"],
                "unique_nonces": run["unique_nonces"],
                "duplicate_nonces": run["duplicate_nonces"],
                "counter_first": run["counter_first"],
                "counter_last": run["counter_last"],
                "round_trip_verified_packets": run["round_trip_verified_packets"],
                "nonce_sha256_concat_hex": run["nonce_sha256_concat_hex"],
                "elapsed_seconds": run["elapsed_seconds"],
            }
        )

    evidence = {
        "gate": "G0",
        "verdict": "PASS",
        "generated_at_utc": datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z"),
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "third_party_dependencies": [],
        },
        "primitive": {
            "specification": "NIST SP 800-232 (August 2025), Ascon-AEAD128",
            "implementation": "pure Python, standard library only",
            "key_bytes": 16,
            "nonce_bytes": 16,
            "full_tag_bytes": 16,
            "kat_file": str(KAT_PATH),
            "kat_sha256": kat_hash,
            "kat_vector_count": vector_count,
            "kat_passed_test_count": len(kat_tests),
            "kat_tests": kat_tests,
        },
        "unit_tests": {
            "command": UNIT_COMMAND,
            "tests_run": test_count,
            "passed_tests_observed": len(result_lines),
            "failures_observed": 0,
            "errors_observed": 0,
            "result": "OK",
            "duration_seconds": float(run_match.group(2)),
            "log_file": str(log_path),
            "log_sha256": _sha256(log_path),
        },
        "nonce_audit": {
            "command": AUDIT_COMMAND,
            "file": str(audit_path),
            "file_sha256": _sha256(audit_path),
            "generated_at_utc": audit["generated_at_utc"],
            "packets_per_profile": audit["packets_per_profile"],
            "profiles_tested": audit["profiles_tested"],
            "total_packets": audit["total_packets"],
            "total_unique_nonces": audit["total_unique_nonces"],
            "total_duplicates": audit["total_duplicates"],
            "all_packets_round_trip_verified": audit["all_packets_round_trip_verified"],
            "every_nonce_recorded_in_source_json": True,
            "profile_summaries": profiles,
        },
        "criteria_met": True,
    }
    output = REPORT_DIR / "g0_evidence.json"
    output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print(
        f"G0 evidence: {test_count} tests OK; KAT {vector_count} vectors, "
        f"sha256={kat_hash}; nonce audit {audit['total_packets']} packets "
        f"({audit['profiles_tested']} profiles), "
        f"{audit['total_duplicates']} duplicates; wrote {output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

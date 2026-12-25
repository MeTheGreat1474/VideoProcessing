"""Export one row per measured G2 IDR interval for independent inspection.

Reads both the primary v1 measurement and the protocol-v2 pivot measurement
when present, without changing either evidence file. Run from the project root:
    python scripts/export_g2_intervals.py
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "outputs"
FIELDS = [
    "measurement", "clip", "interval_index", "idr_display_index",
    "display_first", "display_last", "slice_count", "nonref_b_slices",
    "raw_sites", "eligible_sites", "eligible_per_raw_fraction",
    "packet_30_byte_capacity", "pass_240_bits", "stretch_688_bits",
]


def main() -> int:
    measurements = [
        ("g2_primary_v1", EVIDENCE / "g2" / "evidence" / "g2_capacity.json"),
        ("g2_pivot_v2", EVIDENCE / "g2_v2" / "evidence" / "g2_capacity.json"),
    ]
    rows = []
    for label, path in measurements:
        if not path.exists():
            print(f"skip missing {path.relative_to(ROOT)}")
            continue
        document = json.loads(path.read_text(encoding="utf-8"))
        for clip in document["clips"]:
            for interval in clip["intervals"]:
                rows.append({
                    "measurement": label,
                    "clip": clip["name"],
                    **{field: interval[field] for field in FIELDS
                       if field in interval and field != "clip"},
                })
    output = EVIDENCE / "g2" / "evidence" / "g2_intervals.csv"
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"wrote {len(rows)} interval rows to {output.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

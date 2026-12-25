#!/usr/bin/env python3
"""Resume only the missing selector-ablation arm with the paired keys.

The first parallel generator run exposed a capacity-boundary bug in the new
``hmac-slice-stratified`` selector before that arm produced a stego file.  The
three global-selector arms continued with the already-frozen generator.  This
small driver reads their recorded master keys and packets, derives the same
scheduling keys, and calls the generator's unmodified worker for the missing
exploratory arm.  It never writes another arm's evidence.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "src"))

from generate_i2_broad_followup import (  # noqa: E402
    CLIPS,
    CONDITIONS,
    HOLDOUT_MANIFEST,
    OUT,
    PROTOCOL,
    _condition_worker,
    sha256_file,
)
from videoprocessing.crypto import derive_scss264_subkeys  # noqa: E402


def main() -> int:
    source_path = OUT / "local-penalized" / "evidence" / "embedding_evidence.json"
    target_path = (
        OUT / "local-penalized-slice-stratified" / "evidence" /
        "embedding_evidence.json"
    )
    if target_path.exists():
        raise RuntimeError(f"refusing to overwrite existing evidence: {target_path}")
    source = json.loads(source_path.read_text(encoding="utf-8"))
    if source.get("status") != "complete" or len(source.get("records", [])) != len(CLIPS):
        raise RuntimeError("primary evidence must contain all six clips before paired resume")
    records = {record["clip"]: record for record in source["records"]}
    if set(records) != set(CLIPS):
        raise RuntimeError(f"primary evidence clips differ: {sorted(records)}")
    by_clip = {
        entry["clip"]: dict(entry)
        for entry in json.loads(HOLDOUT_MANIFEST.read_text(encoding="utf-8"))["records"]
    }
    for clip in CLIPS:
        by_clip[clip]["width"] = 1280
        by_clip[clip]["height"] = 720
    inputs: dict[str, dict] = {}
    for clip in CLIPS:
        record = records[clip]
        material = record["key_material"]
        master = bytes.fromhex(material["master_key_hex"])
        _, scheduling_key = derive_scss264_subkeys(master)
        if hashlib.sha256(scheduling_key).hexdigest() != material["scheduling_key_sha256"]:
            raise RuntimeError(f"{clip}: derived scheduling key does not match primary evidence")
        if len(bytes.fromhex(record["packet_hex"])) != record["packet_bytes"]:
            raise RuntimeError(f"{clip}: packet length differs from primary evidence")
        inputs[clip] = {
            "master_key_hex": material["master_key_hex"],
            "epoch": int(material["epoch"]),
            "scheduling_key_hex": scheduling_key.hex(),
            "packet_hex": record["packet_hex"],
            "material": material,
        }
    condition = "local-penalized-slice-stratified"
    if CONDITIONS[condition]["primary"]:
        raise RuntimeError("resume is only for the exploratory slice-selector arm")
    condition, count = _condition_worker(
        condition, list(CLIPS), inputs, by_clip,
        sha256_file(PROTOCOL), sha256_file(HOLDOUT_MANIFEST),
    )
    print(f"[{condition}] paired resume finished {count} rows", flush=True)
    return 0 if count == len(CLIPS) else 1


if __name__ == "__main__":
    raise SystemExit(main())

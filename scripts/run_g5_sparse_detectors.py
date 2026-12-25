#!/usr/bin/env python3
"""G5 one-shot sparse trial: run the frozen G5 detector suite unchanged.

The dense and sparse studies share feature extraction, models, folds, seed,
bootstrap and decisions. Only the input stego placement and output paths differ.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DENSE_SCRIPT = ROOT / "scripts" / "run_g5_detectors.py"
PROTOCOL = ROOT / "docs" / "g5_sparse_trial_protocol.md"
OUT = ROOT / "outputs" / "g5_sparse"
EVIDENCE = OUT / "evidence"
MANIFEST = EVIDENCE / "g5_sparse_dataset_manifest.json"
RESULT = EVIDENCE / "g5_sparse_detector_results.json"
CSV_RESULT = EVIDENCE / "g5_sparse_detectors.csv"
ORIGINAL_RESULT = ROOT / "outputs" / "g5" / "evidence" / "g5_detector_results.json"


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, value: object) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def load_dense_module() -> Any:
    spec = importlib.util.spec_from_file_location("frozen_g5_detectors", DENSE_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load frozen G5 detector suite")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    started = now_utc()
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    if not ORIGINAL_RESULT.is_file():
        raise FileNotFoundError("original dense G5 evidence must remain available")
    dense = load_dense_module()
    # Rebind only data locations/publication paths in the frozen in-memory
    # module. The imported feature/model functions and all numeric constants
    # remain exactly as written on disk.
    dense.STEGOS = OUT / "stego"
    dense.PROTOCOL = PROTOCOL
    dense.G5 = OUT
    dense.EVIDENCE = EVIDENCE
    dense.MANIFEST = MANIFEST
    dense.RESULT = RESULT
    dense.CSV_RESULT = CSV_RESULT
    # The frozen implementation constructs its stego input name with the dense
    # suffix. Expose temporary same-volume hard links to the already-frozen
    # sparse outputs, then record only the canonical sparse names in evidence.
    stage_dir = OUT / "stego"
    aliases: list[tuple[Path, Path]] = []
    for clip in dense.CLIPS:
        source = stage_dir / f"{clip}__p64-30b-sparse.h264"
        alias = stage_dir / f"{clip}__p64-30b.h264"
        if not source.is_file():
            raise FileNotFoundError(source)
        if alias.exists():
            raise RuntimeError(f"refusing to replace unexpected alias: {alias}")
        os.link(source, alias)
        aliases.append((alias, source))
    try:
        returncode = int(dense.main())
    finally:
        for alias, _source in aliases:
            if alias.exists():
                alias.unlink()
    if returncode != 0:
        return returncode
    result = json.loads(RESULT.read_text(encoding="utf-8"))
    baseline = json.loads(ORIGINAL_RESULT.read_text(encoding="utf-8"))
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    replacements = {
        f"{clip}__p64-30b.h264": f"{clip}__p64-30b-sparse.h264"
        for clip in dense.CLIPS
    }
    for entry in manifest["files"]:
        name = Path(entry["path"]).name
        if name not in replacements:
            # Covers already use their canonical G2 v2 paths and must match the
            # untouched stream bytes.
            expected_cover = ROOT / "outputs" / "g2_v2" / "streams" / name
            if (
                Path(entry["path"]).parent
                != (ROOT / "outputs" / "g2_v2" / "streams").relative_to(ROOT)
                or not expected_cover.is_file()
                or sha256_file(expected_cover) != entry["sha256"]
            ):
                raise RuntimeError(f"unexpected sparse manifest entry: {entry['path']}")
            continue
        canonical = stage_dir / replacements[name]
        if not canonical.is_file() or sha256_file(canonical) != entry["sha256"]:
            raise RuntimeError(f"sparse stego hash mismatch: {canonical}")
        entry["path"] = canonical.relative_to(ROOT).as_posix()
    manifest["schema"] = "scss264.g5.sparse_dataset_manifest.v1"
    manifest["protocol"] = PROTOCOL.relative_to(ROOT).as_posix()
    manifest["protocol_sha256"] = sha256_file(PROTOCOL)
    manifest["embedding_evidence"] = "outputs/g5_sparse/evidence/g5_sparse_embedding_evidence.json"
    manifest["embedding_evidence_sha256"] = sha256_file(
        EVIDENCE / "g5_sparse_embedding_evidence.json"
    )
    manifest["hardlink_staging_note"] = (
        "Temporary hard links satisfied the frozen runner's dense filename "
        "constructor during reading; links were removed and canonical sparse "
        "paths are recorded here. Input bytes and SHA-256 hashes are unchanged."
    )
    write_json(MANIFEST, manifest)
    result["schema"] = "scss264.g5.sparse_detector_results.v1"
    result["gate_description"] = (
        "G5 one-shot sparse-schedule remediation — frozen simple statistical "
        "detectors on untouched G2 v2 covers versus sparse stego pairs"
    )
    result["protocol"] = PROTOCOL.relative_to(ROOT).as_posix()
    result["protocol_sha256"] = sha256_file(PROTOCOL)
    result["script"] = Path(__file__).resolve().relative_to(ROOT).as_posix()
    result["script_sha256"] = sha256_file(Path(__file__).resolve())
    result["frozen_detector_implementation"] = {
        "path": DENSE_SCRIPT.relative_to(ROOT).as_posix(),
        "sha256": sha256_file(DENSE_SCRIPT),
        "reuse": "imported in memory; only input/output locations rebound",
        "suite_unchanged": True,
    }
    result["dataset_manifest"] = MANIFEST.relative_to(ROOT).as_posix()
    result["dataset_manifest_sha256"] = sha256_file(MANIFEST)
    result["original_dense_g5"] = {
        "evidence": ORIGINAL_RESULT.relative_to(ROOT).as_posix(),
        "sha256": sha256_file(ORIGINAL_RESULT),
        "gate": baseline["gate"],
        "status": "original FAIL remains part of the record",
    }
    result["remediation"] = {
        "kind": "one-shot sparser keyed scheduling",
        "protocol": PROTOCOL.relative_to(ROOT).as_posix(),
        "protocol_sha256": sha256_file(PROTOCOL),
        "embedding_evidence": "outputs/g5_sparse/evidence/g5_sparse_embedding_evidence.json",
        "embedding_evidence_sha256": sha256_file(
            EVIDENCE / "g5_sparse_embedding_evidence.json"
        ),
        "attempts_allowed": 1,
        "retries_used": 1,
        "further_schedule_attempt_planned": False,
        "completed_at_utc": now_utc(),
    }
    result["gate"]["caveat"] = (
        "Six source clips only; exploratory small-sample result from the one "
        "predeclared sparse-schedule attempt. Pooled AUC does not establish "
        "undetectability in general."
    )
    result["run_started_at_utc"] = started
    write_json(RESULT, result)
    print(
        f"sparse wrapper annotated evidence; hard_pass={result['gate']['no_signal_detector_above_0.70']} "
        f"aim_met={result['gate']['aim_of_all_signal_detectors_at_most_0.60_met']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

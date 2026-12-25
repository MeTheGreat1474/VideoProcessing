#!/usr/bin/env python3
"""Evaluate frozen local-sign morphology statistics on confirmation pairs.

These candidate detector features are fixed before inspecting their I2
development scores.  They use only eligible-site signs and ordering, never
embedding secrets, block assignments, or labels at scoring time.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "src"))

from evaluate_i2_confirmation_legacy import (  # noqa: E402
    CLIPS, C_GRID, SEED, feature_names as legacy_names, fit_logistic,
    predict_logistic, rel, roc_auc,
)
from videoprocessing.carrier import eligible_sites  # noqa: E402
from videoprocessing.cavlc import CavlcParser  # noqa: E402

COVERS = ROOT / "outputs" / "i2_adaptive" / "holdout" / "streams"
STEGOS = ROOT / "outputs" / "i2_adaptive" / "confirmation" / "stego"


def morphology_names() -> list[str]:
    return [
        "one_rate",
        "local_agreement_mean",
        "local_agreement_variance",
        "isolated_fraction",
        "all_agree_fraction",
        "lag1_disagreement_rate",
        "lag2_disagreement_rate",
        "local_weight_mean",
        "local_weight_variance",
        "agreement_0_of_4_fraction",
        "agreement_1_of_4_fraction",
        "agreement_2_of_4_fraction",
        "agreement_3_of_4_fraction",
        "agreement_4_of_4_fraction",
    ]


def morphology_features(raw: bytes) -> tuple[list[float], dict]:
    parser = CavlcParser.parse(raw)
    candidates = eligible_sites(parser)
    by_index = {nal.index: nal for nal in parser.nals}
    bits = [
        1 if by_index[site.nal_index].payload_rbsp[site.rbsp_bit >> 3] & site.mask else 0
        for site in candidates
    ]
    grouped: dict[int, list[int]] = {}
    for site, bit in zip(candidates, bits):
        grouped.setdefault(site.slice_index, []).append(bit)
    agreements: list[float] = []
    weights: list[int] = []
    exact4 = [0, 0, 0, 0, 0]
    four_count = 0
    isolated = total_four = all_agree = 0
    lag1_diff = lag1_total = lag2_diff = lag2_total = 0
    for values in grouped.values():
        k = len(values)
        for pos, bit in enumerate(values):
            available = agree = 0
            for delta in (-2, -1, 1, 2):
                other_pos = pos + delta
                if 0 <= other_pos < k:
                    available += 1
                    agree += int(values[other_pos] == bit)
            if available:
                agreements.append(agree / available)
            weights.append(6 + 2 * agree - available)
            if available == 4:
                four_count += 1
                exact4[agree] += 1
                total_four += 1
                isolated += int(agree == 0)
                all_agree += int(agree == 4)
            if pos + 1 < k:
                lag1_total += 1
                lag1_diff += int(values[pos] != values[pos + 1])
            if pos + 2 < k:
                lag2_total += 1
                lag2_diff += int(values[pos] != values[pos + 2])
    agreement = np.asarray(agreements, dtype=float)
    weight_array = np.asarray(weights, dtype=float)
    features = [
        sum(bits) / len(bits),
        float(agreement.mean()),
        float(agreement.var()),
        isolated / total_four if total_four else 0.0,
        all_agree / total_four if total_four else 0.0,
        lag1_diff / lag1_total if lag1_total else 0.0,
        lag2_diff / lag2_total if lag2_total else 0.0,
        float(weight_array.mean()),
        float(weight_array.var()),
        *[count / four_count if four_count else 0.0 for count in exact4],
    ]
    return features, {"eligible_sites": len(bits), "full_context_sites": four_count}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=("local-penalized",), default="local-penalized")
    args = ap.parse_args()
    base = ROOT / "outputs" / "i2_adaptive" / "confirmation" / "detector_morphology" / args.mode
    base.mkdir(parents=True, exist_ok=True)
    rows = []
    design = "B" if args.mode == "local-penalized" else "A"
    for clip in CLIPS:
        for label, directory, suffix in (
            (0, COVERS, ".h264"),
            (1, STEGOS, f"__p64-30b-adaptive-{design}-{args.mode}.h264"),
        ):
            path = directory / f"{clip}{suffix}"
            values, meta = morphology_features(path.read_bytes())
            rows.append({"clip": clip, "label": label, "features": values, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), **meta})
            print(f"extracted {clip} label={label}", flush=True)
    names = morphology_names()
    X = np.asarray([row["features"] for row in rows], dtype=float)
    y = np.asarray([row["label"] for row in rows], dtype=int)
    univariate = []
    for index, name in enumerate(names):
        auc = roc_auc(y, X[:, index])
        univariate.append({"name": name, "auc": auc, "direction_auc": max(auc, 1.0 - auc)})
    models = []
    for C in C_GRID:
        predictions = []
        for clip in CLIPS:
            train = np.asarray([row["clip"] != clip for row in rows])
            test = ~train
            weights, params = fit_logistic(X[train], y[train], C)
            predictions.extend(predict_logistic(X[test], weights, params).tolist())
        models.append({"model": f"morphology_logistic_C={C}", "C": C, "pooled_oof_roc_auc": roc_auc(y, predictions)})
    out = {
        "schema": "scss264.i2.morphology_confirmation.v1",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "mode": args.mode, "development_only": False, "confirmation_only": True,
        "feature_names": names, "rows": rows,
        "univariate": sorted(univariate, key=lambda x: x["direction_auc"], reverse=True),
        "models": models,
    }
    (base / "morphology_results.json").write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps({"univariate": out["univariate"][:5], "models": models}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

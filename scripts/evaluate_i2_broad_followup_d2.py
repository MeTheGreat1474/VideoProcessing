#!/usr/bin/env python3
"""Evaluate frozen local-sign morphology statistics on broad-pool follow-up pairs.

The 14 univariate morphology features and three L2 logistic models are fixed
from the earlier I2 confirmation suite.  They use only eligible-site signs and
ordering, never embedding secrets, block assignments, or labels at scoring
time.  Conditions are resolved from the recorded embedding evidence.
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

from evaluate_i2_broad_followup_d1 import (  # noqa: E402
    BOOTSTRAP_RESAMPLES,
    CLIPS,
    CONDITIONS,
    C_GRID,
    PRIMARY_CONDITION,
    SEED,
    cluster_bootstrap_ci,
    fit_logistic,
    load_condition,
    predict_logistic,
    rel,
    roc_auc,
    sha256_file,
    write_json,
)
from videoprocessing.carrier import eligible_sites  # noqa: E402
from videoprocessing.cavlc import CavlcParser  # noqa: E402


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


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


def directed_univariate_bootstrap_ci(
    labels: np.ndarray, scores: np.ndarray, cluster_rows: list[list[int]]
) -> tuple[list[float], int]:
    """Source-cluster percentile CI with max(AUC, 1-AUC) recomputed per draw."""

    rng = np.random.default_rng(SEED)
    values: list[float] = []
    degenerate = 0
    for _ in range(BOOTSTRAP_RESAMPLES):
        chosen = rng.integers(0, len(cluster_rows), size=len(cluster_rows))
        indices = [row for chosen_cluster in chosen for row in cluster_rows[int(chosen_cluster)]]
        sub_y = labels[indices]
        if len(set(int(v) for v in sub_y)) < 2:
            degenerate += 1
            continue
        auc = roc_auc(sub_y, scores[indices])
        values.append(max(auc, 1.0 - auc))
    ordered = np.sort(np.asarray(values, dtype=float))
    ci = [
        float(np.quantile(ordered, 0.025, method="linear")),
        float(np.quantile(ordered, 0.975, method="linear")),
    ]
    return ci, degenerate


def evaluate(condition: str, root: Path = ROOT) -> tuple[dict, Path]:
    context = load_condition(condition, root)
    primary = bool(context["primary_confirmation"])
    role = context["role"]
    cost_mode = context["cost_mode"]
    selector_mode = context["selector_mode"]
    design = context["design"]
    condition_root = (
        root / "outputs" / "i2_broad_followup" / "conditions" / condition
    )
    out_dir = condition_root / "detector_morphology" / "evidence"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "morphology_results.json"

    rows: list[dict] = []
    for clip in CLIPS:
        pair = context["records_by_clip"][clip]
        for label, kind in ((0, "cover"), (1, "stego")):
            info = pair[kind]
            path = info["path"]
            raw = path.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            if digest != info["sha256"]:
                raise RuntimeError(f"{path}: file changed during feature extraction")
            values, meta = morphology_features(raw)
            rows.append({
                "clip": clip,
                "label": label,
                "kind": kind,
                "path": rel(path, root),
                "sha256": digest,
                "features": values,
                **meta,
            })
            print(f"extracted {clip} kind={kind} label={label}", flush=True)

    names = morphology_names()
    if len(names) != 14:
        raise RuntimeError(f"expected 14 named morphology features, got {len(names)}")
    X = np.asarray([row["features"] for row in rows], dtype=float)
    y = np.asarray([row["label"] for row in rows], dtype=int)
    clusters = [
        [index for index, row in enumerate(rows) if row["clip"] == clip]
        for clip in CLIPS
    ]
    univariate = []
    for index, name in enumerate(names):
        auc = roc_auc(y, X[:, index])
        direction_auc = max(auc, 1.0 - auc)
        ci, degenerate = directed_univariate_bootstrap_ci(y, X[:, index], clusters)
        univariate.append({
            "name": name,
            "auc": auc,
            "direction": "as_is" if auc >= 1.0 - auc else "inverted",
            "direction_auc": direction_auc,
            "ci95_low": ci[0],
            "ci95_high": ci[1],
            "bootstrap_degenerate_resamples": degenerate,
        })
    models = []
    for C in C_GRID:
        predictions: list[float] = []
        for clip in CLIPS:
            train = np.asarray([row["clip"] != clip for row in rows])
            test = ~train
            weights, params = fit_logistic(X[train], y[train], C)
            predictions.extend(predict_logistic(X[test], weights, params).tolist())
        prediction_array = np.asarray(predictions, dtype=float)
        if len(prediction_array) != len(y):
            raise RuntimeError("morphology logistic out-of-fold length mismatch")
        auc = roc_auc(y, prediction_array)
        ci, degenerate = cluster_bootstrap_ci(y, prediction_array, clusters)
        models.append({
            "model": f"morphology_logistic_C={C}",
            "C": C,
            "pooled_oof_roc_auc": auc,
            "ci95_low": ci[0],
            "ci95_high": ci[1],
            "bootstrap_degenerate_resamples": degenerate,
        })
    out = {
        "schema": "scss264.i2.broad_followup_morphology.v1",
        "created_at_utc": now_utc(),
        "protocol": context["protocol_rel"],
        "protocol_sha256": context["protocol_sha256"],
        "condition": condition,
        "condition_definition": context["condition_definition"],
        "primary_confirmation": primary,
        "role": role,
        "design": design,
        "cost_mode": cost_mode,
        "selector_mode": selector_mode,
        "development_only": False,
        "confirmation_only": primary,
        "exploratory": not primary,
        "embedding_evidence": context["embedding_evidence_rel"],
        "embedding_evidence_sha256": context["embedding_evidence_sha256"],
        "holdout_manifest": context["holdout_manifest_rel"],
        "holdout_manifest_sha256": context["holdout_manifest_sha256"],
        "script": "scripts/evaluate_i2_broad_followup_d2.py",
        "script_sha256": sha256_file(Path(__file__).resolve()),
        "upstream": "scripts/evaluate_i2_confirmation_morphology.py",
        "upstream_sha256": sha256_file(
            ROOT / "scripts" / "evaluate_i2_confirmation_morphology.py"
        ),
        "n_sources": len(CLIPS),
        "n_rows": len(rows),
        "evaluation": {
            "scheme": (
                "pooled ROC AUC over six source pairs for univariate features; "
                "leave-one-clip-out for morphology logistic models"
            ),
            "univariate": (
                "14 features, each scored as max(AUC, 1-AUC); orientation is "
                "recomputed inside each bootstrap replicate"
            ),
            "logistic": "three L2 logistic models, C in (0.1, 1.0, 10.0), fixed scoring direction",
            "roc_auc_tie_policy": "average ranks for ties",
            "bootstrap": {
                "cluster_unit": "source clip",
                "resamples": BOOTSTRAP_RESAMPLES,
                "seed": SEED,
                "interval": "2.5 and 97.5 percentiles",
                "degenerate_policy": "skip and report",
            },
            "clusters": {clip: clusters[CLIPS.index(clip)] for clip in CLIPS},
        },
        "feature_names": names,
        "rows": rows,
        "univariate": sorted(
            univariate, key=lambda x: x["direction_auc"], reverse=True
        ),
        "models": models,
    }
    write_json(out_path, out)
    return out, out_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Frozen morphology suite for broad-pool follow-up conditions."
    )
    parser.add_argument(
        "--condition", choices=CONDITIONS, default=PRIMARY_CONDITION,
        help="Condition whose embedding evidence defines the paired streams.",
    )
    args = parser.parse_args()
    out, out_path = evaluate(args.condition)
    print(json.dumps({
        "condition": out["condition"],
        "primary_confirmation": out["primary_confirmation"],
        "role": out["role"],
        "univariate": out["univariate"][:5],
        "models": out["models"],
        "evidence": rel(out_path),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

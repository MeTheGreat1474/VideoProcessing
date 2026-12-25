#!/usr/bin/env python3
"""One-shot confirmation with the frozen G5 detector implementation.

The 29-feature extractor, models, C grid, and leave-one-source-out folds are
copied unchanged from ``scripts/run_g5_detectors.py``.  Only input/output
locations and labels change.  This is development evidence on the original
six covers, not an unseen held-out detector result.
"""

from __future__ import annotations

import csv
import argparse
import hashlib
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from videoprocessing.carrier import eligible_sites
from videoprocessing.cavlc import CavlcParser

PROTOCOL = ROOT / "docs" / "i2_holdout_protocol.md"
COVERS = ROOT / "outputs" / "i2_adaptive" / "holdout" / "streams"
STEGOS = ROOT / "outputs" / "i2_adaptive" / "confirmation" / "stego"
EMBEDDING_EVIDENCE = (
    ROOT / "outputs" / "i2_adaptive" / "confirmation" / "evidence"
    / "i2_confirmation_embedding_evidence.json"
)
BASE = ROOT / "outputs" / "i2_adaptive" / "confirmation" / "detector_legacy" / "local-penalized"
EVIDENCE = BASE / "evidence"
MANIFEST = EVIDENCE / "i2_legacy_dataset_manifest.json"
RESULT = EVIDENCE / "i2_legacy_detector_results.json"
CSV_RESULT = EVIDENCE / "i2_legacy_detectors.csv"
MODE = "local-consistency"
STEGO_SUFFIX = "__p64-30b-adaptive-A-local-consistency.h264"
SEED = 20261224
BOOTSTRAP_RESAMPLES = 10000
C_GRID = (0.1, 1.0, 10.0)
CLIPS = (
    "park_joy_420_720p50",
    "720p50_mobcal_ter",
    "720p50_parkrun_ter",
    "720p50_shields_ter",
    "720p5994_stockholm_ter",
    "old_town_cross_420_720p50",
)
CATEGORIES = ("luma_dc", "luma_ac", "chroma_dc", "chroma_ac")
WINDOW = 240


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def rel(path: Path) -> str:
    return path.resolve().relative_to(ROOT.resolve()).as_posix()


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def feature_names() -> list[str]:
    names: list[str] = []
    names += [f"global_class_sign[{c}]" for c in CATEGORIES]
    names += [f"prefix_class_sign[{c}]" for c in CATEGORIES]
    names += [f"sign_windows[w{index + 1}_{start}_{start + WINDOW}]"
              for index, start in enumerate(range(0, 5 * WINDOW, WINDOW))]
    names += [f"block_pairs_global[{a}{b}]" for a in (0, 1) for b in (0, 1)]
    names += [f"block_pairs_prefix[{a}{b}]" for a in (0, 1) for b in (0, 1)]
    names += [f"site_occupancy[all_{c}]" for c in CATEGORIES]
    names += [f"site_occupancy[prefix_{c}]" for c in CATEGORIES]
    return names


def class_sign_histogram(bits: list[int], cats: list[str], count: int) -> list[float]:
    out: list[float] = []
    for category in CATEGORIES:
        selected = [bits[index] for index in range(count) if cats[index] == category]
        out.append(sum(selected) / len(selected) if selected else 0.5)
    return out


def pair_histogram(bits: list[int], first: int, last: int) -> list[float]:
    counts = [0, 0, 0, 0]
    for index in range(first, last - 1):
        counts[(bits[index] << 1) | bits[index + 1]] += 1
    total = sum(counts)
    if not total:
        return [0.25, 0.25, 0.25, 0.25]
    return [value / total for value in counts]


def extract_features(path: Path) -> tuple[list[float], dict]:
    raw = path.read_bytes()
    parser = CavlcParser.parse(raw)
    candidates = eligible_sites(parser)
    by_index = {nal.index: nal for nal in parser.nals}
    bits = [
        1 if by_index[site.nal_index].payload_rbsp[site.rbsp_bit >> 3] & site.mask else 0
        for site in candidates
    ]
    cats = [site.category for site in candidates]
    count = len(bits)
    if count < WINDOW:
        raise RuntimeError(f"{path.name}: only {count} eligible sites")

    global_class_sign = class_sign_histogram(bits, cats, count)
    prefix_class_sign = class_sign_histogram(bits, cats, WINDOW)
    sign_windows: list[float] = []
    for window_index in range(5):
        start = window_index * WINDOW
        if start >= count:
            sign_windows.append(0.5)
        else:
            values = bits[start : min(start + WINDOW, count)]
            sign_windows.append(sum(values) / len(values))

    pair_indices = [
        index
        for index in range(count - 1)
        if candidates[index].slice_index == candidates[index + 1].slice_index
        and candidates[index].mb_index == candidates[index + 1].mb_index
    ]
    pair_counts = [0, 0, 0, 0]
    for index in pair_indices:
        pair_counts[(bits[index] << 1) | bits[index + 1]] += 1
    pair_total = sum(pair_counts)
    block_pairs_global = (
        [value / pair_total for value in pair_counts]
        if pair_total
        else [0.25, 0.25, 0.25, 0.25]
    )
    prefix_pair_counts = [0, 0, 0, 0]
    for index in pair_indices:
        if index + 1 < WINDOW:
            prefix_pair_counts[(bits[index] << 1) | bits[index + 1]] += 1
    prefix_pair_total = sum(prefix_pair_counts)
    block_pairs_prefix = (
        [value / prefix_pair_total for value in prefix_pair_counts]
        if prefix_pair_total
        else [0.25, 0.25, 0.25, 0.25]
    )

    occupancy: list[float] = []
    for selection in (range(count), range(WINDOW)):
        denominator = count if selection.start == 0 and selection.stop == count else WINDOW
        occupancy += [
            sum(1 for index in selection if cats[index] == category) / denominator
            for category in CATEGORIES
        ]
    features = (
        global_class_sign
        + prefix_class_sign
        + sign_windows
        + block_pairs_global
        + block_pairs_prefix
        + occupancy
    )
    meta = {
        "eligible_sites": count,
        "parsed_slices": len(parser.slices),
        "raw_bytes": len(raw),
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "block_local_pair_count": pair_total,
        "prefix_block_local_pair_count": prefix_pair_total,
        "category_counts": {c: cats.count(c) for c in CATEGORIES},
    }
    return [float(value) for value in features], meta


def roc_auc(labels: list[int] | np.ndarray, scores: list[float] | np.ndarray) -> float:
    y = np.asarray(labels, dtype=int)
    s = np.asarray(scores, dtype=float)
    positives = int(np.sum(y == 1))
    negatives = int(len(y) - positives)
    if positives == 0 or negatives == 0:
        raise ValueError("ROC AUC needs both classes")
    order = np.argsort(s, kind="mergesort")
    sorted_scores = s[order]
    ranks = np.empty(len(s), dtype=float)
    index = 0
    while index < len(s):
        end = index + 1
        while end < len(s) and sorted_scores[end] == sorted_scores[index]:
            end += 1
        average_rank = ((index + 1) + end) / 2.0
        ranks[order[index:end]] = average_rank
        index = end
    rank_sum_positive = float(np.sum(ranks[y == 1]))
    return (rank_sum_positive - positives * (positives + 1) / 2.0) / (
        positives * negatives
    )


def cluster_bootstrap_ci(
    labels: np.ndarray, scores: np.ndarray, cluster_rows: list[list[int]]
) -> tuple[list[float], int]:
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
        values.append(roc_auc(sub_y, scores[indices]))
    ordered = np.sort(np.asarray(values, dtype=float))
    ci = [
        float(np.quantile(ordered, 0.025, method="linear")),
        float(np.quantile(ordered, 0.975, method="linear")),
    ]
    return ci, degenerate


def fit_logistic(X: np.ndarray, y: np.ndarray, C: float) -> tuple[np.ndarray, dict]:
    mean = X.mean(axis=0)
    scale = X.std(axis=0)
    scale = np.where(scale < 1e-12, 1.0, scale)
    Z = (X - mean) / scale
    design = np.column_stack((np.ones(len(Z)), Z))
    dimension = design.shape[1]
    weights = np.zeros(dimension, dtype=float)
    penalty = 1.0 / C
    iterations = 0
    converged = False
    for iterations in range(1, 101):
        linear = np.clip(design @ weights, -40.0, 40.0)
        probability = 1.0 / (1.0 + np.exp(-linear))
        gradient = design.T @ (probability - y)
        gradient[1:] += penalty * weights[1:]
        variance = np.maximum(probability * (1.0 - probability), 1e-9)
        hessian = (design.T * variance) @ design
        hessian[1:, 1:] += penalty * np.eye(dimension - 1)
        step = np.linalg.solve(hessian, gradient)
        weights -= step
        if float(np.max(np.abs(step))) < 1e-10:
            converged = True
            break
    params = {
        "training_mean": mean.tolist(),
        "training_scale": scale.tolist(),
        "weights_standardised_with_intercept": weights.tolist(),
        "lambda": penalty,
        "iterations": iterations,
        "converged": converged,
    }
    return weights, params


def predict_logistic(
    X: np.ndarray, weights: np.ndarray, params: dict
) -> np.ndarray:
    mean = np.asarray(params["training_mean"], dtype=float)
    scale = np.asarray(params["training_scale"], dtype=float)
    Z = (X - mean) / scale
    design = np.column_stack((np.ones(len(Z)), Z))
    return design @ weights


def main() -> int:
    global STEGOS, EVIDENCE, MANIFEST, RESULT, CSV_RESULT, MODE, STEGO_SUFFIX, BASE
    arguments = argparse.ArgumentParser()
    arguments.add_argument(
        "--mode", choices=("local-penalized",), default="local-penalized",
    )
    mode = arguments.parse_args().mode
    MODE = mode
    design = "B" if mode == "local-penalized" else "A"
    STEGO_SUFFIX = f"__p64-30b-adaptive-{design}-{mode}.h264"
    BASE = ROOT / "outputs" / "i2_adaptive" / "confirmation" / "detector_legacy" / mode
    EVIDENCE = BASE / "evidence"
    MANIFEST = EVIDENCE / "i2_legacy_dataset_manifest.json"
    RESULT = EVIDENCE / "i2_legacy_detector_results.json"
    CSV_RESULT = EVIDENCE / "i2_legacy_detectors.csv"
    started = now_utc()
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    names = feature_names()
    if len(names) != 29:
        raise RuntimeError(f"expected 29 named features, got {len(names)}")
    protocol_sha = sha256_file(PROTOCOL)
    files: list[dict] = []
    dataset_inputs: list[tuple[str, int, str, Path]] = []
    for clip in CLIPS:
        for label, kind, directory, suffix in (
            (0, "cover", COVERS, ".h264"),
            (1, "stego", STEGOS, STEGO_SUFFIX),
        ):
            path = directory / f"{clip}{suffix}"
            if not path.is_file():
                raise FileNotFoundError(path)
            record = {
                "clip": clip,
                "label": label,
                "kind": kind,
                "path": rel(path),
                "bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
            files.append(record)
            dataset_inputs.append((clip, label, kind, path))
    if not EMBEDDING_EVIDENCE.is_file():
        raise FileNotFoundError(EMBEDDING_EVIDENCE)
    manifest = {
        "schema": "scss264.i2.legacy_dataset_manifest.v1",
        "created_at_utc": now_utc(),
        "protocol": "docs/i2_holdout_protocol.md",
        "protocol_sha256": protocol_sha,
        "mode": MODE,
        "development_only": False,
        "confirmation_only": True,
        "embedding_evidence": rel(EMBEDDING_EVIDENCE),
        "embedding_evidence_sha256": sha256_file(EMBEDDING_EVIDENCE),
        "n_sources": len(CLIPS),
        "n_rows": len(files),
        "files": files,
    }
    write_json(MANIFEST, manifest)
    print(f"I2 legacy manifest: {len(files)} files mode={MODE}; protocol {protocol_sha[:12]}", flush=True)

    rows: list[dict] = []
    for row_index, (clip, label, kind, path) in enumerate(dataset_inputs):
        features, meta = extract_features(path)
        if len(features) != len(names):
            raise RuntimeError("feature length mismatch")
        if meta["raw_sha256"] != files[row_index]["sha256"]:
            raise RuntimeError("file changed during feature extraction")
        rows.append({
            "row_index": row_index,
            "clip": clip,
            "label": label,
            "kind": kind,
            "features": features,
            "meta": meta,
        })
        print(f"features {row_index + 1}/{len(dataset_inputs)} {kind} {clip}: {meta['eligible_sites']} sites", flush=True)

    X_all = np.asarray([row["features"] for row in rows], dtype=float)
    y_all = np.asarray([row["label"] for row in rows], dtype=int)
    clusters = [[index for index, row in enumerate(rows) if row["clip"] == clip] for clip in CLIPS]
    family_indices = {
        "global_class_sign": list(range(0, 4)),
        "prefix_class_sign": list(range(4, 8)),
        "sign_windows": list(range(8, 13)),
        "block_pairs_global": list(range(13, 17)),
        "block_pairs_prefix": list(range(17, 21)),
        "site_occupancy": list(range(21, 29)),
    }
    signal_families = (
        "global_class_sign", "prefix_class_sign", "sign_windows",
        "block_pairs_global", "block_pairs_prefix",
    )
    family_indices["all_signal"] = [index for family in signal_families for index in family_indices[family]]
    if family_indices["all_signal"] != list(range(21)):
        raise RuntimeError("all_signal indices are not the first 21 features")
    for left_out in signal_families:
        family_indices[f"without_{left_out}"] = [
            index for family in signal_families if family != left_out
            for index in family_indices[family]
        ]
    configs: list[dict] = []

    # Single-feature threshold detectors, one per feature in the first 21.
    for feature_index in range(21):
        config = {
            "name": f"single_threshold::{names[feature_index]}",
            "model_type": "single_feature_threshold",
            "feature_family": "single_feature",
            "feature_indices": [feature_index],
            "feature_names": [names[feature_index]],
            "hyperparameters": {
                "direction": "sign(training_mean_stego - training_mean_cover)",
                "threshold": "midpoint of training class means",
            },
            "folds": {},
        }
        for held_out in CLIPS:
            train = [index for index, row in enumerate(rows) if row["clip"] != held_out]
            test = clusters[CLIPS.index(held_out)]
            train_y = y_all[train]
            values = X_all[train, feature_index]
            mean_stego = float(values[train_y == 1].mean())
            mean_cover = float(values[train_y == 0].mean())
            direction = 1.0 if mean_stego > mean_cover else (-1.0 if mean_stego < mean_cover else 0.0)
            threshold = (mean_stego + mean_cover) / 2.0
            fold_scores = []
            for row_index in test:
                score = direction * (float(X_all[row_index, feature_index]) - threshold)
                fold_scores.append({
                    "row_index": row_index,
                    "kind": rows[row_index]["kind"],
                    "label": int(y_all[row_index]),
                    "score": score,
                })
            config["folds"][held_out] = {
                "train_clips": [clip for clip in CLIPS if clip != held_out],
                "train_rows": len(train),
                "training_mean_stego": mean_stego,
                "training_mean_cover": mean_cover,
                "direction": direction,
                "threshold": threshold,
                "test_scores": fold_scores,
            }
        configs.append(config)

    # L2 logistic regression on each family, the union, ablations, and negative control.
    logistic_sets = list(signal_families) + ["all_signal"]
    logistic_sets += [f"without_{family}" for family in signal_families]
    logistic_sets += ["site_occupancy"]
    for set_name in logistic_sets:
        indices = family_indices[set_name]
        for C in C_GRID:
            config = {
                "name": f"logistic::{set_name}::C={C:g}",
                "model_type": "l2_logistic_regression",
                "feature_family": set_name,
                "feature_indices": indices,
                "feature_names": [names[index] for index in indices],
                "hyperparameters": {
                    "C": C,
                    "lambda": 1.0 / C,
                    "penalty": "L2 on coefficients; intercept unpenalised",
                    "standardisation": "training-fold mean and population stdev; constants scale 1",
                    "solver": "Newton/IRLS; max 100 iterations; tolerance 1e-10 on max parameter step",
                },
                "is_negative_control": set_name == "site_occupancy",
                "folds": {},
            }
            for held_out in CLIPS:
                train = [index for index, row in enumerate(rows) if row["clip"] != held_out]
                test = clusters[CLIPS.index(held_out)]
                weights, params = fit_logistic(
                    X_all[np.ix_(train, indices)], y_all[train], C
                )
                scores = predict_logistic(X_all[np.ix_(test, indices)], weights, params)
                fold_scores = []
                for local_index, row_index in enumerate(test):
                    fold_scores.append({
                        "row_index": row_index,
                        "kind": rows[row_index]["kind"],
                        "label": int(y_all[row_index]),
                        "score": float(scores[local_index]),
                    })
                config["folds"][held_out] = {
                    "train_clips": [clip for clip in CLIPS if clip != held_out],
                    "train_rows": len(train),
                    "parameters": params,
                    "test_scores": fold_scores,
                }
            configs.append(config)

    summaries: list[dict] = []
    for config in configs:
        oof = np.full(len(rows), np.nan, dtype=float)
        paired_wins = 0.0
        fold_outcomes: list[dict] = []
        for held_out in CLIPS:
            fold = config["folds"][held_out]
            by_kind = {entry["kind"]: entry for entry in fold["test_scores"]}
            for entry in fold["test_scores"]:
                oof[entry["row_index"]] = entry["score"]
            cover_score = by_kind["cover"]["score"]
            stego_score = by_kind["stego"]["score"]
            outcome = 1.0 if stego_score > cover_score else (0.5 if stego_score == cover_score else 0.0)
            paired_wins += outcome
            fold_outcomes.append({"test_clip": held_out, "paired_outcome": outcome})
        if np.any(np.isnan(oof)):
            raise RuntimeError("missing out-of-fold score")
        auc = roc_auc(y_all, oof)
        ci, degenerate = cluster_bootstrap_ci(y_all, oof, clusters)
        config["oof_scores"] = [float(value) for value in oof]
        config["metrics"] = {
            "pooled_oof_roc_auc": auc,
            "cluster_bootstrap_95ci": ci,
            "bootstrap_degenerate_resamples": degenerate,
            "paired_stego_gt_cover_out_of_6": paired_wins,
            "fold_outcomes": fold_outcomes,
        }
        summaries.append({
            "name": config["name"],
            "model_type": config["model_type"],
            "feature_family": config["feature_family"],
            "n_features": len(config["feature_indices"]),
            "is_negative_control": bool(config.get("is_negative_control", False)),
            "pooled_oof_roc_auc": auc,
            "ci95_low": ci[0],
            "ci95_high": ci[1],
            "bootstrap_degenerate_resamples": degenerate,
            "paired_stego_gt_cover_out_of_6": paired_wins,
            "hyperparameters": config["hyperparameters"],
        })
        config["metrics"]["ci"] = ci

    signal_summaries = [item for item in summaries if not item["is_negative_control"]]
    best = max(signal_summaries, key=lambda item: item["pooled_oof_roc_auc"])
    best_auc = best["pooled_oof_roc_auc"]
    threshold = 0.70
    aim = 0.60
    hard_pass = best_auc <= threshold
    verdict = "PASS" if hard_pass else "FAIL"
    result = {
        "schema": "scss264.i2.legacy_detector_results.v1",
        "gate_description": "One-shot independent confirmation with the copied frozen G5 evaluator",
        "development_only": False,
        "confirmation_only": True,
        "adaptive_mode": MODE,
        "protocol": "docs/i2_holdout_protocol.md",
        "protocol_sha256": protocol_sha,
        "script": "scripts/evaluate_i2_confirmation_legacy.py",
        "copied_from": "scripts/run_g5_detectors.py",
        "copied_from_sha256": "3751b71869cd85cc7aabe760e98966429c3f1ad46db533e210c9e7a2d81b2113",
        "script_sha256": sha256_file(Path(__file__).resolve()),
        "started_at_utc": started,
        "completed_at_utc": now_utc(),
        "dataset_manifest": rel(MANIFEST),
        "dataset_manifest_sha256": sha256_file(MANIFEST),
        "validation": {
            "scheme": "leave-one-clip-out; both cover and stego from held-out source are test",
            "n_rows": len(rows),
            "n_sources": len(CLIPS),
            "n_folds": len(CLIPS),
            "clusters": {clip: clusters[CLIPS.index(clip)] for clip in CLIPS},
            "roc_auc_tie_policy": "average ranks for ties",
            "bootstrap": {"cluster_unit": "source clip", "resamples": BOOTSTRAP_RESAMPLES,
                          "seed": SEED, "interval": "2.5 and 97.5 percentiles"},
        },
        "feature_names": names,
        "feature_families": {name: family_indices[name] for name in family_indices},
        "feature_rows": rows,
        "C_grid": list(C_GRID),
        "configs": configs,
        "summary": summaries,
        "gate": {
            "hard_threshold": threshold,
            "aim": aim,
            "best_signal_detector": best["name"],
            "best_signal_detector_auc": best_auc,
            "best_signal_detector_ci95": [best["ci95_low"], best["ci95_high"]],
            "no_signal_detector_above_0.70": hard_pass,
            "aim_of_all_signal_detectors_at_most_0.60_met": best_auc <= aim,
            "verdict": verdict,
            "caveat": "six source clips only; exploratory small-sample estimate with wide uncertainty and many predeclared comparisons",
        },
    }
    write_json(RESULT, result)
    fields = ["name", "model_type", "feature_family", "n_features", "is_negative_control",
              "pooled_oof_roc_auc", "ci95_low", "ci95_high", "paired_stego_gt_cover_out_of_6"]
    with CSV_RESULT.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for item in sorted(summaries, key=lambda entry: entry["pooled_oof_roc_auc"], reverse=True):
            writer.writerow({field: item[field] for field in fields})
    print(
        f"I2 legacy suite ({MODE}) complete: {len(summaries)} configs; best signal detector={best['name']} "
        f"AUC={best_auc:.4f} CI95=[{best['ci95_low']:.4f},{best['ci95_high']:.4f}]; "
        f"verdict={verdict}; aim_met={best_auc <= aim}; evidence={rel(RESULT)}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

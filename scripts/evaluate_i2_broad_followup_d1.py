#!/usr/bin/env python3
"""Evaluate broad-pool follow-up conditions with the frozen G5/D1 suite.

The 29-feature extractor, models, C grid, and leave-one-source-out folds are
copied unchanged from ``scripts/run_g5_detectors.py`` through
``scripts/evaluate_i2_confirmation_legacy.py``.  Only input/output locations,
condition metadata, and primary-versus-exploratory labels change.  Pairs are
resolved from ``conditions/<condition>/evidence/embedding_evidence.json``;
old filename-suffix parsing is not used.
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

PROTOCOL = ROOT / "docs" / "i2_broad_followup_protocol.md"
EXPECTED_PROTOCOL_SHA256 = (
    "fd13252b4fe8c3ebf8881617b1850a419339c9590e18582e2fff22d97277e84d"
)
PRIMARY_CONDITION = "local-penalized"
CONDITIONS = (
    "local-penalized",
    "uniform-control",
    "local-consistency",
    "local-penalized-slice-stratified",
)
SEED = 20261224
BOOTSTRAP_RESAMPLES = 10000
C_GRID = (0.1, 1.0, 10.0)
CLIPS = (
    "fourpeople",
    "johnny",
    "vidyo1",
    "ducks",
    "in_to_tree",
    "sintel",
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


def rel(path: Path, root: Path = ROOT) -> str:
    return path.resolve().relative_to(root.resolve()).as_posix()


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def load_condition(
    condition: str, root: Path = ROOT, verify_files: bool = True
) -> dict:
    """Resolve one condition from its recorded embedding evidence.

    Condition name, cost mode, selector mode, design label, role, and
    primary flag come from ``embedding_evidence.json`` and are checked against
    the frozen protocol and holdout build manifest.  When ``verify_files`` is
    true, each cover/stego pair is also checked for existence, byte count,
    SHA-256, and equal cover/stego length.
    """

    if condition not in CONDITIONS:
        raise ValueError(f"unknown condition {condition!r}")
    outputs = root / "outputs" / "i2_broad_followup"
    protocol_path = root / "docs" / "i2_broad_followup_protocol.md"
    if not protocol_path.is_file():
        raise FileNotFoundError(protocol_path)
    protocol_sha = sha256_file(protocol_path)
    if protocol_sha != EXPECTED_PROTOCOL_SHA256:
        raise RuntimeError(
            f"frozen broad follow-up protocol hash changed: {protocol_sha}"
        )
    holdout_manifest = outputs / "holdout" / "evidence" / "holdout_build_manifest.json"
    if not holdout_manifest.is_file():
        raise FileNotFoundError(holdout_manifest)
    holdout_sha = sha256_file(holdout_manifest)
    holdout = json.loads(holdout_manifest.read_text(encoding="utf-8"))
    holdout_records = holdout.get("records")
    if not isinstance(holdout_records, list):
        raise RuntimeError("holdout manifest has no records list")
    holdout_by_clip = {entry["clip"]: entry for entry in holdout_records}
    if len(holdout_by_clip) != len(holdout_records) or set(holdout_by_clip) != set(CLIPS):
        raise RuntimeError(
            "holdout manifest clips differ from the pre-registered six: "
            f"{sorted(holdout_by_clip)}"
        )

    condition_root = outputs / "conditions" / condition
    evidence_path = condition_root / "evidence" / "embedding_evidence.json"
    if not evidence_path.is_file():
        raise FileNotFoundError(evidence_path)
    evidence_sha = sha256_file(evidence_path)
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    if evidence.get("condition") != condition:
        raise RuntimeError(
            f"embedding evidence condition {evidence.get('condition')!r} != {condition!r}"
        )
    if evidence.get("protocol_sha256") != protocol_sha:
        raise RuntimeError("embedding evidence protocol hash differs from frozen protocol")
    if evidence.get("status") != "complete":
        raise RuntimeError(
            f"embedding evidence for {condition} is not complete: "
            f"status={evidence.get('status')!r}"
        )
    records = evidence.get("records")
    if not isinstance(records, list) or len(records) != len(CLIPS):
        raise RuntimeError(
            f"embedding evidence for {condition} must contain exactly {len(CLIPS)} records"
        )
    by_clip: dict[str, dict] = {}
    for record in records:
        clip = record.get("clip")
        if clip in by_clip:
            raise RuntimeError(f"duplicate clip {clip!r} in embedding evidence")
        by_clip[clip] = record
    if set(by_clip) != set(CLIPS):
        raise RuntimeError(
            f"embedding evidence clips differ from the pre-registered six: {sorted(by_clip)}"
        )

    primary = evidence.get("primary_confirmation")
    if not isinstance(primary, bool):
        raise RuntimeError("embedding evidence lacks boolean primary_confirmation")
    if primary != (condition == PRIMARY_CONDITION):
        raise RuntimeError(
            f"primary_confirmation={primary} inconsistent for condition {condition!r}"
        )
    condition_definition = evidence.get("condition_definition") or {}
    actual: dict[str, str] = {}
    for key in ("role", "design", "cost_mode", "selector_mode"):
        values = {record.get(key) for record in records}
        if len(values) != 1 or None in values:
            raise RuntimeError(
                f"embedding records for {condition} do not share one {key}: "
                f"{sorted(map(str, values))}"
            )
        actual[key] = str(values.pop())
        if key in condition_definition and condition_definition[key] != actual[key]:
            raise RuntimeError(
                f"embedding evidence {key}={condition_definition[key]!r} differs from "
                f"records={actual[key]!r}"
            )
    if "primary" in condition_definition and bool(condition_definition["primary"]) != primary:
        raise RuntimeError(
            "embedding evidence condition_definition.primary differs from primary_confirmation"
        )

    resolved: dict[str, dict] = {}
    for clip in CLIPS:
        record = by_clip[clip]
        if record.get("condition") != condition:
            raise RuntimeError(
                f"record for {clip} has condition {record.get('condition')!r} != {condition!r}"
            )
        holdout_entry = holdout_by_clip[clip]
        pair: dict[str, dict] = {}
        for kind in ("cover", "stego"):
            info = record.get(kind)
            if not isinstance(info, dict):
                raise RuntimeError(f"record for {clip} lacks {kind} path metadata")
            path = Path(info["path"])
            if not path.is_absolute():
                path = root / path
            resolved_info = {
                "path": path,
                "recorded_path": info["path"],
                "bytes": int(info["bytes"]),
                "sha256": info["sha256"],
            }
            if verify_files:
                if not path.is_file():
                    raise FileNotFoundError(path)
                if path.stat().st_size != resolved_info["bytes"]:
                    raise RuntimeError(
                        f"{path}: byte count differs from embedding evidence"
                    )
                if sha256_file(path) != resolved_info["sha256"]:
                    raise RuntimeError(
                        f"{path}: SHA-256 differs from embedding evidence"
                    )
            pair[kind] = resolved_info
        if pair["cover"]["sha256"] != holdout_entry.get("stream_sha256"):
            raise RuntimeError(
                f"{clip}: cover SHA-256 differs from the holdout build manifest"
            )
        if pair["stego"]["bytes"] != pair["cover"]["bytes"]:
            raise RuntimeError(
                f"{clip}: stego and cover lengths differ in embedding evidence"
            )
        resolved[clip] = pair

    return {
        "condition": condition,
        "primary_confirmation": primary,
        "role": actual["role"],
        "design": actual["design"],
        "cost_mode": actual["cost_mode"],
        "selector_mode": actual["selector_mode"],
        "condition_definition": condition_definition,
        "protocol_path": protocol_path,
        "protocol_rel": rel(protocol_path, root),
        "protocol_sha256": protocol_sha,
        "holdout_manifest_path": holdout_manifest,
        "holdout_manifest_rel": rel(holdout_manifest, root),
        "holdout_manifest_sha256": holdout_sha,
        "embedding_evidence_path": evidence_path,
        "embedding_evidence_rel": rel(evidence_path, root),
        "embedding_evidence_sha256": evidence_sha,
        "records_by_clip": resolved,
    }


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
    arguments = argparse.ArgumentParser(
        description="Frozen G5/D1 legacy suite for broad-pool follow-up conditions."
    )
    arguments.add_argument(
        "--condition", choices=CONDITIONS, default=PRIMARY_CONDITION,
        help="Condition whose embedding evidence defines the paired streams.",
    )
    condition = arguments.parse_args().condition
    root = ROOT
    context = load_condition(condition, root)
    primary = bool(context["primary_confirmation"])
    role = context["role"]
    cost_mode = context["cost_mode"]
    selector_mode = context["selector_mode"]
    design = context["design"]
    protocol_sha = context["protocol_sha256"]
    base = root / "outputs" / "i2_broad_followup" / "conditions" / condition / "detector_legacy"
    evidence = base / "evidence"
    manifest_path = evidence / "i2_legacy_dataset_manifest.json"
    result_path = evidence / "i2_legacy_detector_results.json"
    csv_result = evidence / "i2_legacy_detectors.csv"
    started = now_utc()
    evidence.mkdir(parents=True, exist_ok=True)
    names = feature_names()
    if len(names) != 29:
        raise RuntimeError(f"expected 29 named features, got {len(names)}")
    files: list[dict] = []
    dataset_inputs: list[tuple[str, int, str, Path]] = []
    for clip in CLIPS:
        pair = context["records_by_clip"][clip]
        for label, kind in ((0, "cover"), (1, "stego")):
            info = pair[kind]
            path = info["path"]
            record = {
                "clip": clip,
                "label": label,
                "kind": kind,
                "path": rel(path, root),
                "bytes": info["bytes"],
                "sha256": info["sha256"],
            }
            files.append(record)
            dataset_inputs.append((clip, label, kind, path))
    manifest = {
        "schema": "scss264.i2.broad_followup_legacy_dataset_manifest.v1",
        "created_at_utc": now_utc(),
        "protocol": context["protocol_rel"],
        "protocol_sha256": protocol_sha,
        "condition": condition,
        "condition_definition": context["condition_definition"],
        "primary_confirmation": primary,
        "role": role,
        "cost_mode": cost_mode,
        "selector_mode": selector_mode,
        "design": design,
        "development_only": False,
        "confirmation_only": primary,
        "exploratory": not primary,
        "embedding_evidence": context["embedding_evidence_rel"],
        "embedding_evidence_sha256": context["embedding_evidence_sha256"],
        "holdout_manifest": context["holdout_manifest_rel"],
        "holdout_manifest_sha256": context["holdout_manifest_sha256"],
        "n_sources": len(CLIPS),
        "n_rows": len(files),
        "files": files,
    }
    write_json(manifest_path, manifest)
    print(
        f"I2 broad follow-up legacy manifest: {len(files)} files condition={condition} "
        f"primary={primary} role={role} cost_mode={cost_mode} selector_mode={selector_mode}; "
        f"protocol {protocol_sha[:12]}",
        flush=True,
    )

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
    d1_only_target_met = best_auc <= threshold
    caveat = (
        "D1-only diagnostic on six new source clips; not the pre-registered "
        "primary confirmation. The official worst-of-74 D1+D2 verdict is "
        "computed by scripts/evaluate_i2_broad_followup_combined.py and includes "
        "the three site-occupancy negative controls and all D2 configurations."
    )
    result = {
        "schema": "scss264.i2.broad_followup_legacy_detector_results.v1",
        "gate_description": (
            "D1 component of the pre-registered broad-pool follow-up on six unseen "
            "sources with the copied frozen G5 evaluator; this file is input "
            "evidence, not a standalone confirmation verdict"
            if primary else
            f"D1 component of exploratory arm ({role}) on the six broad-pool "
            "follow-up sources; not a held-out confirmation and not a standalone "
            "verdict"
        ),
        "development_only": False,
        "confirmation_only": primary,
        "exploratory_only": not primary,
        "primary_confirmation": primary,
        "role": role,
        "condition": condition,
        "condition_definition": context["condition_definition"],
        "cost_mode": cost_mode,
        "selector_mode": selector_mode,
        "design": design,
        "protocol": context["protocol_rel"],
        "protocol_sha256": protocol_sha,
        "embedding_evidence": context["embedding_evidence_rel"],
        "embedding_evidence_sha256": context["embedding_evidence_sha256"],
        "holdout_manifest": context["holdout_manifest_rel"],
        "holdout_manifest_sha256": context["holdout_manifest_sha256"],
        "script": "scripts/evaluate_i2_broad_followup_d1.py",
        "copied_from": "scripts/evaluate_i2_confirmation_legacy.py",
        "copied_from_sha256": sha256_file(
            ROOT / "scripts" / "evaluate_i2_confirmation_legacy.py"
        ),
        "upstream": "scripts/run_g5_detectors.py",
        "upstream_sha256": sha256_file(ROOT / "scripts" / "run_g5_detectors.py"),
        "script_sha256": sha256_file(Path(__file__).resolve()),
        "started_at_utc": started,
        "completed_at_utc": now_utc(),
        "dataset_manifest": rel(manifest_path, root),
        "dataset_manifest_sha256": sha256_file(manifest_path),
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
        "d1_only_diagnostic": {
            "label": "D1-only legacy diagnostic; NOT a pre-registered confirmation verdict",
            "hard_threshold": threshold,
            "aim": aim,
            "best_signal_detector": best["name"],
            "best_signal_detector_auc": best_auc,
            "best_signal_detector_ci95": [best["ci95_low"], best["ci95_high"]],
            "no_signal_detector_above_0.70": d1_only_target_met,
            "aim_of_all_signal_detectors_at_most_0.60_met": best_auc <= aim,
            "d1_only_signal_target_met": d1_only_target_met,
            "best_signal_detector_target_verdict": (
                "MET" if d1_only_target_met else "NOT_MET"
            ),
            "scope_note": (
                "Covers only the 54 non-negative-control D1 configurations. "
                "The pre-registered worst-of-74 rule includes all 57 D1 and "
                "17 D2 configurations, including the three site-occupancy "
                "negative controls, and is computed only from complete D1+D2 "
                "outputs by scripts/evaluate_i2_broad_followup_combined.py."
            ),
            "primary_confirmation": primary,
            "role": role,
            "verdict_scope": "d1-only-diagnostic",
            "confirmation_verdict": None,
            "authoritative_combined_verdict_available_here": False,
            "caveat": caveat,
        },
    }
    write_json(result_path, result)
    fields = ["name", "model_type", "feature_family", "n_features", "is_negative_control",
              "pooled_oof_roc_auc", "ci95_low", "ci95_high", "paired_stego_gt_cover_out_of_6"]
    with csv_result.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for item in sorted(summaries, key=lambda entry: entry["pooled_oof_roc_auc"], reverse=True):
            writer.writerow({field: item[field] for field in fields})
    print(
        f"I2 broad follow-up legacy suite D1-only diagnostic ({condition}, "
        f"primary={primary}, role={role}) complete: "
        f"{len(summaries)} configs; best signal detector={best['name']} "
        f"AUC={best_auc:.4f} CI95=[{best['ci95_low']:.4f},{best['ci95_high']:.4f}]; "
        f"D1-only target_met={d1_only_target_met}; aim_met={best_auc <= aim}; "
        f"NOT a confirmation verdict; "
        f"evidence={rel(result_path, root)}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

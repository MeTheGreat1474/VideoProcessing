#!/usr/bin/env python3
"""Combine frozen D1 and D2 detector results into the broad-pool summary.

D1 contributes 57 configurations (including three site-occupancy negative
controls). D2 contributes 14 univariate morphology features and three L2
logistic models. The pre-registered rule is the worst (maximum) pooled ROC
AUC over all 74 configurations, with negative controls included. Higher AUC
means a stronger detector and is therefore worse for the defence.

Only the primary-confirmation condition may produce a confirmation verdict.
Every exploratory arm is labelled explicitly and cannot be mistaken for the
primary result. The aggregator writes no outcomes of its own and refuses to
combine missing or inconsistent detector evidence.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from evaluate_i2_broad_followup_d1 import (  # noqa: E402
    BOOTSTRAP_RESAMPLES,
    CLIPS,
    CONDITIONS,
    C_GRID,
    PRIMARY_CONDITION,
    SEED,
    load_condition,
    rel,
    sha256_file,
    write_json,
)
from evaluate_i2_broad_followup_d2 import morphology_names  # noqa: E402

D1_RESULT_SCHEMA = "scss264.i2.broad_followup_legacy_detector_results.v1"
D2_RESULT_SCHEMA = "scss264.i2.broad_followup_morphology.v1"
SUMMARY_SCHEMA = "scss264.i2.broad_followup_combined_detector_summary.v1"
TOP_LEVEL_SCHEMA = "scss264.i2.broad_followup_combined_detector_overview.v1"
D1_SCRIPT_REL = "scripts/evaluate_i2_broad_followup_d1.py"
D2_SCRIPT_REL = "scripts/evaluate_i2_broad_followup_d2.py"
AGGREGATOR_REL = "scripts/evaluate_i2_broad_followup_combined.py"
D1_FILENAME = "i2_legacy_detector_results.json"
D2_FILENAME = "morphology_results.json"
SUMMARY_FILENAME = "combined_detector_summary.json"

EXPECTED_D1_CONFIGS = 57
EXPECTED_D1_NEGATIVE_CONTROLS = 3
EXPECTED_D2_UNIVARIATE = 14
EXPECTED_D2_LOGISTIC = 3
EXPECTED_TOTAL_CONFIGS = 74
HARD_DETECTOR_TARGET_MAX_AUC = 0.700
STRONGER_RESEARCH_AIM_MAX_AUC = 0.600


class IncompleteConditionError(RuntimeError):
    """Detector evidence for a requested condition is absent."""


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def _auc(label: str, value: object) -> float:
    _require(
        not isinstance(value, bool) and isinstance(value, (int, float)),
        f"{label}: ROC AUC must be a finite number, got {value!r}",
    )
    number = float(value)
    _require(
        math.isfinite(number) and 0.0 <= number <= 1.0,
        f"{label}: ROC AUC {value!r} is outside [0, 1]",
    )
    return number


def _validate_interval(label: str, entry: dict) -> tuple[float, float, int]:
    low = _auc(f"{label}.ci95_low", entry.get("ci95_low"))
    high = _auc(f"{label}.ci95_high", entry.get("ci95_high"))
    _require(low <= high, f"{label}: ci95_low {low} exceeds ci95_high {high}")
    degenerate = entry.get("bootstrap_degenerate_resamples")
    _require(
        not isinstance(degenerate, bool)
        and isinstance(degenerate, int)
        and 0 <= degenerate <= BOOTSTRAP_RESAMPLES,
        f"{label}: invalid bootstrap_degenerate_resamples {degenerate!r}",
    )
    return low, high, degenerate


def _validate_bootstrap(label: str, bootstrap: object) -> None:
    _require(isinstance(bootstrap, dict), f"{label}: missing bootstrap metadata")
    _require(
        bootstrap.get("resamples") == BOOTSTRAP_RESAMPLES,
        f"{label}: bootstrap resamples {bootstrap.get('resamples')!r} "
        f"!= {BOOTSTRAP_RESAMPLES}",
    )
    _require(
        bootstrap.get("seed") == SEED,
        f"{label}: bootstrap seed {bootstrap.get('seed')!r} != {SEED}",
    )


def _validate_common(
    label: str, payload: object, condition: str, context: dict, schema: str
) -> dict:
    _require(isinstance(payload, dict), f"{label}: result JSON is not an object")
    _require(
        payload.get("schema") == schema,
        f"{label}: unexpected schema {payload.get('schema')!r}; expected {schema!r}",
    )
    primary = context["primary_confirmation"]
    _require(
        payload.get("condition") == condition,
        f"{label}: condition {payload.get('condition')!r} != {condition!r}",
    )
    _require(
        isinstance(payload.get("primary_confirmation"), bool)
        and payload.get("primary_confirmation") is primary,
        f"{label}: primary_confirmation {payload.get('primary_confirmation')!r} "
        f"!= {primary!r}",
    )
    for field in (
        "condition_definition",
        "role",
        "design",
        "cost_mode",
        "selector_mode",
        "protocol_sha256",
        "embedding_evidence_sha256",
        "holdout_manifest_sha256",
    ):
        _require(
            payload.get(field) == context[field],
            f"{label}: {field} {payload.get(field)!r} != current evidence "
            f"{context[field]!r}",
        )
    return payload


def _validate_d1(label: str, payload: object, condition: str, context: dict) -> list[dict]:
    result = _validate_common(label, payload, condition, context, D1_RESULT_SCHEMA)
    primary = context["primary_confirmation"]
    _require(
        result.get("development_only") is False,
        f"{label}: development_only must be false",
    )
    _require(
        result.get("confirmation_only") is primary,
        f"{label}: confirmation_only is inconsistent with primary_confirmation",
    )
    _require(
        result.get("exploratory_only") is (not primary),
        f"{label}: exploratory_only is inconsistent with primary_confirmation",
    )
    diagnostic = result.get("d1_only_diagnostic")
    _require(
        isinstance(diagnostic, dict),
        f"{label}: missing d1_only_diagnostic block",
    )
    _require(
        diagnostic.get("verdict_scope") == "d1-only-diagnostic"
        and diagnostic.get("confirmation_verdict") is None
        and diagnostic.get("authoritative_combined_verdict_available_here") is False,
        f"{label}: D1-only output must not claim a confirmation verdict; "
        "the combined aggregator is the sole verdict authority",
    )
    _require(
        diagnostic.get("primary_confirmation") is primary,
        f"{label}: d1_only_diagnostic.primary_confirmation is inconsistent",
    )
    _require(result.get("script") == D1_SCRIPT_REL, f"{label}: unexpected script field")
    expected_script_sha = sha256_file(ROOT / D1_SCRIPT_REL)
    _require(
        result.get("script_sha256") == expected_script_sha,
        f"{label}: D1 result was produced by a different script revision",
    )
    validation = result.get("validation")
    _require(isinstance(validation, dict), f"{label}: missing validation metadata")
    _require(
        validation.get("n_rows") == 2 * len(CLIPS)
        and validation.get("n_sources") == len(CLIPS)
        and validation.get("n_folds") == len(CLIPS),
        f"{label}: validation row/source/fold counts do not match six paired clips",
    )
    _validate_bootstrap(label, validation.get("bootstrap"))

    summary = result.get("summary")
    _require(
        isinstance(summary, list) and len(summary) == EXPECTED_D1_CONFIGS,
        f"{label}: expected {EXPECTED_D1_CONFIGS} D1 configurations, "
        f"got {len(summary) if isinstance(summary, list) else type(summary).__name__}",
    )
    configs: list[dict] = []
    seen: set[str] = set()
    negative_controls = 0
    for index, entry in enumerate(summary):
        entry_label = f"{label}.summary[{index}]"
        _require(isinstance(entry, dict), f"{entry_label}: not an object")
        name = entry.get("name")
        _require(
            isinstance(name, str) and bool(name),
            f"{entry_label}: missing configuration name",
        )
        _require(name not in seen, f"{label}: duplicate configuration name {name!r}")
        seen.add(name)
        negative = entry.get("is_negative_control")
        _require(
            isinstance(negative, bool),
            f"{entry_label} ({name}): is_negative_control is not boolean",
        )
        negative_controls += int(negative)
        auc = _auc(f"{entry_label} ({name}).pooled_oof_roc_auc",
                   entry.get("pooled_oof_roc_auc"))
        low, high, degenerate = _validate_interval(
            f"{entry_label} ({name})", entry
        )
        configs.append({
            "id": f"D1::{name}",
            "suite": "D1",
            "name": name,
            "is_negative_control": negative,
            "auc": auc,
            "ci95": [low, high],
            "bootstrap_degenerate_resamples": degenerate,
        })
    _require(
        negative_controls == EXPECTED_D1_NEGATIVE_CONTROLS,
        f"{label}: expected {EXPECTED_D1_NEGATIVE_CONTROLS} site-occupancy "
        f"negative controls, got {negative_controls}",
    )
    return configs


def _validate_d2(label: str, payload: object, condition: str, context: dict) -> list[dict]:
    result = _validate_common(label, payload, condition, context, D2_RESULT_SCHEMA)
    primary = context["primary_confirmation"]
    _require(
        result.get("development_only") is False,
        f"{label}: development_only must be false",
    )
    _require(
        result.get("confirmation_only") is primary,
        f"{label}: confirmation_only is inconsistent with primary_confirmation",
    )
    _require(
        result.get("exploratory") is (not primary),
        f"{label}: exploratory is inconsistent with primary_confirmation",
    )
    _require(result.get("script") == D2_SCRIPT_REL, f"{label}: unexpected script field")
    expected_script_sha = sha256_file(ROOT / D2_SCRIPT_REL)
    _require(
        result.get("script_sha256") == expected_script_sha,
        f"{label}: D2 result was produced by a different script revision",
    )
    _require(
        result.get("n_rows") == 2 * len(CLIPS)
        and result.get("n_sources") == len(CLIPS),
        f"{label}: row/source counts do not match six paired clips",
    )
    evaluation = result.get("evaluation")
    _require(isinstance(evaluation, dict), f"{label}: missing evaluation metadata")
    _validate_bootstrap(label, evaluation.get("bootstrap"))

    expected_names = morphology_names()
    _require(
        len(expected_names) == EXPECTED_D2_UNIVARIATE,
        f"{label}: frozen morphology feature count changed",
    )
    feature_names = result.get("feature_names")
    _require(
        isinstance(feature_names, list)
        and len(feature_names) == EXPECTED_D2_UNIVARIATE
        and set(feature_names) == set(expected_names),
        f"{label}: feature_names differ from the frozen D2 morphology list",
    )
    univariate = result.get("univariate")
    models = result.get("models")
    _require(
        isinstance(univariate, list) and len(univariate) == EXPECTED_D2_UNIVARIATE,
        f"{label}: expected {EXPECTED_D2_UNIVARIATE} univariate features, "
        f"got {len(univariate) if isinstance(univariate, list) else type(univariate).__name__}",
    )
    _require(
        isinstance(models, list) and len(models) == EXPECTED_D2_LOGISTIC,
        f"{label}: expected {EXPECTED_D2_LOGISTIC} morphology logistic models, "
        f"got {len(models) if isinstance(models, list) else type(models).__name__}",
    )

    configs: list[dict] = []
    seen_uni: set[str] = set()
    for index, entry in enumerate(univariate):
        entry_label = f"{label}.univariate[{index}]"
        _require(isinstance(entry, dict), f"{entry_label}: not an object")
        name = entry.get("name")
        _require(
            isinstance(name, str) and name in expected_names,
            f"{entry_label}: unknown morphology feature {name!r}",
        )
        _require(name not in seen_uni, f"{label}: duplicate univariate feature {name!r}")
        seen_uni.add(name)
        raw_auc = _auc(f"{entry_label} ({name}).auc", entry.get("auc"))
        directed_auc = _auc(
            f"{entry_label} ({name}).direction_auc", entry.get("direction_auc")
        )
        directed = max(raw_auc, 1.0 - raw_auc)
        _require(
            abs(directed_auc - directed) <= 1e-12,
            f"{entry_label} ({name}): direction_auc {directed_auc} != "
            f"max(AUC, 1-AUC) {directed}",
        )
        low, high, degenerate = _validate_interval(
            f"{entry_label} ({name})", entry
        )
        configs.append({
            "id": f"D2::univariate::{name}",
            "suite": "D2_univariate",
            "name": name,
            "is_negative_control": False,
            "auc": directed_auc,
            "ci95": [low, high],
            "bootstrap_degenerate_resamples": degenerate,
        })
    _require(
        seen_uni == set(expected_names),
        f"{label}: univariate results do not cover every frozen morphology feature",
    )

    seen_models: set[str] = set()
    seen_c: list[float] = []
    for index, entry in enumerate(models):
        entry_label = f"{label}.models[{index}]"
        _require(isinstance(entry, dict), f"{entry_label}: not an object")
        name = entry.get("model")
        _require(
            isinstance(name, str) and bool(name),
            f"{entry_label}: missing morphology model name",
        )
        _require(name not in seen_models, f"{label}: duplicate morphology model {name!r}")
        seen_models.add(name)
        c_value = entry.get("C")
        _require(
            not isinstance(c_value, bool)
            and isinstance(c_value, (int, float))
            and float(c_value) in C_GRID,
            f"{entry_label} ({name}): unexpected C value {c_value!r}",
        )
        seen_c.append(float(c_value))
        auc = _auc(f"{entry_label} ({name}).pooled_oof_roc_auc",
                   entry.get("pooled_oof_roc_auc"))
        low, high, degenerate = _validate_interval(
            f"{entry_label} ({name})", entry
        )
        configs.append({
            "id": f"D2::logistic::{name}",
            "suite": "D2_logistic",
            "name": name,
            "is_negative_control": False,
            "auc": auc,
            "ci95": [low, high],
            "bootstrap_degenerate_resamples": degenerate,
        })
    _require(
        set(seen_c) == set(C_GRID),
        f"{label}: morphology logistic C values {sorted(seen_c)} != {list(C_GRID)}",
    )
    return configs


def _read_json(label: str, path: Path) -> dict:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{label}: invalid JSON in {path}: {exc}") from exc
    _require(isinstance(payload, dict), f"{label}: top-level JSON is not an object")
    return payload


def _decision(primary: bool, role: str, worst_auc: float) -> dict:
    hard_met = worst_auc <= HARD_DETECTOR_TARGET_MAX_AUC
    aim_met = worst_auc <= STRONGER_RESEARCH_AIM_MAX_AUC
    if primary:
        verdict_scope = "primary-confirmation"
        confirmation_verdict = "PASS" if hard_met else "FAIL"
        verdict = confirmation_verdict
        outcome = "hard detector target met" if hard_met else "hard detector target FAILED"
        interpretation = (
            f"Primary confirmation of the pre-registered frozen detector suite: "
            f"{outcome} (worst-of-{EXPECTED_TOTAL_CONFIGS} pooled ROC AUC = "
            f"{worst_auc:.6f}; hard target <= {HARD_DETECTOR_TARGET_MAX_AUC:.3f}; "
            f"stronger research aim <= {STRONGER_RESEARCH_AIM_MAX_AUC:.3f} "
            f"{'met' if aim_met else 'not met'})."
        )
    else:
        verdict_scope = "exploratory"
        confirmation_verdict = None
        verdict = (
            "EXPLORATORY_TARGET_MET" if hard_met
            else "EXPLORATORY_TARGET_NOT_MET"
        )
        interpretation = (
            f"Exploratory arm ({role}); NOT a primary confirmation. Worst-of-"
            f"{EXPECTED_TOTAL_CONFIGS} pooled ROC AUC = {worst_auc:.6f}; hard "
            f"target <= {HARD_DETECTOR_TARGET_MAX_AUC:.3f} "
            f"{'met' if hard_met else 'not met'}; stronger research aim <= "
            f"{STRONGER_RESEARCH_AIM_MAX_AUC:.3f} {'met' if aim_met else 'not met'}."
        )
    return {
        "hard_detector_target_met": hard_met,
        "stronger_research_aim_met": aim_met,
        "primary_confirmation": primary,
        "role": role,
        "verdict_scope": verdict_scope,
        "confirmation_verdict": confirmation_verdict,
        "verdict": verdict,
        "interpretation": interpretation,
    }


def evaluate_condition(condition: str, root: Path = ROOT) -> tuple[dict, Path]:
    """Combine D1 and D2 for one condition and write its summary JSON."""

    context = load_condition(condition, root, verify_files=False)
    condition_root = (
        root / "outputs" / "i2_broad_followup" / "conditions" / condition
    )
    d1_path = condition_root / "detector_legacy" / "evidence" / D1_FILENAME
    d2_path = condition_root / "detector_morphology" / "evidence" / D2_FILENAME
    missing = [
        rel(path, root) for path in (d1_path, d2_path) if not path.is_file()
    ]
    if missing:
        raise IncompleteConditionError(
            f"{condition}: missing detector evidence: {', '.join(missing)}"
        )
    d1_sha = sha256_file(d1_path)
    d2_sha = sha256_file(d2_path)
    d1_payload = _read_json(f"{condition}/D1", d1_path)
    d2_payload = _read_json(f"{condition}/D2", d2_path)
    d1_configs = _validate_d1(f"{condition}/D1", d1_payload, condition, context)
    d2_configs = _validate_d2(f"{condition}/D2", d2_payload, condition, context)
    all_configs = d1_configs + d2_configs
    ids = [item["id"] for item in all_configs]
    _require(
        len(set(ids)) == len(ids),
        f"{condition}: duplicate configuration ids across D1 and D2",
    )
    _require(
        len(all_configs) == EXPECTED_TOTAL_CONFIGS,
        f"{condition}: expected {EXPECTED_TOTAL_CONFIGS} total configurations, "
        f"got {len(all_configs)}",
    )

    # The strongest detector is the worst case for the defence: the frozen
    # hard target requires every declared configuration to have AUC <= 0.700.
    worst_auc = max(item["auc"] for item in all_configs)
    worst_items = [item for item in all_configs if item["auc"] == worst_auc]
    signal_items = [item for item in all_configs if not item["is_negative_control"]]
    _require(bool(signal_items), f"{condition}: no non-negative-control configurations")
    signal_worst_auc = max(item["auc"] for item in signal_items)
    signal_worst_ids = [
        item["id"] for item in signal_items if item["auc"] == signal_worst_auc
    ]
    primary = context["primary_confirmation"]
    role = context["role"]
    decision = _decision(primary, role, worst_auc)
    summary = {
        "schema": SUMMARY_SCHEMA,
        "created_at_utc": now_utc(),
        "protocol": context["protocol_rel"],
        "protocol_sha256": context["protocol_sha256"],
        "condition": condition,
        "condition_definition": context["condition_definition"],
        "primary_confirmation": primary,
        "confirmation_only": primary,
        "exploratory": not primary,
        "role": role,
        "design": context["design"],
        "cost_mode": context["cost_mode"],
        "selector_mode": context["selector_mode"],
        "embedding_evidence": context["embedding_evidence_rel"],
        "embedding_evidence_sha256": context["embedding_evidence_sha256"],
        "holdout_manifest": context["holdout_manifest_rel"],
        "holdout_manifest_sha256": context["holdout_manifest_sha256"],
        "aggregator": AGGREGATOR_REL,
        "aggregator_sha256": sha256_file(Path(__file__).resolve()),
        "inputs": {
            "d1_legacy_results": {"path": rel(d1_path, root), "sha256": d1_sha},
            "d2_morphology_results": {"path": rel(d2_path, root), "sha256": d2_sha},
        },
        "rule": {
            "name": "worst-of-74 pooled ROC AUC (D1 + D2)",
            "comparison": "worst_auc <= threshold",
            "worst_auc": (
                "maximum pooled ROC AUC over all 74 declared configurations "
                "(strongest detector; worse for the defence)"
            ),
            "hard_detector_target_max_auc": HARD_DETECTOR_TARGET_MAX_AUC,
            "stronger_research_aim_max_auc": STRONGER_RESEARCH_AIM_MAX_AUC,
            "negative_controls_included": True,
        },
        "configuration_counts": {
            "d1": len(d1_configs),
            "d1_site_occupancy_negative_controls": sum(
                1 for item in d1_configs if item["is_negative_control"]
            ),
            "d2_univariate": sum(
                1 for item in d2_configs if item["suite"] == "D2_univariate"
            ),
            "d2_logistic": sum(
                1 for item in d2_configs if item["suite"] == "D2_logistic"
            ),
            "total": len(all_configs),
            "negative_controls": sum(
                1 for item in all_configs if item["is_negative_control"]
            ),
            "signal": len(signal_items),
        },
        "worst": {
            "auc": worst_auc,
            "configs": [item["id"] for item in worst_items],
            "is_negative_control": all(
                item["is_negative_control"] for item in worst_items
            ),
            "includes_negative_control": any(
                item["is_negative_control"] for item in worst_items
            ),
            "details": worst_items,
        },
        "worst_signal_excluding_negative_controls": {
            "auc": signal_worst_auc,
            "configs": signal_worst_ids,
            "note": (
                "Diagnostic only: maximum pooled ROC AUC among the 71 "
                "non-negative-control configurations. The pre-registered "
                "worst-of-74 rule includes every configuration, including the "
                "three site-occupancy negative controls."
            ),
        },
        "decision": decision,
        "configurations": all_configs,
    }
    out_path = condition_root / "evidence" / SUMMARY_FILENAME
    write_json(out_path, summary)
    return summary, out_path


def build_top_level(summaries: dict[str, dict], root: Path = ROOT) -> dict:
    """Build the overview once every condition has a combined summary."""

    missing = [condition for condition in CONDITIONS if condition not in summaries]
    _require(
        not missing,
        f"top-level summary requires all conditions; missing: {', '.join(missing)}",
    )
    primary_summary = summaries[PRIMARY_CONDITION]
    _require(
        primary_summary["primary_confirmation"] is True,
        "primary condition summary does not carry primary_confirmation=true",
    )
    condition_sections: dict[str, dict] = {}
    for condition in CONDITIONS:
        summary = summaries[condition]
        _require(
            summary["condition"] == condition,
            f"top-level condition key mismatch for {condition}",
        )
        expected_primary = condition == PRIMARY_CONDITION
        _require(
            summary["primary_confirmation"] is expected_primary,
            f"{condition}: primary_confirmation mismatch in top-level assembly",
        )
        combined_path = (
            root / "outputs" / "i2_broad_followup" / "conditions" / condition
            / "evidence" / SUMMARY_FILENAME
        )
        condition_sections[condition] = {
            "condition": condition,
            "role": summary["role"],
            "design": summary["design"],
            "cost_mode": summary["cost_mode"],
            "selector_mode": summary["selector_mode"],
            "primary_confirmation": summary["primary_confirmation"],
            "confirmation_only": summary["confirmation_only"],
            "exploratory": summary["exploratory"],
            "worst_auc": summary["worst"]["auc"],
            "worst_configs": summary["worst"]["configs"],
            "configuration_counts": summary["configuration_counts"],
            "hard_detector_target_met": summary["decision"]["hard_detector_target_met"],
            "stronger_research_aim_met": summary["decision"]["stronger_research_aim_met"],
            "verdict_scope": summary["decision"]["verdict_scope"],
            "confirmation_verdict": summary["decision"]["confirmation_verdict"],
            "verdict": summary["decision"]["verdict"],
            "interpretation": summary["decision"]["interpretation"],
            "combined_evidence": rel(combined_path, root),
            "combined_evidence_sha256": sha256_file(combined_path),
        }
    primary_section = condition_sections[PRIMARY_CONDITION]
    return {
        "schema": TOP_LEVEL_SCHEMA,
        "created_at_utc": now_utc(),
        "protocol": primary_summary["protocol"],
        "protocol_sha256": primary_summary["protocol_sha256"],
        "aggregator": AGGREGATOR_REL,
        "aggregator_sha256": sha256_file(Path(__file__).resolve()),
        "all_conditions_complete": True,
        "expected_conditions": list(CONDITIONS),
        "primary_condition": PRIMARY_CONDITION,
        "primary_verdict_scope": "primary-confirmation",
        "primary_confirmation_verdict": primary_section["confirmation_verdict"],
        "primary_result": {
            "condition": PRIMARY_CONDITION,
            "role": primary_section["role"],
            "primary_confirmation": True,
            "worst_auc": primary_section["worst_auc"],
            "worst_configs": primary_section["worst_configs"],
            "hard_detector_target_met": primary_section["hard_detector_target_met"],
            "stronger_research_aim_met": primary_section["stronger_research_aim_met"],
            "verdict_scope": primary_section["verdict_scope"],
            "confirmation_verdict": primary_section["confirmation_verdict"],
            "verdict": primary_section["verdict"],
            "interpretation": primary_section["interpretation"],
            "combined_evidence": primary_section["combined_evidence"],
            "combined_evidence_sha256": primary_section["combined_evidence_sha256"],
        },
        "conditions": condition_sections,
    }


def top_level_path(root: Path = ROOT) -> Path:
    return (
        root / "outputs" / "i2_broad_followup" / "evidence"
        / SUMMARY_FILENAME
    )


def write_top_level(
    summaries: dict[str, dict], root: Path = ROOT
) -> tuple[dict, Path]:
    """Build and write the overview when all four conditions are complete."""

    overview = build_top_level(summaries, root)
    path = top_level_path(root)
    write_json(path, overview)
    return overview, path


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Combine frozen D1 legacy and D2 morphology detector results into "
            "the pre-registered worst-of-74 broad-pool summary."
        )
    )
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument(
        "--condition", choices=CONDITIONS,
        help=(
            f"Condition to summarize (default: {PRIMARY_CONDITION}). Writes only "
            "the per-condition summary."
        ),
    )
    selection.add_argument(
        "--all-conditions", action="store_true",
        help=(
            "Summarize all four conditions; write the top-level overview only "
            "when every condition has complete, consistent detector evidence."
        ),
    )
    args = parser.parse_args()

    if args.all_conditions:
        summaries: dict[str, dict] = {}
        failures: dict[str, str] = {}
        for condition in CONDITIONS:
            try:
                summary, path = evaluate_condition(condition, ROOT)
            except Exception as exc:  # pragma: no cover - CLI diagnostic path
                failures[condition] = f"{type(exc).__name__}: {exc}"
                print(
                    f"ERROR {condition}: {failures[condition]}",
                    file=sys.stderr, flush=True,
                )
                continue
            summaries[condition] = summary
            print(
                f"combined detector summary ({condition}, "
                f"primary={summary['primary_confirmation']}, "
                f"worst_auc={summary['worst']['auc']:.6f}, "
                f"verdict={summary['decision']['verdict']}): "
                f"{rel(path, ROOT)}",
                flush=True,
            )
        if failures:
            print(
                "top-level summary not written; incomplete or invalid conditions: "
                + ", ".join(failures),
                file=sys.stderr, flush=True,
            )
            return 2
        overview, overview_path = write_top_level(summaries, ROOT)
        print(json.dumps({
            "all_conditions_complete": True,
            "primary_confirmation_verdict": overview["primary_confirmation_verdict"],
            "primary_worst_auc": overview["primary_result"]["worst_auc"],
            "top_level_evidence": rel(overview_path, ROOT),
        }, indent=2))
        return 0

    condition = args.condition or PRIMARY_CONDITION
    try:
        summary, path = evaluate_condition(condition, ROOT)
    except Exception as exc:  # pragma: no cover - CLI diagnostic path
        print(f"ERROR {condition}: {type(exc).__name__}: {exc}",
              file=sys.stderr, flush=True)
        return 2
    print(json.dumps({
        "condition": condition,
        "role": summary["role"],
        "primary_confirmation": summary["primary_confirmation"],
        "confirmation_only": summary["confirmation_only"],
        "exploratory": summary["exploratory"],
        "configuration_counts": summary["configuration_counts"],
        "worst": summary["worst"],
        "worst_signal_excluding_negative_controls":
            summary["worst_signal_excluding_negative_controls"],
        "decision": summary["decision"],
        "combined_evidence": rel(path, ROOT),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

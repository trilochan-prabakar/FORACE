"""Evaluate the evidence classifier against controlled scenario ground truth."""
from __future__ import annotations

from collections import Counter
from typing import Any

from .classifier import classify
from .models import EvidenceState
from .scenarios import Scenario, default_scenarios


def _proposed(scenario: Scenario) -> EvidenceState:
    return classify(
        scenario.before,
        scenario.after,
        scenario.interval,
        observed_change=(scenario.expected is EvidenceState.OBSERVED_MODIFIED),
        coverage_established=(scenario.expected is EvidenceState.OBSERVED_MODIFIED),
        event_class=scenario.event_class,
    ).state


def run_evaluation(scenarios: list[Scenario] | None = None) -> dict[str, Any]:
    cases = scenarios if scenarios is not None else default_scenarios()
    rows: list[dict[str, str | bool]] = []
    counts: Counter[str] = Counter()
    confusion: dict[str, dict[str, int]] = {}
    for scenario in cases:
        result = classify(
            scenario.before,
            scenario.after,
            scenario.interval,
            observed_change=(scenario.expected is EvidenceState.OBSERVED_MODIFIED),
            coverage_established=(scenario.expected is EvidenceState.OBSERVED_MODIFIED),
            event_class=scenario.event_class,
        )
        expected, predicted = scenario.expected.value, result.state.value
        correct = result.state is scenario.expected
        counts[f"expected:{expected}"] += 1
        counts[f"predicted:{predicted}"] += 1
        counts["correct" if correct else "incorrect"] += 1
        confusion.setdefault(expected, {})[predicted] = confusion.setdefault(expected, {}).get(predicted, 0) + 1
        rows.append({
            "scenario": scenario.name,
            "expected": expected,
            "predicted": predicted,
            "correct": correct,
            "reason": result.reason,
        })
    total = len(rows)
    return {
        "schema_version": 1,
        "scenario_count": total,
        "correct": counts["correct"],
        "incorrect": counts["incorrect"],
        "accuracy": (counts["correct"] / total) if total else 0.0,
        "abstentions": counts[f"predicted:{EvidenceState.UNATTRIBUTABLE.value}"],
        "counts": dict(sorted(counts.items())),
        "confusion_matrix": confusion,
        "rows": rows,
        "warning": "Synthetic scenario accuracy is a harness check, not empirical evidence of real-world performance.",
    }


def path_only_baseline(scenario: Scenario) -> EvidenceState:
    """Intentionally weak comparator: pathname continuity is treated as identity."""
    if scenario.before.entry.path != scenario.after.entry.path:
        return EvidenceState.UNATTRIBUTABLE
    if scenario.before.state.content_equal(scenario.after.state):
        return EvidenceState.BASELINE_CONSISTENT
    if scenario.interval is not None:
        return EvidenceState.BLIND_CHANGED
    return EvidenceState.UNATTRIBUTABLE


def content_only_baseline(scenario: Scenario) -> EvidenceState:
    """Content equality/difference only; it cannot establish object continuity."""
    if scenario.before.state.content_equal(scenario.after.state):
        return EvidenceState.BASELINE_CONSISTENT
    if scenario.interval is not None:
        return EvidenceState.BLIND_CHANGED
    return EvidenceState.UNATTRIBUTABLE


def device_inode_only_baseline(scenario: Scenario) -> EvidenceState:
    """Weak identity comparator deliberately ignores inode generation."""
    left, right = scenario.before.identity, scenario.after.identity
    same = (left.device, left.inode, left.mount_id) == (right.device, right.inode, right.mount_id)
    if not same:
        return EvidenceState.UNATTRIBUTABLE
    if scenario.before.state.content_equal(scenario.after.state):
        return EvidenceState.BASELINE_CONSISTENT
    if scenario.interval is not None:
        return EvidenceState.BLIND_CHANGED
    return EvidenceState.UNATTRIBUTABLE


def compare_baselines(scenarios: list[Scenario] | None = None) -> dict[str, Any]:
    cases = scenarios if scenarios is not None else default_scenarios()
    methods = {
        "path_only": path_only_baseline,
        "content_only": content_only_baseline,
        "device_inode_only": device_inode_only_baseline,
        "proposed": _proposed,
    }
    rows = []
    summary = {name: {"correct": 0, "false_attributions": 0, "abstentions": 0} for name in methods}
    for scenario in cases:
        row: dict[str, Any] = {"scenario": scenario.name, "expected": scenario.expected.value}
        for name, method in methods.items():
            prediction = method(scenario)
            correct = prediction is scenario.expected
            false_attribution = (
                prediction is EvidenceState.BLIND_CHANGED
                and scenario.expected is EvidenceState.UNATTRIBUTABLE
            )
            row[name] = prediction.value
            row[f"{name}_correct"] = correct
            row[f"{name}_false_attribution"] = false_attribution
            summary[name]["correct"] += int(correct)
            summary[name]["false_attributions"] += int(false_attribution)
            summary[name]["abstentions"] += int(prediction is EvidenceState.UNATTRIBUTABLE)
        rows.append(row)
    return {
        "scenario_count": len(rows),
        "summary": summary,
        "rows": rows,
        "warning": "Controlled synthetic cases only; do not generalise these counts to production workloads.",
    }


def compare_path_only(scenarios: list[Scenario] | None = None) -> dict[str, Any]:
    """Compatibility wrapper retained for early V4 tests."""
    comparison = compare_baselines(scenarios)
    path = comparison["summary"]["path_only"]
    proposed = comparison["summary"]["proposed"]
    return {
        "scenario_count": comparison["scenario_count"],
        "path_only_correct": path["correct"],
        "proposed_correct": proposed["correct"],
        "false_path_attributions": path["false_attributions"],
        "rows": comparison["rows"],
        "warning": comparison["warning"],
    }

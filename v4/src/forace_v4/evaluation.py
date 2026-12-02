"""Evaluate the evidence classifier against controlled scenario ground truth."""
from __future__ import annotations

from collections import Counter
from typing import Any

from .classifier import classify
from .models import EvidenceState
from .scenarios import Scenario, default_scenarios


def run_evaluation(scenarios: list[Scenario] | None = None) -> dict[str, Any]:
    cases = scenarios if scenarios is not None else default_scenarios()
    rows: list[dict[str, str | bool]] = []
    counts: Counter[str] = Counter()
    for scenario in cases:
        result = classify(
            scenario.before,
            scenario.after,
            scenario.interval,
            observed_change=(scenario.expected is EvidenceState.OBSERVED_MODIFIED),
            coverage_established=(scenario.expected is EvidenceState.OBSERVED_MODIFIED),
        )
        correct = result.state is scenario.expected
        counts[f"expected:{scenario.expected.value}"] += 1
        counts[f"predicted:{result.state.value}"] += 1
        counts["correct" if correct else "incorrect"] += 1
        rows.append({
            "scenario": scenario.name,
            "expected": scenario.expected.value,
            "predicted": result.state.value,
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
        "counts": dict(sorted(counts.items())),
        "rows": rows,
        "warning": "Synthetic scenario accuracy is a harness check, not empirical evidence of real-world performance.",
    }


def path_only_baseline(scenario: Scenario) -> EvidenceState:
    """Intentionally weak comparator: unchanged path is treated as same object."""
    if scenario.before.entry.path != scenario.after.entry.path:
        return EvidenceState.UNATTRIBUTABLE
    if scenario.before.state.content_equal(scenario.after.state):
        return EvidenceState.BASELINE_CONSISTENT
    if scenario.interval is not None:
        return EvidenceState.BLIND_CHANGED
    return EvidenceState.UNATTRIBUTABLE


def compare_path_only(scenarios: list[Scenario] | None = None) -> dict[str, Any]:
    cases = scenarios if scenarios is not None else default_scenarios()
    rows = []
    for scenario in cases:
        baseline = path_only_baseline(scenario)
        proposed = classify(
            scenario.before, scenario.after, scenario.interval,
            observed_change=(scenario.expected is EvidenceState.OBSERVED_MODIFIED),
            coverage_established=(scenario.expected is EvidenceState.OBSERVED_MODIFIED),
        ).state
        rows.append({
            "scenario": scenario.name,
            "expected": scenario.expected.value,
            "path_only": baseline.value,
            "proposed": proposed.value,
            "path_only_correct": baseline is scenario.expected,
            "proposed_correct": proposed is scenario.expected,
            "false_attribution_by_path_only": (
                baseline is EvidenceState.BLIND_CHANGED
                and scenario.expected is EvidenceState.UNATTRIBUTABLE
            ),
        })
    return {
        "scenario_count": len(rows),
        "path_only_correct": sum(r["path_only_correct"] for r in rows),
        "proposed_correct": sum(r["proposed_correct"] for r in rows),
        "false_path_attributions": sum(r["false_attribution_by_path_only"] for r in rows),
        "rows": rows,
        "warning": "Illustrative controlled cases only; do not generalise these counts to production workloads.",
    }

"""Inventory reconciliation with path-first and strong-identity rename matching."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .classifier import classify
from .models import Classification, CollectorInterval, CollectorStatus, FileObservation


@dataclass(frozen=True)
class ReconciliationItem:
    outcome: str
    before: FileObservation | None
    after: FileObservation | None
    classification: Classification | None
    reason: str


def _interval_candidates(
    before: FileObservation,
    after: FileObservation,
    intervals: Iterable[CollectorInterval],
    event_class: str | None,
) -> list[CollectorInterval]:
    from pathlib import PurePosixPath

    matches = []
    for interval in intervals:
        if interval.status not in (CollectorStatus.DEGRADED, CollectorStatus.LOST, CollectorStatus.UNKNOWN):
            continue
        if interval.start > after.observed_at or interval.end < before.observed_at:
            continue
        scope = PurePosixPath(interval.scope)
        try:
            PurePosixPath(before.entry.path).relative_to(scope)
            PurePosixPath(after.entry.path).relative_to(scope)
        except ValueError:
            continue
        if interval.covered_event_classes and event_class not in interval.covered_event_classes:
            continue
        matches.append(interval)
    return matches


def reconcile(
    before: Iterable[FileObservation],
    after: Iterable[FileObservation],
    intervals: Iterable[CollectorInterval] = (),
    *,
    event_class: str | None = None,
    observed_paths: set[str] | None = None,
    coverage_established: bool = False,
) -> list[ReconciliationItem]:
    """Pair namespace entries by path, then unique strong object identity.

    Same-path replacements are paired so the classifier can explicitly abstain.
    Renames are paired only when a strong identity appears exactly once on each
    unmatched side. Multiple hard-link candidates remain ambiguous.
    """
    old = list(before)
    new = list(after)
    old_by_path = {item.entry.path: item for item in old}
    new_by_path = {item.entry.path: item for item in new}
    paired: list[tuple[FileObservation, FileObservation]] = []
    used_old: set[int] = set()
    used_new: set[int] = set()

    for path in sorted(set(old_by_path) & set(new_by_path)):
        left, right = old_by_path[path], new_by_path[path]
        paired.append((left, right))
        used_old.add(id(left))
        used_new.add(id(right))

    remaining_old = [item for item in old if id(item) not in used_old]
    remaining_new = [item for item in new if id(item) not in used_new]
    old_groups: dict[tuple, list[FileObservation]] = {}
    new_groups: dict[tuple, list[FileObservation]] = {}
    for item in remaining_old:
        key = item.identity.continuity_key()
        if key is not None:
            old_groups.setdefault(key, []).append(item)
    for item in remaining_new:
        key = item.identity.continuity_key()
        if key is not None:
            new_groups.setdefault(key, []).append(item)

    ambiguous_old: set[int] = set()
    ambiguous_new: set[int] = set()
    for key in set(old_groups) | set(new_groups):
        lefts, rights = old_groups.get(key, []), new_groups.get(key, [])
        if len(lefts) == 1 and len(rights) == 1:
            paired.append((lefts[0], rights[0]))
            used_old.add(id(lefts[0]))
            used_new.add(id(rights[0]))
        elif lefts and rights:
            ambiguous_old.update(id(item) for item in lefts)
            ambiguous_new.update(id(item) for item in rights)

    results: list[ReconciliationItem] = []
    all_intervals = list(intervals)
    for left, right in paired:
        candidates = _interval_candidates(left, right, all_intervals, event_class)
        interval = candidates[0] if len(candidates) == 1 else None
        directly_observed = bool(observed_paths and (left.entry.path in observed_paths or right.entry.path in observed_paths))\n        result = classify(\n            left, right, interval,\n            observed_change=directly_observed and coverage_established,\n            coverage_established=coverage_established,\n            event_class=event_class,\n        )
        reason = "paired by namespace path" if left.entry.path == right.entry.path else "paired by unique strong object identity"
        if len(candidates) > 1:
            reason += "; multiple collector intervals overlap, so no interval was selected"
        results.append(ReconciliationItem("paired", left, right, result, reason))

    for item in old:
        if id(item) in used_old:
            continue
        if id(item) in ambiguous_old:
            results.append(ReconciliationItem("ambiguous_identity", item, None, None, "multiple post-gap namespace entries share this object identity"))
        else:
            results.append(ReconciliationItem("missing_after", item, None, None, "no post-gap entry could be paired; deletion is not inferred without additional evidence"))

    for item in new:
        if id(item) in used_new:
            continue
        if id(item) in ambiguous_new:
            results.append(ReconciliationItem("ambiguous_identity", None, item, None, "multiple pre-gap namespace entries share this object identity"))
        else:
            results.append(ReconciliationItem("new_after", None, item, None, "no pre-gap entry could be paired; creation is not attributed to the blind interval"))

    return sorted(results, key=lambda item: (
        item.after.entry.path if item.after else item.before.entry.path if item.before else ""
    ))

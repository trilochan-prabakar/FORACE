"""Conservative per-object evidence classification."""
from __future__ import annotations

from pathlib import PurePosixPath

from .models import (
    Classification, CollectorInterval, CollectorStatus, EvidenceState,
    FileObservation,
)


def _same_object(before: FileObservation, after: FileObservation) -> bool:
    left = before.identity.continuity_key()
    right = after.identity.continuity_key()
    return left is not None and right is not None and left == right


def _interval_applies(
    interval: CollectorInterval | None,
    before: FileObservation,
    after: FileObservation,
    event_class: str | None,
) -> bool:
    if interval is None:
        return False
    if not (interval.start <= after.observed_at and interval.end >= before.observed_at):
        return False
    # The interval must cover the relevant namespace scope.
    scope = PurePosixPath(interval.scope)
    path = PurePosixPath(after.entry.path)
    try:
        path.relative_to(scope)
    except ValueError:
        return False
    # If the collector supplied an event-class coverage list, require an
    # explicit match. An omitted event class cannot be guessed.
    if interval.covered_event_classes:
        if event_class is None or event_class not in interval.covered_event_classes:
            return False
    return interval.status in (
        CollectorStatus.DEGRADED, CollectorStatus.LOST, CollectorStatus.UNKNOWN
    )


def classify(
    before: FileObservation,
    after: FileObservation,
    interval: CollectorInterval | None,
    *,
    observed_change: bool = False,
    coverage_established: bool = False,
    event_class: str | None = None,
) -> Classification:
    """Classify one pre/post pair without inventing actor or operation data.

    A blind interval is usable only when it overlaps the observation window,
    covers the observed path scope, and (when specified) covers the event class.
    Unknown identity generation forces abstention across observations.
    """
    if not before.verified or not after.verified:
        return Classification(
            EvidenceState.UNATTRIBUTABLE, None,
            "one or both endpoint observations are not verified",
            interval.interval_id if interval else None, None, None, "none",
            ("unverified endpoint",),
        )

    if after.observed_at < before.observed_at:
        return Classification(
            EvidenceState.UNATTRIBUTABLE, None,
            "observation timestamps are not chronological",
            interval.interval_id if interval else None, None, None, "none",
            ("invalid chronology",),
        )

    if not _same_object(before, after):
        return Classification(
            EvidenceState.UNATTRIBUTABLE, None,
            "object identity continuity is not established; path equality is insufficient",
            interval.interval_id if interval else None, None, None, "none",
            ("do not attach prior-object history",),
        )

    key = before.identity.continuity_key()
    content_changed = not before.state.content_equal(after.state)
    metadata_changed = not before.state.metadata_equal(after.state)
    blind_interval_applies = _interval_applies(interval, before, after, event_class)

    if observed_change and coverage_established:
        return Classification(
            EvidenceState.OBSERVED_MODIFIED, key,
            "change was directly observed while relevant collector coverage was established",
            interval.interval_id if blind_interval_applies and interval else None,
            content_changed, metadata_changed, "high",
            ("actor attribution requires independent evidence",),
        )

    if blind_interval_applies:
        if content_changed or metadata_changed:
            return Classification(
                EvidenceState.BLIND_CHANGED, key,
                "same object is established and verified endpoint state differs across a recorded, applicable blind interval",
                interval.interval_id if interval else None,
                content_changed, metadata_changed, "bounded_interval",
                ("no exact operation or change time inferred", "no actor inferred"),
            )
        return Classification(
            EvidenceState.BASELINE_CONSISTENT, key,
            "same object has matching verified endpoint state across the blind interval",
            interval.interval_id if interval else None,
            False, False, "endpoint_only",
            ("intermediate change-and-revert cannot be excluded",),
        )

    if content_changed or metadata_changed:
        return Classification(
            EvidenceState.UNATTRIBUTABLE, key,
            "endpoint divergence exists but no applicable blind interval or observed event explains it",
            interval.interval_id if interval else None,
            content_changed, metadata_changed, "low",
            ("do not infer an unobserved event",),
        )

    return Classification(
        EvidenceState.BASELINE_CONSISTENT, key,
        "same identified object has matching verified endpoint state",
        interval.interval_id if interval else None,
        False, False, "endpoint_only",
        ("endpoint equality does not prove absence of intermediate activity",),
    )

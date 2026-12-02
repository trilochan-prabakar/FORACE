"""Explicit collector-health interval lifecycle."""
from __future__ import annotations

from dataclasses import dataclass

from .models import CollectorInterval, CollectorStatus, LossReason


@dataclass
class CollectorHealthTracker:
    source_id: str
    scope: str
    covered_event_classes: tuple[str, ...] = ()
    _active_start: float | None = None
    _active_id: str | None = None
    _active_status: CollectorStatus | None = None
    _active_reason: LossReason | None = None
    _evidence_ref: str | None = None

    def begin_gap(
        self,
        *,
        interval_id: str,
        start: float,
        status: CollectorStatus,
        reason: LossReason,
        evidence_ref: str | None = None,
    ) -> None:
        if status not in (CollectorStatus.DEGRADED, CollectorStatus.LOST, CollectorStatus.UNKNOWN):
            raise ValueError("a blind interval must be degraded, lost, or unknown")
        if self._active_start is not None:
            raise RuntimeError("a collector blind interval is already active")
        self._active_start = start
        self._active_id = interval_id
        self._active_status = status
        self._active_reason = reason
        self._evidence_ref = evidence_ref

    def end_gap(self, end: float) -> CollectorInterval:
        if self._active_start is None or self._active_id is None or self._active_status is None:
            raise RuntimeError("no active collector blind interval")
        if end < self._active_start:
            raise ValueError("gap end precedes gap start")
        interval = CollectorInterval(
            interval_id=self._active_id,
            start=self._active_start,
            end=end,
            status=self._active_status,
            reason=self._active_reason,
            source_id=self.source_id,
            scope=self.scope,
            covered_event_classes=self.covered_event_classes,
            evidence_ref=self._evidence_ref,
        )
        self._active_start = None
        self._active_id = None
        self._active_status = None
        self._active_reason = None
        self._evidence_ref = None
        return interval

    @property
    def gap_active(self) -> bool:
        return self._active_start is not None

"""Deterministic bounded-queue telemetry-loss simulator."""
from __future__ import annotations

from dataclasses import dataclass
import random
from typing import Iterable

from .models import CollectorInterval, CollectorStatus, LossReason


@dataclass(frozen=True)
class TelemetryEvent:
    sequence: int
    timestamp: float
    path: str
    event_class: str
    action: str


@dataclass(frozen=True)
class TelemetrySimulation:
    delivered: tuple[TelemetryEvent, ...]
    dropped: tuple[TelemetryEvent, ...]
    intervals: tuple[CollectorInterval, ...]
    queue_capacity: int
    drain_every: int


def simulate_bounded_queue(
    events: Iterable[TelemetryEvent],
    *,
    queue_capacity: int,
    drain_every: int,
    scope: str,
    source_id: str = "synthetic-bounded-queue",
) -> TelemetrySimulation:
    """Model a finite event queue drained in fixed batches.

    Events arriving while the queue is full are dropped. The resulting interval
    begins at the first dropped event and ends when the simulated queue drains.
    This is a controlled model, not a claim that every kernel collector behaves
    identically.
    """
    if queue_capacity < 1 or drain_every < 1:
        raise ValueError("queue_capacity and drain_every must be positive")
    ordered = list(events)
    if any(right.timestamp < left.timestamp for left, right in zip(ordered, ordered[1:])):
        raise ValueError("events must be ordered by nondecreasing timestamp")
    queue: list[TelemetryEvent] = []
    delivered: list[TelemetryEvent] = []
    dropped: list[TelemetryEvent] = []
    intervals: list[CollectorInterval] = []
    pending_start: float | None = None
    interval_number = 0

    def drain(end_time: float) -> None:
        nonlocal pending_start, interval_number
        delivered.extend(queue)
        queue.clear()
        if pending_start is not None:
            interval_number += 1
            intervals.append(CollectorInterval(
                interval_id=f"{source_id}-overflow-{interval_number}",
                start=pending_start,
                end=max(pending_start, end_time),
                status=CollectorStatus.LOST,
                reason=LossReason.QUEUE_OVERFLOW,
                source_id=source_id,
                scope=scope,
                covered_event_classes=("filesystem_state",),
                evidence_ref=f"simulated-queue-capacity:{queue_capacity};drain-every:{drain_every}",
            ))
            pending_start = None

    for index, event in enumerate(ordered, start=1):
        if len(queue) < queue_capacity:
            queue.append(event)
        else:
            dropped.append(event)
            if pending_start is None:
                pending_start = event.timestamp
        if index % drain_every == 0:
            drain(event.timestamp)

    if ordered:
        drain(ordered[-1].timestamp)
    return TelemetrySimulation(
        delivered=tuple(delivered),
        dropped=tuple(dropped),
        intervals=tuple(intervals),
        queue_capacity=queue_capacity,
        drain_every=drain_every,
    )



def generate_event_stream(count: int = 1000, seed: int = 7, scope: str = "/lab") -> list[TelemetryEvent]:
    """Generate a balanced, reproducible event stream for loss-injection tests."""
    if count < 1:
        raise ValueError("event count must be at least one")
    rng = random.Random(seed)
    classes = ("close_write", "attrib", "rename", "namespace")
    actions = {
        "close_write": "content_update",
        "attrib": "metadata_update",
        "rename": "rename",
        "namespace": "create_or_delete",
    }
    events = []
    for index in range(count):
        event_class = classes[index % len(classes)]
        path = f"{scope}/file-{rng.randrange(1, 51):03d}"
        events.append(TelemetryEvent(
            sequence=index,
            timestamp=1000.0 + index * 0.001,
            path=path,
            event_class=event_class,
            action=actions[event_class],
        ))
    return events

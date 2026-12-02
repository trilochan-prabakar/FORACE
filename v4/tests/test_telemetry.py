import pytest

from forace_v4.models import CollectorStatus, LossReason
from forace_v4.telemetry import (
    TelemetryEvent, generate_event_stream, simulate_bounded_queue,
)


def test_queue_overflow_is_explicit_and_intervals_close_on_drain():
    events = generate_event_stream(20, seed=4)
    result = simulate_bounded_queue(
        events, queue_capacity=2, drain_every=5, scope="/lab"
    )
    assert len(result.delivered) == 8
    assert len(result.dropped) == 12
    assert len(result.intervals) == 4
    assert all(item.status is CollectorStatus.LOST for item in result.intervals)
    assert all(item.reason is LossReason.QUEUE_OVERFLOW for item in result.intervals)
    assert result.intervals[0].start == result.dropped[0].timestamp


def test_no_overflow_when_queue_drains_before_capacity_is_exceeded():
    events = generate_event_stream(30, seed=9)
    result = simulate_bounded_queue(
        events, queue_capacity=5, drain_every=5, scope="/lab"
    )
    assert len(result.delivered) == 30
    assert not result.dropped
    assert not result.intervals


def test_simulator_rejects_invalid_capacity_and_order():
    with pytest.raises(ValueError):
        simulate_bounded_queue([], queue_capacity=0, drain_every=1, scope="/lab")
    unordered = [
        TelemetryEvent(1, 2.0, "/lab/a", "close_write", "write"),
        TelemetryEvent(2, 1.0, "/lab/a", "close_write", "write"),
    ]
    with pytest.raises(ValueError, match="ordered"):
        simulate_bounded_queue(unordered, queue_capacity=1, drain_every=1, scope="/lab")


def test_seeded_event_stream_is_reproducible():
    assert generate_event_stream(40, 123) == generate_event_stream(40, 123)

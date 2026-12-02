import pytest

from forace_v4.health import CollectorHealthTracker
from forace_v4.models import CollectorStatus, LossReason


def test_health_tracker_records_and_closes_gap():
    tracker = CollectorHealthTracker("watcher-1", "/lab", ("close_write",))
    tracker.begin_gap(
        interval_id="gap-1", start=10.0, status=CollectorStatus.LOST,
        reason=LossReason.QUEUE_OVERFLOW, evidence_ref="counter:overflow=4",
    )
    assert tracker.gap_active
    interval = tracker.end_gap(20.0)
    assert interval.start == 10.0
    assert interval.end == 20.0
    assert interval.reason is LossReason.QUEUE_OVERFLOW
    assert interval.covered_event_classes == ("close_write",)
    assert not tracker.gap_active


def test_tracker_rejects_nested_gap():
    tracker = CollectorHealthTracker("watcher-1", "/lab")
    tracker.begin_gap(interval_id="one", start=1, status=CollectorStatus.LOST, reason=LossReason.UNKNOWN)
    with pytest.raises(RuntimeError):
        tracker.begin_gap(interval_id="two", start=2, status=CollectorStatus.LOST, reason=LossReason.UNKNOWN)


def test_tracker_rejects_end_before_start():
    tracker = CollectorHealthTracker("watcher-1", "/lab")
    tracker.begin_gap(interval_id="one", start=5, status=CollectorStatus.LOST, reason=LossReason.UNKNOWN)
    with pytest.raises(ValueError):
        tracker.end_gap(4)

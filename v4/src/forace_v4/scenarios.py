"""Portable synthetic scenarios for repeatable classifier experiments."""
from __future__ import annotations

from dataclasses import dataclass

from .models import (
    CollectorInterval, CollectorStatus, EvidenceState, FileObservation,
    FileState, LossReason, NamespaceEntry, ObjectIdentity,
)


@dataclass(frozen=True)
class Scenario:
    name: str
    before: FileObservation
    after: FileObservation
    interval: CollectorInterval | None
    expected: EvidenceState
    description: str
    event_class: str = "close_write"


def _obs(path: str, *, inode: int, generation: int | None, digest: str,
         at: float, mode: int = 0o600, size: int = 10) -> FileObservation:
    ident = ObjectIdentity(device=2049, inode=inode, generation=generation, mount_id=1, filesystem="ext4")
    return FileObservation(
        observed_at=at,
        entry=NamespaceEntry(path, ident),
        state=FileState(digest, size, mode, 1_000_000_000, 1000, 1000),
        source="synthetic-ground-truth",
        verified=True,
    )


def default_scenarios() -> list[Scenario]:
    gap = CollectorInterval(
        interval_id="gap-overflow-001", start=10.0, end=20.0,
        status=CollectorStatus.LOST, reason=LossReason.QUEUE_OVERFLOW,
        source_id="synthetic-watcher", scope="/lab", covered_event_classes=("close_write", "attrib", "rename"),
        evidence_ref="scenario:queue-overflow",
    )
    no_gap = None
    return [
        Scenario("same-object-changed-in-gap", _obs("/lab/a", inode=10, generation=100, digest="a"*64, at=9),
                 _obs("/lab/a", inode=10, generation=100, digest="b"*64, at=21), gap,
                 EvidenceState.BLIND_CHANGED, "Same generation; content differs across known loss interval."),
        Scenario("same-object-unchanged-in-gap", _obs("/lab/b", inode=11, generation=101, digest="c"*64, at=9),
                 _obs("/lab/b", inode=11, generation=101, digest="c"*64, at=21), gap,
                 EvidenceState.BASELINE_CONSISTENT, "Same generation; endpoint content and metadata match."),
        Scenario("metadata-change-in-gap", _obs("/lab/meta", inode=16, generation=106, digest="m"*64, at=9),
                 _obs("/lab/meta", inode=16, generation=106, digest="m"*64, at=21, mode=0o644), gap,
                 EvidenceState.BLIND_CHANGED, "Same object and content; mode metadata differs across the gap.", event_class="attrib"),
        Scenario("same-object-renamed-in-gap", _obs("/lab/old-name", inode=17, generation=107, digest="n"*64, at=9),
                 _obs("/lab/new-name", inode=17, generation=107, digest="n"*64, at=21), gap,
                 EvidenceState.BASELINE_CONSISTENT, "Same identified object is observed under a different namespace path.", event_class="rename"),
        Scenario("path-replaced-new-generation", _obs("/lab/c", inode=12, generation=102, digest="d"*64, at=9),
                 _obs("/lab/c", inode=12, generation=103, digest="e"*64, at=21), gap,
                 EvidenceState.UNATTRIBUTABLE, "Same path and inode number but different generation."),
        Scenario("generation-unavailable", _obs("/lab/d", inode=13, generation=None, digest="f"*64, at=9),
                 _obs("/lab/d", inode=13, generation=None, digest="0"*64, at=21), gap,
                 EvidenceState.UNATTRIBUTABLE, "Device/inode without generation is not accepted as durable continuity."),
        Scenario("divergence-without-known-gap", _obs("/lab/e", inode=14, generation=104, digest="1"*64, at=9),
                 _obs("/lab/e", inode=14, generation=104, digest="2"*64, at=21), no_gap,
                 EvidenceState.UNATTRIBUTABLE, "Divergence without observed event or supported blind interval."),
        Scenario("intermediate-change-and-revert", _obs("/lab/revert", inode=18, generation=108, digest="r"*64, at=9),
                 _obs("/lab/revert", inode=18, generation=108, digest="r"*64, at=21), gap,
                 EvidenceState.BASELINE_CONSISTENT, "Ground truth contains an intermediate change and reversion; endpoints alone cannot reveal it."),
        Scenario("observed-change-with-coverage", _obs("/lab/f", inode=15, generation=105, digest="3"*64, at=9),
                 _obs("/lab/f", inode=15, generation=105, digest="4"*64, at=21), no_gap,
                 EvidenceState.OBSERVED_MODIFIED, "The harness separately supplies a directly observed event."),
    ]

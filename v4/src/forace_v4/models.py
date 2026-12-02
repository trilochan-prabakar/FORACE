"""Core immutable data models for the FORACE V4 evidence pipeline."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any


class EvidenceState(str, Enum):
    OBSERVED_MODIFIED = "observed_modified"
    BASELINE_CONSISTENT = "baseline_consistent"
    BLIND_CHANGED = "blind_changed"
    UNATTRIBUTABLE = "unattributable"


class CollectorStatus(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    LOST = "lost"
    UNKNOWN = "unknown"


class LossReason(str, Enum):
    QUEUE_OVERFLOW = "queue_overflow"
    COLLECTOR_RESTART = "collector_restart"
    SCAN_PAUSE = "scan_pause"
    RING_BUFFER_LOSS = "ring_buffer_loss"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ObjectIdentity:
    """Identity of an underlying filesystem object, not a pathname.

    generation=None means durable continuity is not established by this
    identity tuple. mount_id is optional because not all platforms expose it.
    """
    device: int
    inode: int
    generation: int | None
    mount_id: int | None = None
    filesystem: str = "unknown"

    @property
    def strong(self) -> bool:
        return self.generation is not None

    def continuity_key(self) -> tuple[Any, ...] | None:
        if not self.strong:
            return None
        return (self.filesystem, self.device, self.mount_id, self.inode, self.generation)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class NamespaceEntry:
    """A name/path binding to an object; hard links have distinct entries."""
    path: str
    object_identity: ObjectIdentity


@dataclass(frozen=True)
class FileState:
    sha256: str
    size: int
    mode: int
    mtime_ns: int
    uid: int | None = None
    gid: int | None = None
    ctime_ns: int | None = None

    def content_equal(self, other: "FileState") -> bool:
        return self.sha256 == other.sha256 and self.size == other.size

    def metadata_equal(self, other: "FileState") -> bool:
        return (
            self.mode == other.mode
            and self.mtime_ns == other.mtime_ns
            and self.uid == other.uid
            and self.gid == other.gid
            and self.ctime_ns == other.ctime_ns
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FileObservation:
    observed_at: float
    entry: NamespaceEntry
    state: FileState
    source: str = "synthetic"
    verified: bool = True

    @property
    def identity(self) -> ObjectIdentity:
        return self.entry.object_identity


@dataclass(frozen=True)
class CollectorInterval:
    interval_id: str
    start: float
    end: float
    status: CollectorStatus
    reason: LossReason | None
    source_id: str
    scope: str
    covered_event_classes: tuple[str, ...] = ()
    evidence_ref: str | None = None

    def __post_init__(self) -> None:
        if self.end < self.start:
            raise ValueError("collector interval end must not precede start")
        if self.status in (CollectorStatus.DEGRADED, CollectorStatus.LOST) and self.reason is None:
            raise ValueError("degraded/lost intervals require an evidence-supported reason")
        if self.status is CollectorStatus.HEALTHY and self.reason is not None:
            raise ValueError("healthy intervals must not carry a loss reason")


@dataclass(frozen=True)
class Classification:
    state: EvidenceState
    object_key: tuple[Any, ...] | None
    reason: str
    interval_id: str | None
    changed_content: bool | None
    changed_metadata: bool | None
    confidence: str
    limitations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["state"] = self.state.value
        return result

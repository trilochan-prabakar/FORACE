"""Deterministic seeded synthetic dataset generator."""
from __future__ import annotations

import hashlib
import random

from .models import (
    CollectorInterval, CollectorStatus, EvidenceState, FileObservation,
    FileState, LossReason, NamespaceEntry, ObjectIdentity,
)
from .scenarios import Scenario


_CASES = (
    "blind_change",
    "blind_consistent",
    "metadata_change",
    "rename",
    "replacement",
    "weak_identity",
    "unexplained_divergence",
    "observed_change",
    "change_revert",
)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_scenarios(count: int = 1000, seed: int = 7) -> list[Scenario]:
    """Generate reproducible cases with balanced scenario families."""
    if count < 1:
        raise ValueError("count must be at least one")
    rng = random.Random(seed)
    generated = []
    for index in range(count):
        case = _CASES[index % len(_CASES)]
        scope = f"/synthetic/{index}"
        before_path = f"{scope}/file"
        after_path = before_path
        inode = rng.randint(1000, 2**31 - 1)
        generation_before = rng.randint(1, 2**31 - 1)
        generation_after = generation_before
        before_digest = _digest(f"{seed}:{index}:before")
        after_digest = before_digest
        before_mode = 0o600
        after_mode = before_mode
        expected = EvidenceState.BASELINE_CONSISTENT
        event_class = "close_write"
        gap = True

        if case == "blind_change":
            after_digest = _digest(f"{seed}:{index}:after")
            expected = EvidenceState.BLIND_CHANGED
        elif case == "metadata_change":
            after_mode = 0o644
            expected = EvidenceState.BLIND_CHANGED
            event_class = "attrib"
        elif case == "rename":
            after_path = f"{scope}/renamed"
            event_class = "rename"
        elif case == "replacement":
            generation_after += 1
            after_digest = _digest(f"{seed}:{index}:replacement")
            expected = EvidenceState.UNATTRIBUTABLE
        elif case == "weak_identity":
            generation_before = None
            generation_after = None
            after_digest = _digest(f"{seed}:{index}:weak")
            expected = EvidenceState.UNATTRIBUTABLE
        elif case == "unexplained_divergence":
            after_digest = _digest(f"{seed}:{index}:unexplained")
            expected = EvidenceState.UNATTRIBUTABLE
            gap = False
        elif case == "observed_change":
            after_digest = _digest(f"{seed}:{index}:observed")
            expected = EvidenceState.OBSERVED_MODIFIED
            gap = False
        elif case == "change_revert":
            expected = EvidenceState.BASELINE_CONSISTENT

        identity_before = ObjectIdentity(2049, inode, generation_before, 1, "ext4")
        identity_after = ObjectIdentity(2049, inode, generation_after, 1, "ext4")
        before = FileObservation(
            100.0,
            NamespaceEntry(before_path, identity_before),
            FileState(before_digest, 32, before_mode, 1_000_000_000, 1000, 1000),
            "generated-ground-truth",
            True,
        )
        after = FileObservation(
            130.0,
            NamespaceEntry(after_path, identity_after),
            FileState(after_digest, 32, after_mode, 1_000_000_000, 1000, 1000),
            "generated-ground-truth",
            True,
        )
        interval = None
        if gap:
            interval = CollectorInterval(
                interval_id=f"generated-gap-{index}",
                start=110.0,
                end=120.0,
                status=CollectorStatus.LOST,
                reason=LossReason.QUEUE_OVERFLOW,
                source_id="synthetic-generator",
                scope=scope,
                covered_event_classes=("close_write", "attrib", "rename"),
                evidence_ref=f"generated:{seed}:{index}:{case}",
            )
        generated.append(Scenario(
            name=f"generated-{index:06d}-{case}",
            before=before,
            after=after,
            interval=interval,
            expected=expected,
            description=f"Seeded synthetic scenario family: {case}",
            event_class=event_class,
        ))
    return generated

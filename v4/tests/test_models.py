import pytest

from forace_v4.models import (
    CollectorInterval, CollectorStatus, NamespaceEntry, ObjectIdentity,
)


def test_degraded_interval_requires_reason():
    with pytest.raises(ValueError):
        CollectorInterval("x", 1, 2, CollectorStatus.LOST, None, "collector", "/lab")


def test_interval_rejects_negative_duration():
    with pytest.raises(ValueError):
        CollectorInterval("x", 2, 1, CollectorStatus.HEALTHY, None, "collector", "/lab")


def test_object_identity_is_strong_only_with_generation():
    assert ObjectIdentity(1, 2, 3).strong
    assert not ObjectIdentity(1, 2, None).strong
    assert ObjectIdentity(1, 2, None).continuity_key() is None


def test_hardlink_paths_are_separate_entries_for_same_object():
    identity = ObjectIdentity(1, 99, 7, 2, "ext4")
    first = NamespaceEntry("/lab/a", identity)
    second = NamespaceEntry("/lab/b", identity)
    assert first.path != second.path
    assert first.object_identity.continuity_key() == second.object_identity.continuity_key()

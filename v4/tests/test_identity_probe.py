from forace_v4.identity_probe import probe_identity_reuse


def test_identity_probe_reports_bounded_run_and_cleans_up(tmp_path):
    result = probe_identity_reuse(tmp_path, iterations=12)
    assert result["iterations"] == 12
    assert result["unique_inode_numbers"] >= 1
    assert result["generation_available_observations"] <= 12
    assert not list(tmp_path.iterdir())


def test_identity_probe_rejects_invalid_iteration_count(tmp_path):
    try:
        probe_identity_reuse(tmp_path, iterations=0)
    except ValueError:
        pass
    else:
        raise AssertionError("zero iterations must be rejected")


def test_probe_does_not_count_missing_generation_as_a_match(tmp_path, monkeypatch):
    from forace_v4 import identity_probe
    from forace_v4.models import ObjectIdentity

    monkeypatch.setattr(
        identity_probe,
        "identity_from_fd",
        lambda fd: ObjectIdentity(1, 77, None, 1, "testfs"),
    )
    result = identity_probe.probe_identity_reuse(tmp_path, iterations=3)
    assert result["inode_reuse_observations"] == 2
    assert result["same_inode_same_generation_reuses"] == 0
    assert result["interpretation"] == "inode reuse was observed but generation was unavailable for comparison"


def test_probe_detects_repeated_generation_for_reused_inode(tmp_path, monkeypatch):
    from forace_v4 import identity_probe
    from forace_v4.models import ObjectIdentity

    generations = iter([100, 200, 100])
    monkeypatch.setattr(
        identity_probe,
        "identity_from_fd",
        lambda fd: ObjectIdentity(1, 77, next(generations), 1, "testfs"),
    )
    result = identity_probe.probe_identity_reuse(tmp_path, iterations=3)
    assert result["inode_reuse_observations"] == 2
    assert result["generation_distinguished_reuses"] == 1
    assert result["same_inode_same_generation_reuses"] == 1

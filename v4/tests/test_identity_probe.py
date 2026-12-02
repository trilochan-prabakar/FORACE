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

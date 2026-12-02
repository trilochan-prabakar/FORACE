import pytest

from forace_v4.observer import observe_file


def test_observer_hashes_regular_file(tmp_path):
    target = tmp_path / "sample.txt"
    target.write_text("forace-v4")
    observation = observe_file(target)
    assert observation.verified
    assert observation.state.size == len("forace-v4")
    assert len(observation.state.sha256) == 64
    assert observation.entry.path == str(target)


def test_observer_rejects_symlink(tmp_path):
    target = tmp_path / "target.txt"
    target.write_text("safe")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(OSError):
        observe_file(link)

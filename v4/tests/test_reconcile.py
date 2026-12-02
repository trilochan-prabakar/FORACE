from forace_v4.models import EvidenceState
from forace_v4.reconcile import reconcile
from forace_v4.scenarios import default_scenarios


def test_same_path_replacement_is_paired_then_marked_unattributable():
    scenario = next(s for s in default_scenarios() if s.name == "path-replaced-new-generation")
    result = reconcile([scenario.before], [scenario.after], [scenario.interval], event_class="close_write")
    assert len(result) == 1
    assert result[0].outcome == "paired"
    assert result[0].classification.state is EvidenceState.UNATTRIBUTABLE


def test_rename_pairs_only_on_unique_strong_identity():
    scenario = next(s for s in default_scenarios() if s.name == "same-object-renamed-in-gap")
    result = reconcile([scenario.before], [scenario.after], [scenario.interval], event_class="rename")
    assert len(result) == 1
    assert result[0].reason == "paired by unique strong object identity"
    assert result[0].classification.state is EvidenceState.BASELINE_CONSISTENT


def test_missing_and_new_entries_are_not_assumed_to_be_deletion_or_creation():
    scenarios = default_scenarios()
    before = scenarios[0].before
    after = scenarios[1].after
    result = reconcile([before], [after])
    assert {item.outcome for item in result} == {"missing_after", "new_after"}
    assert all(item.classification is None for item in result)

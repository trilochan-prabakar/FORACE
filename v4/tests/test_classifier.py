from forace_v4.classifier import classify
from forace_v4.models import EvidenceState
from forace_v4.scenarios import default_scenarios


def test_default_scenarios_match_expected_states():
    for scenario in default_scenarios():
        result = classify(
            scenario.before, scenario.after, scenario.interval,
            observed_change=scenario.expected is EvidenceState.OBSERVED_MODIFIED,
            coverage_established=scenario.expected is EvidenceState.OBSERVED_MODIFIED,
        )
        assert result.state is scenario.expected, scenario.name


def test_same_path_different_generation_is_unattributable():
    scenario = next(s for s in default_scenarios() if s.name == "path-replaced-new-generation")
    result = classify(scenario.before, scenario.after, scenario.interval)
    assert result.state is EvidenceState.UNATTRIBUTABLE
    assert "path equality" in result.reason


def test_missing_generation_forces_abstention():
    scenario = next(s for s in default_scenarios() if s.name == "generation-unavailable")
    assert classify(scenario.before, scenario.after, scenario.interval).state is EvidenceState.UNATTRIBUTABLE


def test_baseline_consistent_does_not_claim_no_intermediate_activity():
    scenario = next(s for s in default_scenarios() if s.name == "same-object-unchanged-in-gap")
    result = classify(scenario.before, scenario.after, scenario.interval)
    assert result.state is EvidenceState.BASELINE_CONSISTENT
    assert any("change-and-revert" in item for item in result.limitations)


def test_divergence_without_gap_or_observed_event_abstains():
    scenario = next(s for s in default_scenarios() if s.name == "divergence-without-known-gap")
    result = classify(scenario.before, scenario.after, scenario.interval)
    assert result.state is EvidenceState.UNATTRIBUTABLE

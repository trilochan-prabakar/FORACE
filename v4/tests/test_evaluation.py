from forace_v4.evaluation import compare_path_only, run_evaluation


def test_synthetic_harness_is_deterministic_and_correct():
    result = run_evaluation()
    assert result["scenario_count"] >= 5
    assert result["incorrect"] == 0
    assert result["accuracy"] == 1.0
    assert "not empirical evidence" in result["warning"]


def test_path_baseline_exposes_replacement_attribution_failure():
    result = compare_path_only()
    assert result["false_path_attributions"] >= 1
    assert result["proposed_correct"] >= result["path_only_correct"]

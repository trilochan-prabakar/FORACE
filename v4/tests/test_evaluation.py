from forace_v4.evaluation import compare_baselines, compare_path_only, run_evaluation


def test_synthetic_harness_is_deterministic_and_correct():
    result = run_evaluation()
    assert result["scenario_count"] >= 8
    assert result["incorrect"] == 0
    assert result["accuracy"] == 1.0
    assert "not empirical evidence" in result["warning"]


def test_baseline_comparison_reports_false_attribution():
    result = compare_path_only()
    assert result["false_path_attributions"] >= 1
    assert result["proposed_correct"] >= result["path_only_correct"]


def test_all_baselines_are_reported_separately():
    result = compare_baselines()
    assert set(result["summary"]) == {"path_only", "content_only", "device_inode_only", "proposed"}
    assert result["summary"]["proposed"]["correct"] == result["scenario_count"]
    assert result["summary"]["device_inode_only"]["false_attributions"] >= 1

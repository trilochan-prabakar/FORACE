from forace_v4.datasets import generate_scenarios
from forace_v4.evaluation import run_evaluation


def test_generated_dataset_is_reproducible():
    first = generate_scenarios(27, seed=123)
    second = generate_scenarios(27, seed=123)
    assert [item.name for item in first] == [item.name for item in second]
    assert [item.expected for item in first] == [item.expected for item in second]


def test_generated_dataset_classifies_all_seeded_cases():
    scenarios = generate_scenarios(90, seed=42)
    result = run_evaluation(scenarios)
    assert result["scenario_count"] == 90
    assert result["incorrect"] == 0, [row for row in result["rows"] if not row["correct"]]
    assert result["accuracy"] == 1.0


def test_generated_dataset_rejects_zero_count():
    try:
        generate_scenarios(0)
    except ValueError:
        pass
    else:
        raise AssertionError("zero-sized datasets must be rejected")

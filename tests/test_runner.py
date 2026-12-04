import pytest

from honeytrap.runner import ScenarioRunner
from honeytrap.synthetic import (
    generate_benign_scenario,
    generate_suspicious_scenario,
)


def test_runner_executes_multiple_scenarios():
    scenarios = [
        generate_benign_scenario(),
        generate_suspicious_scenario(),
    ]

    report = ScenarioRunner().run(scenarios)

    assert report.total_scenarios == 2
    assert report.passed == 2
    assert report.failed == 0
    assert report.success_rate == 1.0


def test_runner_returns_individual_results():
    scenarios = [
        generate_benign_scenario(),
        generate_suspicious_scenario(),
    ]

    report = ScenarioRunner().run(scenarios)

    assert len(report.results) == 2
    assert report.results[0].scenario_id == "benign-001"
    assert report.results[0].evaluation.passed
    assert report.results[1].scenario_id == "suspicious-001"
    assert report.results[1].evaluation.passed


def test_runner_handles_empty_scenario_list():
    report = ScenarioRunner().run([])

    assert report.total_scenarios == 0
    assert report.passed == 0
    assert report.failed == 0
    assert report.success_rate == 0.0


def test_runner_rejects_non_list_input():
    with pytest.raises(TypeError, match="Scenarios must be provided as a list"):
        ScenarioRunner().run("invalid")


def test_runner_rejects_invalid_scenario():
    with pytest.raises(TypeError, match="Every item must be a SyntheticScenario"):
        ScenarioRunner().run(["invalid"])

def test_runner_aggregates_detection_metrics():
    scenarios = [
        generate_benign_scenario(),
        generate_suspicious_scenario(),
    ]

    report = ScenarioRunner().run(scenarios)

    assert report.true_positives == 1
    assert report.false_positives == 0
    assert report.false_negatives == 0
    assert report.precision == 1.0
    assert report.recall == 1.0
    assert report.f1_score == 1.0


def test_runner_metrics_handle_empty_results():
    report = ScenarioRunner().run([])

    assert report.true_positives == 0
    assert report.false_positives == 0
    assert report.false_negatives == 0
    assert report.precision == 0.0
    assert report.recall == 0.0
    assert report.f1_score == 0.0
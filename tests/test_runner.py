import json
import pytest

from honeytrap.runner import ScenarioRunner
from honeytrap.synthetic import (
    generate_benign_scenario,
    generate_suspicious_scenario,
)
from pathlib import Path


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

def test_report_exports_valid_json():
    scenarios = [
        generate_benign_scenario(),
        generate_suspicious_scenario(),
    ]

    report = ScenarioRunner().run(scenarios)
    exported = report.to_json()
    data = json.loads(exported)

    assert data["data_source"] == "synthetic"
    assert data["summary"]["total_scenarios"] == 2
    assert data["summary"]["passed"] == 2
    assert data["metrics"]["true_positives"] == 1
    assert data["metrics"]["precision"] == 1.0
    assert data["metrics"]["recall"] == 1.0
    assert data["metrics"]["f1_score"] == 1.0
    assert len(data["scenarios"]) == 2


def test_report_json_contains_scenario_detection_details():
    report = ScenarioRunner().run([generate_suspicious_scenario()])

    data = json.loads(report.to_json())
    scenario = data["scenarios"][0]

    assert scenario["scenario_id"] == "suspicious-001"
    assert scenario["passed"] is True
    assert scenario["expected_rule_ids"] == ["HT-009"]
    assert scenario["actual_rule_ids"] == ["HT-009"]


def test_empty_report_exports_valid_json():
    report = ScenarioRunner().run([])

    data = json.loads(report.to_json())

    assert data["summary"]["total_scenarios"] == 0
    assert data["scenarios"] == []

def test_report_saves_json_file(tmp_path):
    report = ScenarioRunner().run([
        generate_benign_scenario(),
        generate_suspicious_scenario(),
    ])

    output_path = tmp_path / "reports" / "evaluation.json"
    returned_path = report.save_json(output_path)

    assert returned_path == output_path
    assert output_path.is_file()

    data = json.loads(output_path.read_text(encoding="utf-8"))

    assert data["summary"]["total_scenarios"] == 2
    assert data["summary"]["passed"] == 2


def test_report_save_creates_parent_directories(tmp_path):
    report = ScenarioRunner().run([])
    output_path = tmp_path / "nested" / "reports" / "result.json"

    report.save_json(output_path)

    assert output_path.is_file()


def test_report_save_rejects_directory_as_output(tmp_path):
    report = ScenarioRunner().run([])

    with pytest.raises(IsADirectoryError):
        report.save_json(tmp_path)


def test_report_save_overwrites_existing_file(tmp_path):
    report = ScenarioRunner().run([])
    output_path = tmp_path / "result.json"
    output_path.write_text("old content", encoding="utf-8")

    report.save_json(output_path)

    data = json.loads(output_path.read_text(encoding="utf-8"))

    assert data["summary"]["total_scenarios"] == 0
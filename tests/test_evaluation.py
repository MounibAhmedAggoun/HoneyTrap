from types import SimpleNamespace

from honeytrap.evaluation import evaluate_scenario
from honeytrap.synthetic import (
    generate_benign_scenario,
    generate_suspicious_scenario,
)


def test_benign_scenario_evaluation_passes():
    scenario = generate_benign_scenario()

    result = evaluate_scenario(scenario, [])

    assert result.passed
    assert result.true_positives == frozenset()
    assert result.false_positives == frozenset()
    assert result.false_negatives == frozenset()


def test_suspicious_scenario_evaluation_passes():
    scenario = generate_suspicious_scenario()
    findings = [SimpleNamespace(rule_id="HT-009")]

    result = evaluate_scenario(scenario, findings)

    assert result.passed
    assert result.true_positives == frozenset({"HT-009"})


def test_evaluation_detects_false_positive():
    scenario = generate_benign_scenario()
    findings = [SimpleNamespace(rule_id="HT-009")]

    result = evaluate_scenario(scenario, findings)

    assert not result.passed
    assert result.false_positives == frozenset({"HT-009"})


def test_evaluation_detects_false_negative():
    scenario = generate_suspicious_scenario()

    result = evaluate_scenario(scenario, [])

    assert not result.passed
    assert result.false_negatives == frozenset({"HT-009"})


def test_evaluation_detects_both_false_positives_and_negatives():
    scenario = generate_suspicious_scenario()
    findings = [SimpleNamespace(rule_id="HT-010")]

    result = evaluate_scenario(scenario, findings)

    assert not result.passed
    assert result.false_positives == frozenset({"HT-010"})
    assert result.false_negatives == frozenset({"HT-009"})
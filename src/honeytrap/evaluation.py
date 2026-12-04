from dataclasses import dataclass

from honeytrap.scenario import SyntheticScenario


@dataclass(frozen=True)
class ScenarioEvaluation:
    expected_rule_ids: frozenset[str]
    actual_rule_ids: frozenset[str]
    true_positives: frozenset[str]
    false_positives: frozenset[str]
    false_negatives: frozenset[str]

    @property
    def passed(self) -> bool:
        return not self.false_positives and not self.false_negatives


def evaluate_scenario(
    scenario: SyntheticScenario,
    findings: list,
) -> ScenarioEvaluation:
    expected = scenario.expected_rule_ids
    actual = frozenset(finding.rule_id for finding in findings)

    return ScenarioEvaluation(
        expected_rule_ids=expected,
        actual_rule_ids=actual,
        true_positives=expected & actual,
        false_positives=actual - expected,
        false_negatives=expected - actual,
    )
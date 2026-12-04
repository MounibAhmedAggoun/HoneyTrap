import json

from dataclasses import dataclass

from honeytrap.evaluation import ScenarioEvaluation, evaluate_scenario
from honeytrap.replay import ReplayEngine
from honeytrap.scenario import SyntheticScenario
from pathlib import Path


@dataclass(frozen=True)
class ScenarioRun:
    scenario_id: str
    scenario_name: str
    evaluation: ScenarioEvaluation


@dataclass(frozen=True)
class ScenarioRunReport:
    results: tuple[ScenarioRun, ...]

    @property
    def total_scenarios(self) -> int:
        return len(self.results)

    @property
    def passed(self) -> int:
        return sum(result.evaluation.passed for result in self.results)

    @property
    def failed(self) -> int:
        return self.total_scenarios - self.passed

    @property
    def success_rate(self) -> float:
        if not self.results:
            return 0.0

        return self.passed / self.total_scenarios

    @property
    def true_positives(self) -> int:
        return sum(
            len(result.evaluation.true_positives)
            for result in self.results
        )

    @property
    def false_positives(self) -> int:
        return sum(
            len(result.evaluation.false_positives)
            for result in self.results
        )

    @property
    def false_negatives(self) -> int:
        return sum(
            len(result.evaluation.false_negatives)
            for result in self.results
        )

    @property
    def precision(self) -> float:
        denominator = self.true_positives + self.false_positives

        if denominator == 0:
            return 0.0

        return self.true_positives / denominator

    @property
    def recall(self) -> float:
        denominator = self.true_positives + self.false_negatives

        if denominator == 0:
            return 0.0

        return self.true_positives / denominator

    @property
    def f1_score(self) -> float:
        denominator = self.precision + self.recall

        if denominator == 0:
            return 0.0

        return 2 * (self.precision * self.recall) / denominator

    def to_dict(self) -> dict:
        return {
            "data_source": "synthetic",
            "summary": {
                "total_scenarios": self.total_scenarios,
                "passed": self.passed,
                "failed": self.failed,
                "success_rate": self.success_rate,
            },
            "metrics": {
                "true_positives": self.true_positives,
                "false_positives": self.false_positives,
                "false_negatives": self.false_negatives,
                "precision": self.precision,
                "recall": self.recall,
                "f1_score": self.f1_score,
            },
            "scenarios": [
                {
                    "scenario_id": result.scenario_id,
                    "scenario_name": result.scenario_name,
                    "passed": result.evaluation.passed,
                    "expected_rule_ids": sorted(
                        result.evaluation.expected_rule_ids
                    ),
                    "actual_rule_ids": sorted(
                        result.evaluation.actual_rule_ids
                    ),
                    "true_positives": sorted(
                        result.evaluation.true_positives
                    ),
                    "false_positives": sorted(
                        result.evaluation.false_positives
                    ),
                    "false_negatives": sorted(
                        result.evaluation.false_negatives
                    ),
                }
                for result in self.results
            ],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def save_json(self, path: str | Path, indent: int = 2) -> Path:
        output_path = Path(path)

        if output_path.exists() and output_path.is_dir():
            raise IsADirectoryError(
                f"Report output path is a directory: {output_path}"
            )

        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            self.to_json(indent=indent) + "\n",
            encoding="utf-8",
        )

        return output_path

class ScenarioRunner:
    def __init__(self, replay_engine: ReplayEngine | None = None):
        self.replay_engine = replay_engine or ReplayEngine()

    def run(
        self,
        scenarios: list[SyntheticScenario],
    ) -> ScenarioRunReport:
        if not isinstance(scenarios, list):
            raise TypeError("Scenarios must be provided as a list")

        results = []

        for scenario in scenarios:
            if not isinstance(scenario, SyntheticScenario):
                raise TypeError("Every item must be a SyntheticScenario")

            findings = self.replay_engine.run(scenario.get_replay_events())
            evaluation = evaluate_scenario(scenario, findings)

            results.append(
                ScenarioRun(
                    scenario_id=scenario.scenario_id,
                    scenario_name=scenario.name,
                    evaluation=evaluation,
                )
            )

        return ScenarioRunReport(results=tuple(results))
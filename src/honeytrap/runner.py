from dataclasses import dataclass

from honeytrap.evaluation import ScenarioEvaluation, evaluate_scenario
from honeytrap.replay import ReplayEngine
from honeytrap.scenario import SyntheticScenario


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
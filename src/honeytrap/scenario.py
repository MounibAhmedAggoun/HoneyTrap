from dataclasses import dataclass


@dataclass(frozen=True)
class ScenarioEvent:
    label: str
    data: dict


@dataclass(frozen=True)
class SyntheticScenario:
    scenario_id: str
    name: str
    seed: int
    events: tuple[ScenarioEvent, ...]
    expected_rule_ids: frozenset[str]

    def get_replay_events(self) -> list[dict]:
        return [event.data for event in self.events]
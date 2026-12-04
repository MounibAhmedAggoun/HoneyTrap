from honeytrap.scenario import ScenarioEvent, SyntheticScenario


def test_scenario_stores_metadata_and_expected_rules():
    scenario = SyntheticScenario(
        scenario_id="scenario-001",
        name="Invalid session duration",
        seed=42,
        events=(
            ScenarioEvent(
                label="invalid_duration",
                data={
                    "event_type": "connection_closed",
                    "session_id": "session-1",
                    "details": {"duration": -10},
                },
            ),
        ),
        expected_rule_ids=frozenset({"HT-009"}),
    )

    assert scenario.scenario_id == "scenario-001"
    assert scenario.seed == 42
    assert scenario.expected_rule_ids == {"HT-009"}


def test_scenario_returns_replay_events():
    event = {
        "event_type": "connection_closed",
        "session_id": "session-1",
    }

    scenario = SyntheticScenario(
        scenario_id="scenario-002",
        name="Test scenario",
        seed=42,
        events=(ScenarioEvent(label="event-1", data=event),),
        expected_rule_ids=frozenset(),
    )

    assert scenario.get_replay_events() == [event]


def test_scenario_replay_events_are_deterministic():
    event = {"event_type": "connection_opened", "session_id": "s1"}

    scenario = SyntheticScenario(
        scenario_id="scenario-003",
        name="Determinism test",
        seed=123,
        events=(ScenarioEvent(label="opening", data=event),),
        expected_rule_ids=frozenset(),
    )

    assert scenario.get_replay_events() == scenario.get_replay_events()
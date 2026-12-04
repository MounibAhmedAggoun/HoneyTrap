from honeytrap.replay import ReplayEngine
from honeytrap.synthetic import generate_benign_scenario


def test_benign_scenario_has_no_expected_detections():
    scenario = generate_benign_scenario()

    assert scenario.expected_rule_ids == frozenset()


def test_benign_scenario_is_deterministic():
    first = generate_benign_scenario(seed=42)
    second = generate_benign_scenario(seed=42)

    assert first.get_replay_events() == second.get_replay_events()


def test_benign_scenario_changes_with_seed():
    first = generate_benign_scenario(seed=42)
    second = generate_benign_scenario(seed=99)

    assert first.get_replay_events() != second.get_replay_events()


def test_benign_scenario_generates_complete_sessions():
    scenario = generate_benign_scenario(session_count=5)
    events = scenario.get_replay_events()

    assert len(events) == 10
    assert sum(e["event_type"] == "connection_opened" for e in events) == 5
    assert sum(e["event_type"] == "connection_closed" for e in events) == 5


def test_benign_scenario_produces_no_findings():
    scenario = generate_benign_scenario(session_count=10)
    engine = ReplayEngine()

    findings = engine.run(scenario.get_replay_events())

    assert findings == []
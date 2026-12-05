from honeytrap.replay import ReplayEngine
from honeytrap.synthetic import (
    generate_benign_scenario,
    generate_rapid_reconnect_scenario,
    generate_session_event_volume_scenario,
)


def test_session_event_volume_scenario_has_expected_detections():
    scenario = generate_session_event_volume_scenario()

    assert scenario.expected_rule_ids == frozenset({"HT-023", "HT-040"})


def test_session_event_volume_scenario_triggers_only_expected_rules():
    scenario = generate_session_event_volume_scenario()
    findings = ReplayEngine().run(scenario.get_replay_events())

    actual_rule_ids = frozenset(f.rule_id for f in findings)

    assert actual_rule_ids == scenario.expected_rule_ids


def test_session_event_volume_scenario_is_deterministic():
    first = generate_session_event_volume_scenario(seed=42)
    second = generate_session_event_volume_scenario(seed=42)

    assert first.get_replay_events() == second.get_replay_events()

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

def test_suspicious_scenario_has_expected_detection():
    from honeytrap.synthetic import generate_suspicious_scenario

    scenario = generate_suspicious_scenario()

    assert scenario.expected_rule_ids == frozenset({"HT-009"})


def test_suspicious_scenario_triggers_expected_rule():
    from honeytrap.synthetic import generate_suspicious_scenario

    scenario = generate_suspicious_scenario()
    findings = ReplayEngine().run(scenario.get_replay_events())

    actual_rule_ids = frozenset(f.rule_id for f in findings)

    assert "HT-009" in actual_rule_ids

def test_rapid_reconnect_scenario_has_expected_detection():
    scenario = generate_rapid_reconnect_scenario()

    assert scenario.expected_rule_ids == frozenset({"HT-021"})


def test_rapid_reconnect_scenario_triggers_only_expected_rule():
    scenario = generate_rapid_reconnect_scenario()
    findings = ReplayEngine().run(scenario.get_replay_events())

    actual_rule_ids = frozenset(f.rule_id for f in findings)

    assert actual_rule_ids == frozenset({"HT-021"})


def test_rapid_reconnect_scenario_is_deterministic():
    first = generate_rapid_reconnect_scenario(seed=42)
    second = generate_rapid_reconnect_scenario(seed=42)

    assert first.get_replay_events() == second.get_replay_events()

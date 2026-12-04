import pytest

from honeytrap.replay import ReplayEngine


def test_replay_engine_loads_all_rules():
    engine = ReplayEngine()

    assert len(engine.registry) == 49


def test_replay_engine_accepts_empty_events():
    engine = ReplayEngine()

    assert engine.run([]) == []


def test_replay_engine_rejects_non_list_events():
    engine = ReplayEngine()

    with pytest.raises(TypeError):
        engine.run("invalid")


def test_replay_engine_rejects_non_dictionary_events():
    engine = ReplayEngine()

    with pytest.raises(TypeError):
        engine.run([{"event_type": "connection_opened"}, "invalid"])

from honeytrap.registry import RuleRegistry


def test_replay_engine_uses_supplied_registry():
    registry = RuleRegistry()

    engine = ReplayEngine(registry)

    assert engine.registry is registry
    assert len(registry) == 49

def test_replay_engine_runs_detection_rules():
    engine = ReplayEngine()

    events = [
        {
            "event_type": "connection_closed",
            "session_id": "replay-session-1",
            "timestamp": "2026-12-04T10:00:00+00:00",
            "details": {"duration": -10},
        }
    ]

    findings = engine.run(events)

    assert isinstance(findings, list)
    assert any(finding.rule_id == "HT-009" for finding in findings)
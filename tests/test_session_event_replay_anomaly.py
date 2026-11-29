from datetime import datetime, timedelta

from honeytrap.rules.session_event_replay_anomaly import (
    SessionEventReplayAnomalyRule,
)


def make_event(session_id, event_id, event_type, timestamp):
    return {
        "event_type": event_type,
        "event_id": event_id,
        "session_id": session_id,
        "timestamp": timestamp,
    }


def test_normal_events_no_finding():
    start = datetime(2026, 1, 1, 0, 0, 0)

    events = [
        make_event(
            "s1",
            f"e{i}",
            "activity",
            (start + timedelta(seconds=i)).isoformat() + "Z",
        )
        for i in range(10)
    ]

    rule = SessionEventReplayAnomalyRule()
    findings = rule.evaluate(events)

    assert findings == []


def test_replayed_event_detected():
    timestamp = "2026-01-01T00:00:00Z"

    events = [
        make_event("s1", "e1", "activity", timestamp),
        make_event("s1", "e1", "activity", timestamp),
    ]

    rule = SessionEventReplayAnomalyRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-047"
    assert findings[0].session_id == "s1"


def test_same_event_id_different_timestamp_ignored():
    start = datetime(2026, 1, 1, 0, 0, 0)

    events = [
        make_event(
            "s1",
            "e1",
            "activity",
            start.isoformat() + "Z",
        ),
        make_event(
            "s1",
            "e1",
            "activity",
            (start + timedelta(seconds=1)).isoformat() + "Z",
        ),
    ]

    rule = SessionEventReplayAnomalyRule()
    findings = rule.evaluate(events)

    assert findings == []


def test_replay_in_independent_sessions():
    timestamp = "2026-01-01T00:00:00Z"

    events = [
        make_event("s1", "e1", "activity", timestamp),
        make_event("s2", "e1", "activity", timestamp),
    ]

    rule = SessionEventReplayAnomalyRule()
    findings = rule.evaluate(events)

    assert findings == []


def test_invalid_events_ignored():
    events = [
        make_event(None, "e1", "activity", "invalid"),
        make_event("s1", None, "activity", "invalid"),
        make_event("s1", "e1", None, "invalid"),
        make_event("s1", "e1", "activity", "invalid"),
    ]

    rule = SessionEventReplayAnomalyRule()
    findings = rule.evaluate(events)

    assert findings == []
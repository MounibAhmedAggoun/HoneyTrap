from datetime import datetime, timedelta

from honeytrap.rules.session_event_flood_detection import (
    SessionEventFloodDetectionRule,
)


def make_event(session_id, timestamp):
    return {
        "event_type": "activity",
        "session_id": session_id,
        "timestamp": timestamp,
    }


def test_normal_event_activity():
    start = datetime(2026, 1, 1, 0, 0, 0)

    events = [
        make_event(
            "s1",
            (start + timedelta(seconds=i)).isoformat() + "Z",
        )
        for i in range(30)
    ]

    rule = SessionEventFloodDetectionRule()
    findings = rule.evaluate(events)

    assert findings == []


def test_sustained_event_flood_detected():
    start = datetime(2026, 1, 1, 0, 0, 0)

    events = [
        make_event(
            "s1",
            (start + timedelta(milliseconds=i * 145)).isoformat()
            + "Z",
        )
        for i in range(201)
    ]

    rule = SessionEventFloodDetectionRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-046"
    assert findings[0].session_id == "s1"


def test_short_burst_not_sustained_flood():
    start = datetime(2026, 1, 1, 0, 0, 0)

    events = [
        make_event(
            "s1",
            (start + timedelta(milliseconds=i)).isoformat() + "Z",
        )
        for i in range(201)
    ]

    rule = SessionEventFloodDetectionRule()
    findings = rule.evaluate(events)

    assert findings == []


def test_events_spread_outside_window():
    start = datetime(2026, 1, 1, 0, 0, 0)

    events = [
        make_event(
            "s1",
            (start + timedelta(milliseconds=i * 200)).isoformat()
            + "Z",
        )
        for i in range(201)
    ]

    rule = SessionEventFloodDetectionRule()
    findings = rule.evaluate(events)

    assert findings == []


def test_independent_sessions():
    start = datetime(2026, 1, 1, 0, 0, 0)

    events = []

    for session_id in ("s1", "s2"):
        events.extend(
            make_event(
                session_id,
                (start + timedelta(milliseconds=i * 145)).isoformat()
                + "Z",
            )
            for i in range(120)
        )

    rule = SessionEventFloodDetectionRule()
    findings = rule.evaluate(events)

    assert findings == []
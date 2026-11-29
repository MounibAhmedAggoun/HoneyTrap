from datetime import datetime, timedelta

from honeytrap.rules.session_event_sequence_anomaly import (
    SessionEventSequenceAnomalyRule,
)


def make_event(session_id, event_type, timestamp):
    return {
        "event_type": event_type,
        "session_id": session_id,
        "timestamp": timestamp,
    }


def test_normal_event_sequence():
    start = datetime(2026, 1, 1, 0, 0, 0)

    events = [
        make_event(
            "s1",
            event_type,
            (start + timedelta(seconds=i)).isoformat() + "Z",
        )
        for i, event_type in enumerate(
            ("connect", "authenticate", "activity")
        )
    ]

    rule = SessionEventSequenceAnomalyRule()
    findings = rule.evaluate(events)

    assert findings == []


def test_excessive_sequence_gap_detected():
    start = datetime(2026, 1, 1, 0, 0, 0)

    events = [
        make_event("s1", "connect", start.isoformat() + "Z"),
        make_event(
            "s1",
            "authenticate",
            (start + timedelta(seconds=10)).isoformat() + "Z",
        ),
        make_event(
            "s1",
            "activity",
            (start + timedelta(seconds=45)).isoformat() + "Z",
        ),
    ]

    rule = SessionEventSequenceAnomalyRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-043"
    assert findings[0].session_id == "s1"


def test_missing_required_event():
    start = datetime(2026, 1, 1, 0, 0, 0)

    events = [
        make_event("s1", "connect", start.isoformat() + "Z"),
        make_event(
            "s1",
            "activity",
            (start + timedelta(seconds=2)).isoformat() + "Z",
        ),
    ]

    rule = SessionEventSequenceAnomalyRule()
    findings = rule.evaluate(events)

    assert findings == []


def test_independent_sessions():
    start = datetime(2026, 1, 1, 0, 0, 0)

    events = [
        make_event("s1", "connect", start.isoformat() + "Z"),
        make_event(
            "s1",
            "authenticate",
            (start + timedelta(seconds=2)).isoformat() + "Z",
        ),
        make_event(
            "s1",
            "activity",
            (start + timedelta(seconds=4)).isoformat() + "Z",
        ),
        make_event("s2", "connect", start.isoformat() + "Z"),
        make_event(
            "s2",
            "authenticate",
            (start + timedelta(seconds=2)).isoformat() + "Z",
        ),
        make_event(
            "s2",
            "activity",
            (start + timedelta(seconds=4)).isoformat() + "Z",
        ),
    ]

    rule = SessionEventSequenceAnomalyRule()
    findings = rule.evaluate(events)

    assert findings == []
from datetime import datetime, timedelta

from honeytrap.rules.session_event_timing_anomaly import (
    SessionEventTimingAnomalyRule,
)


def make_event(session_id, timestamp):
    return {
        "event_type": "activity",
        "session_id": session_id,
        "timestamp": timestamp,
    }


def test_normal_event_timing():
    start = datetime(2026, 1, 1, 0, 0, 0)

    events = [
        make_event(
            "s1",
            (start + timedelta(seconds=i * 2)).isoformat() + "Z",
        )
        for i in range(5)
    ]

    rule = SessionEventTimingAnomalyRule()
    findings = rule.evaluate(events)

    assert findings == []


def test_excessive_event_gap_detected():
    start = datetime(2026, 1, 1, 0, 0, 0)

    events = [
        make_event("s1", start.isoformat() + "Z"),
        make_event(
            "s1",
            (start + timedelta(seconds=400)).isoformat() + "Z",
        ),
    ]

    rule = SessionEventTimingAnomalyRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-044"
    assert findings[0].session_id == "s1"


def test_events_too_close_together():
    start = datetime(2026, 1, 1, 0, 0, 0)

    events = [
        make_event("s1", start.isoformat() + "Z"),
        make_event(
            "s1",
            (start + timedelta(milliseconds=1)).isoformat() + "Z",
        ),
    ]

    rule = SessionEventTimingAnomalyRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-044"


def test_independent_sessions():
    start = datetime(2026, 1, 1, 0, 0, 0)

    events = [
        make_event(
            "s1",
            (start + timedelta(seconds=i * 2)).isoformat() + "Z",
        )
        for i in range(5)
    ]

    events.extend(
        make_event(
            "s2",
            (start + timedelta(seconds=i * 3)).isoformat() + "Z",
        )
        for i in range(5)
    )

    rule = SessionEventTimingAnomalyRule()
    findings = rule.evaluate(events)

    assert findings == []
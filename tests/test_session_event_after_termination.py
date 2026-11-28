from honeytrap.event_types import EventType
from honeytrap.rules.session_event_after_termination import (
    SessionEventAfterTerminationRule,
)


def make_event(event_type, session_id, timestamp):
    return {
        "event_type": event_type,
        "session_id": session_id,
        "timestamp": timestamp,
    }


def test_normal_session_termination():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:00:00Z"),
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T00:01:00Z"),
    ]

    rule = SessionEventAfterTerminationRule()

    assert rule.evaluate(events) == []


def test_event_after_termination():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:00:00Z"),
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T00:01:00Z"),
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:02:00Z"),
    ]

    rule = SessionEventAfterTerminationRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-033"


def test_other_session_remains_valid():
    events = [
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T00:00:00Z"),
        make_event(EventType.CONNECTION_OPENED, "s2", "2026-01-01T00:01:00Z"),
    ]

    rule = SessionEventAfterTerminationRule()

    assert rule.evaluate(events) == []


def test_multiple_events_after_termination():
    events = [
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T00:00:00Z"),
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:01:00Z"),
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:02:00Z"),
    ]

    rule = SessionEventAfterTerminationRule()
    findings = rule.evaluate(events)

    assert len(findings) == 2
from honeytrap.event_types import EventType
from honeytrap.rules.session_timestamp_ordering import (
    SessionTimestampOrderingRule,
)


def make_event(event_type, session_id, timestamp):
    return {
        "event_type": event_type,
        "session_id": session_id,
        "timestamp": timestamp,
    }


def test_correct_timestamp_order():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:00:00Z"),
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T00:01:00Z"),
    ]

    rule = SessionTimestampOrderingRule()

    assert rule.evaluate(events) == []


def test_close_before_open_timestamp():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:02:00Z"),
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T00:01:00Z"),
    ]

    rule = SessionTimestampOrderingRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-035"


def test_close_without_open_is_ignored():
    events = [
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T00:01:00Z"),
    ]

    rule = SessionTimestampOrderingRule()

    assert rule.evaluate(events) == []


def test_other_sessions_are_independent():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:02:00Z"),
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T00:01:00Z"),
        make_event(EventType.CONNECTION_OPENED, "s2", "2026-01-01T00:00:00Z"),
        make_event(EventType.CONNECTION_CLOSED, "s2", "2026-01-01T00:01:00Z"),
    ]

    rule = SessionTimestampOrderingRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].session_id == "s1"
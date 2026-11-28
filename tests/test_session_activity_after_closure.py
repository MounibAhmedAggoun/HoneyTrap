from honeytrap.event_types import EventType
from honeytrap.rules.session_activity_after_closure import (
    SessionActivityAfterClosureRule,
)


def make_event(event_type, session_id, timestamp):
    return {
        "event_type": event_type,
        "session_id": session_id,
        "timestamp": timestamp,
    }


def test_normal_session_sequence():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:00:00Z"),
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T00:01:00Z"),
    ]

    rule = SessionActivityAfterClosureRule()

    assert rule.evaluate(events) == []


def test_activity_after_closure():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:00:00Z"),
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T00:01:00Z"),
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:02:00Z"),
    ]

    rule = SessionActivityAfterClosureRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-032"


def test_other_session_is_not_flagged():
    events = [
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T00:00:00Z"),
        make_event(EventType.CONNECTION_OPENED, "s2", "2026-01-01T00:01:00Z"),
    ]

    rule = SessionActivityAfterClosureRule()

    assert rule.evaluate(events) == []


def test_multiple_events_after_closure():
    events = [
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T00:00:00Z"),
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:01:00Z"),
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:02:00Z"),
    ]

    rule = SessionActivityAfterClosureRule()
    findings = rule.evaluate(events)

    assert len(findings) == 2
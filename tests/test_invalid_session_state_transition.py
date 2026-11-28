from honeytrap.event_types import EventType
from honeytrap.rules.invalid_session_state_transition import (
    InvalidSessionStateTransitionRule,
)


def make_event(event_type, session_id):
    return {
        "event_type": event_type,
        "session_id": session_id,
        "timestamp": "2026-01-01T00:00:00+00:00",
    }


def test_valid_open_close_transition():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1"),
        make_event(EventType.CONNECTION_CLOSED, "s1"),
    ]

    rule = InvalidSessionStateTransitionRule()

    assert rule.evaluate(events) == []


def test_close_without_open():
    events = [make_event(EventType.CONNECTION_CLOSED, "s1")]

    rule = InvalidSessionStateTransitionRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-030"


def test_duplicate_open():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1"),
        make_event(EventType.CONNECTION_OPENED, "s1"),
    ]

    rule = InvalidSessionStateTransitionRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1


def test_duplicate_close():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1"),
        make_event(EventType.CONNECTION_CLOSED, "s1"),
        make_event(EventType.CONNECTION_CLOSED, "s1"),
    ]

    rule = InvalidSessionStateTransitionRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
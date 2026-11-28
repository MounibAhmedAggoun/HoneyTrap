from honeytrap.event_types import EventType
from honeytrap.rules.session_lifecycle_inconsistency import (
    SessionLifecycleInconsistencyRule,
)


def make_event(event_type, session_id):
    return {
        "event_type": event_type,
        "session_id": session_id,
        "timestamp": "2026-01-01T00:00:00Z",
    }


def test_valid_lifecycle():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1"),
        make_event(EventType.CONNECTION_CLOSED, "s1"),
    ]

    rule = SessionLifecycleInconsistencyRule()

    assert rule.evaluate(events) == []


def test_duplicate_open():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1"),
        make_event(EventType.CONNECTION_OPENED, "s1"),
    ]

    rule = SessionLifecycleInconsistencyRule()

    assert len(rule.evaluate(events)) == 1


def test_close_without_open():
    events = [make_event(EventType.CONNECTION_CLOSED, "s1")]

    rule = SessionLifecycleInconsistencyRule()

    assert len(rule.evaluate(events)) == 1


def test_reopen_after_close():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1"),
        make_event(EventType.CONNECTION_CLOSED, "s1"),
        make_event(EventType.CONNECTION_OPENED, "s1"),
    ]

    rule = SessionLifecycleInconsistencyRule()

    assert len(rule.evaluate(events)) == 1
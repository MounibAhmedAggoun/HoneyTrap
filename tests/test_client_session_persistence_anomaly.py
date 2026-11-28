from honeytrap.event_types import EventType
from honeytrap.rules.client_session_persistence_anomaly import (
    ClientSessionPersistenceAnomalyRule,
)


def make_event(event_type, session_id, timestamp):
    return {
        "event_type": event_type,
        "session_id": session_id,
        "timestamp": timestamp,
    }


def test_normal_session_persistence():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:00:00Z"),
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T01:00:00Z"),
    ]

    rule = ClientSessionPersistenceAnomalyRule()

    assert rule.evaluate(events) == []


def test_excessive_session_persistence():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:00:00Z"),
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T03:00:00Z"),
    ]

    rule = ClientSessionPersistenceAnomalyRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-039"


def test_duration_at_threshold():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:00:00Z"),
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T02:00:00Z"),
    ]

    rule = ClientSessionPersistenceAnomalyRule()

    assert rule.evaluate(events) == []


def test_close_without_open():
    events = [
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T03:00:00Z"),
    ]

    rule = ClientSessionPersistenceAnomalyRule()

    assert rule.evaluate(events) == []
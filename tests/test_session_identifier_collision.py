from honeytrap.event_types import EventType
from honeytrap.rules.session_identifier_collision import (
    SessionIdentifierCollisionRule,
)


def make_event(session_id, client_ip, timestamp="2026-01-01T00:00:00Z"):
    return {
        "event_type": EventType.CONNECTION_OPENED,
        "session_id": session_id,
        "timestamp": timestamp,
        "data": {"client_ip": client_ip},
    }


def test_same_session_same_client():
    events = [
        make_event("s1", "192.168.1.10"),
        make_event("s1", "192.168.1.10"),
    ]

    rule = SessionIdentifierCollisionRule()

    assert rule.evaluate(events) == []


def test_session_id_reused_by_different_clients():
    events = [
        make_event("s1", "192.168.1.10"),
        make_event("s1", "192.168.1.20"),
    ]

    rule = SessionIdentifierCollisionRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-037"


def test_different_session_ids():
    events = [
        make_event("s1", "192.168.1.10"),
        make_event("s2", "192.168.1.20"),
    ]

    rule = SessionIdentifierCollisionRule()

    assert rule.evaluate(events) == []


def test_missing_client_ip_ignored():
    events = [
        {
            "event_type": EventType.CONNECTION_OPENED,
            "session_id": "s1",
            "timestamp": "2026-01-01T00:00:00Z",
            "data": {},
        }
    ]

    rule = SessionIdentifierCollisionRule()

    assert rule.evaluate(events) == []
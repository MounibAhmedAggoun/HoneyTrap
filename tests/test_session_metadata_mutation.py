from honeytrap.event_types import EventType
from honeytrap.rules.session_metadata_mutation import (
    SessionMetadataMutationRule,
)


def make_event(session_id, data, timestamp="2026-01-01T00:00:00Z"):
    return {
        "event_type": EventType.CONNECTION_OPENED,
        "session_id": session_id,
        "timestamp": timestamp,
        "data": data,
    }


def test_stable_metadata():
    events = [
        make_event(
            "s1",
            {
                "client_ip": "192.168.1.10",
                "client_port": 5000,
                "user_agent": "client-a",
            },
        ),
        make_event(
            "s1",
            {
                "client_ip": "192.168.1.10",
                "client_port": 5000,
                "user_agent": "client-a",
            },
        ),
    ]

    rule = SessionMetadataMutationRule()

    assert rule.evaluate(events) == []


def test_client_ip_mutation():
    events = [
        make_event("s1", {"client_ip": "192.168.1.10"}),
        make_event("s1", {"client_ip": "192.168.1.20"}),
    ]

    rule = SessionMetadataMutationRule()

    assert len(rule.evaluate(events)) == 1


def test_client_port_mutation():
    events = [
        make_event("s1", {"client_port": 5000}),
        make_event("s1", {"client_port": 6000}),
    ]

    rule = SessionMetadataMutationRule()

    assert len(rule.evaluate(events)) == 1


def test_user_agent_mutation():
    events = [
        make_event("s1", {"user_agent": "client-a"}),
        make_event("s1", {"user_agent": "client-b"}),
    ]

    rule = SessionMetadataMutationRule()

    assert len(rule.evaluate(events)) == 1


def test_different_sessions_are_independent():
    events = [
        make_event("s1", {"client_ip": "192.168.1.10"}),
        make_event("s2", {"client_ip": "192.168.1.20"}),
    ]

    rule = SessionMetadataMutationRule()

    assert rule.evaluate(events) == []
from honeytrap.event_types import EventType
from honeytrap.rules.suspicious_session_concentration import (
    SuspiciousSessionConcentrationRule,
)


def make_event(event_type, session_id, client_ip="192.168.1.10"):
    return {
        "event_type": event_type,
        "session_id": session_id,
        "data": {"client_ip": client_ip},
    }


def test_no_finding_with_normal_session_count():
    events = [
        make_event(EventType.CONNECTION_OPENED, f"s{i}")
        for i in range(5)
    ]

    rule = SuspiciousSessionConcentrationRule()

    assert rule.evaluate(events) == []


def test_finding_when_active_sessions_exceed_limit():
    events = [
        make_event(EventType.CONNECTION_OPENED, f"s{i}")
        for i in range(11)
    ]

    rule = SuspiciousSessionConcentrationRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-029"


def test_closed_sessions_are_not_counted():
    events = [
        make_event(EventType.CONNECTION_OPENED, f"s{i}")
        for i in range(11)
    ]

    events.extend(
        make_event(EventType.CONNECTION_CLOSED, f"s{i}")
        for i in range(6)
    )

    rule = SuspiciousSessionConcentrationRule()

    assert rule.evaluate(events) == []


def test_sessions_from_different_clients_are_separate():
    events = [
        make_event(EventType.CONNECTION_OPENED, f"a{i}", "192.168.1.10")
        for i in range(6)
    ]

    events.extend(
        make_event(EventType.CONNECTION_OPENED, f"b{i}", "192.168.1.20")
        for i in range(6)
    )

    rule = SuspiciousSessionConcentrationRule()

    assert rule.evaluate(events) == []
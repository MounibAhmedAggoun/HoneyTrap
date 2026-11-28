from honeytrap.event_types import EventType
from honeytrap.rules.abnormal_session_termination_rate import (
    AbnormalSessionTerminationRateRule,
)


def make_event(event_type, session_id):
    return {
        "event_type": event_type,
        "session_id": session_id,
        "timestamp": "2026-01-01T00:00:00Z",
    }


def test_normal_termination_rate():
    events = []

    for i in range(10):
        events.append(make_event(EventType.CONNECTION_OPENED, f"s{i}"))

    for i in range(5):
        events.append(make_event(EventType.CONNECTION_CLOSED, f"s{i}"))

    rule = AbnormalSessionTerminationRateRule()

    assert rule.evaluate(events) == []


def test_abnormal_termination_rate():
    events = []

    for i in range(10):
        events.append(make_event(EventType.CONNECTION_OPENED, f"s{i}"))

    for i in range(8):
        events.append(make_event(EventType.CONNECTION_CLOSED, f"s{i}"))

    rule = AbnormalSessionTerminationRateRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-038"


def test_insufficient_sessions():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1"),
        make_event(EventType.CONNECTION_CLOSED, "s1"),
    ]

    rule = AbnormalSessionTerminationRateRule()

    assert rule.evaluate(events) == []


def test_no_terminations():
    events = [
        make_event(EventType.CONNECTION_OPENED, f"s{i}")
        for i in range(10)
    ]

    rule = AbnormalSessionTerminationRateRule()

    assert rule.evaluate(events) == []
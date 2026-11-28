from honeytrap.event_types import EventType
from honeytrap.rules.session_duration_anomaly import SessionDurationAnomalyRule


def make_event(event_type, session_id, timestamp):
    return {
        "event_type": event_type,
        "session_id": session_id,
        "timestamp": timestamp,
    }


def test_normal_session_duration():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:00:00+00:00"),
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T00:10:00+00:00"),
    ]

    rule = SessionDurationAnomalyRule()

    assert rule.evaluate(events) == []


def test_excessively_long_session():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:00:00+00:00"),
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T02:00:00+00:00"),
    ]

    rule = SessionDurationAnomalyRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-031"


def test_zero_duration_session():
    events = [
        make_event(EventType.CONNECTION_OPENED, "s1", "2026-01-01T00:00:00+00:00"),
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T00:00:00+00:00"),
    ]

    rule = SessionDurationAnomalyRule()

    assert len(rule.evaluate(events)) == 1


def test_close_without_open_is_ignored():
    events = [
        make_event(EventType.CONNECTION_CLOSED, "s1", "2026-01-01T00:00:00+00:00"),
    ]

    rule = SessionDurationAnomalyRule()

    assert rule.evaluate(events) == []

from honeytrap.rules.session_event_duplication_anomaly import (
    SessionEventDuplicationAnomalyRule,
)


def make_event(
    session_id,
    event_id,
    event_type,
    timestamp,
    **payload,
):
    return {
        "session_id": session_id,
        "event_id": event_id,
        "event_type": event_type,
        "timestamp": timestamp,
        **payload,
    }


def test_normal_unique_payloads():
    events = [
        make_event(
            "s1",
            "e1",
            "activity",
            "2026-01-01T00:00:00Z",
            action="read",
        ),
        make_event(
            "s1",
            "e2",
            "activity",
            "2026-01-01T00:00:01Z",
            action="write",
        ),
    ]

    rule = SessionEventDuplicationAnomalyRule()
    assert rule.evaluate(events) == []


def test_duplicate_payload_detected_with_different_event_ids():
    events = [
        make_event(
            "s1",
            "e1",
            "activity",
            "2026-01-01T00:00:00Z",
            action="read",
        ),
        make_event(
            "s1",
            "e2",
            "activity",
            "2026-01-01T00:00:05Z",
            action="read",
        ),
    ]

    rule = SessionEventDuplicationAnomalyRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].session_id == "s1"


def test_different_payloads_are_ignored():
    events = [
        make_event(
            "s1",
            "e1",
            "activity",
            "2026-01-01T00:00:00Z",
            action="read",
        ),
        make_event(
            "s1",
            "e2",
            "activity",
            "2026-01-01T00:00:02Z",
            action="write",
        ),
    ]

    rule = SessionEventDuplicationAnomalyRule()
    assert rule.evaluate(events) == []


def test_identical_payloads_in_independent_sessions_are_ignored():
    events = [
        make_event(
            "s1",
            "e1",
            "activity",
            "2026-01-01T00:00:00Z",
            action="read",
        ),
        make_event(
            "s2",
            "e2",
            "activity",
            "2026-01-01T00:00:01Z",
            action="read",
        ),
    ]

    rule = SessionEventDuplicationAnomalyRule()
    assert rule.evaluate(events) == []


def test_invalid_events_are_ignored():
    events = [
        make_event(
            None,
            "e1",
            "activity",
            "2026-01-01T00:00:00Z",
            action="read",
        ),
        make_event(
            "s1",
            "e2",
            "activity",
            "invalid-timestamp",
            action="read",
        ),
        make_event(
            "s1",
            "e3",
            None,
            "2026-01-01T00:00:02Z",
            action="read",
        ),
    ]

    rule = SessionEventDuplicationAnomalyRule()
    assert rule.evaluate(events) == []
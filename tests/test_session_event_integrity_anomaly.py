from honeytrap.rules.session_event_integrity_anomaly import (
    SessionEventIntegrityAnomalyRule,
)


def make_event(
    session_id="s1",
    event_id="e1",
    event_type="connect",
    timestamp="2026-01-01T00:00:00Z",
):
    return {
        "session_id": session_id,
        "event_id": event_id,
        "event_type": event_type,
        "timestamp": timestamp,
    }


def test_valid_event():
    rule = SessionEventIntegrityAnomalyRule()

    assert rule.evaluate([make_event()]) == []


def test_missing_required_field():
    event = make_event()
    del event["event_id"]

    rule = SessionEventIntegrityAnomalyRule()
    findings = rule.evaluate([event])

    assert len(findings) == 1
    assert "event_id" in findings[0].message


def test_empty_required_field():
    event = make_event(event_type="")

    rule = SessionEventIntegrityAnomalyRule()
    findings = rule.evaluate([event])

    assert len(findings) == 1
    assert "event_type" in findings[0].message


def test_invalid_field_types():
    event = make_event(
        session_id=123,
        event_id=None,
        event_type=[],
        timestamp=456,
    )

    rule = SessionEventIntegrityAnomalyRule()
    findings = rule.evaluate([event])

    assert len(findings) == 1
    assert "session_id" in findings[0].message
    assert "event_id" in findings[0].message
    assert "event_type" in findings[0].message
    assert "timestamp" in findings[0].message


def test_non_dictionary_event():
    events = [None, "invalid", 123, []]

    rule = SessionEventIntegrityAnomalyRule()
    findings = rule.evaluate(events)

    assert len(findings) == 4
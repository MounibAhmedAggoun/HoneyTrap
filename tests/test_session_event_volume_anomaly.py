from honeytrap.rules.session_event_volume_anomaly import (
    SessionEventVolumeAnomalyRule,
)


def make_event(session_id, timestamp):
    return {
        "event_type": "activity",
        "session_id": session_id,
        "timestamp": timestamp,
    }


def test_normal_event_volume():
    events = [
        make_event("s1", f"2026-01-01T00:00:{i:02d}Z")
        for i in range(50)
    ]

    rule = SessionEventVolumeAnomalyRule()

    assert rule.evaluate(events) == []


def test_excessive_event_volume():
    from datetime import datetime, timedelta

    start = datetime(2026, 1, 1, 0, 0, 0)

    events = [
        make_event(
            "s1",
            (start + timedelta(milliseconds=i)).isoformat() + "Z",
        )
        for i in range(101)
    ]

    rule = SessionEventVolumeAnomalyRule()
    findings = rule.evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-040"

def test_events_outside_window_not_counted_together():
    events = [
        make_event("s1", "2026-01-01T00:00:00Z"),
        make_event("s1", "2026-01-01T00:02:00Z"),
    ]

    rule = SessionEventVolumeAnomalyRule()

    assert rule.evaluate(events) == []


def test_sessions_are_independent():
    events = [
        make_event("s1", f"2026-01-01T00:00:{i:02d}Z")
        for i in range(60)
    ]

    events.extend(
        make_event("s2", f"2026-01-01T00:00:{i:02d}Z")
        for i in range(60)
    )

    rule = SessionEventVolumeAnomalyRule()

    assert rule.evaluate(events) == []
from honeytrap.report import generate_event_timeline


def test_non_dictionary_events_are_ignored():
    events = [
        None,
        "invalid",
        123,
        {"event_type": "connection_opened", "session_id": "s1"},
    ]

    timeline = generate_event_timeline(events)

    assert len(timeline) == 1
    assert timeline[0]["event_type"] == "connection_opened"


def test_invalid_timestamps_are_sorted_last():
    events = [
        {
            "event_type": "invalid",
            "session_id": "s2",
            "timestamp": "not-a-date",
        },
        {
            "event_type": "valid",
            "session_id": "s1",
            "timestamp": "2026-01-01T10:00:00+00:00",
        },
    ]

    timeline = generate_event_timeline(events)

    assert timeline[0]["event_type"] == "valid"
    assert timeline[1]["event_type"] == "invalid"


def test_missing_timestamps_are_sorted_last():
    events = [
        {"event_type": "missing", "session_id": "s2"},
        {
            "event_type": "valid",
            "session_id": "s1",
            "timestamp": "2026-01-01T10:00:00+00:00",
        },
    ]

    timeline = generate_event_timeline(events)

    assert timeline[0]["event_type"] == "valid"
    assert timeline[1]["event_type"] == "missing"
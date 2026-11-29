from honeytrap.report import generate_event_timeline


def test_timeline_is_chronological():
    events = [
        {
            "timestamp": "2026-01-01T12:00:00Z",
            "event_type": "connection_closed",
            "session_id": "s1",
            "client_ip": "192.168.1.10",
        },
        {
            "timestamp": "2026-01-01T10:00:00Z",
            "event_type": "connection_opened",
            "session_id": "s1",
            "client_ip": "192.168.1.10",
        },
    ]

    timeline = generate_event_timeline(events)

    assert timeline[0]["event_type"] == "connection_opened"
    assert timeline[1]["event_type"] == "connection_closed"


def test_timeline_preserves_event_information():
    event = {
        "timestamp": "2026-01-01T10:00:00Z",
        "event_type": "connection_opened",
        "session_id": "s1",
        "client_ip": "192.168.1.10",
    }

    assert generate_event_timeline([event]) == [event]


def test_invalid_timestamps_are_placed_last():
    events = [
        {"timestamp": "invalid", "event_type": "unknown"},
        {"timestamp": "2026-01-01T10:00:00Z", "event_type": "connect"},
    ]

    timeline = generate_event_timeline(events)

    assert timeline[0]["event_type"] == "connect"
    assert timeline[1]["event_type"] == "unknown"


def test_non_dictionary_events_are_ignored():
    events = [
        None,
        "invalid",
        {"timestamp": "2026-01-01T10:00:00Z", "event_type": "connect"},
    ]

    timeline = generate_event_timeline(events)

    assert len(timeline) == 1
    assert timeline[0]["event_type"] == "connect"
from honeytrap.report import generate_report


def test_empty_report():
    report = generate_report([])

    assert report["total_events"] == 0
    assert report["unique_sessions"] == 0
    assert report["average_duration"] == 0.0
    assert report["total_duration"] == 0.0
    assert report["events_by_type"] == {}


def test_invalid_duration_values_are_ignored():
    events = [
        {
            "event_type": "connection_closed",
            "session_id": "s1",
            "details": {"duration": -5},
        },
        {
            "event_type": "connection_closed",
            "session_id": "s2",
            "details": {"duration": True},
        },
        {
            "event_type": "connection_closed",
            "session_id": "s3",
            "details": {"duration": "invalid"},
        },
    ]

    report = generate_report(events)

    assert report["average_duration"] == 0.0
    assert report["total_duration"] == 0.0
    assert report["min_duration"] == 0.0
    assert report["max_duration"] == 0.0


def test_missing_event_fields_are_handled():
    events = [
        {},
        {"event_type": "connection_opened"},
        {"session_id": "s1"},
        {"event_type": "connection_closed", "details": {}},
    ]

    report = generate_report(events)

    assert report["total_events"] == 4
    assert report["connections_opened"] == 1
    assert report["connections_closed"] == 1
    assert report["unique_sessions"] == 1
    assert report["average_duration"] == 0.0
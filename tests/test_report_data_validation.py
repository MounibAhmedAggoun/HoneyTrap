from honeytrap.report import generate_report


def test_non_dictionary_events_are_ignored():
    events = [
        None,
        "invalid",
        123,
        {"event_type": "connection_opened", "session_id": "s1"},
    ]

    report = generate_report(events)

    assert report["total_events"] == 1
    assert report["connections_opened"] == 1
    assert report["unique_sessions"] == 1


def test_invalid_timestamps_are_excluded_from_daily_analytics():
    events = [
        {
            "event_type": "connection_opened",
            "session_id": "s1",
            "timestamp": "not-a-date",
        },
        {
            "event_type": "connection_closed",
            "session_id": "s2",
            "timestamp": "2026-99-99",
            "details": {"duration": 10},
        },
    ]

    report = generate_report(events)

    assert report["total_events"] == 2
    assert report["events_by_day"] == {}
    assert report["sessions_by_day"] == {}
    assert report["total_duration"] == 10
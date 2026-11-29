from honeytrap.report import generate_report


def make_event(
    event_type,
    session_id,
    timestamp,
    details=None,
):
    return {
        "event_type": event_type,
        "session_id": session_id,
        "timestamp": timestamp,
        "details": details or {},
    }


def test_empty_report():
    report = generate_report([])

    assert report["total_events"] == 0
    assert report["unique_sessions"] == 0
    assert report["events_by_type"] == {}
    assert report["events_by_day"] == {}
    assert report["sessions_by_day"] == {}
    assert report["min_duration"] == 0.0
    assert report["max_duration"] == 0.0
    assert report["median_duration"] == 0.0
    assert report["duration_distribution"] == {
        "0-10s": 0,
        "10-60s": 0,
        "60-300s": 0,
        "300s+": 0,
    }


def test_analytics_aggregation():
    events = [
        make_event("connection_opened", "s1", "2026-01-01T10:00:00+00:00"),
                make_event(
            "connection_closed",
            "s1",
            "2026-01-01T10:00:30+00:00",
            {"duration": 30},
        ),
        make_event("connection_opened", "s2", "2026-01-02T11:00:00+00:00"),
                make_event(
            "connection_closed",
            "s2",
            "2026-01-02T11:01:00+00:00",
            {"duration": 60},
        ),
    ]

    report = generate_report(events)

    assert report["total_events"] == 4
    assert report["connections_opened"] == 2
    assert report["connections_closed"] == 2
    assert report["unique_sessions"] == 2
    assert report["average_duration"] == 45.0
    assert report["total_duration"] == 90.0
    assert report["events_by_type"] == {
        "connection_opened": 2,
        "connection_closed": 2,
    }
    assert report["events_by_day"] == {
        "2026-01-01": 2,
        "2026-01-02": 2,
    }
    assert report["sessions_by_day"] == {
        "2026-01-01": 1,
        "2026-01-02": 1,
    }
    assert report["min_duration"] == 30
    assert report["max_duration"] == 60
    assert report["median_duration"] == 45.0
    assert report["duration_distribution"] == {
        "0-10s": 0,
        "10-60s": 1,
        "60-300s": 1,
        "300s+": 0,
    }


def test_session_counted_on_first_seen_day():
    events = [
        make_event("connection_opened", "s1", "2026-01-01T23:59:00+00:00"),
        make_event("activity", "s1", "2026-01-02T00:01:00+00:00"),
    ]

    report = generate_report(events)

    assert report["events_by_day"] == {
        "2026-01-01": 1,
        "2026-01-02": 1,
    }
    assert report["sessions_by_day"] == {
        "2026-01-01": 1,
    }


def test_invalid_timestamps_skipped_in_time_analytics():
    events = [
        make_event("connection_opened", "s1", "invalid"),
        make_event("connection_opened", "s2", "2026-01-01T10:00:00Z"),
    ]

    report = generate_report(events)

    assert report["total_events"] == 2
    assert report["events_by_day"] == {"2026-01-01": 1}
    assert report["sessions_by_day"] == {"2026-01-01": 1}
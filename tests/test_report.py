from honeytrap.report import generate_report


def test_empty_report():
    report = generate_report([])

    assert report == {
        "total_events": 0,
        "connections_opened": 0,
        "connections_closed": 0,
        "unique_sessions": 0,
        "average_duration": 0.0,
        "total_duration": 0.0,
        "events_by_type": {},
        "events_by_day": {},
        "sessions_by_day": {},
        "min_duration": 0.0,
        "max_duration": 0.0,
        "median_duration": 0.0,
        "duration_distribution": {
            "0-10s": 0,
            "10-60s": 0,
            "60-300s": 0,
            "300s+": 0,
        },
        "unique_clients": 0,
        "sessions_per_client": {},
        "events_per_client": {},
        "most_active_clients": [],
    }
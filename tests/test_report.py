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
    }
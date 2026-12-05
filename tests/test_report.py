from honeytrap.report import generate_report, generate_session_summary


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

def test_generate_session_summary_identifies_active_session():
    events = [
        {
            "event_type": "connection_opened",
            "session_id": "session-1",
            "timestamp": "2026-12-05T10:00:00+00:00",
            "details": {
                "client_ip": "127.0.0.1",
                "client_port": 5000,
            },
        }
    ]

    sessions = generate_session_summary(events)

    assert len(sessions) == 1
    assert sessions[0]["session_id"] == "session-1"
    assert sessions[0]["status"] == "active"
    assert sessions[0]["client_ip"] == "127.0.0.1"
    assert sessions[0]["duration"] is None


def test_generate_session_summary_identifies_closed_session():
    events = [
        {
            "event_type": "connection_opened",
            "session_id": "session-1",
            "timestamp": "2026-12-05T10:00:00+00:00",
            "details": {"client_ip": "127.0.0.1", "client_port": 5000},
        },
        {
            "event_type": "connection_closed",
            "session_id": "session-1",
            "timestamp": "2026-12-05T10:00:05+00:00",
            "details": {"duration": 5.0},
        },
    ]

    sessions = generate_session_summary(events)

    assert len(sessions) == 1
    assert sessions[0]["status"] == "closed"
    assert sessions[0]["disconnected_at"] == "2026-12-05T10:00:05+00:00"
    assert sessions[0]["duration"] == 5.0


def test_generate_session_summary_ignores_invalid_events():
    events = [
        None,
        {"event_type": "connection_opened", "session_id": ""},
        {"event_type": "connection_closed", "session_id": "unknown"},
    ]

    assert generate_session_summary(events) == []
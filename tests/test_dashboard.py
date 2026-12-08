
from honeytrap.dashboard import (
    _render_dynamic_lines,
    render_dashboard,
)


def test_dashboard_renders_static_header_and_server_details():
    dashboard = render_dashboard(
        {
    "stats": {
        "total_connections": 0,
        "active_connections": 0,
        "rejected_connections": 0,
    },
    "sessions": [],
    "events": [],
},
        "127.0.0.1",
        2222,
    )

    assert "HoneyTrap v0.1.0" in dashboard
    assert "DECEPTIVE. DEFENSIVE. RELIABLE." in dashboard
    assert "127.0.0.1:2222" in dashboard
    assert "CONNECTION STATISTICS" in dashboard
    assert "RECENT SESSIONS" in dashboard
    assert "RECENT EVENTS" in dashboard


def test_dynamic_lines_render_statistics_and_empty_states():
    snapshot = {
        "stats": {
            "total_connections": 12,
            "active_connections": 3,
            "rejected_connections": 2,
        },
        "sessions": [],
        "events": [],
    }

    lines = _render_dynamic_lines(snapshot)

    assert len(lines) == 15
    assert "12" in lines[0]
    assert "3" in lines[1]
    assert "2" in lines[2]
    assert "No sessions recorded yet." in lines[3]
    assert "Waiting for incoming connections..." in lines[9]


def test_dynamic_lines_render_recent_sessions_and_events():
    snapshot = {
        "stats": {
            "total_connections": 1,
            "active_connections": 1,
            "rejected_connections": 0,
        },
        "sessions": [
            {
                "client_ip": "192.168.1.10",
                "client_port": 54321,
                "session_id": "abcdefgh-1234",
                "is_active": True,
            }
        ],
        "events": [
            {
                "event_type": "connection_opened",
                "timestamp": "2026-12-08T19:00:00Z",
            }
        ],
    }

    lines = _render_dynamic_lines(snapshot)

    assert "192.168.1.10:54321" in lines[3]
    assert "abcdefgh" in lines[3]
    assert "ACTIVE" in lines[3]
    assert "connection_opened" in lines[9]
    assert "2026-12-08T19:00:00Z" in lines[9]

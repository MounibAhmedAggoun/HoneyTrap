from datetime import UTC, datetime, timedelta

from honeytrap.event_types import EventType
from honeytrap.rules.client_session_churn import ClientSessionChurnRule

BASE_TIME = datetime(2026, 1, 1, tzinfo=UTC)


def make_event(
    session_id,
    seconds,
    client_ip="192.168.1.10",
):
    return {
        "event_type": EventType.CONNECTION_OPENED,
        "session_id": session_id,
        "timestamp": (BASE_TIME + timedelta(seconds=seconds)).isoformat(),
        "data": {"client_ip": client_ip},
    }


def test_five_sessions_within_window_no_finding():
    events = [make_event(f"s{i}", i * 5) for i in range(5)]

    assert ClientSessionChurnRule().evaluate(events) == []


def test_six_sessions_within_window_produces_finding():
    events = [make_event(f"s{i}", i * 5) for i in range(6)]

    findings = ClientSessionChurnRule().evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-028"


def test_six_sessions_spread_beyond_window_no_finding():
    events = [make_event(f"s{i}", i * 15) for i in range(6)]

    assert ClientSessionChurnRule().evaluate(events) == []


def test_different_ips_counted_separately():
    events = [
        *[make_event(f"a{i}", i * 5, "192.168.1.10") for i in range(3)],
        *[make_event(f"b{i}", i * 5, "192.168.1.20") for i in range(3)],
    ]

    assert ClientSessionChurnRule().evaluate(events) == []


def test_duplicate_session_ids_count_once():
    events = [make_event("s1", 0) for _ in range(6)]

    assert ClientSessionChurnRule().evaluate(events) == []


def test_invalid_timestamps_and_missing_ip_ignored():
    events = [
        make_event("s1", 0, None),
        make_event("s2", 5),
        make_event("s3", 10),
        make_event("s4", 15),
        make_event("s5", 20),
        make_event("s6", 25),
    ]
    events[1]["timestamp"] = "invalid"

    assert ClientSessionChurnRule().evaluate(events) == []
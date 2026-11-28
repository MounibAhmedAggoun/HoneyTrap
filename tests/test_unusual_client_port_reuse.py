from honeytrap.event_types import EventType
from honeytrap.rules.unusual_client_port_reuse import (
    UnusualClientPortReuseRule,
)


def make_event(session_id, client_ip="192.168.1.10", client_port=5001):
    return {
        "event_type": EventType.CONNECTION_OPENED,
        "session_id": session_id,
        "data": {
            "client_ip": client_ip,
            "client_port": client_port,
        },
    }


def test_three_sessions_no_finding():
    events = [make_event(f"s{i}") for i in range(3)]

    assert UnusualClientPortReuseRule().evaluate(events) == []


def test_four_sessions_produces_finding():
    events = [make_event(f"s{i}") for i in range(4)]

    findings = UnusualClientPortReuseRule().evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-026"


def test_different_ips_counted_separately():
    events = [
        *[make_event(f"a{i}", "192.168.1.10") for i in range(3)],
        *[make_event(f"b{i}", "192.168.1.20") for i in range(3)],
    ]

    assert UnusualClientPortReuseRule().evaluate(events) == []


def test_duplicate_events_in_same_session_count_once():
    events = [
        make_event("s1"),
        make_event("s1"),
        make_event("s2"),
        make_event("s3"),
        make_event("s4"),
    ]

    findings = UnusualClientPortReuseRule().evaluate(events)

    assert len(findings) == 1


def test_missing_ip_port_or_session_id_ignored():
    events = [
        make_event("s1", client_ip=None),
        make_event("s2", client_port=None),
        make_event(None),
        make_event("s3"),
    ]

    assert UnusualClientPortReuseRule().evaluate(events) == []
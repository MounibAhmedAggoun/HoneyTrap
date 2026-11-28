from honeytrap.event_types import EventType
from honeytrap.rules.suspicious_client_session_distribution import (
    SuspiciousClientSessionDistributionRule,
)


def make_event(session_id, client_ip="192.168.1.10"):
    return {
        "event_type": EventType.CONNECTION_OPENED,
        "session_id": session_id,
        "data": {"client_ip": client_ip},
    }


def test_ten_sessions_no_finding():
    events = [make_event(f"s{i}") for i in range(10)]

    assert SuspiciousClientSessionDistributionRule().evaluate(events) == []


def test_eleven_sessions_produces_finding():
    events = [make_event(f"s{i}") for i in range(11)]

    findings = SuspiciousClientSessionDistributionRule().evaluate(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "HT-027"


def test_different_ips_counted_separately():
    events = [
        *[make_event(f"a{i}", "192.168.1.10") for i in range(6)],
        *[make_event(f"b{i}", "192.168.1.20") for i in range(6)],
    ]

    assert SuspiciousClientSessionDistributionRule().evaluate(events) == []


def test_duplicate_events_count_once():
    events = [make_event("s1") for _ in range(12)]

    assert SuspiciousClientSessionDistributionRule().evaluate(events) == []


def test_missing_or_invalid_ip_session_id_ignored():
    events = [
        make_event("s1", None),
        make_event(None),
        make_event("s2", ""),
        *[make_event(f"s{i}") for i in range(3, 10)],
    ]

    assert SuspiciousClientSessionDistributionRule().evaluate(events) == []
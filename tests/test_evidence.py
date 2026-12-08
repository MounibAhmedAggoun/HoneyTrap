
import hashlib
import json

from honeytrap.events import Event
from honeytrap.evidence import generate_evidence_bundle


def test_evidence_bundle_contains_recorded_data_and_analysis():
    events = [
        Event(
            "connection_opened",
            "session-1",
            details={"client_ip": "127.0.0.1"},
        ).to_dict(),
        Event(
            "connection_closed",
            "session-1",
            details={"duration": 5.0},
        ).to_dict(),
    ]

    bundle = generate_evidence_bundle(events)

    assert bundle["events"] == events
    assert bundle["metadata"]["event_count"] == 2
    assert bundle["metadata"]["data_classification"] == (
        "recorded_observations"
    )
    assert bundle["metadata"]["format_version"] == "1.0"
    assert len(bundle["report"]) > 0
    assert len(bundle["timeline"]) == 2
    assert len(bundle["sessions"]) == 1


def test_evidence_bundle_contains_valid_event_checksum():
    events = [
        Event("connection_opened", "session-1").to_dict(),
    ]

    bundle = generate_evidence_bundle(events)

    canonical_events = json.dumps(
        events,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")

    expected_hash = hashlib.sha256(canonical_events).hexdigest()

    assert bundle["metadata"]["events_sha256"] == expected_hash


def test_evidence_bundle_supports_empty_storage():
    bundle = generate_evidence_bundle([])

    assert bundle["events"] == []
    assert bundle["metadata"]["event_count"] == 0
    assert bundle["timeline"] == []
    assert bundle["sessions"] == []

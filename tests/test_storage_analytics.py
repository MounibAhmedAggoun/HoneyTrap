from datetime import datetime, timezone

from honeytrap.events import Event
from honeytrap.storage import EventStorage


def test_storage_analytics_uses_persisted_events(tmp_path):
    storage = EventStorage(tmp_path / "events.jsonl")

    opened = Event(
        event_type="connection_opened",
        session_id="s1",
        timestamp=datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc),
    )

    closed = Event(
        event_type="connection_closed",
        session_id="s1",
        timestamp=datetime(2026, 1, 1, 10, 0, 12, tzinfo=timezone.utc),
        details={"duration": 12.5},
    )

    storage.save(opened)
    storage.save(closed)

    report = storage.generate_report()
    timeline = storage.generate_timeline()

    assert report["total_events"] == 2
    assert report["connections_opened"] == 1
    assert report["connections_closed"] == 1
    assert report["unique_sessions"] == 1
    assert report["average_duration"] == 12.5
    assert report["total_duration"] == 12.5

    assert report["events_by_type"]["connection_opened"] == 1
    assert report["events_by_type"]["connection_closed"] == 1

    assert report["unique_clients"] == 0
    assert report["events_per_client"] == {}
    assert report["sessions_per_client"] == {}

    assert len(timeline) == 2
    assert timeline[0]["event_type"] == "connection_opened"
    assert timeline[1]["event_type"] == "connection_closed"
    assert all(event["session_id"] == "s1" for event in timeline)
from datetime import datetime, timezone

from honeytrap.events import Event
from honeytrap.storage import EventStorage


def test_storage_timeline_uses_persisted_events(tmp_path):
    storage = EventStorage(tmp_path / "events.jsonl")

    later_event = Event(
        event_type="connection_closed",
        session_id="s1",
        timestamp=datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc),
    )

    earlier_event = Event(
        event_type="connection_opened",
        session_id="s1",
        timestamp=datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc),
    )

    storage.save(later_event)
    storage.save(earlier_event)

    timeline = storage.generate_timeline()

    assert len(timeline) == 2
    assert timeline[0]["event_type"] == "connection_opened"
    assert timeline[1]["event_type"] == "connection_closed"


def test_storage_timeline_empty_storage(tmp_path):
    storage = EventStorage(tmp_path / "events.jsonl")

    assert storage.generate_timeline() == []
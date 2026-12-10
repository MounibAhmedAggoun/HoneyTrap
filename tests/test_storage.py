import threading
from datetime import UTC, datetime, timedelta

import pytest

from honeytrap.events import Event
from honeytrap.storage import EventStorage, SQLiteEventStorage


def test_save_event(tmp_path):
    storage = EventStorage(tmp_path / "events.jsonl")
    event = Event(
        event_type="connection_opened",
        session_id="test-session",
    )

    storage.save(event)

    data = storage.load_all()

    assert len(data) == 1
    assert data[0]["event_type"] == "connection_opened"


def test_multiple_events(tmp_path):
    storage = EventStorage(tmp_path / "events.jsonl")

    storage.save(Event("connection_opened", "session-1"))
    storage.save(Event("connection_closed", "session-1"))

    assert len(storage.load_all()) == 2


def test_load_empty_storage(tmp_path):
    storage = EventStorage(tmp_path / "events.jsonl")

    assert storage.load_all() == []


def test_storage_creates_directory(tmp_path):
    storage = EventStorage(tmp_path / "nested" / "data" / "events.jsonl")

    storage.save(Event("connection_opened", "session-1"))

    assert storage.file_path.exists()


def test_concurrent_event_writes(tmp_path):
    storage = EventStorage(tmp_path / "events.jsonl")
    total = 100

    threads = [
        threading.Thread(
            target=storage.save,
            args=(Event("connection_opened", f"session-{i}"),),
        )
        for i in range(total)
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join()

    assert len(storage.load_all()) == total

def test_sqlite_save_and_load(tmp_path):
    storage = SQLiteEventStorage(tmp_path / "events.db")
    event = Event("connection_opened", "session-1")

    storage.save(event)

    events = storage.load_all()

    assert len(events) == 1
    assert events[0]["event_type"] == "connection_opened"


def test_sqlite_persists_events_after_reopening(tmp_path):
    database = tmp_path / "events.db"

    storage = SQLiteEventStorage(database)
    storage.save(Event("connection_opened", "session-1"))

    reopened_storage = SQLiteEventStorage(database)

    assert len(reopened_storage.load_all()) == 1


def test_sqlite_load_empty_storage(tmp_path):
    storage = SQLiteEventStorage(tmp_path / "events.db")

    assert storage.load_all() == []


def test_sqlite_concurrent_event_writes(tmp_path):
    storage = SQLiteEventStorage(tmp_path / "events.db")
    total = 100

    threads = [
        threading.Thread(
            target=storage.save,
            args=(Event("connection_opened", f"session-{i}"),),
        )
        for i in range(total)
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join()

    assert len(storage.load_all()) == total

def test_sqlite_delete_events_before_cutoff(tmp_path):
    storage = SQLiteEventStorage(tmp_path / "events.db")

    now = datetime.now(UTC)

    old_event = Event(
        "connection_opened",
        "old-session",
        timestamp=now - timedelta(days=10),
    )
    recent_event = Event(
        "connection_opened",
        "recent-session",
        timestamp=now - timedelta(days=1),
    )

    storage.save(old_event)
    storage.save(recent_event)

    deleted = storage.delete_events_before(now - timedelta(days=5))

    assert deleted == 1
    events = storage.load_all()
    assert len(events) == 1
    assert events[0]["session_id"] == "recent-session"


def test_sqlite_delete_events_before_keeps_events_at_cutoff(tmp_path):
    storage = SQLiteEventStorage(tmp_path / "events.db")
    cutoff = datetime.now(UTC)

    storage.save(
        Event(
            "connection_opened",
            "cutoff-session",
            timestamp=cutoff,
        )
    )

    assert storage.delete_events_before(cutoff) == 0
    assert len(storage.load_all()) == 1


def test_sqlite_delete_events_before_rejects_naive_cutoff(tmp_path):
    storage = SQLiteEventStorage(tmp_path / "events.db")
    cutoff = datetime.now()

    with pytest.raises(ValueError, match="timezone-aware"):
        storage.delete_events_before(cutoff)
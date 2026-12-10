import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path

from honeytrap.events import Event
from honeytrap.report import (
    generate_event_timeline,
    generate_report,
    generate_session_summary,
)


class EventStorage:
    def __init__(self, file_path: str = "data/events.jsonl"):
        self.file_path = Path(file_path)
        self._lock = threading.Lock()

    def save(self, event: Event) -> None:
        with self._lock:
            self.file_path.parent.mkdir(parents=True, exist_ok=True)

            with self.file_path.open("a", encoding="utf-8") as file:
                file.write(json.dumps(event.to_dict()) + "\n")

    def load_all(self) -> list[dict]:
        with self._lock:
            if not self.file_path.exists():
                return []

            events = []

            with self.file_path.open("r", encoding="utf-8") as file:
                for line in file:
                    if not line.strip():
                        continue

                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        continue

                    if isinstance(event, dict):
                        events.append(event)

            return events

    def generate_report(self) -> dict:
        events = self.load_all()
        return generate_report(events)

    def generate_timeline(self) -> list[dict]:
        events = self.load_all()
        return generate_event_timeline(events)

    def generate_sessions(self) -> list[dict]:
        events = self.load_all()
        return generate_session_summary(events)

class SQLiteEventStorage:
    def __init__(self, file_path: str = "data/events.db"):
        self.file_path = Path(file_path)
        self._lock = threading.Lock()

        self.file_path.parent.mkdir(parents=True, exist_ok=True)

        with sqlite3.connect(self.file_path) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_json TEXT NOT NULL
                )
                """
            )

    def save(self, event: Event) -> None:
        event_json = json.dumps(event.to_dict())

        with self._lock:
            with sqlite3.connect(self.file_path) as connection:
                connection.execute(
                    "INSERT INTO events (event_json) VALUES (?)",
                    (event_json,),
                )

    def load_all(self) -> list[dict]:
        with self._lock:
            with sqlite3.connect(self.file_path) as connection:
                rows = connection.execute(
                    "SELECT event_json FROM events ORDER BY id"
                ).fetchall()

        return [json.loads(row[0]) for row in rows]

    def generate_report(self) -> dict:
        return generate_report(self.load_all())

    def generate_timeline(self) -> list[dict]:
        return generate_event_timeline(self.load_all())

    def generate_sessions(self) -> list[dict]:
        return generate_session_summary(self.load_all())

    def delete_events_before(self, cutoff: datetime) -> int:
        if cutoff.tzinfo is None or cutoff.utcoffset() is None:
            raise ValueError("cutoff must be timezone-aware.")

        cutoff_utc = cutoff.astimezone(UTC)

        with self._lock:
            with sqlite3.connect(self.file_path) as connection:
                rows = connection.execute(
                    "SELECT id, event_json FROM events"
                ).fetchall()

                event_ids = []

                for event_id, event_json in rows:
                    event = json.loads(event_json)
                    timestamp = datetime.fromisoformat(event["timestamp"])

                    if timestamp.tzinfo is None:
                        raise ValueError(
                            "Stored event timestamps must be timezone-aware."
                        )

                    if timestamp.astimezone(UTC) < cutoff_utc:
                        event_ids.append((event_id,))

                connection.executemany(
                    "DELETE FROM events WHERE id = ?",
                    event_ids,
                )

        return len(event_ids)

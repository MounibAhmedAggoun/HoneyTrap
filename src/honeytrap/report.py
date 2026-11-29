from collections import Counter
from datetime import datetime


def generate_report(events: list[dict]) -> dict:
    event_counts = Counter(
        event["event_type"]
        for event in events
        if isinstance(event.get("event_type"), str)
    )

    opened = event_counts.get("connection_opened", 0)
    closed = event_counts.get("connection_closed", 0)

    durations = [
        event["details"]["duration"]
        for event in events
        if event.get("event_type") == "connection_closed"
        and isinstance(event.get("details"), dict)
        and isinstance(event["details"].get("duration"), (int, float))
    ]

    sessions = {
        event["session_id"]
        for event in events
        if isinstance(event.get("session_id"), str)
        and event["session_id"]
    }

    events_by_day = Counter()
    session_first_seen = {}

    for event in events:
        timestamp = event.get("timestamp")

        if not isinstance(timestamp, str):
            continue

        try:
            parsed = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )
        except ValueError:
            continue

        day = parsed.date().isoformat()
        events_by_day[day] += 1

        session_id = event.get("session_id")

        if isinstance(session_id, str) and session_id:
            current = session_first_seen.get(session_id)

            if current is None or parsed < current:
                session_first_seen[session_id] = parsed

    sessions_by_day = Counter(
        timestamp.date().isoformat()
        for timestamp in session_first_seen.values()
    )

    return {
        "total_events": len(events),
        "connections_opened": opened,
        "connections_closed": closed,
        "unique_sessions": len(sessions),
        "average_duration": round(sum(durations) / len(durations), 2)
        if durations
        else 0.0,
        "total_duration": round(sum(durations), 2),
        "events_by_type": dict(event_counts),
        "events_by_day": dict(sorted(events_by_day.items())),
        "sessions_by_day": dict(sorted(sessions_by_day.items())),
    }
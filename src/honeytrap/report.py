from collections import Counter, defaultdict
from datetime import datetime
from statistics import median


def generate_report(events: list[dict]) -> dict:
    events = [event for event in events if isinstance(event, dict)]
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
        and not isinstance(event["details"]["duration"], bool)
        and event["details"]["duration"] >= 0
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

    duration_distribution = {
        "0-10s": sum(0 <= d < 10 for d in durations),
        "10-60s": sum(10 <= d < 60 for d in durations),
        "60-300s": sum(60 <= d < 300 for d in durations),
        "300s+": sum(d >= 300 for d in durations),
    }

    client_sessions = defaultdict(set)
    client_event_counts = Counter()

    for event in events:
        details = event.get("details")
        client_ip = event.get("client_ip")

        if not isinstance(client_ip, str) and isinstance(details, dict):
            client_ip = details.get("client_ip")

        session_id = event.get("session_id")

        if not isinstance(client_ip, str) or not client_ip:
            continue

        client_event_counts[client_ip] += 1

        if isinstance(session_id, str) and session_id:
            client_sessions[client_ip].add(session_id)

    sessions_per_client = {
        ip: len(session_ids)
        for ip, session_ids in sorted(client_sessions.items())
    }

    events_per_client = dict(sorted(client_event_counts.items()))

    most_active_clients = [
        {
            "client_ip": ip,
            "total_events": count,
            "total_sessions": len(client_sessions[ip]),
        }
        for ip, count in sorted(
            client_event_counts.items(),
            key=lambda item: (-item[1], item[0]),
        )[:10]
    ]

    return {
        "total_events": len(events),
        "connections_opened": opened,
        "connections_closed": closed,
        "unique_sessions": len(sessions),
        "average_duration": round(sum(durations) / len(durations), 2)
        if durations
        else 0.0,
        "total_duration": round(sum(durations), 2),
        "min_duration": min(durations) if durations else 0.0,
        "max_duration": max(durations) if durations else 0.0,
        "median_duration": median(durations) if durations else 0.0,
        "duration_distribution": duration_distribution,
        "events_by_type": dict(event_counts),
        "events_by_day": dict(sorted(events_by_day.items())),
        "sessions_by_day": dict(sorted(sessions_by_day.items())),
        "unique_clients": len(client_event_counts),
        "sessions_per_client": sessions_per_client,
        "events_per_client": events_per_client,
        "most_active_clients": most_active_clients,
    }

def generate_event_timeline(events: list[dict]) -> list[dict]:
    def sort_key(event):
        timestamp = event.get("timestamp")

        if not isinstance(timestamp, str):
            return (1, datetime.max)

        try:
            parsed = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )

            if parsed.tzinfo is not None:
                parsed = parsed.timestamp()
                return (0, parsed)

            return (0, parsed.timestamp())

        except (ValueError, OverflowError, OSError):
            return (1, datetime.max)

    timeline = []

    for event in events:
        if not isinstance(event, dict):
            continue

        details = event.get("details")
        client_ip = event.get("client_ip")

        if not isinstance(client_ip, str) and isinstance(details, dict):
            client_ip = details.get("client_ip")

        timeline.append(
            {
                "timestamp": event.get("timestamp"),
                "event_type": event.get("event_type"),
                "session_id": event.get("session_id"),
                "client_ip": client_ip,
            }
        )

    return sorted(timeline, key=sort_key)

def generate_session_summary(events: list[dict]) -> list[dict]:
    sessions = {}

    for event in events:
        if not isinstance(event, dict):
            continue

        event_type = event.get("event_type")
        session_id = event.get("session_id")

        if not isinstance(session_id, str) or not session_id:
            continue

        if event_type == "connection_opened":
            details = event.get("details")
            details = details if isinstance(details, dict) else {}

            sessions[session_id] = {
                "session_id": session_id,
                "client_ip": details.get("client_ip"),
                "client_port": details.get("client_port"),
                "connected_at": event.get("timestamp"),
                "disconnected_at": None,
                "duration": None,
                "status": "active",
            }

        elif event_type == "connection_closed" and session_id in sessions:
            session = sessions[session_id]
            details = event.get("details")
            details = details if isinstance(details, dict) else {}

            session["disconnected_at"] = event.get("timestamp")
            duration = details.get("duration")

            if (
                isinstance(duration, (int, float))
                and not isinstance(duration, bool)
                and duration >= 0
            ):
                session["duration"] = duration

            session["status"] = "closed"

    return list(sessions.values())
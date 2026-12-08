
import hashlib
import json
from datetime import UTC, datetime

from honeytrap.report import (
    generate_event_timeline,
    generate_report,
    generate_session_summary,
)


def generate_evidence_bundle(events: list[dict]) -> dict:
    canonical_events = json.dumps(
        events,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")

    return {
        "metadata": {
            "format_version": "1.0",
            "generated_at": datetime.now(UTC).isoformat(),
            "data_classification": "recorded_observations",
            "event_count": len(events),
            "events_sha256": hashlib.sha256(canonical_events).hexdigest(),
        },
        "events": events,
        "report": generate_report(events),
        "timeline": generate_event_timeline(events),
        "sessions": generate_session_summary(events),
    }

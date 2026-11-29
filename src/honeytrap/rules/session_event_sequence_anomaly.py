from collections import defaultdict
from datetime import datetime

from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SessionEventSequenceAnomalyRule(Rule):
    REQUIRED_SEQUENCE = ("connect", "authenticate", "activity")
    MAX_SEQUENCE_GAP_SECONDS = 30

    def __init__(self):
        super().__init__(
            rule_id="HT-043",
            description="Detects abnormal session event sequences.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        sessions = defaultdict(list)

        for event in events:
            session_id = event.get("session_id")
            event_type = event.get("event_type")
            timestamp = event.get("timestamp")

            if not isinstance(session_id, str) or not session_id:
                continue

            if not isinstance(event_type, str):
                continue

            if not isinstance(timestamp, str):
                continue

            try:
                parsed = datetime.fromisoformat(
                    timestamp.replace("Z", "+00:00")
                )
            except ValueError:
                continue

            sessions[session_id].append((parsed, event_type))

        findings = []

        for session_id, session_events in sessions.items():
            session_events.sort(key=lambda item: item[0])

            event_types = [
                event_type for _, event_type in session_events
            ]

            if not all(
                event_type in event_types
                for event_type in self.REQUIRED_SEQUENCE
            ):
                continue

            sequence_indices = []
            last_index = -1

            for required_event in self.REQUIRED_SEQUENCE:
                for index in range(last_index + 1, len(event_types)):
                    if event_types[index] == required_event:
                        sequence_indices.append(index)
                        last_index = index
                        break
                else:
                    sequence_indices = []
                    break

            if not sequence_indices:
                continue

            first_timestamp = session_events[sequence_indices[0]][0]
            last_timestamp = session_events[sequence_indices[-1]][0]

            elapsed = (last_timestamp - first_timestamp).total_seconds()

            if elapsed > self.MAX_SEQUENCE_GAP_SECONDS:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=Severity.MEDIUM,
                        message=(
                            "Required session event sequence occurred "
                            "with an excessive time gap."
                        ),
                        session_id=session_id,
                        timestamp=first_timestamp.isoformat(),
                    )
                )

        return findings
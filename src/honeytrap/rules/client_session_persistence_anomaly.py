from datetime import datetime

from honeytrap.event_types import EventType
from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class ClientSessionPersistenceAnomalyRule(Rule):
    MAX_DURATION_SECONDS = 7200

    def __init__(self):
        super().__init__(
            rule_id="HT-039",
            description="Detects unusually persistent client sessions.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        sessions = {}
        findings = []

        for event in events:
            session_id = event.get("session_id")
            timestamp = event.get("timestamp")

            if not isinstance(session_id, str) or not session_id:
                continue

            if not isinstance(timestamp, str):
                continue

            try:
                parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            except ValueError:
                continue

            event_type = event.get("event_type")

            if event_type == EventType.CONNECTION_OPENED:
                sessions[session_id] = parsed

            elif event_type == EventType.CONNECTION_CLOSED:
                opened_at = sessions.pop(session_id, None)

                if opened_at is None:
                    continue

                duration = (parsed - opened_at).total_seconds()

                if duration > self.MAX_DURATION_SECONDS:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.MEDIUM,
                            message=(
                                f"Client session persisted for {duration:.2f} "
                                "seconds, exceeding the expected duration."
                            ),
                            session_id=session_id,
                            timestamp=timestamp,
                        )
                    )

        return findings
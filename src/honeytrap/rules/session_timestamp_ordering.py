from datetime import datetime

from honeytrap.event_types import EventType
from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SessionTimestampOrderingRule(Rule):
    def __init__(self):
        super().__init__(
            rule_id="HT-035",
            description="Detects session events with invalid timestamp ordering.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        opened_sessions = {}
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
                opened_sessions[session_id] = parsed

            elif event_type == EventType.CONNECTION_CLOSED:
                opened_at = opened_sessions.get(session_id)

                if opened_at is None:
                    continue

                if parsed < opened_at:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.MEDIUM,
                            message="Session closed before its opening timestamp.",
                            session_id=session_id,
                            timestamp=timestamp,
                        )
                    )

        return findings
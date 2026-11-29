from collections import defaultdict
from datetime import datetime

from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SessionEventReplayAnomalyRule(Rule):
    def __init__(self):
        super().__init__(
            rule_id="HT-047",
            description="Detects repeated or replayed session events.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        seen = defaultdict(set)
        findings = []

        for event in events:
            session_id = event.get("session_id")
            event_id = event.get("event_id")
            timestamp = event.get("timestamp")
            event_type = event.get("event_type")

            if not isinstance(session_id, str) or not session_id:
                continue

            if not isinstance(event_id, str) or not event_id:
                continue

            if not isinstance(event_type, str) or not event_type:
                continue

            if not isinstance(timestamp, str):
                continue

            try:
                parsed = datetime.fromisoformat(
                    timestamp.replace("Z", "+00:00")
                )
            except ValueError:
                continue

            identity = (event_id, event_type, parsed)

            if identity in seen[session_id]:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=Severity.MEDIUM,
                        message=(
                            "Repeated event identity and timestamp "
                            "detected within the same session."
                        ),
                        session_id=session_id,
                        timestamp=parsed.isoformat(),
                    )
                )
                continue

            seen[session_id].add(identity)

        return findings
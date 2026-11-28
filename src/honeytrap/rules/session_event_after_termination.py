from honeytrap.event_types import EventType
from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SessionEventAfterTerminationRule(Rule):
    def __init__(self):
        super().__init__(
            rule_id="HT-033",
            description="Detects session events after session termination.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        terminated_sessions = set()
        findings = []

        for event in events:
            session_id = event.get("session_id")

            if not isinstance(session_id, str) or not session_id:
                continue

            event_type = event.get("event_type")

            if session_id in terminated_sessions:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=Severity.MEDIUM,
                        message="Event detected after session termination.",
                        session_id=session_id,
                        timestamp=event.get("timestamp"),
                    )
                )
                continue

            if event_type == EventType.CONNECTION_CLOSED:
                terminated_sessions.add(session_id)

        return findings
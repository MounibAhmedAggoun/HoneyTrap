from honeytrap.event_types import EventType
from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SessionActivityAfterClosureRule(Rule):
    def __init__(self):
        super().__init__(
            rule_id="HT-032",
            description="Detects session activity occurring after session closure.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        closed_sessions = set()
        findings = []

        for event in events:
            session_id = event.get("session_id")

            if not isinstance(session_id, str) or not session_id:
                continue

            event_type = event.get("event_type")

            if event_type == EventType.CONNECTION_CLOSED:
                closed_sessions.add(session_id)

            elif session_id in closed_sessions:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=Severity.MEDIUM,
                        message="Session activity detected after closure.",
                        session_id=session_id,
                        timestamp=event.get("timestamp"),
                    )
                )

        return findings
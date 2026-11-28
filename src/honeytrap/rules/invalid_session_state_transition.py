from honeytrap.event_types import EventType
from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class InvalidSessionStateTransitionRule(Rule):
    def __init__(self):
        super().__init__(
            rule_id="HT-030",
            description="Detects invalid session lifecycle transitions.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        states = {}
        findings = []

        for event in events:
            session_id = event.get("session_id")

            if not isinstance(session_id, str) or not session_id:
                continue

            event_type = event.get("event_type")

            if event_type == EventType.CONNECTION_OPENED:
                if session_id in states:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.MEDIUM,
                            message="Session opened more than once.",
                            session_id=session_id,
                            timestamp=event.get("timestamp"),
                        )
                    )
                else:
                    states[session_id] = "open"

            elif event_type == EventType.CONNECTION_CLOSED:
                if states.get(session_id) != "open":
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.MEDIUM,
                            message="Session closed without a valid open state.",
                            session_id=session_id,
                            timestamp=event.get("timestamp"),
                        )
                    )
                else:
                    states[session_id] = "closed"

        return findings
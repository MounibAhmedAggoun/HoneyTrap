from honeytrap.event_types import EventType
from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SessionLifecycleInconsistencyRule(Rule):
    def __init__(self):
        super().__init__(
            rule_id="HT-034",
            description="Detects inconsistent session lifecycle sequences.",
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
                if states.get(session_id) == "closed":
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.MEDIUM,
                            message="Session reopened after termination.",
                            session_id=session_id,
                            timestamp=event.get("timestamp"),
                        )
                    )
                elif states.get(session_id) == "open":
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.MEDIUM,
                            message="Conflicting duplicate session-open event.",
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
                            message="Session closure conflicts with recorded state.",
                            session_id=session_id,
                            timestamp=event.get("timestamp"),
                        )
                    )
                else:
                    states[session_id] = "closed"

        return findings
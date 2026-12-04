from honeytrap.event_types import EventType
from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class AbnormalSessionTerminationRateRule(Rule):
    MIN_SESSIONS = 10
    TERMINATION_THRESHOLD = 0.7

    def __init__(self):
        super().__init__(
            rule_id="HT-038",
            description="Detects unusually high session termination rates.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        sessions = {}

        for event in events:
            session_id = event.get("session_id")

            if not isinstance(session_id, str) or not session_id:
                continue

            event_type = event.get("event_type")

            if session_id not in sessions:
                sessions[session_id] = {
                    "opened": False,
                }

            if event_type == EventType.CONNECTION_OPENED:
                sessions[session_id]["opened"] = True

            elif event_type == EventType.CONNECTION_CLOSED:
                details = event.get("details", {})
                if details.get("termination_reason") != "normal":
                    sessions[session_id]["terminated"] = True

        total_sessions = len(sessions)

        if total_sessions < self.MIN_SESSIONS:
            return []

        terminated = sum(
            1 for session in sessions.values() if session.get("terminated")
        )

        rate = terminated / total_sessions

        if rate <= self.TERMINATION_THRESHOLD:
            return []

        return [
            Finding(
                rule_id=self.rule_id,
                severity=Severity.MEDIUM,
                message=(
                    f"Abnormal session termination rate: "
                    f"{rate:.1%} ({terminated}/{total_sessions})."
                ),
                session_id=None,
                timestamp=None,
            )
        ]
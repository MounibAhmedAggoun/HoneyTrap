from datetime import datetime

from honeytrap.event_types import EventType
from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SessionDurationAnomalyRule(Rule):
    MAX_DURATION_SECONDS = 3600
    MIN_DURATION_SECONDS = 1

    def __init__(self):
        super().__init__(
            rule_id="HT-031",
            description="Detects anomalous session durations.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        sessions = {}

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
                start = sessions.pop(session_id, None)

                if start is None:
                    continue

                duration = (parsed - start).total_seconds()

                if (
                    duration < self.MIN_DURATION_SECONDS
                    or duration > self.MAX_DURATION_SECONDS
                ):
                    findings_timestamp = timestamp

                    yield_finding = Finding(
                        rule_id=self.rule_id,
                        severity=Severity.MEDIUM,
                        message=(
                            f"Session duration of {duration:.2f} seconds "
                            "is outside the expected range."
                        ),
                        session_id=session_id,
                        timestamp=findings_timestamp,
                    )

                    if "findings" not in locals():
                        findings = []

                    findings.append(yield_finding)

        return findings if "findings" in locals() else []
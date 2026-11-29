from collections import defaultdict
from datetime import datetime

from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SessionEventTimingAnomalyRule(Rule):
    MAX_EVENT_GAP_SECONDS = 300
    MIN_EVENT_GAP_SECONDS = 0.01

    def __init__(self):
        super().__init__(
            rule_id="HT-044",
            description="Detects unusual timing between session events.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        sessions = defaultdict(list)

        for event in events:
            session_id = event.get("session_id")
            timestamp = event.get("timestamp")

            if not isinstance(session_id, str) or not session_id:
                continue

            if not isinstance(timestamp, str):
                continue

            try:
                parsed = datetime.fromisoformat(
                    timestamp.replace("Z", "+00:00")
                )
            except ValueError:
                continue

            sessions[session_id].append(parsed)

        findings = []

        for session_id, timestamps in sessions.items():
            timestamps.sort()

            for previous, current in zip(
                timestamps, timestamps[1:], strict=False
):
                gap = (current - previous).total_seconds()

                if (
                    gap > self.MAX_EVENT_GAP_SECONDS
                    or gap < self.MIN_EVENT_GAP_SECONDS
                ):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.MEDIUM,
                            message=(
                                "Unusual timing gap detected between "
                                "consecutive session events."
                            ),
                            session_id=session_id,
                            timestamp=current.isoformat(),
                        )
                    )
                    break

        return findings
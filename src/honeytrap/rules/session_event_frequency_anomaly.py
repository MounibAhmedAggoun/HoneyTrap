from collections import defaultdict
from datetime import datetime

from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SessionEventFrequencyAnomalyRule(Rule):
    MIN_EVENTS = 5
    WINDOW_SECONDS = 10
    MAX_EVENTS = 50

    def __init__(self):
        super().__init__(
            rule_id="HT-045",
            description="Detects abnormal session event frequency.",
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

            if len(timestamps) < self.MIN_EVENTS:
                continue

            for start in range(len(timestamps)):
                end = start

                while end < len(timestamps):
                    elapsed = (
                        timestamps[end] - timestamps[start]
                    ).total_seconds()

                    if elapsed >= self.WINDOW_SECONDS:
                        break

                    end += 1

                event_count = end - start

                if event_count > self.MAX_EVENTS:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.MEDIUM,
                            message=(
                                f"Session generated more than "
                                f"{self.MAX_EVENTS} events within "
                                f"{self.WINDOW_SECONDS} seconds."
                            ),
                            session_id=session_id,
                            timestamp=timestamps[start].isoformat(),
                        )
                    )
                    break

        return findings
from collections import defaultdict
from datetime import datetime

from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SessionEventBurstAnomalyRule(Rule):
    MAX_EVENTS = 20
    WINDOW_SECONDS = 1

    def __init__(self):
        super().__init__(
            rule_id="HT-042",
            description="Detects sudden session event bursts.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        session_events = defaultdict(list)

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

            session_events[session_id].append(parsed)

        findings = []

        for session_id, timestamps in session_events.items():
            timestamps.sort()

            for start in range(len(timestamps)):
                end = start

                while end < len(timestamps):
                    elapsed = (
                        timestamps[end] - timestamps[start]
                    ).total_seconds()

                    if elapsed >= self.WINDOW_SECONDS:
                        break

                    end += 1

                if end - start > self.MAX_EVENTS:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.MEDIUM,
                            message=(
                                f"Session generated more than "
                                f"{self.MAX_EVENTS} events within "
                                f"{self.WINDOW_SECONDS} second."
                            ),
                            session_id=session_id,
                            timestamp=timestamps[start].isoformat(),
                        )
                    )
                    break

        return findings
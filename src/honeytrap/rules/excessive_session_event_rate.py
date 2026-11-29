from collections import defaultdict
from datetime import datetime

from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class ExcessiveSessionEventRateRule(Rule):
    MAX_EVENTS_PER_SECOND = 100

    def __init__(self):
        super().__init__(
            rule_id="HT-041",
            description="Detects excessive session event rates.",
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

                    if elapsed >= 1:
                        break

                    end += 1

                if end - start > self.MAX_EVENTS_PER_SECOND:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.MEDIUM,
                            message=(
                                "Session exceeded "
                                f"{self.MAX_EVENTS_PER_SECOND} "
                                "events per second."
                            ),
                            session_id=session_id,
                            timestamp=timestamps[start].isoformat(),
                        )
                    )
                    break

        return findings
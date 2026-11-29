from collections import defaultdict
from datetime import datetime

from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SessionEventFloodDetectionRule(Rule):
    MIN_EVENTS = 200
    WINDOW_SECONDS = 30
    MIN_FLOOD_DURATION_SECONDS = 20

    def __init__(self):
        super().__init__(
            rule_id="HT-046",
            description="Detects sustained session event flooding.",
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

            for start in range(len(timestamps)):
                end = start

                while end < len(timestamps):
                    elapsed = (
                        timestamps[end] - timestamps[start]
                    ).total_seconds()

                    if elapsed > self.WINDOW_SECONDS:
                        break

                    end += 1

                event_count = end - start

                if event_count < self.MIN_EVENTS:
                    continue

                duration = (
                    timestamps[end - 1] - timestamps[start]
                ).total_seconds()

                if duration < self.MIN_FLOOD_DURATION_SECONDS:
                    continue

                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=Severity.MEDIUM,
                        message=(
                            "Sustained session event flooding detected: "
                            f"{event_count} events across "
                            f"{duration:.2f} seconds."
                        ),
                        session_id=session_id,
                        timestamp=timestamps[start].isoformat(),
                    )
                )
                break

        return findings
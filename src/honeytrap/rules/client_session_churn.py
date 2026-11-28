from collections import defaultdict
from datetime import datetime

from honeytrap.event_types import EventType
from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class ClientSessionChurnRule(Rule):
    MAX_SESSIONS = 5
    WINDOW_SECONDS = 60

    def __init__(self):
        super().__init__(
            rule_id="HT-028",
                        description=(
                "Detects excessive session creation within a short time window."
            ),
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        sessions = defaultdict(dict)

        for event in events:
            if event.get("event_type") != EventType.CONNECTION_OPENED:
                continue

            data = event.get("data")
            if not isinstance(data, dict):
                continue

            client_ip = data.get("client_ip")
            session_id = event.get("session_id")
            timestamp = event.get("timestamp")

            if not isinstance(client_ip, str) or not client_ip:
                continue

            if not isinstance(session_id, str) or not session_id:
                continue

            if not isinstance(timestamp, str):
                continue

            try:
                parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            except ValueError:
                continue

            sessions[client_ip][session_id] = parsed

        findings = []

        for client_ip, client_sessions in sessions.items():
            timestamps = sorted(client_sessions.values())

            for start in range(len(timestamps)):
                end = start
                while end < len(timestamps):
                    elapsed = (timestamps[end] - timestamps[start]).total_seconds()

                    if elapsed > self.WINDOW_SECONDS:
                        break

                    end += 1

                if end - start > self.MAX_SESSIONS:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.MEDIUM,
                            message=(
                                f"Client {client_ip} created more than "
                                f"{self.MAX_SESSIONS} sessions within "
                                f"{self.WINDOW_SECONDS} seconds."
                            ),
                            session_id=None,
                            timestamp=timestamps[start].isoformat(),
                        )
                    )
                    break

        return findings
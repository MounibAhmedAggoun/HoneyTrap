from collections import defaultdict

from honeytrap.event_types import EventType
from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SuspiciousSessionConcentrationRule(Rule):
    MAX_ACTIVE_SESSIONS = 10

    def __init__(self):
        super().__init__(
            rule_id="HT-029",
            description="Detects excessive simultaneous sessions from one client.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        active_sessions = defaultdict(set)

        for event in events:
            session_id = event.get("session_id")
            data = event.get("data")

            if not isinstance(data, dict):
                continue

            client_ip = data.get("client_ip")

            if not isinstance(client_ip, str) or not client_ip:
                continue

            if not isinstance(session_id, str) or not session_id:
                continue

            if event.get("event_type") == EventType.CONNECTION_OPENED:
                active_sessions[client_ip].add(session_id)

            elif event.get("event_type") == EventType.CONNECTION_CLOSED:
                active_sessions[client_ip].discard(session_id)

        findings = []

        for client_ip, sessions in active_sessions.items():
            if len(sessions) > self.MAX_ACTIVE_SESSIONS:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=Severity.MEDIUM,
                        message=(
                            f"Client {client_ip} accumulated more than "
                            f"{self.MAX_ACTIVE_SESSIONS} active sessions."
                        ),
                        session_id=None,
                        timestamp=None,
                    )
                )

        return findings
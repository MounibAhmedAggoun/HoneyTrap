from collections import defaultdict

from honeytrap.event_types import EventType
from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SuspiciousClientSessionDistributionRule(Rule):
    MAX_SESSIONS = 10

    def __init__(self):
        super().__init__(
            rule_id="HT-027",
            description="Detects excessive sessions opened by a single client IP.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        sessions = defaultdict(set)

        for event in events:
            if event.get("event_type") != EventType.CONNECTION_OPENED:
                continue

            data = event.get("data")
            if not isinstance(data, dict):
                continue

            client_ip = data.get("client_ip")
            session_id = event.get("session_id")

            if not isinstance(client_ip, str) or not client_ip:
                continue

            if not isinstance(session_id, str) or not session_id:
                continue

            sessions[client_ip].add(session_id)

        findings = []

        for client_ip, session_ids in sessions.items():
            if len(session_ids) > self.MAX_SESSIONS:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=Severity.MEDIUM,
                        message=(
                            f"Client {client_ip} opened "
                            f"{len(session_ids)} distinct sessions."
                        ),
                        session_id=None,
                        timestamp=None,
                    )
                )

        return findings
from collections import defaultdict

from honeytrap.event_types import EventType
from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class UnusualClientPortReuseRule(Rule):
    MAX_SESSIONS = 3

    def __init__(self):
        super().__init__(
            rule_id="HT-026",
            description="Detects client source port reuse across multiple sessions.",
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
            client_port = data.get("client_port")
            session_id = event.get("session_id")

            if not isinstance(client_ip, str) or not client_ip:
                continue

            if (
                not isinstance(client_port, int)
                or isinstance(client_port, bool)
                or not 1 <= client_port <= 65535
            ):
                continue

            if not isinstance(session_id, str) or not session_id:
                continue

            sessions[(client_ip, client_port)].add(session_id)

        findings = []

        for (client_ip, client_port), session_ids in sessions.items():
            if len(session_ids) > self.MAX_SESSIONS:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=Severity.MEDIUM,
                        message=(
                            f"Client {client_ip} reused source port "
                            f"{client_port} across {len(session_ids)} sessions."
                        ),
                        session_id=None,
                        timestamp=None,
                    )
                )

        return findings
from honeytrap.event_types import EventType
from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SessionIdentifierCollisionRule(Rule):
    def __init__(self):
        super().__init__(
            rule_id="HT-037",
            description="Detects session IDs reused across conflicting identities.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        identities = {}
        findings = []

        for event in events:
            if event.get("event_type") != EventType.CONNECTION_OPENED:
                continue

            session_id = event.get("session_id")
            data = event.get("data")

            if not isinstance(session_id, str) or not session_id:
                continue

            if not isinstance(data, dict):
                continue

            client_ip = data.get("client_ip")

            if not isinstance(client_ip, str) or not client_ip:
                continue

            previous_ip = identities.get(session_id)

            if previous_ip is None:
                identities[session_id] = client_ip
                continue

            if previous_ip != client_ip:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=Severity.MEDIUM,
                        message=(
                            f"Session ID reused across clients: "
                            f"{previous_ip} and {client_ip}."
                        ),
                        session_id=session_id,
                        timestamp=event.get("timestamp"),
                    )
                )

        return findings
from honeytrap.event_types import EventType
from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SessionMetadataMutationRule(Rule):
    TRACKED_FIELDS = ("client_ip", "client_port", "user_agent")

    def __init__(self):
        super().__init__(
            rule_id="HT-036",
            description="Detects unexpected session metadata changes.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        session_metadata = {}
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

            metadata = {
                field: data[field]
                for field in self.TRACKED_FIELDS
                if field in data
            }

            if session_id not in session_metadata:
                session_metadata[session_id] = metadata
                continue

            original = session_metadata[session_id]

            changed_fields = [
                field
                for field in self.TRACKED_FIELDS
                if field in original
                and field in metadata
                and original[field] != metadata[field]
            ]

            if changed_fields:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=Severity.MEDIUM,
                        message=(
                            "Session metadata changed: "
                            f"{', '.join(changed_fields)}."
                        ),
                        session_id=session_id,
                        timestamp=event.get("timestamp"),
                    )
                )

        return findings
from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SessionEventIntegrityAnomalyRule(Rule):
    REQUIRED_FIELDS = {
        "session_id": str,
        "event_id": str,
        "event_type": str,
        "timestamp": str,
    }

    def __init__(self):
        super().__init__(
            rule_id="HT-049",
            description="Detects structurally malformed session events.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        findings = []

        for event in events:
            if not isinstance(event, dict):
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=Severity.MEDIUM,
                        message="Malformed event object detected.",
                    )
                )
                continue

            invalid_fields = []

            for field, expected_type in self.REQUIRED_FIELDS.items():
                value = event.get(field)

                if not isinstance(value, expected_type) or not value.strip():
                    invalid_fields.append(field)

            if invalid_fields:
                session_id = event.get("session_id")
                timestamp = event.get("timestamp")

                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=Severity.MEDIUM,
                        message=(
                            "Event integrity violation: invalid fields "
                            f"{', '.join(invalid_fields)}."
                        ),
                        session_id=(
                            session_id
                            if isinstance(session_id, str)
                            else None
                        ),
                        timestamp=(
                            timestamp
                            if isinstance(timestamp, str)
                            else None
                        ),
                    )
                )

        return findings
import json
from datetime import datetime

from honeytrap.findings import Finding, Severity
from honeytrap.rule import Rule


class SessionEventDuplicationAnomalyRule(Rule):
    def __init__(self):
        super().__init__(
            rule_id="HT-048",
            description="Detects duplicate event payloads within the same session.",
            severity=Severity.MEDIUM,
        )

    def evaluate(self, events: list[dict]) -> list[Finding]:
        findings = []
        seen_payloads = set()
        flagged_sessions = set()

        for event in events:
            session_id = event.get("session_id")
            event_type = event.get("event_type")
            timestamp = event.get("timestamp")

            if not isinstance(session_id, str) or not session_id:
                continue

            if not isinstance(event_type, str) or not event_type:
                continue

            if not isinstance(timestamp, str):
                continue

            try:
                parsed = datetime.fromisoformat(
                    timestamp.replace("Z", "+00:00")
                )
            except ValueError:
                continue

            payload = {
                key: value
                for key, value in event.items()
                if key not in {"session_id", "event_id", "timestamp"}
            }

            try:
                payload_key = json.dumps(
                    payload,
                    sort_keys=True,
                    separators=(",", ":"),
                    default=str,
                )
            except (TypeError, ValueError):
                continue

            identity = (session_id, payload_key)

            if identity in seen_payloads:
                if session_id not in flagged_sessions:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.MEDIUM,
                            message=(
                                "Duplicate event payload detected "
                                "within the same session."
                            ),
                            session_id=session_id,
                            timestamp=parsed.isoformat(),
                        )
                    )
                    flagged_sessions.add(session_id)
            else:
                seen_payloads.add(identity)

        return findings
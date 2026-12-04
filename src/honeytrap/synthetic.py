import random
from datetime import UTC, datetime, timedelta

from honeytrap.scenario import ScenarioEvent, SyntheticScenario


def generate_benign_scenario(
    scenario_id: str = "benign-001",
    seed: int = 42,
    session_count: int = 10,
) -> SyntheticScenario:
    if session_count < 1:
        raise ValueError("session_count must be at least 1")

    rng = random.Random(seed)
    start_time = datetime(2026, 1, 1, tzinfo=UTC)
    events = []

    for index in range(session_count):
        session_id = f"benign-session-{index + 1}"
        client_ip = f"192.0.2.{rng.randint(1, 254)}"
        client_port = rng.randint(1024, 65535)
        opened_at = start_time + timedelta(minutes=index * 5)
        duration = rng.randint(10, 250)
        closed_at = opened_at + timedelta(seconds=duration)

        metadata = {
            "client_ip": client_ip,
            "client_port": client_port,
        }

        events.append(
            ScenarioEvent(
                label=f"session_{index + 1}_opened",
                data={
                    "event_id": f"synthetic-{index + 1}-opened",
                    "event_type": "connection_opened",
                    "session_id": session_id,
                    "timestamp": opened_at.isoformat(),
                    **metadata,
                    "details": {},
                },
            )
        )

        events.append(
                ScenarioEvent(
                    label=f"session_{index + 1}_closed",
                    data={
                        "event_id": f"synthetic-{index + 1}-closed",
                        "event_type": "connection_closed",
                        "session_id": session_id,
                        "timestamp": closed_at.isoformat(),
                        **metadata,
                        "details": {
                        "duration": duration,
                        "termination_reason": "normal",
},
                    },
                )
            )

    return SyntheticScenario(
        scenario_id=scenario_id,
        name="Benign connection activity",
        seed=seed,
        events=tuple(events),
        expected_rule_ids=frozenset(),
    )

def generate_suspicious_scenario(
    scenario_id: str = "suspicious-001",
    seed: int = 42,
) -> SyntheticScenario:
    timestamp = datetime(2026, 1, 1, tzinfo=UTC)
    session_id = "suspicious-session-1"

    events = (
        ScenarioEvent(
            label="suspicious_session_opened",
            data={
                "event_id": "suspicious-1-opened",
                "event_type": "connection_opened",
                "session_id": session_id,
                "timestamp": timestamp.isoformat(),
                "client_ip": "192.0.2.10",
                "client_port": 45000,
                "details": {},
            },
        ),
        ScenarioEvent(
            label="suspicious_session_closed",
            data={
                "event_id": "suspicious-1-closed",
                "event_type": "connection_closed",
                "session_id": session_id,
                "timestamp": (timestamp + timedelta(seconds=10)).isoformat(),
                "client_ip": "192.0.2.10",
                "client_port": 45000,
                "details": {"duration": -10},
            },
        ),
    )

    return SyntheticScenario(
        scenario_id=scenario_id,
        name="Suspicious session activity",
        seed=seed,
        events=events,
        expected_rule_ids=frozenset({"HT-009"}),
    )

def generate_rapid_reconnect_scenario(
    scenario_id: str = "rapid-reconnect-001",
    seed: int = 42,
) -> SyntheticScenario:
    timestamp = datetime(2026, 1, 1, tzinfo=UTC)
    client_ip = "192.0.2.20"
    client_port = 45000

    events = (
        ScenarioEvent(
            label="first_session_opened",
            data={
                "event_id": "reconnect-1-opened",
                "event_type": "connection_opened",
                "session_id": "reconnect-session-1",
                "timestamp": timestamp.isoformat(),
                "client_ip": client_ip,
                "client_port": client_port,
                "details": {},
            },
        ),
        ScenarioEvent(
            label="first_session_closed",
            data={
                "event_id": "reconnect-1-closed",
                "event_type": "connection_closed",
                "session_id": "reconnect-session-1",
                "timestamp": (timestamp + timedelta(seconds=10)).isoformat(),
                "client_ip": client_ip,
                "client_port": client_port,
                "details": {"duration": 10, "termination_reason": "normal"},
            },
        ),
        ScenarioEvent(
            label="second_session_opened",
            data={
                "event_id": "reconnect-2-opened",
                "event_type": "connection_opened",
                "session_id": "reconnect-session-2",
                "timestamp": (timestamp + timedelta(seconds=12)).isoformat(),
                "client_ip": client_ip,
                "client_port": client_port + 1,
                "details": {},
            },
        ),
        ScenarioEvent(
            label="second_session_closed",
            data={
                "event_id": "reconnect-2-closed",
                "event_type": "connection_closed",
                "session_id": "reconnect-session-2",
                "timestamp": (timestamp + timedelta(seconds=22)).isoformat(),
                "client_ip": client_ip,
                "client_port": client_port + 1,
                "details": {"duration": 10, "termination_reason": "normal"},
            },
        ),
    )

    return SyntheticScenario(
        scenario_id=scenario_id,
        name="Rapid client reconnection",
        seed=seed,
        events=events,
        expected_rule_ids=frozenset({"HT-021"}),
    )


def generate_session_event_volume_scenario(
    scenario_id: str = "session-event-volume-001",
    seed: int = 42,
) -> SyntheticScenario:
    start_time = datetime(2026, 1, 1, tzinfo=UTC)
    session_id = "volume-session-1"

    events = []

    for index in range(101):
        timestamp = start_time + timedelta(milliseconds=index * 500)

        events.append(
            ScenarioEvent(
                label=f"volume_event_{index + 1}",
                data={
                    "event_id": f"volume-event-{index + 1}",
                    "event_type": "activity",
                    "session_id": session_id,
                    "timestamp": timestamp.isoformat(),
                    "details": {"sequence": index + 1},
                },
            )
        )

    return SyntheticScenario(
        scenario_id=scenario_id,
        name="Excessive session event volume",
        seed=seed,
        events=tuple(events),
        expected_rule_ids=frozenset({"HT-023", "HT-040"}),
    )
import json
from datetime import UTC, datetime

import pytest

from honeytrap.__main__ import create_storage, main, parse_args
from honeytrap.config import ServerConfig
from honeytrap.storage import EventStorage, SQLiteEventStorage


def test_invalid_port_argument_rejected(monkeypatch):
    monkeypatch.setattr("sys.argv", ["honeytrap", "--port", "abc"])

    with pytest.raises(SystemExit):
        parse_args()


def test_missing_port_value_rejected(monkeypatch):
    monkeypatch.setattr("sys.argv", ["honeytrap", "--port"])

    with pytest.raises(SystemExit):
        parse_args()


def test_unknown_argument_rejected(monkeypatch):
    monkeypatch.setattr("sys.argv", ["honeytrap", "--unknown"])

    with pytest.raises(SystemExit):
        parse_args()

def test_default_arguments(monkeypatch):
    monkeypatch.setattr("sys.argv", ["honeytrap"])

    args = parse_args()

    assert args.host is None
    assert args.port is None
    assert args.max_connections is None
    assert args.timeout is None


def test_custom_arguments(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        [
            "honeytrap",
            "--port",
            "3333",
            "--max-connections",
            "20",
            "--timeout",
            "10",
            "--host",
            "127.0.0.1",
        ],
    )

    args = parse_args()

    assert args.port == 3333
    assert args.max_connections == 20
    assert args.timeout == 10.0
    assert args.host == "127.0.0.1"

    args = parse_args()

    assert args.port == 3333
    assert args.max_connections == 20
    assert args.timeout == 10.0


def test_partial_custom_arguments(monkeypatch):
    monkeypatch.setattr("sys.argv", ["honeytrap", "--port", "4444"])

    args = parse_args()

    assert args.max_connections is None
    assert args.timeout is None

def test_scenario_arguments_default_values(monkeypatch):
    monkeypatch.setattr("sys.argv", ["honeytrap"])

    args = parse_args()

    assert args.run_scenarios is False
    assert args.report is None


def test_scenario_arguments_custom_values(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        [
            "honeytrap",
            "--run-scenarios",
            "--report",
            "custom/report.json",
        ],
    )

    args = parse_args()

    assert args.run_scenarios is True
    assert args.report == "custom/report.json"

@pytest.mark.parametrize(
    ("argument", "value"),
    [
        ("--port", "0"),
        ("--port", "65536"),
        ("--max-connections", "0"),
        ("--timeout", "0"),
    ],
)
def test_invalid_server_configuration_exits_before_start(
    monkeypatch, argument, value
):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", argument, value],
    )

    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 2

def test_non_localhost_host_rejected(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--host", "0.0.0.0"],
    )

    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 2

def test_version_argument(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["honeytrap", "--version"])

    with pytest.raises(SystemExit) as exc_info:
        parse_args()

    assert exc_info.value.code == 0
    assert capsys.readouterr().out.strip() == "HoneyTrap 0.1.0"

def test_config_check_succeeds(monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--config-check"],
    )

    main()

    output = capsys.readouterr().out
    assert "Configuration is valid." in output
    assert "Host: 127.0.0.1" in output
    assert "Port: 2222" in output


def test_config_check_with_custom_values(monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv",
        [
            "honeytrap",
            "--config-check",
            "--port",
            "3333",
            "--max-connections",
            "20",
            "--timeout",
            "10",
        ],
    )

    main()

    output = capsys.readouterr().out
    assert "Port: 3333" in output
    assert "Max connections: 20" in output
    assert "Timeout: 10.0s" in output


def test_config_check_rejects_invalid_configuration(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--config-check", "--port", "70000"],
    )

    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 2

def test_config_file_values(monkeypatch, tmp_path, capsys):
    config_file = tmp_path / "config.json"
    config_file.write_text(
        json.dumps({
            "host": "127.0.0.1",
            "port": 3333,
            "max_connections": 20,
            "timeout": 10.0,
        }),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--config", str(config_file), "--config-check"],
    )

    main()

    output = capsys.readouterr().out
    assert "Port: 3333" in output
    assert "Max connections: 20" in output
    assert "Timeout: 10.0s" in output


def test_cli_arguments_override_config_file(monkeypatch, tmp_path, capsys):
    config_file = tmp_path / "config.json"
    config_file.write_text(
        json.dumps({"port": 3333}),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        "sys.argv",
        [
            "honeytrap",
            "--config",
            str(config_file),
            "--config-check",
            "--port",
            "4444",
        ],
    )

    main()

    output = capsys.readouterr().out
    assert "Port: 4444" in output


def test_config_file_rejects_unknown_keys(monkeypatch, tmp_path):
    config_file = tmp_path / "config.json"
    config_file.write_text(
        json.dumps({"unknown": True}),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--config", str(config_file), "--config-check"],
    )

    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 2

def test_events_command_displays_recorded_events(
    monkeypatch, tmp_path, capsys
):
    import json

    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")
    storage.save(Event("connection_opened", "session-1"))

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--events"],
    )

    main()

    output = json.loads(capsys.readouterr().out)
    assert len(output) == 1
    assert output[0]["session_id"] == "session-1"

def test_events_command_text_format(monkeypatch, tmp_path, capsys):
    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")
    storage.save(Event("connection_opened", "session-1"))

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--events", "--format", "text"],
    )

    main()

    output = capsys.readouterr().out
    assert "Record 1" in output
    assert "event_type: connection_opened" in output
    assert "session_id: session-1" in output


def test_sessions_command_text_format(monkeypatch, tmp_path, capsys):
    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")
    storage.save(Event("connection_opened", "session-1"))

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--sessions", "--format", "text"],
    )

    main()

    output = capsys.readouterr().out
    assert "Record 1" in output
    assert "session_id: session-1" in output
    assert "status: active" in output


def test_timeline_command_text_format(monkeypatch, tmp_path, capsys):
    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")
    storage.save(Event("connection_opened", "session-1"))

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--timeline", "--format", "text"],
    )

    main()

    output = capsys.readouterr().out
    assert "Record 1" in output
    assert "event_type: connection_opened" in output


def test_events_command_respects_limit(
    monkeypatch, tmp_path, capsys
):
    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")
    storage.save(Event("connection_opened", "session-1"))
    storage.save(Event("connection_opened", "session-2"))

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--events", "--limit", "1"],
    )

    main()

    output = json.loads(capsys.readouterr().out)
    assert len(output) == 1
    assert output[0]["session_id"] == "session-2"


def test_events_command_rejects_invalid_limit(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--events", "--limit", "0"],
    )

    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 2

def test_events_command_filters_by_event_type(
    monkeypatch, tmp_path, capsys
):
    import json

    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")
    storage.save(Event("connection_opened", "session-1"))
    storage.save(Event("connection_closed", "session-1"))
    storage.save(Event("connection_opened", "session-2"))

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--events", "--event-type", "connection_opened"],
    )

    main()

    output = json.loads(capsys.readouterr().out)
    assert len(output) == 2
    assert all(
        event["event_type"] == "connection_opened"
        for event in output
    )

def test_stats_command_displays_historical_statistics(
    monkeypatch, tmp_path, capsys
):
    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")
    storage.save(
        Event(
            "connection_opened",
            "session-1",
            details={"client_ip": "127.0.0.1"},
        )
    )
    storage.save(
        Event(
            "connection_closed",
            "session-1",
            details={"duration": 5.0},
        )
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["honeytrap", "--stats"])

    main()

    output = capsys.readouterr().out

    assert "Total events: 2" in output
    assert "Connections opened: 1" in output
    assert "Connections closed: 1" in output
    assert "Unique sessions: 1" in output
    assert "Unique clients: 1" in output
    assert "Average connection duration: 5.0s" in output

def test_sessions_command_displays_recorded_sessions(
    monkeypatch, tmp_path, capsys
):
    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")
    storage.save(
        Event(
            "connection_opened",
            "session-1",
            details={
                "client_ip": "127.0.0.1",
                "client_port": 54321,
            },
        )
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["honeytrap", "--sessions"])

    main()

    output = json.loads(capsys.readouterr().out)

    assert len(output) == 1
    assert output[0]["session_id"] == "session-1"
    assert output[0]["client_ip"] == "127.0.0.1"
    assert output[0]["client_port"] == 54321
    assert output[0]["status"] == "active"

def test_sessions_command_handles_empty_storage(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["honeytrap", "--sessions"])

    main()

    assert capsys.readouterr().out.strip() == "No sessions recorded."

def test_timeline_command_displays_chronological_events(
    monkeypatch, tmp_path, capsys
):
    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")

    storage.save(
        Event(
            "connection_closed",
            "session-1",
            timestamp=datetime(2026, 1, 2, 10, 0, tzinfo=UTC),
        )
    )
    storage.save(
        Event(
            "connection_opened",
            "session-1",
            details={"client_ip": "127.0.0.1"},
            timestamp=datetime(2026, 1, 2, 9, 0, tzinfo=UTC),
        )
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["honeytrap", "--timeline"])

    main()

    output = json.loads(capsys.readouterr().out)

    assert len(output) == 2
    assert output[0]["event_type"] == "connection_opened"
    assert output[1]["event_type"] == "connection_closed"
    assert output[0]["client_ip"] == "127.0.0.1"

def test_timeline_command_filters_by_event_type(
    monkeypatch, tmp_path, capsys
):
    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")
    storage.save(Event("connection_opened", "session-1"))
    storage.save(Event("connection_closed", "session-1"))

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--timeline", "--event-type", "connection_opened"],
    )

    main()

    output = json.loads(capsys.readouterr().out)

    assert len(output) == 1
    assert output[0]["event_type"] == "connection_opened"

def test_export_report_command(
    monkeypatch, tmp_path, capsys
):
    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")
    storage.save(
        Event(
            "connection_opened",
            "session-1",
            details={"client_ip": "127.0.0.1"},
        )
    )
    storage.save(
        Event(
            "connection_closed",
            "session-1",
            details={"duration": 5.0},
        )
    )

    monkeypatch.chdir(tmp_path)
    output_path = "custom/reports/report.json"
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--export-report", "--report-output", output_path],
    )

    main()

    report = json.loads((tmp_path / output_path).read_text())

    assert report["total_events"] == 2
    assert report["connections_opened"] == 1
    assert report["connections_closed"] == 1
    assert report["unique_sessions"] == 1
    assert "Report exported to:" in capsys.readouterr().out

def test_export_report_command_with_empty_storage(
    monkeypatch, tmp_path
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--export-report"],
    )

    main()

    output_path = tmp_path / "reports" / "event-report.json"
    report = json.loads(output_path.read_text())

    assert report["total_events"] == 0
    assert report["unique_sessions"] == 0

def test_sessions_command_filters_by_status(
    monkeypatch, tmp_path, capsys
):
    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")
    storage.save(Event("connection_opened", "active-session"))
    storage.save(Event("connection_opened", "closed-session"))
    storage.save(
        Event(
            "connection_closed",
            "closed-session",
            details={"duration": 5.0},
        )
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--sessions", "--session-status", "active"],
    )

    main()

    output = json.loads(capsys.readouterr().out)

    assert len(output) == 1
    assert output[0]["session_id"] == "active-session"
    assert output[0]["status"] == "active"

def test_sessions_command_respects_limit(
    monkeypatch, tmp_path, capsys
):
    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")

    for number in range(3):
        storage.save(Event("connection_opened", f"session-{number}"))

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--sessions", "--limit", "2"],
    )

    main()

    output = json.loads(capsys.readouterr().out)

    assert len(output) == 2
    assert [session["session_id"] for session in output] == [
        "session-1",
        "session-2",
    ]

def test_conflicting_commands_are_rejected(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--stats", "--sessions"],
    )

    with pytest.raises(SystemExit) as error:
        parse_args()

    assert error.value.code == 2

def test_session_status_requires_sessions(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--session-status", "active"],
    )

    with pytest.raises(SystemExit) as error:
        parse_args()

    assert error.value.code == 2

def test_event_type_requires_events_or_timeline(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--event-type", "connection_opened"],
    )

    with pytest.raises(SystemExit) as error:
        parse_args()

    assert error.value.code == 2

def test_limit_requires_display_command(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--limit", "5"],
    )

    with pytest.raises(SystemExit) as error:
        parse_args()

    assert error.value.code == 2

def test_report_output_requires_export_report(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--report-output", "custom-report.json"],
    )

    with pytest.raises(SystemExit) as error:
        parse_args()

    assert error.value.code == 2

def test_report_requires_run_scenarios(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--report", "custom-scenario-report.json"],
    )

    with pytest.raises(SystemExit) as error:
        parse_args()

    assert error.value.code == 2

@pytest.mark.parametrize(
    "arguments",
    [
        ["--export-report", "--report-output", ""],
        ["--run-scenarios", "--report", ""],
    ],
)
def test_empty_report_paths_rejected(monkeypatch, arguments):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", *arguments],
    )

    with pytest.raises(SystemExit) as error:
        parse_args()

    assert error.value.code == 2

@pytest.mark.parametrize(
    ("arguments", "expected_code"),
    [
        (["--events", "--limit", "abc"], 2),
        (["--sessions", "--limit", "abc"], 2),
        (["--timeline", "--limit", "abc"], 2),
        (["--port", "abc"], 2),
        (["--max-connections", "abc"], 2),
        (["--timeout", "abc"], 2),
    ],
)
def test_invalid_numeric_arguments_rejected(monkeypatch, arguments, expected_code):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", *arguments],
    )

    with pytest.raises(SystemExit) as error:
        parse_args()

    assert error.value.code == expected_code

@pytest.mark.parametrize("value", ["nan", "inf", "-inf"])
def test_non_finite_timeout_rejected(monkeypatch, value):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--timeout", value],
    )

    with pytest.raises(SystemExit) as error:
        main()

    assert error.value.code == 2

@pytest.mark.parametrize(
    "content",
    [
        "{invalid json",
        "[]",
        '"not an object"',
        "null",
    ],
)
def test_config_file_rejects_invalid_json_structure(
    monkeypatch, tmp_path, content
):
    config_file = tmp_path / "config.json"
    config_file.write_text(content, encoding="utf-8")

    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--config", str(config_file), "--config-check"],
    )

    with pytest.raises(SystemExit) as error:
        main()

    assert error.value.code == 2

def test_missing_config_file_rejected(monkeypatch, tmp_path):
    missing_file = tmp_path / "missing-config.json"

    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--config", str(missing_file), "--config-check"],
    )

    with pytest.raises(SystemExit) as error:
        main()

    assert error.value.code == 2

@pytest.mark.parametrize(
    "config_values",
    [
        {"host": "0.0.0.0"},
        {"port": 70000},
        {"max_connections": 0},
        {"timeout": 0},
        {"timeout": float("nan")},
    ],
)
def test_config_file_rejects_invalid_values(
    monkeypatch, tmp_path, config_values
):
    config_file = tmp_path / "config.json"
    config_file.write_text(
        json.dumps(config_values),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--config", str(config_file), "--config-check"],
    )

    with pytest.raises(SystemExit) as error:
        main()

    assert error.value.code == 2

def test_empty_config_path_rejected(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--config", ""],
    )

    with pytest.raises(SystemExit) as error:
        parse_args()

    assert error.value.code == 2

def test_format_requires_display_command(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--format", "text"],
    )

    with pytest.raises(SystemExit) as error:
        parse_args()

    assert error.value.code == 2


def test_invalid_output_format_rejected(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--events", "--format", "xml"],
    )

    with pytest.raises(SystemExit) as error:
        parse_args()

    assert error.value.code == 2

def test_events_command_respects_offset(
    monkeypatch, tmp_path, capsys
):
    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")
    for number in range(1, 6):
        storage.save(Event("connection_opened", f"session-{number}"))

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--events", "--limit", "2", "--offset", "2"],
    )

    main()

    output = json.loads(capsys.readouterr().out)
    assert [event["session_id"] for event in output] == [
        "session-2",
        "session-3",
    ]


def test_sessions_command_respects_offset(
    monkeypatch, tmp_path, capsys
):
    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")
    for number in range(1, 6):
        storage.save(Event("connection_opened", f"session-{number}"))

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--sessions", "--limit", "2", "--offset", "2"],
    )

    main()

    output = json.loads(capsys.readouterr().out)
    assert [session["session_id"] for session in output] == [
        "session-2",
        "session-3",
    ]


def test_timeline_command_respects_offset(
    monkeypatch, tmp_path, capsys
):
    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")
    for number in range(1, 6):
        storage.save(Event("connection_opened", f"session-{number}"))

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--timeline", "--limit", "2", "--offset", "2"],
    )

    main()

    output = json.loads(capsys.readouterr().out)
    assert [event["session_id"] for event in output] == [
        "session-2",
        "session-3",
    ]

def test_offset_requires_display_command(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--offset", "2"],
    )

    with pytest.raises(SystemExit) as error:
        parse_args()

    assert error.value.code == 2


def test_negative_offset_is_rejected(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--events", "--offset", "-1"],
    )

    with pytest.raises(SystemExit) as error:
        parse_args()

    assert error.value.code == 2


def test_export_evidence_command(monkeypatch, tmp_path, capsys):
    from honeytrap.events import Event
    from honeytrap.storage import EventStorage

    storage = EventStorage(tmp_path / "data" / "events.jsonl")
    storage.save(
        Event(
            "connection_opened",
            "session-1",
            details={"client_ip": "127.0.0.1"},
        )
    )

    monkeypatch.chdir(tmp_path)
    output_path = "custom/evidence/bundle.json"
    monkeypatch.setattr(
        "sys.argv",
        [
            "honeytrap",
            "--export-evidence",
            "--evidence-output",
            output_path,
        ],
    )

    main()

    bundle = json.loads((tmp_path / output_path).read_text())

    assert bundle["metadata"]["event_count"] == 1
    assert bundle["metadata"]["data_classification"] == (
        "recorded_observations"
    )
    assert len(bundle["metadata"]["events_sha256"]) == 64
    assert bundle["events"][0]["session_id"] == "session-1"
    assert "Evidence bundle exported to:" in capsys.readouterr().out

def test_evidence_output_requires_export_evidence(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--evidence-output", "bundle.json"],
    )

    with pytest.raises(SystemExit) as error:
        parse_args()

    assert error.value.code == 2

def test_create_storage_uses_jsonl_backend(tmp_path):
    storage_path = tmp_path / "events.jsonl"
    config = ServerConfig(
        storage_backend="jsonl",
        storage_path=str(storage_path),
    )

    storage = create_storage(config)

    assert isinstance(storage, EventStorage)
    assert storage.file_path == storage_path


def test_create_storage_uses_sqlite_backend(tmp_path):
    storage_path = tmp_path / "events.db"
    config = ServerConfig(
        storage_backend="sqlite",
        storage_path=str(storage_path),
    )

    storage = create_storage(config)

    assert isinstance(storage, SQLiteEventStorage)
    assert storage.file_path == storage_path
    assert storage_path.exists()

def test_load_config_reads_storage_settings(tmp_path):
    from argparse import Namespace

    from honeytrap.__main__ import load_config

    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps(
            {
                "storage_backend": "sqlite",
                "storage_path": "data/custom.db",
            }
        ),
        encoding="utf-8",
    )

    args = Namespace(
        config=str(config_path),
        host=None,
        port=None,
        max_connections=None,
        timeout=None,
        storage_backend=None,
        storage_path=None,
    )

    config = load_config(args)

    assert config.storage_backend == "sqlite"
    assert config.storage_path == "data/custom.db"

def test_cli_storage_settings_override_config_file(tmp_path):
    from argparse import Namespace

    from honeytrap.__main__ import load_config

    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps(
            {
                "storage_backend": "jsonl",
                "storage_path": "data/default.jsonl",
            }
        ),
        encoding="utf-8",
    )

    args = Namespace(
        config=str(config_path),
        host=None,
        port=None,
        max_connections=None,
        timeout=None,
        storage_backend="sqlite",
        storage_path="data/override.db",
    )

    config = load_config(args)

    assert config.storage_backend == "sqlite"
    assert config.storage_path == "data/override.db"
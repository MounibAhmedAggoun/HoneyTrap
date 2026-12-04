from honeytrap.__main__ import main, parse_args
import pytest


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

    assert args.port == 2222
    assert args.max_connections == 50
    assert args.timeout == 30.0
    assert args.host == "127.0.0.1"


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

    assert args.port == 4444
    assert args.max_connections == 50
    assert args.timeout == 30.0

def test_scenario_arguments_default_values(monkeypatch):
    monkeypatch.setattr("sys.argv", ["honeytrap"])

    args = parse_args()

    assert args.run_scenarios is False
    assert args.report == "reports/scenario-report.json"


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

    with pytest.raises(ValueError):
        main()

def test_non_localhost_host_rejected(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["honeytrap", "--host", "0.0.0.0"],
    )

    with pytest.raises(ValueError, match="restricted to localhost"):
        main()
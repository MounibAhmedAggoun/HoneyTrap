
import argparse
import json
import logging
from pathlib import Path

from honeytrap.config import ServerConfig
from honeytrap.dashboard import run_dashboard
from honeytrap.evidence import generate_evidence_bundle
from honeytrap.runner import ScenarioRunner
from honeytrap.server import TCPServer
from honeytrap.storage import EventStorage, SQLiteEventStorage
from honeytrap.synthetic import (
    generate_benign_scenario,
    generate_rapid_reconnect_scenario,
    generate_session_event_volume_scenario,
    generate_suspicious_scenario,
)


def create_storage(config: ServerConfig):
    if config.storage_backend == "sqlite":
        return SQLiteEventStorage(config.storage_path)

    return EventStorage(config.storage_path)

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="HoneyTrap local honeypot")

    parser.add_argument(
        "--version",
        action="version",
        version="HoneyTrap 0.1.0",
    )

    command_group = parser.add_mutually_exclusive_group()

    parser.add_argument(
        "--host",
        default=None,
        help="Local address to bind the honeypot to",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Local TCP port (default: 2222)",
    )
    parser.add_argument(
        "--max-connections",
        type=int,
        default=None,
        help="Maximum simultaneous client connections (default: 50)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Client inactivity timeout in seconds (default: 30)",
    )
    parser.add_argument(
        "--storage-backend",
        choices=("jsonl", "sqlite"),
        default=None,
        help="Event storage backend (default: jsonl)",
    )
    parser.add_argument(
        "--storage-path",
        default=None,
        help="Path to the event storage file",
    )
    parser.add_argument(
        "--retention-days",
        type=int,
        default=None,
        help="Delete stored events older than this many days (disabled by default)",
    )
    command_group.add_argument(
        "--run-scenarios",
        action="store_true",
        help="Run synthetic detection scenarios instead of starting the server",
    )
    parser.add_argument(
        "--report",
        default=None,
        help="Path where the scenario evaluation JSON report will be saved",
    )
    command_group.add_argument(
        "--export-report",
        action="store_true",
        help="Export a JSON report from recorded events",
    )
    command_group.add_argument(
        "--export-evidence",
        action="store_true",
        help="Export a complete investigation evidence bundle",
    )
    parser.add_argument(
        "--report-output",
        default=None,
        help="Output path for the recorded-events report",
    )
    parser.add_argument(
        "--evidence-output",
        default=None,
        help="Output path for the investigation evidence bundle",
    )
    command_group.add_argument(
        "--config-check",
        action="store_true",
        help="Validate configuration and exit without starting the server",
    )
    parser.add_argument(
        "--config",
        help="Path to a JSON configuration file",
    )
    command_group.add_argument(
        "--events",
        action="store_true",
        help="Display recorded events",
    )
    command_group.add_argument(
        "--stats",
        action="store_true",
        help="Display historical event and connection statistics",
    )
    command_group.add_argument(
        "--sessions",
        action="store_true",
        help="Display recorded connection sessions",
    )
    parser.add_argument(
        "--session-status",
        choices=("active", "closed"),
        help="Filter sessions by connection status",
    )
    command_group.add_argument(
        "--timeline",
        action="store_true",
        help="Display the chronological event timeline",
    )
    command_group.add_argument(
        "--dashboard",
        action="store_true",
        help="Start the live terminal dashboard",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum number of records to display (default: 20)",
    )
    parser.add_argument(
        "--offset",
        type=int,
        default=None,
        help="Number of newest records to skip (default: 0)",
    )
    parser.add_argument(
        "--event-type",
        help="Filter events by event type",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("json", "text"),
        default=None,
        help="Output format for events, sessions, and timeline",
    )

    args = parser.parse_args()

    if args.config == "":
        parser.error("--config cannot be empty")

    if args.session_status and not args.sessions:
        parser.error("--session-status requires --sessions")

    if args.event_type and not (args.events or args.timeline):
        parser.error("--event-type requires --events or --timeline")

    if args.output_format is not None and not (
        args.events or args.sessions or args.timeline):
        parser.error("--format requires --events, --sessions, or --timeline")

    if args.output_format is None:
        args.output_format = "json"

    if args.limit is not None and not (
        args.events or args.sessions or args.timeline
    ):
        parser.error("--limit requires --events, --sessions, or --timeline")

    if args.offset is not None and not (
        args.events or args.sessions or args.timeline
    ):
        parser.error("--offset requires --events, --sessions, or --timeline")

    if args.offset is not None and args.offset < 0:
        parser.error("--offset cannot be negative")

    if args.limit is None:
        args.limit = 20

    if args.offset is None:
        args.offset = 0

    if args.report_output is not None and not args.export_report:
        parser.error("--report-output requires --export-report")

    if args.evidence_output is not None and not args.export_evidence:
        parser.error("--evidence-output requires --export-evidence")

    if args.report is not None and not args.run_scenarios:
        parser.error("--report requires --run-scenarios")

    if args.report_output == "":
        parser.error("--report-output cannot be empty")

    if args.report == "":
        parser.error("--report cannot be empty")

    return args


def load_config(args: argparse.Namespace) -> ServerConfig:
    values = {
        "host": "127.0.0.1",
        "port": 2222,
        "max_connections": 50,
        "timeout": 30.0,
        "storage_backend": "jsonl",
        "storage_path": "data/events.jsonl",
        "retention_days": None,
    }

    if args.config:
        try:
            with open(args.config, encoding="utf-8") as config_file:
                file_values = json.load(config_file)
        except OSError as error:
            raise ValueError(
                f"Cannot read configuration file: {error}"
            ) from None
        except json.JSONDecodeError:
            raise ValueError(
                "Configuration file must contain valid JSON."
            ) from None

        if not isinstance(file_values, dict):
            raise ValueError("Configuration file must contain a JSON object.")

        unknown_keys = set(file_values) - set(values)
        if unknown_keys:
            raise ValueError(
                f"Unknown configuration keys: {', '.join(sorted(unknown_keys))}"
            )

        values.update(file_values)

    for key in values:
        cli_value = getattr(args, key, None)
        if cli_value is not None:
            values[key] = cli_value

    return ServerConfig(**values)

def display_records(
    records: list[dict],
    output_format: str,
    empty_message: str,
) -> None:
    if not records:
        print(empty_message)
        return

    if output_format == "json":
        print(json.dumps(records, indent=2))
        return

    for index, record in enumerate(records, start=1):
        print(f"Record {index}")

        for key, value in record.items():
            if isinstance(value, (dict, list)):
                value = json.dumps(value, sort_keys=True)

            print(f"  {key}: {value}")

        if index < len(records):
            print()

def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    args = parse_args()

    try:
        config = load_config(args)
    except ValueError as error:
        print(f"Configuration error: {error}")
        raise SystemExit(2) from error

    if args.export_evidence:
        storage = create_storage(config)
        events = storage.load_all()
        bundle = generate_evidence_bundle(events)

        output_path = Path(
            args.evidence_output or "reports/evidence-bundle.json"
        )
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(bundle, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        print(f"Evidence bundle exported to: {output_path}")
        print(f"Total events: {len(events)}")
        print(f"SHA-256: {bundle['metadata']['events_sha256']}")
        return

    if args.export_report:
        report = create_storage(config).generate_report()
        output_path = Path(
            args.report_output or "reports/event-report.json"
        )
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report, indent=2),
            encoding="utf-8",
        )

        print(f"Report exported to: {output_path}")
        print(f"Total events: {report['total_events']}")
        return

    if args.timeline:
        if args.limit < 1:
            print("Error: --limit must be a positive integer.")
            raise SystemExit(2)

        timeline = create_storage(config).generate_timeline()

        if args.event_type:
            timeline = [
                event
                for event in timeline
                if event.get("event_type") == args.event_type
            ]

        end = max(0, len(timeline) - args.offset)
        selected_events = timeline[max(0, end - args.limit):end]

        display_records(
            selected_events,
            args.output_format,
            "No timeline events recorded.",
        )
        return

    if args.sessions:
        sessions = create_storage(config).generate_sessions()

        if args.session_status:
            sessions = [
                session
                for session in sessions
                if session.get("status") == args.session_status
            ]

        if args.limit < 1:
            print("Error: --limit must be a positive integer.")
            raise SystemExit(2)

        end = max(0, len(sessions) - args.offset)
        sessions = sessions[max(0, end - args.limit):end]

        display_records(
            sessions,
            args.output_format,
            "No sessions recorded.",
        )
        return

    if args.stats:
        report = create_storage(config).generate_report()

        print(f"Total events: {report['total_events']}")
        print(f"Connections opened: {report['connections_opened']}")
        print(f"Connections closed: {report['connections_closed']}")
        print(f"Unique sessions: {report['unique_sessions']}")
        print(f"Unique clients: {report['unique_clients']}")
        print(f"Average connection duration: {report['average_duration']}s")
        return

    if args.events:
        if args.limit < 1:
            print("Error: --limit must be a positive integer.")
            raise SystemExit(2)

        events =create_storage(config).load_all()

        if args.event_type:
            events = [
                event
                for event in events
                if event.get("event_type") == args.event_type
            ]

        end = max(0, len(events) - args.offset)
        selected_events = events[max(0, end - args.limit):end]

        display_records(
            selected_events,
            args.output_format,
            "No events recorded.",
        )
        return

    if args.config_check:
        try:
            config = load_config(args)
        except ValueError as error:
            print(f"Configuration error: {error}")
            raise SystemExit(2) from error

        print("Configuration is valid.")
        print(f"Host: {config.host}")
        print(f"Port: {config.port}")
        print(f"Max connections: {config.max_connections}")
        print(f"Timeout: {config.timeout}s")
        return

    if args.run_scenarios:
        scenarios = [
            generate_benign_scenario(),
            generate_suspicious_scenario(),
            generate_rapid_reconnect_scenario(),
            generate_session_event_volume_scenario(),
        ]

        report = ScenarioRunner().run(scenarios)
        output_path = report.save_json(
            args.report or "reports/scenario-report.json"
        )

        print(f"Scenarios: {report.total_scenarios}")
        print(f"Passed: {report.passed}")
        print(f"Failed: {report.failed}")
        print(f"Success rate: {report.success_rate:.1%}")
        print(f"Precision: {report.precision:.1%}")
        print(f"Recall: {report.recall:.1%}")
        print(f"F1 score: {report.f1_score:.1%}")
        print(f"Report saved to: {output_path}")
        return

    server = TCPServer(
        config=config,
        storage=create_storage(config),
    )

    if args.dashboard:
        run_dashboard(server)
        return

    print("=" * 40)
    print("           HoneyTrap v0.1")
    print("      Local Defensive Honeypot")
    print("=" * 40)
    print(f"Listening on {server.host}:{server.port}")
    print(f"Max connections: {server.max_connections}")
    print(f"Timeout: {server.timeout}s")
    print("Press CTRL+C to stop.")
    print()

    try:
        server.start()
    except KeyboardInterrupt:
        print("\nShutting down HoneyTrap...")
        server.stop()


if __name__ == "__main__":
    main()

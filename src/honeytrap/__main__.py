import argparse
import logging

from honeytrap.config import ServerConfig
from honeytrap.runner import ScenarioRunner
from honeytrap.server import TCPServer
from honeytrap.synthetic import (
    generate_benign_scenario,
    generate_rapid_reconnect_scenario,
    generate_session_event_volume_scenario,
    generate_suspicious_scenario,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="HoneyTrap local honeypot")

    parser.add_argument(
        "--version",
        action="version",
        version="HoneyTrap 0.1.0",
    )

    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Local address to bind the honeypot to",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=2222,
        help="Local TCP port (default: 2222)",
    )
    parser.add_argument(
        "--max-connections",
        type=int,
        default=50,
        help="Maximum simultaneous client connections (default: 50)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Client inactivity timeout in seconds (default: 30)",
    )
    parser.add_argument(
        "--run-scenarios",
        action="store_true",
        help="Run synthetic detection scenarios instead of starting the server",
    )
    parser.add_argument(
        "--report",
        default="reports/scenario-report.json",
        help="Path where the scenario evaluation JSON report will be saved",
    )
    parser.add_argument(
        "--config-check",
        action="store_true",
        help="Validate configuration and exit without starting the server",
    )

    return parser.parse_args()

def load_config(args: argparse.Namespace) -> ServerConfig:
    return ServerConfig(
        host=args.host,
        port=args.port,
        max_connections=args.max_connections,
        timeout=args.timeout,
    )

def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    args = parse_args()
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
        output_path = report.save_json(args.report)

        print(f"Scenarios: {report.total_scenarios}")
        print(f"Passed: {report.passed}")
        print(f"Failed: {report.failed}")
        print(f"Success rate: {report.success_rate:.1%}")
        print(f"Precision: {report.precision:.1%}")
        print(f"Recall: {report.recall:.1%}")
        print(f"F1 score: {report.f1_score:.1%}")
        print(f"Report saved to: {output_path}")
        return

    try:
        config = load_config(args)
    except ValueError as error:
        print(f"Configuration error: {error}")
        raise SystemExit(2) from error

    server = TCPServer(config=config)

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
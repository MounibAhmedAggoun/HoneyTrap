# HoneyTrap

**A defensive cybersecurity honeypot and network deception platform.**

HoneyTrap is a Python-based security project for observing interactions with controlled decoy services, recording structured security events, and analyzing suspicious activity through explainable detection rules.

## Features

- TCP connection monitoring and session tracking
- Structured, timestamped event pipeline
- Extensive rule-based anomaly detection
- Session lifecycle and event integrity validation
- Event timelines and analytics
- Synthetic scenario generation and replay
- Detection evaluation using precision, recall, and F1 score
- JSON report generation
- CLI configuration and validation
- Localhost-only server configuration

## Technology

- Python 3.11+
- Linux
- pytest
- Ruff
- JSON

## Project Structure

```text
HoneyTrap/
├── data/           # Event data
├── docs/           # Project documentation
├── reports/        # Generated reports
├── src/honeytrap/  # Application source
└── tests/          # Automated tests
```

## Getting Started

Create and activate a virtual environment, then install the development dependencies:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

Run the test suite:

```bash
python -m pytest -q
```

## CLI Usage

Display available options:

```bash
python -m honeytrap --help
```

Display the version:

```bash
python -m honeytrap --version
```

Validate the default configuration:

```bash
python -m honeytrap --config-check
```

Validate a JSON configuration file:

```bash
python -m honeytrap --config config.example.json --config-check
```

Run synthetic detection scenarios:

```bash
python -m honeytrap --run-scenarios
```

The scenario runner generates a JSON evaluation report. Synthetic results are intended to evaluate detection behavior; they do not establish real-world detection accuracy.

## Security

HoneyTrap is designed for controlled defensive research.

- Server binding is restricted to `127.0.0.1`.
- No real credential collection.
- No real command execution.
- No interaction with external systems.
- Configuration validation and resource limits.

## Project Status

**Current stage: Pre-alpha — Active Development**

The event pipeline, detection engine, analytics, synthetic replay and evaluation system, and initial CLI configuration are implemented and tested.

Additional decoy services, investigation workflows, operational monitoring, hardening, and release preparation remain part of development.

## Disclaimer

HoneyTrap is intended for authorized defensive security research and controlled environments.
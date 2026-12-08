
# HoneyTrap

**A defensive cybersecurity honeypot and network deception platform.**

HoneyTrap is a Python-based defensive security project for observing interactions with controlled decoy services, recording structured security events, detecting suspicious behavior, and supporting evidence-based investigation.

The current implementation focuses on a localhost-only TCP honeypot, an event pipeline, rule-based detection, analytics, and operator tooling.

## Features

### Network and event handling
- TCP connection listener with configurable limits and timeouts
- Localhost-only server configuration
- Connection and session lifecycle tracking
- Structured events with unique IDs and UTC timestamps
- JSONL event persistence
- Thread-safe event storage

### Detection and analysis
- Rule-based anomaly detection
- Explainable detection findings
- Session and event validation
- Event timelines and session summaries
- Historical event and connection analytics
- Synthetic scenarios for detection evaluation
- Precision, recall, and F1 evaluation metrics

### Operator interface
- CLI configuration and validation
- Event, statistics, session, and timeline inspection
- JSON and text output
- Filtering and pagination
- Live terminal dashboard
- Analytics report export
- Investigation evidence-bundle export

### Evidence export
Evidence bundles contain:
- Original recorded events
- Analytics report
- Chronological event timeline
- Session summaries
- Export metadata
- SHA-256 digest of the exported event collection

Synthetic scenario data is kept separate from recorded observations.

## Technology

- Python 3.11+
- Linux
- pytest
- Ruff
- JSON and JSONL

## Project Structure

```text
HoneyTrap/
├── config.example.json
├── data/               # Recorded event data
├── docs/               # Project documentation
├── reports/            # Generated reports and evidence bundles
├── src/honeytrap/      # Application source
└── tests/              # Automated tests
```

## Getting Started

Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

Install development dependencies:

```bash
pip install -r requirements-dev.txt
```

Run the tests:

```bash
python -m pytest -q
```

Run Ruff:

```bash
ruff check .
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

Validate a configuration file:

```bash
python -m honeytrap --config config.example.json --config-check
```

Start the TCP honeypot:

```bash
python -m honeytrap
```

Run synthetic detection scenarios:

```bash
python -m honeytrap --run-scenarios
```

Export a synthetic scenario evaluation report:

```bash
python -m honeytrap --run-scenarios --report reports/scenario-report.json
```

Inspect recorded events:

```bash
python -m honeytrap --events
```

Display historical statistics:

```bash
python -m honeytrap --stats
```

Inspect recorded sessions:

```bash
python -m honeytrap --sessions
```

Display the event timeline:

```bash
python -m honeytrap --timeline
```

Start the live terminal dashboard:

```bash
python -m honeytrap --dashboard
```

Export an analytics report:

```bash
python -m honeytrap --export-report
```

Export an investigation evidence bundle:

```bash
python -m honeytrap --export-evidence
```

The default evidence bundle location is:

```text
reports/evidence-bundle.json
```

Output paths can be customized using `--report-output` and `--evidence-output`.

## Data Integrity and Limitations

HoneyTrap distinguishes between:

- **Recorded observations:** Events persisted by the running application.
- **Synthetic data:** Generated scenarios used for testing and evaluation.
- **Derived analysis:** Reports, timelines, session summaries, and detection findings.

Synthetic results do not establish real-world detection accuracy.

The evidence bundle includes a SHA-256 digest of its event collection. This supports integrity verification but is not a digital signature or proof of event authenticity.

## Security Boundaries

- Server operation is restricted to `127.0.0.1`.
- No real credential collection.
- No real shell or command execution.
- No retaliation or interaction with external systems.
- Connection limits and inactivity timeouts.
- Configuration validation.
- Development and testing are intended for controlled environments.

## Project Status

**Current stage: Pre-alpha — Active Development**

Implemented areas include the TCP server, event pipeline, JSONL storage, detection engine, analytics, synthetic evaluation, CLI investigation tools, live dashboard, and JSON evidence export.

Further development includes persistent database storage, additional decoy services, deeper event correlation, retention controls, operational hardening, packaging, and release preparation.

See [`docs/PROJECT_SPEC.md`](docs/PROJECT_SPEC.md) for the development specification and implementation status.

## Disclaimer

HoneyTrap is intended for authorized defensive security research and controlled environments.

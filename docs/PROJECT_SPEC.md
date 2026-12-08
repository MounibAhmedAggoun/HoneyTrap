
# HoneyTrap — Project Specification

## 1. Overview

HoneyTrap is a defensive cybersecurity honeypot and network deception platform.

Its purpose is to observe interactions with controlled decoy services, record structured security events, detect suspicious behavior, and support investigation through transparent, evidence-based analysis.

The current implementation is a localhost-only TCP honeypot with event persistence, detection, analytics, synthetic evaluation, and operator tooling.

## 2. Project Goals

- Observe interactions with controlled decoy services.
- Maintain unique connection session identifiers.
- Record structured events with UTC timestamps.
- Analyze behavior using transparent detection rules.
- Provide investigation timelines and reports.
- Support reproducible testing using synthetic data.
- Preserve the distinction between observations and generated data.
- Minimize unnecessary collection of sensitive information.
- Provide reliable operator-facing tools.

## 3. Implemented Functionality

### 3.1 Network engine
- TCP server.
- Localhost-only binding.
- Connection limits.
- Client inactivity timeouts.
- Connection lifecycle handling.
- Graceful shutdown.

### 3.2 Event pipeline
- Structured event model.
- Unique event identifiers.
- Session identifiers.
- UTC timestamps.
- Schema versioning.
- JSONL persistence.
- Thread-safe storage access.
- Invalid JSON lines are skipped during loading.

### 3.3 Detection and evaluation
- Rule-based anomaly detection.
- Explainable findings.
- Session and event validation.
- Synthetic scenario generation.
- Detection evaluation using precision, recall, and F1 score.

### 3.4 Investigation and analytics
- Historical event statistics.
- Event timelines.
- Session summaries.
- Event and session filtering.
- Record limits and offsets.
- JSON and text output.
- Analytics report generation.

### 3.5 Operator interface
- CLI argument validation.
- Configuration loading and validation.
- Live terminal dashboard.
- Recorded-event inspection.
- Session and timeline inspection.
- Analytics report export.
- Investigation evidence-bundle export.

### 3.6 Evidence bundles

The evidence export contains:

- Original persisted events.
- Analytics report.
- Chronological timeline.
- Session summaries.
- Export metadata.
- Event count.
- SHA-256 digest of the canonical serialized event collection.

The bundle uses a format version to support future compatibility.

The digest provides a way to detect changes to the event collection. It is not a digital signature, does not authenticate the event source, and does not independently prove that observations are genuine.

## 4. Development Roadmap

### Implemented
- Project foundation and Python environment.
- TCP network engine and server lifecycle.
- Session model and event pipeline.
- JSONL event persistence.
- Rule-based detection and explainable findings.
- Synthetic scenario generation and evaluation.
- Historical analytics and event reporting.
- CLI configuration and validation.
- Event, session, and timeline inspection.
- Live terminal dashboard.
- JSON analytics report export.
- JSON investigation evidence-bundle export.
- Automated tests and static analysis.

### In progress
- Deeper event correlation and investigation workflows.
- Completion of CLI and operator experience.
- Dashboard operational improvements.
- Report and evidence-export improvements.
- Broader reliability and integration testing.

### Planned
- SQLite persistence and database querying.
- Configurable data retention.
- HTTP decoy service.
- SSH-themed interaction simulator.
- Service registry.
- Expanded alert management.
- Stronger evidence integrity and verification capabilities.
- Additional privacy and security controls.
- Packaging and deployment workflows.
- CI automation.
- Release preparation and portfolio documentation.

A planned feature must not be described as implemented until its code, tests, and documentation are complete.

## 5. Data Integrity Policy

HoneyTrap distinguishes between three data categories:

### Recorded observations
Events actually persisted by the running application.

### Synthetic data
Generated data used for testing, demonstrations, and detection evaluation.

### Derived findings
Analytical results calculated from recorded or explicitly identified synthetic data.

Rules:

- Synthetic data must never be represented as real attacker activity.
- Reports must preserve the origin of their input data.
- Detection results must be traceable to their supporting events or test scenarios.
- Evidence exports must identify their data classification.
- Integrity checks must not be presented as proof of authenticity.

## 6. Security and Safety Boundaries

- Initial operation is restricted to localhost.
- No public deployment during the initial development stages.
- No real credential collection.
- No real shell or command execution.
- No retaliation or interaction with external systems.
- Strict connection, input, and resource limits.
- Sensitive information must not be unnecessarily recorded.
- Network exposure must never be enabled silently.
- New decoy services must follow the same controlled-operation principles.

## 7. Technology Stack

- Language: Python.
- Operating system: Linux.
- Persistence: JSONL currently; SQLite planned.
- Testing: pytest.
- Static analysis: Ruff.
- Interface: CLI and terminal dashboard.
- Serialization: JSON and JSONL.
- Version control: Git.

Dependencies should be introduced only when justified by a project requirement.

## 8. Development Methodology

Every feature follows this lifecycle:

1. Understand the concept.
2. Define requirements and boundaries.
3. Inspect existing implementation.
4. Implement the feature.
5. Add automated tests.
6. Verify actual behavior.
7. Update documentation.
8. Commit the completed work.

Existing functionality must be reused rather than duplicated.

Untested functionality must not be described as verified. Documentation must distinguish implemented, in-progress, and planned functionality.

## 9. v0.1 Acceptance Criteria

The initial release must demonstrate:

- Successful application startup.
- A real localhost client can connect.
- Valid connection sessions are created.
- Connection metadata is recorded.
- Events contain valid UTC timestamps and unique identifiers.
- Disconnects are handled correctly.
- Connection limits and timeouts work.
- Events can be persisted and retrieved.
- Detection and analytics functionality can be exercised.
- Synthetic evaluation is clearly distinguished from recorded observations.
- CLI operations and reports work as documented.
- Automated tests pass.
- Installation and operation are documented.
- Security boundaries are enforced.

## 10. Current Project Status

**Project stage:** Pre-alpha / active development.

**Current implementation:** A functional localhost TCP honeypot with structured event recording, JSONL persistence, rule-based detection, synthetic evaluation, analytics, CLI investigation tools, a live terminal dashboard, and evidence-bundle export.

**Current persistence:** JSONL files. SQLite is not yet implemented.

**Additional decoy services:** HTTP and SSH-themed services are not yet implemented.

**Operational status:** Development and controlled local testing. Not intended for public deployment.

The project is being developed incrementally. Each milestone must be implemented, tested, verified, and documented before being considered complete.

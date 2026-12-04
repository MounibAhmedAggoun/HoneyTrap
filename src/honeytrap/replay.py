from honeytrap.detection import DetectionEngine
from honeytrap.findings import Finding
from honeytrap.registry import RuleRegistry
from honeytrap.rules import load_rules


class ReplayEngine:
    def __init__(self, registry: RuleRegistry | None = None):
        self.registry = registry if registry is not None else RuleRegistry()

        if len(self.registry) == 0:
            load_rules(self.registry)

        self.detection_engine = DetectionEngine(self.registry)

    def run(self, events: list[dict]) -> list[Finding]:
        if not isinstance(events, list):
            raise TypeError("Replay events must be a list")

        if not all(isinstance(event, dict) for event in events):
            raise TypeError("Every replay event must be a dictionary")

        return self.detection_engine.run(events)
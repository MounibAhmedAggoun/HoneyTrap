from honeytrap.registry import RuleRegistry
from honeytrap.rules import load_rules


def test_load_rules_registers_all_rules():
    registry = RuleRegistry()

    load_rules(registry)

    assert len(registry) == 49


def test_load_rules_registers_unique_rule_ids():
    registry = RuleRegistry()

    load_rules(registry)

    rule_ids = [rule.rule_id for rule in registry.get_all()]

    assert len(rule_ids) == len(set(rule_ids))


def test_load_rules_registers_rule_instances():
    registry = RuleRegistry()

    load_rules(registry)

    assert all(registry.get(rule_id) is not None for rule_id in (
        rule.rule_id for rule in registry.get_all()
    ))
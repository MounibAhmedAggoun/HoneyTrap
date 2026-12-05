import importlib
import inspect
import pkgutil

from honeytrap.registry import RuleRegistry
from honeytrap.rule import Rule


def load_rules(registry: RuleRegistry) -> None:
    for module_info in sorted(
        pkgutil.iter_modules(__path__),
        key=lambda item: item.name,
    ):
        module = importlib.import_module(f"{__name__}.{module_info.name}")

        for _, rule_class in inspect.getmembers(module, inspect.isclass):
            if (
                issubclass(rule_class, Rule)
                and rule_class is not Rule
                and rule_class.__module__ == module.__name__
            ):
                registry.register(rule_class())
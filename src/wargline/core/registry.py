import importlib
import inspect
import pkgutil
from collections.abc import Sequence

from wargline.core.models import Layer
from wargline.rules import BUILTIN_RULE_MODULES, EXPECTED_RULE_IDS
from wargline.rules.base import BaseRule

__all__ = ["BUILTIN_RULE_MODULES", "EXPECTED_RULE_IDS", "RuleRegistry"]


class RuleRegistry:
    """Discovers and indexes BaseRule implementations."""

    def __init__(self) -> None:
        self._rules: dict[str, BaseRule] = {}

    @classmethod
    def discover(cls, package_name: str = "wargline.rules") -> "RuleRegistry":
        """Load built-in rules explicitly, or scan a custom rules package."""
        registry = cls()
        module_names: list[str]
        if package_name == "wargline.rules":
            module_names = list(BUILTIN_RULE_MODULES)
        else:
            package = importlib.import_module(package_name)
            package_paths = getattr(package, "__path__", None)
            if package_paths is None:
                return registry
            module_names = [
                f"{package_name}.{module_info.name}"
                for module_info in sorted(pkgutil.iter_modules(package_paths), key=lambda m: m.name)
                if module_info.name != "base" and not module_info.name.startswith("_")
            ]

        for full_name in module_names:
            module = importlib.import_module(full_name)
            for _, obj in inspect.getmembers(module, inspect.isclass):
                if (
                    issubclass(obj, BaseRule)
                    and obj is not BaseRule
                    and not inspect.isabstract(obj)
                    and obj.__module__ == module.__name__
                ):
                    registry.register(obj())

        return registry

    def register(self, rule: BaseRule) -> None:
        if not getattr(rule, "rule_id", ""):
            raise ValueError(f"Rule {type(rule).__name__} is missing rule_id")
        if rule.rule_id in self._rules:
            raise ValueError(f"Duplicate rule_id registered: {rule.rule_id}")
        self._rules[rule.rule_id] = rule

    def get(self, rule_id: str) -> BaseRule:
        if rule_id not in self._rules:
            raise KeyError(f"Unknown rule_id: {rule_id}")
        return self._rules[rule_id]

    def list_rules(
        self,
        *,
        layer: Layer | None = None,
        layers: Sequence[Layer] | None = None,
        rule_ids: Sequence[str] | None = None,
    ) -> list[BaseRule]:
        selected: list[BaseRule]
        if rule_ids is not None:
            unique_ids = list(dict.fromkeys(rule_ids))
            selected = [self.get(rid) for rid in unique_ids]
        else:
            selected = [self._rules[rid] for rid in sorted(self._rules)]

        allowed_layers: set[Layer] = set()
        if layer is not None:
            allowed_layers.add(layer)
        if layers is not None:
            allowed_layers.update(layers)
        if allowed_layers:
            selected = [rule for rule in selected if rule.layer in allowed_layers]
        return selected

    def __len__(self) -> int:
        return len(self._rules)

    def __contains__(self, rule_id: object) -> bool:
        return rule_id in self._rules

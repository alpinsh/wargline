import subprocess
import sys
from pathlib import Path
from typing import ClassVar

import pytest

from wargline.core.context import SystemContext
from wargline.core.models import (
    ApplyResult,
    BlastRadius,
    DiffPreview,
    Explanation,
    Finding,
    Layer,
    RollbackResult,
    SafetyManager,
    Severity,
)
from wargline.core.registry import RuleRegistry
from wargline.rules.base import BaseRule


class _StubNetworkRule(BaseRule):
    rule_id: ClassVar[str] = "network.stub"
    layer: ClassVar[Layer] = "network"
    severity: ClassVar[Severity] = "low"
    mitre_attack: ClassVar[list[str]] = []
    requires_deadman_switch: ClassVar[bool] = False
    blast_radius: ClassVar[BlastRadius] = BlastRadius(notes_key="stub")

    def detect(self, ctx: SystemContext) -> Finding | None:
        del ctx
        return None

    def explain(self, finding: Finding, lang: str = "en") -> Explanation:
        raise NotImplementedError

    def preview(
        self,
        ctx: SystemContext,
        finding: Finding,
        *,
        safety: SafetyManager | None = None,
        watchdog_timeout: int | None = None,
        allow_no_watchdog: bool = False,
    ) -> DiffPreview:
        del ctx, finding, safety, watchdog_timeout, allow_no_watchdog
        raise NotImplementedError

    def apply(
        self,
        ctx: SystemContext,
        finding: Finding,
        safety: SafetyManager,
        *,
        allow_no_watchdog: bool = False,
    ) -> ApplyResult:
        del allow_no_watchdog
        raise NotImplementedError

    def rollback(self, snapshot_id: str, safety: SafetyManager) -> RollbackResult:
        raise NotImplementedError


def test_registry_discovers_builtin_rules() -> None:
    registry = RuleRegistry.discover()
    assert "ssh.hardening" in registry
    assert "firewall.docker_bypass" in registry
    assert "services.exposed_ports" in registry
    assert "system.sudoers_audit" in registry
    assert "system.sysctl_network" in registry
    assert "system.unattended_upgrades" in registry

    ssh_rule = registry.get("ssh.hardening")
    assert ssh_rule.layer == "access"
    assert ssh_rule.requires_deadman_switch is True

    docker_rule = registry.get("firewall.docker_bypass")
    assert docker_rule.layer == "network"
    assert docker_rule.requires_deadman_switch is False

    exposed_rule = registry.get("services.exposed_ports")
    assert exposed_rule.layer == "services"
    assert exposed_rule.requires_deadman_switch is False

    sudoers_rule = registry.get("system.sudoers_audit")
    assert sudoers_rule.layer == "system"
    assert sudoers_rule.requires_deadman_switch is False

    sysctl_rule = registry.get("system.sysctl_network")
    assert sysctl_rule.layer == "system"
    assert sysctl_rule.requires_deadman_switch is True

    upgrades_rule = registry.get("system.unattended_upgrades")
    assert upgrades_rule.layer == "system"
    assert upgrades_rule.requires_deadman_switch is False


def test_registry_filters_by_layer_and_rule_id() -> None:
    registry = RuleRegistry.discover()
    registry.register(_StubNetworkRule())

    access_rules = registry.list_rules(layer="access")
    network_rules = registry.list_rules(layer="network")
    services_rules = registry.list_rules(layer="services")
    system_rules = registry.list_rules(layer="system")
    explicit = registry.list_rules(rule_ids=["network.stub"])

    assert [r.rule_id for r in access_rules] == ["ssh.hardening"]
    assert [r.rule_id for r in network_rules] == ["firewall.docker_bypass", "network.stub"]
    assert [r.rule_id for r in services_rules] == ["services.exposed_ports"]
    assert [r.rule_id for r in system_rules] == [
        "system.sudoers_audit",
        "system.sysctl_network",
        "system.unattended_upgrades",
    ]
    assert [r.rule_id for r in explicit] == ["network.stub"]


def test_registry_rejects_duplicates_and_unknown_ids() -> None:
    registry = RuleRegistry()
    registry.register(_StubNetworkRule())

    with pytest.raises(ValueError, match="Duplicate rule_id"):
        registry.register(_StubNetworkRule())

    with pytest.raises(KeyError, match="Unknown rule_id"):
        registry.get("nonexistent.rule")


def _discover_wargline_modules() -> list[str]:
    src_root = Path(__file__).resolve().parents[2] / "src"
    pkg_root = src_root / "wargline"
    modules: list[str] = []
    for py_file in sorted(pkg_root.rglob("*.py")):
        rel = py_file.relative_to(src_root).with_suffix("")
        parts = list(rel.parts)
        if parts[-1] == "__init__":
            parts = parts[:-1]
        modules.append(".".join(parts))
    return modules


def test_every_wargline_module_imports_standalone_in_fresh_interpreter() -> None:
    modules = _discover_wargline_modules()
    assert "wargline.rules" in modules
    assert "wargline.rules.base" in modules
    assert "wargline.core" in modules

    failures: list[str] = []
    for mod in modules:
        proc = subprocess.run(
            [sys.executable, "-c", f"import {mod}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            failures.append(f"{mod}: {proc.stderr.strip()}")
    assert not failures, "Standalone module import failures:\n" + "\n".join(failures)


def test_builtin_rule_modules_tuple_matches_rules_directory() -> None:
    from wargline.rules import BUILTIN_RULE_MODULES

    assert isinstance(BUILTIN_RULE_MODULES, tuple)
    assert len(BUILTIN_RULE_MODULES) == len(set(BUILTIN_RULE_MODULES))

    rules_dir = Path(__file__).resolve().parents[2] / "src" / "wargline" / "rules"
    expected_modules = tuple(
        f"wargline.rules.{p.stem}"
        for p in sorted(rules_dir.glob("*.py"))
        if p.stem not in {"__init__", "base"}
    )
    assert expected_modules == BUILTIN_RULE_MODULES

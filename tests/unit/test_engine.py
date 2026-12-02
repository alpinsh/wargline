from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import ClassVar

import pytest

from conftest import FakeCommandRunner, FakeFileSystem, make_test_context, read_fixture
from wargline.core.context import SystemContext
from wargline.core.engine import Engine
from wargline.core.models import (
    ApplyOptions,
    ApplyResult,
    BlastRadius,
    CommandResult,
    DiffPreview,
    Explanation,
    Finding,
    Layer,
    RollbackResult,
    SafetyManager,
    Severity,
)
from wargline.core.registry import RuleRegistry
from wargline.core.safety import LocalSafetyManager, LocalWritableFileSystem
from wargline.rules.base import BaseRule
from wargline.rules.ssh_hardening import SSHD_DROPIN_PATH


class _StubFindingRule(BaseRule):
    def __init__(
        self,
        rule_id: str,
        layer: Layer,
        severity: Severity,
        *,
        exc: BaseException | None = None,
    ) -> None:
        self._rule_id = rule_id
        self._layer = layer
        self._severity = severity
        self._exc = exc

    @property
    def rule_id(self) -> str:  # type: ignore[override]
        return self._rule_id

    @property
    def layer(self) -> Layer:  # type: ignore[override]
        return self._layer

    @property
    def severity(self) -> Severity:  # type: ignore[override]
        return self._severity

    mitre_attack: ClassVar[list[str]] = ["T1000"]
    requires_deadman_switch: ClassVar[bool] = False
    blast_radius: ClassVar[BlastRadius] = BlastRadius(notes_key="rules.ssh_hardening.blast_radius")

    def detect(self, ctx: SystemContext) -> Finding | None:
        del ctx
        if self._exc is not None:
            raise self._exc
        return Finding(
            rule_id=self._rule_id,
            layer=self._layer,
            severity=self._severity,
            title=f"Title {self._rule_id}",
            summary=f"Summary {self._rule_id}",
            mitre_attack=["T1000"],
            blast_radius=self.blast_radius,
        )

    def explain(self, finding: Finding, lang: str = "en") -> Explanation:
        return Explanation(
            rule_id=self._rule_id,
            lang=lang,
            title=finding.title,
            risk=f"Risk for {self._rule_id}",
            evidence_summary="ev",
            remediation_overview=f"Fix {self._rule_id}",
            blast_radius_notes="notes",
            mitre_attack=list(finding.mitre_attack),
        )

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
        return DiffPreview(rule_id=self._rule_id, blocked=False)

    def apply(
        self,
        ctx: SystemContext,
        finding: Finding,
        safety: SafetyManager,
        *,
        allow_no_watchdog: bool = False,
    ) -> ApplyResult:
        del ctx, finding, safety, allow_no_watchdog
        return ApplyResult(rule_id=self._rule_id, success=True)

    def rollback(self, snapshot_id: str, safety: SafetyManager) -> RollbackResult:
        del safety
        return RollbackResult(snapshot_id=snapshot_id, success=True)


def _make_fake_scan_ctx() -> SystemContext:
    runner = FakeCommandRunner(
        responses={
            ("sshd", "-T"): CommandResult(
                argv=["sshd", "-T"],
                returncode=0,
                stdout=read_fixture("sshd_T_insecure.txt"),
            ),
            ("cvtsudoers", "-f", "json", "/etc/sudoers"): CommandResult(
                argv=["cvtsudoers", "-f", "json", "/etc/sudoers"],
                returncode=0,
                stdout=read_fixture("cvtsudoers_risky.json"),
            ),
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"],
                returncode=0,
                stdout=read_fixture("getent_group_docker_empty.txt"),
            ),
        }
    )
    fs = FakeFileSystem(
        files={
            "/etc/ssh/sshd_config": read_fixture("sshd_config_default.txt"),
            "/home/ops/.ssh/authorized_keys": read_fixture("authorized_keys_valid.txt"),
            "/etc/sudoers": "@includedir /etc/sudoers.d\n",
        },
        dirs={"/run/systemd/system", "/etc/ssh/sshd_config.d", "/etc/sudoers.d", "/home/ops"},
        modes={
            "/home/ops": 0o750,
            "/home/ops/.ssh": 0o700,
            "/home/ops/.ssh/authorized_keys": 0o600,
            "/etc/sudoers": 0o440,
            "/etc/sudoers.d": 0o750,
        },
        user_homes={"ops": "/home/ops"},
    )
    return make_test_context(runner=runner, fs=fs)


def test_engine_scan_is_deterministic_apart_from_scanned_at() -> None:
    t1 = datetime(2026, 11, 26, 12, 0, 0, tzinfo=UTC)
    t2 = datetime(2026, 11, 26, 12, 5, 0, tzinfo=UTC)
    registry = RuleRegistry.discover()

    report1 = Engine(ctx=_make_fake_scan_ctx(), registry=registry, clock=lambda: t1).scan()
    report2 = Engine(ctx=_make_fake_scan_ctx(), registry=registry, clock=lambda: t2).scan()

    assert report1.schema_version == "1"
    assert report1.lang == "en"
    assert list(report1.summary.keys()) == ["critical", "high", "medium", "low", "info"]
    assert all(f.explanation is not None for f in report1.findings)
    assert report1.scanned_at != report2.scanned_at

    normalized1 = report1.model_copy(update={"scanned_at": t1}).model_dump_json(indent=2)
    normalized2 = report2.model_copy(update={"scanned_at": t1}).model_dump_json(indent=2)
    assert normalized1 == normalized2


def test_engine_sorts_findings_by_severity_then_rule_id_and_populates_summary() -> None:
    registry = RuleRegistry()
    registry.register(_StubFindingRule("z.low", "system", "low"))
    registry.register(_StubFindingRule("b.high", "network", "high"))
    registry.register(_StubFindingRule("a.high", "access", "high"))
    registry.register(_StubFindingRule("c.crit", "services", "critical"))
    registry.register(_StubFindingRule("m.info", "system", "info"))

    engine = Engine(ctx=make_test_context(), registry=registry)
    report = engine.scan()

    assert [f.rule_id for f in report.findings] == [
        "c.crit",
        "a.high",
        "b.high",
        "z.low",
        "m.info",
    ]
    assert report.summary == {"critical": 1, "high": 2, "medium": 0, "low": 1, "info": 1}


def test_engine_isolates_rule_exception_and_propagates_keyboard_interrupt() -> None:
    registry = RuleRegistry()
    registry.register(
        _StubFindingRule("a.boom", "access", "high", exc=RuntimeError("boom message"))
    )
    registry.register(_StubFindingRule("b.ok", "system", "medium"))

    report = Engine(ctx=make_test_context(), registry=registry).scan()
    assert report.errors == {"a.boom": "boom message"}
    assert "\n" not in report.errors["a.boom"]
    assert [f.rule_id for f in report.findings] == ["b.ok"]

    # KeyboardInterrupt must not be swallowed.
    kb_registry = RuleRegistry()
    kb_registry.register(_StubFindingRule("a.kb", "access", "high", exc=KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        Engine(ctx=make_test_context(), registry=kb_registry).scan()


def test_engine_unknown_locale_falls_back_to_en_with_warning() -> None:
    registry = RuleRegistry()
    registry.register(_StubFindingRule("a.ok", "access", "low"))
    report = Engine(ctx=make_test_context(), registry=registry).scan(lang="zz")

    assert report.lang == "en"
    assert any("zz" in w and "en" in w for w in report.warnings)
    assert report.findings[0].explanation is not None
    assert report.findings[0].explanation.lang == "en"


def test_engine_filters_multiple_layers_and_collects_stale_snapshot_warnings(
    tmp_path: Path,
) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    old_time = datetime.now(UTC) - timedelta(seconds=120)
    safety_old = LocalSafetyManager(
        fs=wfs, runner=FakeCommandRunner(), watchdog_timeout=60, clock=lambda: old_time
    )
    stale_id = safety_old.create_snapshot("ssh.hardening", [SSHD_DROPIN_PATH], service_name="ssh")

    safety_now = LocalSafetyManager(fs=wfs, runner=FakeCommandRunner(), watchdog_timeout=60)
    registry = RuleRegistry()
    registry.register(_StubFindingRule("r.access", "access", "high"))
    registry.register(_StubFindingRule("r.network", "network", "medium"))
    registry.register(_StubFindingRule("r.system", "system", "low"))

    engine = Engine(ctx=make_test_context(), registry=registry, safety=safety_now)
    report = engine.scan(layers=["access", "system"])

    assert report.rules_evaluated == ["r.access", "r.system"]
    assert any(stale_id in w for w in report.warnings)


def test_engine_preview_explain_and_options_uniform_contract(tmp_path: Path) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    ctx = _make_fake_scan_ctx()
    safety = LocalSafetyManager(fs=wfs, runner=ctx.runner)
    engine = Engine(ctx=ctx, registry=RuleRegistry.discover(), safety=safety)

    opts = ApplyOptions(watchdog_timeout=75, allow_no_watchdog=True)
    ssh_preview = engine.preview("ssh.hardening", opts)
    assert ssh_preview is not None
    assert any("--on-active=75s" in argv for argv in ssh_preview.command_argvs)

    sudo_preview = engine.preview("system.sudoers_audit", opts)
    assert sudo_preview is not None
    assert sudo_preview.blocked is True

    report = engine.scan(rule_ids=["ssh.hardening"])
    explanation = engine.explain("ssh.hardening", report.findings[0], lang="en")
    assert explanation.rule_id == "ssh.hardening"
    assert explanation.lang == "en"


def test_engine_apply_refuses_expected_preview_hash_mismatch_inside_lock(tmp_path: Path) -> None:
    from wargline.core.safety import LOCK_FILE_PATH, ApplyLockError

    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    probe_fs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    ctx = _make_fake_scan_ctx()
    safety = LocalSafetyManager(fs=wfs, runner=ctx.runner)
    registry = RuleRegistry.discover()
    ssh_rule = registry.get("ssh.hardening")

    lock_held_during_preview = {"held": False}
    orig_preview = ssh_rule.preview

    def _probing_preview(*args: object, **kwargs: object) -> DiffPreview:
        try:
            with probe_fs.acquire_lock(LOCK_FILE_PATH, blocking=False):
                lock_held_during_preview["held"] = False
        except ApplyLockError:
            lock_held_during_preview["held"] = True
        return orig_preview(*args, **kwargs)  # type: ignore[arg-type]

    ssh_rule.preview = _probing_preview  # type: ignore[method-assign]
    engine = Engine(ctx=ctx, registry=registry, safety=safety)

    res = engine.apply(
        "ssh.hardening",
        ApplyOptions(expected_preview_hash="0" * 64, allow_no_watchdog=True),
    )
    assert res is not None
    assert res.success is False
    assert res.error is not None
    assert "preview hash mismatch" in res.error.lower()
    assert lock_held_during_preview["held"] is True
    assert not wfs.exists(SSHD_DROPIN_PATH)
    assert safety.list_snapshots() == []

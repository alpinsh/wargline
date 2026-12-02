from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path

from wargline import __version__
from wargline.core.commands import format_wargline_command
from wargline.core.context import LocalFileSystem, SubprocessCommandRunner, SystemContext
from wargline.core.exporter import export_plans
from wargline.core.models import (
    SCAN_REPORT_SCHEMA_VERSION,
    SEVERITY_ORDER,
    ApplyOptions,
    ApplyResult,
    ConfirmResult,
    DiffPreview,
    Explanation,
    ExportFormat,
    ExportPlan,
    Finding,
    HostInfo,
    Layer,
    RollbackResult,
    ScanReport,
    Severity,
    SnapshotManifest,
)
from wargline.core.netinfo import clear_netinfo_cache
from wargline.core.redact import redact_scan_report
from wargline.core.registry import RuleRegistry
from wargline.core.safety import (
    DEFAULT_WATCHDOG_TIMEOUT,
    SNAPSHOTS_DIR,
    LocalSafetyManager,
    SnapshotNotFoundError,
    validate_watchdog_timeout,
)
from wargline.i18n import resolve_locale

_SEVERITY_SORT_RANK: dict[Severity, int] = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}


def collect_stale_snapshot_warnings(
    ctx: SystemContext,
    safety: LocalSafetyManager | None = None,
    *,
    now: datetime | None = None,
) -> list[str]:
    """Return user-facing cleanup warnings for any stale armed snapshots."""
    stale: list[SnapshotManifest] = []
    if safety is not None:
        try:
            stale = safety.find_stale_snapshots()
        except Exception:
            stale = []
    elif ctx.is_dir(SNAPSHOTS_DIR):
        ref_now = (now or datetime.now(UTC)).astimezone(UTC)
        for name in ctx.list_dir(SNAPSHOTS_DIR):
            raw = ctx.read_file(f"{SNAPSHOTS_DIR}/{name}/manifest.json")
            if not raw:
                continue
            try:
                manifest = SnapshotManifest.model_validate_json(raw)
            except Exception:
                continue
            if manifest.state != "armed":
                continue
            if manifest.watchdog_unit:
                timer_unit = (
                    manifest.watchdog_unit
                    if manifest.watchdog_unit.endswith(".timer")
                    else f"{manifest.watchdog_unit}.timer"
                )
                service_unit = timer_unit[: -len(".timer")] + ".service"
                timer_res = ctx.run_command(["systemctl", "is-active", timer_unit])
                if not timer_res.not_found and not timer_res.permission_denied:
                    timer_state = timer_res.stdout.strip()
                    if timer_res.returncode == 0 or timer_state in {"active", "activating"}:
                        continue
                    svc_res = ctx.run_command(["systemctl", "is-active", service_unit])
                    if svc_res.stdout.strip() in {"active", "activating"}:
                        continue
                    stale.append(manifest)
                    continue
            age_seconds = (ref_now - manifest.created_at.astimezone(UTC)).total_seconds()
            if age_seconds > manifest.watchdog_timeout:
                stale.append(manifest)

    return [
        f"Stale armed snapshot {item.snapshot_id} (rule: {item.rule_id}, "
        f"created: {item.created_at.isoformat()}): clean up with "
        f"`{format_wargline_command('rollback', '--snapshot', item.snapshot_id, ctx=ctx)}`."
        for item in stale
    ]


class Engine:
    """Core orchestration layer decoupling rule execution and safety from interfaces."""

    def __init__(
        self,
        *,
        ctx: SystemContext | None = None,
        ctx_factory: Callable[[], SystemContext] | None = None,
        registry: RuleRegistry | None = None,
        safety: LocalSafetyManager | None = None,
        safety_factory: Callable[[SystemContext, int], LocalSafetyManager] | None = None,
        locales_dir: Path | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._ctx_factory = ctx_factory
        self.ctx: SystemContext = (
            ctx
            if ctx is not None
            else (ctx_factory() if ctx_factory is not None else SystemContext.collect())
        )
        self.registry: RuleRegistry = registry if registry is not None else RuleRegistry.discover()
        self.safety: LocalSafetyManager | None = safety
        self._safety_factory = safety_factory
        self.locales_dir: Path | None = locales_dir
        self._clock: Callable[[], datetime] = clock or (lambda: datetime.now(UTC))

    def refresh_context(self) -> None:
        """Build a fresh SystemContext when configured, or clear all cached telemetry."""
        clear_netinfo_cache(self.ctx)
        if self._ctx_factory is not None:
            self.ctx = self._ctx_factory()
        else:
            self.ctx.clear_caches()

    @classmethod
    def for_export(
        cls,
        *,
        registry: RuleRegistry | None = None,
        locales_dir: Path | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> "Engine":
        """Build an Engine for host-independent export without collecting local host context."""
        return cls(
            ctx=SystemContext(
                host=HostInfo(),
                runner=SubprocessCommandRunner(),
                fs=LocalFileSystem(),
            ),
            registry=registry,
            locales_dir=locales_dir,
            clock=clock,
        )

    def format_command(self, *args: str) -> str:
        """Build a runnable wargline command matching current privileges and sudo secure_path."""
        return format_wargline_command(*args, ctx=self.ctx)

    def _resolve_safety(self, *, watchdog_timeout: int | None = None) -> LocalSafetyManager:
        timeout = (
            validate_watchdog_timeout(watchdog_timeout)
            if watchdog_timeout is not None
            else (
                self.safety.watchdog_timeout
                if self.safety is not None
                else DEFAULT_WATCHDOG_TIMEOUT
            )
        )
        if self._safety_factory is not None:
            return self._safety_factory(self.ctx, timeout)
        if self.safety is not None:
            return self.safety
        return LocalSafetyManager(
            runner=self.ctx.runner,
            ssh_connection=self.ctx.host.ssh_connection,
            session=self.ctx.host.session,
            watchdog_timeout=timeout,
            command_formatter=self.format_command,
        )

    def scan(
        self,
        layers: Sequence[Layer] | None = None,
        rule_ids: Sequence[str] | None = None,
        lang: str = "en",
        *,
        redact: bool = False,
    ) -> ScanReport:
        """Run selected read-only rules and return a sorted, localized ScanReport."""
        effective_lang, fell_back = resolve_locale(lang, locales_dir=self.locales_dir)
        warnings: list[str] = []
        if fell_back:
            warnings.append(f"Unknown locale '{lang}'; falling back to '{effective_lang}'.")

        rules = self.registry.list_rules(layers=layers, rule_ids=rule_ids)
        findings: list[Finding] = []
        errors: dict[str, str] = {}
        evaluated: list[str] = []

        for rule in rules:
            evaluated.append(rule.rule_id)
            try:
                finding = rule.detect(self.ctx)
            except Exception as exc:
                errors[rule.rule_id] = str(exc)
                continue
            if finding is not None:
                explanation = rule.explain(finding, lang=effective_lang)
                findings.append(finding.model_copy(update={"explanation": explanation}))
            else:
                warnings.extend(rule.scan_notes())

        findings.sort(key=lambda item: (_SEVERITY_SORT_RANK[item.severity], item.rule_id))

        summary: dict[Severity, int] = dict.fromkeys(SEVERITY_ORDER, 0)
        for finding in findings:
            summary[finding.severity] += 1

        now = self._clock()
        warnings.extend(collect_stale_snapshot_warnings(self.ctx, safety=self.safety, now=now))

        report = ScanReport(
            schema_version=SCAN_REPORT_SCHEMA_VERSION,
            version=__version__,
            lang=effective_lang,
            scanned_at=now,
            host=self.ctx.host,
            rules_evaluated=evaluated,
            summary=summary,
            findings=findings,
            warnings=warnings,
            errors=errors,
        )
        if redact:
            return redact_scan_report(report, ctx=self.ctx)
        return report

    def explain(
        self,
        rule_id: str,
        finding: Finding,
        lang: str = "en",
    ) -> Explanation:
        """Return localized risk, evidence, and remediation details for a finding."""
        rule = self.registry.get(rule_id)
        effective_lang, _ = resolve_locale(lang, locales_dir=self.locales_dir)
        return rule.explain(finding, lang=effective_lang)

    def explain_rule(
        self,
        rule_id: str,
        lang: str = "en",
    ) -> Explanation | None:
        """Detect a single rule and return its localized Explanation, or None if compliant."""
        rule = self.registry.get(rule_id)
        finding = rule.detect(self.ctx)
        if finding is None:
            return None
        effective_lang, _ = resolve_locale(lang, locales_dir=self.locales_dir)
        return rule.explain(finding, lang=effective_lang)

    def is_apply_capable(self, rule_id: str) -> bool:
        """Return True when the rule supports automated remediation."""
        rule = self.registry.get(rule_id)
        plan = rule.export_plan()
        if plan is not None:
            return plan.apply_capable
        return bool(getattr(rule, "apply_capable", True))

    def verify_install_path(self) -> None:
        """Verify that the interpreter and package tree are root-owned and safe for root timers."""
        self._resolve_safety().verify_install_path()

    def preview(
        self,
        rule_id: str,
        options: ApplyOptions | None = None,
        *,
        finding: Finding | None = None,
    ) -> DiffPreview | None:
        """Build a non-mutating remediation preview for a rule, or None if compliant."""
        opts = options or ApplyOptions()
        if opts.watchdog_timeout is not None:
            validate_watchdog_timeout(opts.watchdog_timeout)
        rule = self.registry.get(rule_id)
        target_finding = finding if finding is not None else rule.detect(self.ctx)
        if target_finding is None:
            return None

        safety = self._resolve_safety(watchdog_timeout=opts.watchdog_timeout)
        return rule.preview(
            self.ctx,
            target_finding,
            safety=safety,
            watchdog_timeout=opts.watchdog_timeout,
            allow_no_watchdog=opts.allow_no_watchdog,
        )

    def apply(
        self,
        rule_id: str,
        options: ApplyOptions | None = None,
        *,
        finding: Finding | None = None,
    ) -> ApplyResult | None:
        """Apply a rule remediation through SafetyManager, or return None if compliant."""
        opts = options or ApplyOptions()
        if opts.watchdog_timeout is not None:
            validate_watchdog_timeout(opts.watchdog_timeout)
        rule = self.registry.get(rule_id)
        safety = self._resolve_safety(watchdog_timeout=opts.watchdog_timeout)
        if rule.requires_deadman_switch and not opts.allow_no_watchdog:
            safety.verify_install_path()

        if opts.expected_preview_hash is not None:
            with safety.apply_lock():
                self.refresh_context()
                target_finding = finding if finding is not None else rule.detect(self.ctx)
                if target_finding is None:
                    return ApplyResult(
                        rule_id=rule_id,
                        success=False,
                        error=(
                            "Refusing to apply: rule is now compliant and no longer matches "
                            f"expected preview hash {opts.expected_preview_hash}."
                        ),
                    )
                current_preview = rule.preview(
                    self.ctx,
                    target_finding,
                    safety=safety,
                    watchdog_timeout=opts.watchdog_timeout,
                    allow_no_watchdog=opts.allow_no_watchdog,
                )
                if current_preview.blocked:
                    reason = current_preview.block_reason or "pre-flight check failed"
                    return ApplyResult(
                        rule_id=rule_id,
                        success=False,
                        error=f"Refusing to apply: preview is now blocked ({reason}).",
                    )
                if current_preview.preview_hash != opts.expected_preview_hash:
                    return ApplyResult(
                        rule_id=rule_id,
                        success=False,
                        error=(
                            "Refusing to apply: preview hash mismatch "
                            f"(expected {opts.expected_preview_hash}, "
                            f"got {current_preview.preview_hash}). "
                            "The system changed since preview; review the new plan first."
                        ),
                    )
                result = rule.apply(
                    self.ctx,
                    target_finding,
                    safety,
                    allow_no_watchdog=opts.allow_no_watchdog,
                )
                if result.success and not result.watchdog_unit and result.snapshot_id:
                    safety.mark_snapshot_confirmed(result.snapshot_id)
                return result

        target_finding = finding if finding is not None else rule.detect(self.ctx)
        if target_finding is None:
            return None

        result = rule.apply(
            self.ctx,
            target_finding,
            safety,
            allow_no_watchdog=opts.allow_no_watchdog,
        )
        if result.success and not result.watchdog_unit and result.snapshot_id:
            safety.mark_snapshot_confirmed(result.snapshot_id)
        return result

    def export(
        self,
        format: ExportFormat,
        rule_ids: Sequence[str] | None = None,
        timeout: int = DEFAULT_WATCHDOG_TIMEOUT,
        *,
        lang: str = "en",
        generated_date: str | None = None,
        version: str | None = None,
    ) -> str:
        """Export host-independent remediation scripts or playbooks without reading host state."""
        validate_watchdog_timeout(timeout)
        effective_lang, _ = resolve_locale(lang, locales_dir=self.locales_dir)
        rules = self.registry.list_rules(rule_ids=rule_ids)
        plans: list[ExportPlan] = []
        for rule in rules:
            plan = rule.export_plan(lang=effective_lang)
            if plan is not None:
                plans.append(plan)

        date_str = (
            generated_date
            if generated_date is not None
            else self._clock().astimezone(UTC).strftime("%Y-%m-%d")
        )
        return export_plans(
            plans,
            format=format,
            timeout=timeout,
            version=version if version is not None else __version__,
            generated_date=date_str,
        )

    def confirm(self, snapshot_id: str, *, console: bool = False) -> ConfirmResult:
        """Confirm an armed remediation from a new session and disarm its rollback timer."""
        safety = self._resolve_safety()
        return safety.confirm_snapshot(
            snapshot_id,
            current_session=self.ctx.host.session,
            console=console,
        )

    def list_snapshots(self) -> list[SnapshotManifest]:
        """List stored snapshots newest first."""
        safety = self._resolve_safety()
        try:
            return safety.list_snapshots()
        except OSError:
            return []

    def get_snapshot(self, snapshot_id: str) -> SnapshotManifest | None:
        """Load a single snapshot manifest by ID, or return None if missing."""
        safety = self._resolve_safety()
        try:
            return safety.load_snapshot(snapshot_id)
        except (SnapshotNotFoundError, OSError, ValueError):
            return None

    def list_active_armed_snapshots(self) -> list[SnapshotManifest]:
        """List armed snapshots whose rollback timer is still active (not stale)."""
        safety = self._resolve_safety()
        try:
            return safety.find_active_armed_snapshots()
        except OSError:
            return []

    def list_stale_snapshots(self) -> list[SnapshotManifest]:
        """List armed snapshots that are stale and no longer actively protected."""
        safety = self._resolve_safety()
        try:
            return safety.find_stale_snapshots()
        except OSError:
            return []

    def rollback(
        self,
        *,
        snapshot_id: str | None = None,
        latest: bool = False,
        force: bool = False,
    ) -> RollbackResult:
        """Restore a snapshot by ID or latest, acquire the operation lock, and reload services."""
        if (snapshot_id is None and not latest) or (snapshot_id is not None and latest):
            raise ValueError("Specify exactly one of snapshot_id or latest=True.")

        safety = self._resolve_safety()
        if latest:
            latest_manifest = safety.get_latest_snapshot()
            if latest_manifest is None:
                raise SnapshotNotFoundError("No snapshots available to roll back.")
            manifest = latest_manifest
        else:
            assert snapshot_id is not None
            manifest = safety.load_snapshot(snapshot_id)

        with safety.operation_lock():
            if manifest.rule_id in self.registry:
                rule_obj = self.registry.get(manifest.rule_id)
                result = rule_obj.rollback(manifest.snapshot_id, safety)
            else:
                restored = safety.restore_snapshot(manifest.snapshot_id)
                result = RollbackResult(
                    snapshot_id=manifest.snapshot_id,
                    success=True,
                    restored_files=restored,
                    message=f"Restored snapshot {manifest.snapshot_id}.",
                )

        # Skip stopping the watchdog under --force; the timer service may be this process.
        if not force and manifest.watchdog_unit:
            safety.disarm_deadman_switch(manifest.watchdog_unit)

        return result


def run_scan(
    ctx: SystemContext,
    registry: RuleRegistry,
    *,
    layer: Layer | None = None,
    layers: Sequence[Layer] | None = None,
    rule_ids: Sequence[str] | None = None,
    lang: str = "en",
    safety: LocalSafetyManager | None = None,
    redact: bool = False,
    locales_dir: Path | None = None,
    clock: Callable[[], datetime] | None = None,
) -> ScanReport:
    """Convenience wrapper executing a scan via Engine."""
    selected_layers: list[Layer] = []
    if layer is not None:
        selected_layers.append(layer)
    if layers is not None:
        for item in layers:
            if item not in selected_layers:
                selected_layers.append(item)

    engine = Engine(
        ctx=ctx,
        registry=registry,
        safety=safety,
        locales_dir=locales_dir,
        clock=clock,
    )
    return engine.scan(
        layers=selected_layers or None,
        rule_ids=rule_ids,
        lang=lang,
        redact=redact,
    )

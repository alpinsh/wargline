import asyncio
import contextlib
import importlib
import importlib.metadata
import os
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal, cast

import typer
import yaml

from wargline import __version__
from wargline.core.commands import format_wargline_command
from wargline.core.context import SystemContext
from wargline.core.engine import Engine
from wargline.core.exporter import VALID_EXPORT_FORMATS
from wargline.core.models import (
    SCAN_REPORT_SCHEMA_VERSION,
    SEVERITY_ORDER,
    ApplyOptions,
    ApplyResult,
    DiffPreview,
    Explanation,
    ExportFormat,
    Finding,
    HostInfo,
    Layer,
    ScanReport,
    Severity,
    SnapshotManifest,
)
from wargline.core.registry import EXPECTED_RULE_IDS, RuleRegistry
from wargline.core.requests import (
    MCP_SERVER_ENV_VAR,
    AuditLogger,
    InvalidRequestIdError,
    RequestNotFoundError,
    RequestStateError,
    RequestStore,
    find_mcp_ancestor_pid,
)
from wargline.core.safety import (
    DEFAULT_WATCHDOG_TIMEOUT,
    MIN_WATCHDOG_TIMEOUT,
    LocalSafetyManager,
    SafetyError,
    SnapshotNotFoundError,
    validate_watchdog_timeout,
)
from wargline.formatters import (
    format_high_risk_notice,
    format_json,
    format_preview_json,
    format_preview_text,
    format_sarif,
    format_text,
    should_show_high_risk_notice,
    status_line,
)
from wargline.i18n import (
    DEFAULT_LANG,
    _find_locales_dir,
    load_locale,
    resolve_cli_lang,
    translate,
)

ScanFormat = Literal["text", "json", "sarif"]
PreviewFormat = Literal["text", "json"]
_VALID_SCAN_FORMATS: frozenset[str] = frozenset({"text", "json", "sarif"})
_VALID_PREVIEW_FORMATS: frozenset[str] = frozenset({"text", "json"})
_VALID_LAYERS: frozenset[str] = frozenset({"access", "network", "services", "system"})
_SEVERITY_RANK: dict[Severity, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

app = typer.Typer(
    name="wargline",
    help="Linux server hardening audit and remediation tool.",
    no_args_is_help=True,
    add_completion=False,
)


def _get_package_version() -> str:
    try:
        return importlib.metadata.version("wargline")
    except importlib.metadata.PackageNotFoundError:
        return __version__


class _SelfTestWizardEngine:
    """In-memory WizardEngine double used by --self-test to avoid touching host state."""

    def scan(
        self,
        layers: Sequence[Layer] | None = None,
        rule_ids: Sequence[str] | None = None,
        lang: str = "en",
        *,
        redact: bool = False,
    ) -> ScanReport:
        del layers, rule_ids, redact
        return ScanReport(
            schema_version=SCAN_REPORT_SCHEMA_VERSION,
            version=__version__,
            lang=lang,
            scanned_at=datetime.now(UTC),
            host=HostInfo(hostname="srv01", os_id="linux"),
            rules_evaluated=[],
            summary=dict.fromkeys(SEVERITY_ORDER, 0),
            findings=[],
            warnings=[],
            errors={},
        )

    def explain(
        self,
        rule_id: str,
        finding: Finding,
        lang: str = "en",
    ) -> Explanation:
        del finding
        return Explanation(
            rule_id=rule_id,
            lang=lang,
            title=rule_id,
            risk="",
            evidence_summary="",
            remediation_overview="",
            blast_radius_notes="",
            mitre_attack=[],
        )

    def preview(
        self,
        rule_id: str,
        options: ApplyOptions | None = None,
        *,
        finding: Finding | None = None,
    ) -> DiffPreview | None:
        del rule_id, options, finding
        return None

    def apply(
        self,
        rule_id: str,
        options: ApplyOptions | None = None,
        *,
        finding: Finding | None = None,
    ) -> ApplyResult | None:
        del rule_id, options, finding
        return None

    def list_snapshots(self) -> list[SnapshotManifest]:
        return []


def run_self_test() -> list[str]:
    """Run non-mutating packaging self-checks and return one status line per check."""
    results: list[str] = []

    registry = RuleRegistry.discover()
    discovered_ids = {rule.rule_id for rule in registry.list_rules()}
    if discovered_ids != EXPECTED_RULE_IDS:
        missing = sorted(EXPECTED_RULE_IDS - discovered_ids)
        extra = sorted(discovered_ids - EXPECTED_RULE_IDS)
        raise RuntimeError(
            f"rules: expected {sorted(EXPECTED_RULE_IDS)}, missing={missing}, extra={extra}"
        )
    results.append(f"[OK] rules: {len(discovered_ids)} discovered")

    lazy_modules = ("textual", "wargline.tui", "mcp", "mcp.types", "wargline.mcp.server")
    for mod_name in lazy_modules:
        importlib.import_module(mod_name)
    results.append("[OK] imports: wargline.tui, wargline.mcp.server")

    locales_dir = _find_locales_dir()
    locale_files = sorted(locales_dir.glob("*.yaml")) if locales_dir.is_dir() else []
    if not locale_files:
        raise RuntimeError(f"locales: no locale files found in {locales_dir}")
    loaded_locales: list[str] = []
    for loc_path in locale_files:
        catalog = load_locale(loc_path.stem, locales_dir=locales_dir)
        if not catalog or not all(
            ns in catalog for ns in ("rules", "tui", "cli", "preview", "status")
        ):
            raise RuntimeError(f"locales: failed to load valid catalog {loc_path.name}")
        loaded_locales.append(loc_path.name)
    results.append(f"[OK] locales: {', '.join(loaded_locales)}")

    data_dir = Path(__file__).resolve().parent / "data"
    data_files = sorted(data_dir.glob("*.yaml")) if data_dir.is_dir() else []
    if not data_files:
        raise RuntimeError(f"data: no YAML files found in {data_dir}")
    loaded_data: list[str] = []
    for data_path in data_files:
        parsed = yaml.safe_load(data_path.read_text(encoding="utf-8"))
        if not isinstance(parsed, dict) or not parsed:
            raise RuntimeError(f"data: empty or invalid YAML in {data_path.name}")
        loaded_data.append(data_path.name)
    from wargline.core.netinfo import load_high_risk_ports
    from wargline.rules.sudoers_audit import load_gtfobins_sudo

    if not load_high_risk_ports():
        raise RuntimeError("data: load_high_risk_ports() returned no entries")
    if not load_gtfobins_sudo():
        raise RuntimeError("data: load_gtfobins_sudo() returned no entries")
    results.append(f"[OK] data: {', '.join(loaded_data)}")

    from wargline.tui import WarglineWizardApp

    async def _headless_tui_refresh() -> None:
        wizard_app = WarglineWizardApp(
            _SelfTestWizardEngine(),
            install_signal_handlers=False,
        )
        async with wizard_app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            if wizard_app.report is None:
                raise RuntimeError("tui: headless refresh did not populate report")
            wizard_app.exit()

    asyncio.run(_headless_tui_refresh())
    results.append("[OK] tui: headless refresh ok")

    return results


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"wargline {_get_package_version()}")
        raise typer.Exit(code=0)


def _self_test_callback(value: bool) -> None:
    if value:
        try:
            lines = run_self_test()
        except Exception as exc:
            typer.echo(f"[FAIL] self-test failed: {exc}", err=True)
            raise typer.Exit(code=1) from exc
        for line in lines:
            typer.echo(line)
        raise typer.Exit(code=0)


@dataclass
class _CliState:
    lang: str = DEFAULT_LANG
    lang_opt: str | None = None
    lang_warnings: list[str] = field(default_factory=list)
    no_color: bool = False


def _get_cli_state(typer_ctx: typer.Context) -> _CliState:
    if isinstance(typer_ctx.obj, _CliState):
        return typer_ctx.obj
    return _CliState()


def _emit_lang_warnings(warnings: Sequence[str], *, lang: str, no_color: bool) -> None:
    for warning in warnings:
        status_line("warn", "status.raw", lang=lang, no_color=no_color, message=warning)


@app.callback()
def main(
    typer_ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            help="Show the wargline version and exit.",
            callback=_version_callback,
            is_eager=True,
            metavar="",
        ),
    ] = False,
    self_test: Annotated[
        bool,
        typer.Option(
            "--self-test",
            help="Run internal packaging self-checks and exit.",
            callback=_self_test_callback,
            is_eager=True,
            hidden=True,
            metavar="",
        ),
    ] = False,
    lang: Annotated[
        str | None,
        typer.Option(
            "--lang",
            help=(
                "Locale code for CLI output "
                "(overrides WARGLINE_LANG and system locale; default: en)."
            ),
        ),
    ] = None,
    no_color: Annotated[
        bool,
        typer.Option(
            "--no-color",
            help="Disable ANSI colors in terminal output.",
        ),
    ] = False,
) -> None:
    """wargline command group."""
    del version, self_test
    if typer_ctx.invoked_subcommand == "mcp":
        typer_ctx.obj = _CliState(
            lang=DEFAULT_LANG,
            lang_opt=None,
            lang_warnings=[],
            no_color=no_color,
        )
        return
    resolved_lang, lang_warnings = resolve_cli_lang(lang, os.environ)
    typer_ctx.obj = _CliState(
        lang=resolved_lang,
        lang_opt=lang,
        lang_warnings=lang_warnings,
        no_color=no_color,
    )


def _is_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid() == 0) if callable(geteuid) else False


def _is_interactive_tty() -> bool:
    return bool(sys.stdin.isatty() and sys.stdout.isatty())


def _launch_wizard(
    *,
    watchdog_timeout: int = DEFAULT_WATCHDOG_TIMEOUT,
    allow_no_watchdog: bool = False,
    lang: str = DEFAULT_LANG,
    no_color: bool = False,
) -> None:
    try:
        import textual  # noqa: F401

        from wargline.tui import run_wizard
    except ImportError as exc:
        status_line("fail", "cli.fix.wizard_requires_textual", lang=lang, no_color=no_color)
        raise typer.Exit(code=2) from exc

    ctx = _build_default_context()
    registry = RuleRegistry.discover()
    engine = _build_engine(
        ctx,
        registry,
        watchdog_timeout=watchdog_timeout,
        include_safety=_is_root(),
        fresh_context=True,
    )
    options = ApplyOptions(
        watchdog_timeout=watchdog_timeout,
        allow_no_watchdog=allow_no_watchdog,
    )
    run_wizard(engine, options=options, lang=lang)


def _require_root(
    command_name: str,
    *,
    lang: str = DEFAULT_LANG,
    no_color: bool = False,
) -> None:
    if not _is_root():
        status_line(
            "fail",
            "cli.common.requires_root",
            lang=lang,
            no_color=no_color,
            command=command_name,
        )
        raise typer.Exit(code=1)


def _build_default_context() -> SystemContext:
    return SystemContext.collect()


def _build_request_store() -> RequestStore:
    return RequestStore()


def _build_audit_logger() -> AuditLogger:
    return AuditLogger()


def _read_confirmation_line(prompt: str) -> str:
    sys.stdout.write(prompt)
    sys.stdout.flush()
    line = sys.stdin.readline()
    return line.rstrip("\r\n")


def _build_safety_manager(
    ctx: SystemContext,
    *,
    watchdog_timeout: int = DEFAULT_WATCHDOG_TIMEOUT,
) -> LocalSafetyManager:
    return LocalSafetyManager(
        runner=ctx.runner,
        ssh_connection=ctx.host.ssh_connection,
        session=ctx.host.session,
        watchdog_timeout=watchdog_timeout,
        command_formatter=lambda *args: format_wargline_command(*args, ctx=ctx),
    )


def _build_engine(
    ctx: SystemContext,
    registry: RuleRegistry,
    *,
    watchdog_timeout: int = DEFAULT_WATCHDOG_TIMEOUT,
    include_safety: bool = True,
    fresh_context: bool = False,
) -> Engine:
    safety = (
        _build_safety_manager(ctx, watchdog_timeout=watchdog_timeout) if include_safety else None
    )
    return Engine(
        ctx=ctx,
        ctx_factory=_build_default_context if fresh_context else None,
        registry=registry,
        safety=safety,
        safety_factory=(
            (lambda c, t: _build_safety_manager(c, watchdog_timeout=t)) if include_safety else None
        ),
    )


@app.command()
def scan(
    typer_ctx: typer.Context,
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="Output format: text, json, sarif."),
    ] = "text",
    layer: Annotated[
        list[str] | None,
        typer.Option(
            "--layer",
            help="Filter rules by layer (repeatable): access, network, services, system.",
        ),
    ] = None,
    rule: Annotated[
        list[str] | None,
        typer.Option("--rule", help="Run only specific rule ID(s) (repeatable)."),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", help="Locale code for scan output (overrides global --lang)."),
    ] = None,
    redact: Annotated[
        bool,
        typer.Option("--redact", help="Replace host-identifying values with stable placeholders."),
    ] = False,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help="Exit with code 1 if any finding meets or exceeds severity: "
            "critical, high, medium, low, info.",
        ),
    ] = None,
) -> None:
    """Run read-only hardening checks against the current host."""
    state = _get_cli_state(typer_ctx)
    no_color = state.no_color
    explicit_lang = lang if lang is not None else state.lang_opt
    if lang is not None:
        resolved_lang, lang_warnings = resolve_cli_lang(lang, os.environ)
    else:
        resolved_lang = state.lang
        lang_warnings = list(state.lang_warnings)

    if output_format not in _VALID_SCAN_FORMATS:
        status_line(
            "fail",
            "cli.common.unsupported_format",
            lang=resolved_lang,
            no_color=no_color,
            format=output_format,
            expected="text, json, sarif",
        )
        raise typer.Exit(code=2)

    typed_layers: list[Layer] | None = None
    if layer:
        invalid_layers = [item for item in layer if item not in _VALID_LAYERS]
        if invalid_layers:
            status_line(
                "fail",
                "cli.scan.invalid_layers",
                lang=resolved_lang,
                no_color=no_color,
                layers=", ".join(invalid_layers),
                expected="access, network, services, system",
            )
            raise typer.Exit(code=2)
        typed_layers = [cast(Layer, item) for item in layer]

    typed_fail_on: Severity | None = None
    if fail_on is not None:
        normalized_fail = fail_on.strip().lower()
        if normalized_fail not in _SEVERITY_RANK:
            status_line(
                "fail",
                "cli.scan.invalid_fail_on",
                lang=resolved_lang,
                no_color=no_color,
                severity=fail_on,
                expected=", ".join(SEVERITY_ORDER),
            )
            raise typer.Exit(code=2)
        typed_fail_on = cast(Severity, normalized_fail)

    registry = RuleRegistry.discover()
    if rule:
        missing = [rid for rid in rule if rid not in registry]
        if missing:
            status_line(
                "fail",
                "cli.common.unknown_rules",
                lang=resolved_lang,
                no_color=no_color,
                rules=", ".join(missing),
            )
            raise typer.Exit(code=2)

    ctx = _build_default_context()
    engine = _build_engine(ctx, registry, include_safety=_is_root())
    # Machine formats (JSON/SARIF) ignore environment locale variables and only
    # localize when the user passed --lang explicitly (global or on scan).
    if output_format == "text":
        scan_lang = resolved_lang
    else:
        scan_lang = explicit_lang if explicit_lang is not None else DEFAULT_LANG
    report = engine.scan(layers=typed_layers, rule_ids=rule, lang=scan_lang, redact=redact)

    if output_format == "json":
        typer.echo(format_json(report))
    elif output_format == "sarif":
        rules_map = {r.rule_id: r for r in registry.list_rules()}
        typer.echo(format_sarif(report, rules=rules_map))
    else:
        if lang_warnings:
            report = report.model_copy(update={"warnings": [*lang_warnings, *report.warnings]})
        typer.echo(
            format_text(report, color=False if no_color else None),
            nl=False,
            color=True,
        )

    if typed_fail_on is not None:
        threshold = _SEVERITY_RANK[typed_fail_on]
        if any(_SEVERITY_RANK[f.severity] >= threshold for f in report.findings):
            raise typer.Exit(code=1)

    if report.errors:
        raise typer.Exit(code=3)


@app.command()
def fix(
    typer_ctx: typer.Context,
    rule: Annotated[
        str | None,
        typer.Option("--rule", help="Rule ID to remediate (e.g., ssh.hardening)."),
    ] = None,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Print the remediation preview and exit."),
    ] = False,
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="Preview output format for --dry-run: text, json."),
    ] = "text",
    no_watchdog: Annotated[
        bool,
        typer.Option(
            "--no-watchdog",
            help="Allow apply when the systemd dead-man's switch cannot be armed.",
        ),
    ] = False,
    timeout: Annotated[
        int,
        typer.Option(
            "--timeout",
            help=f"Rollback timer timeout in seconds (minimum {MIN_WATCHDOG_TIMEOUT}).",
        ),
    ] = DEFAULT_WATCHDOG_TIMEOUT,
    non_interactive: Annotated[
        bool,
        typer.Option(
            "--non-interactive",
            help="Run non-interactively instead of opening the interactive wizard.",
        ),
    ] = False,
) -> None:
    """Preview or apply a hardening rule with snapshot and dead-man's switch protection."""
    state = _get_cli_state(typer_ctx)
    lang = state.lang
    no_color = state.no_color

    try:
        validate_watchdog_timeout(timeout)
    except ValueError as exc:
        status_line("fail", "status.raw", lang=lang, no_color=no_color, message=str(exc))
        raise typer.Exit(code=2) from exc

    if rule is None:
        if not non_interactive and not dry_run and _is_interactive_tty():
            _launch_wizard(
                watchdog_timeout=timeout,
                allow_no_watchdog=no_watchdog,
                lang=lang,
                no_color=no_color,
            )
            return
        _emit_lang_warnings(state.lang_warnings, lang=lang, no_color=no_color)
        status_line("fail", "cli.fix.requires_rule", lang=lang, no_color=no_color)
        raise typer.Exit(code=2)

    _require_root("fix", lang=lang, no_color=no_color)

    if output_format not in _VALID_PREVIEW_FORMATS:
        status_line(
            "fail",
            "cli.common.unsupported_format",
            lang=lang,
            no_color=no_color,
            format=output_format,
            expected="text, json",
        )
        raise typer.Exit(code=2)

    registry = RuleRegistry.discover()
    if rule not in registry:
        status_line("fail", "cli.common.unknown_rule", lang=lang, no_color=no_color, rule_id=rule)
        raise typer.Exit(code=2)

    rule_obj = registry.get(rule)
    ctx = _build_default_context()
    engine = _build_engine(ctx, registry, watchdog_timeout=timeout, include_safety=True)
    options = ApplyOptions(watchdog_timeout=timeout, allow_no_watchdog=no_watchdog)

    if dry_run:
        preview = engine.preview(rule, options)
        if preview is None:
            if output_format != "json":
                _emit_lang_warnings(state.lang_warnings, lang=lang, no_color=no_color)
            status_line(
                "ok",
                "cli.fix.already_compliant",
                lang=lang,
                no_color=no_color,
                rule_id=rule,
            )
            return
        if output_format == "json":
            typer.echo(format_preview_json(preview))
        else:
            _emit_lang_warnings(state.lang_warnings, lang=lang, no_color=no_color)
            typer.echo(
                format_preview_text(
                    preview,
                    blast_radius=rule_obj.blast_radius,
                    requires_deadman_switch=rule_obj.requires_deadman_switch,
                    watchdog_timeout=timeout,
                    lang=lang,
                    color=False if no_color else None,
                ),
                nl=False,
                color=True,
            )
        return

    _emit_lang_warnings(state.lang_warnings, lang=lang, no_color=no_color)

    if no_watchdog:
        status_line("warn", "cli.fix.no_watchdog_warning", lang=lang, no_color=no_color)

    if should_show_high_risk_notice(rule_obj.blast_radius):
        typer.echo(
            format_high_risk_notice(lang=lang, color=False if no_color else None),
            nl=False,
            color=True,
        )

    try:
        result = engine.apply(rule, options)
    except SafetyError as exc:
        status_line("fail", "status.raw", lang=lang, no_color=no_color, message=str(exc))
        raise typer.Exit(code=1) from exc

    if result is None:
        status_line("ok", "cli.fix.already_compliant", lang=lang, no_color=no_color, rule_id=rule)
        return

    if not result.success:
        if result.error:
            status_line("fail", "status.raw", lang=lang, no_color=no_color, message=result.error)
        else:
            status_line("fail", "cli.fix.remediation_failed", lang=lang, no_color=no_color)
        raise typer.Exit(code=1)

    if result.watchdog_unit and result.snapshot_id:
        confirm_cmd = engine.format_command("confirm", result.snapshot_id)
        status_line(
            "ok",
            "cli.fix.applied",
            lang=lang,
            no_color=no_color,
            rule_id=result.rule_id,
            snapshot_id=result.snapshot_id,
        )
        status_line(
            "warn",
            "cli.fix.watchdog_armed",
            lang=lang,
            no_color=no_color,
            unit=result.watchdog_unit,
            timeout=timeout,
        )
        status_line(
            "warn",
            "cli.fix.confirm_instruction",
            lang=lang,
            no_color=no_color,
            command=confirm_cmd,
        )
        return

    status_line(
        "ok",
        "cli.fix.applied",
        lang=lang,
        no_color=no_color,
        rule_id=result.rule_id,
        snapshot_id=result.snapshot_id,
    )


def _finalize_approved_request_for_snapshot(
    snapshot_id: str,
    *,
    action: Literal["confirm", "rollback"],
    final_state: Literal["confirmed", "rolled_back"],
) -> None:
    """Update an approve-created request and append an audit line when confirm/rollback finishes."""
    with contextlib.suppress(Exception):
        store = _build_request_store()
        req = store.find_by_snapshot_id(snapshot_id)
        if req is None:
            return
        if final_state == "confirmed":
            store.mark_confirmed(req.request_id)
        else:
            store.mark_rolled_back(req.request_id)
        audit = _build_audit_logger()
        audit.log(
            tool=action,
            arguments={"snapshot_id": snapshot_id},
            status=final_state,
            request_id=req.request_id,
        )


@app.command()
def confirm(
    typer_ctx: typer.Context,
    snapshot_id: Annotated[
        str,
        typer.Argument(help="Snapshot ID to confirm from a new SSH session."),
    ],
    console: Annotated[
        bool,
        typer.Option(
            "--console",
            help="Confirm an apply whose session could not be resolved (local console only).",
        ),
    ] = False,
) -> None:
    """Confirm an armed remediation from a new session and disarm the rollback timer."""
    state = _get_cli_state(typer_ctx)
    lang = state.lang
    no_color = state.no_color
    _emit_lang_warnings(state.lang_warnings, lang=lang, no_color=no_color)
    _require_root("confirm", lang=lang, no_color=no_color)

    ctx = _build_default_context()
    engine = _build_engine(ctx, RuleRegistry.discover(), include_safety=True)
    try:
        result = engine.confirm(snapshot_id, console=console)
    except SafetyError as exc:
        status_line("fail", "status.raw", lang=lang, no_color=no_color, message=str(exc))
        raise typer.Exit(code=1) from exc
    if not result.success:
        if result.error:
            status_line("fail", "status.raw", lang=lang, no_color=no_color, message=result.error)
        else:
            status_line("fail", "cli.confirm.failed", lang=lang, no_color=no_color)
        raise typer.Exit(code=1)

    _finalize_approved_request_for_snapshot(
        result.snapshot_id,
        action="confirm",
        final_state="confirmed",
    )
    status_line("ok", "status.raw", lang=lang, no_color=no_color, message=result.message)


@app.command()
def rollback(
    typer_ctx: typer.Context,
    snapshot: Annotated[
        str | None,
        typer.Option("--snapshot", help="Snapshot ID to restore."),
    ] = None,
    latest: Annotated[
        bool,
        typer.Option("--latest", help="Restore the most recent snapshot."),
    ] = False,
    force: Annotated[
        bool,
        typer.Option("--force", help="Run non-interactively (used by the systemd timer)."),
    ] = False,
    list_snapshots: Annotated[
        bool,
        typer.Option("--list", help="List stored snapshots and their current state."),
    ] = False,
) -> None:
    """Restore a snapshot or list available snapshots."""
    state = _get_cli_state(typer_ctx)
    lang = state.lang
    no_color = state.no_color
    _emit_lang_warnings(state.lang_warnings, lang=lang, no_color=no_color)
    _require_root("rollback", lang=lang, no_color=no_color)

    ctx = _build_default_context()
    engine = _build_engine(ctx, RuleRegistry.discover(), include_safety=True)

    if list_snapshots:
        if snapshot is not None or latest:
            status_line("fail", "cli.rollback.list_conflict", lang=lang, no_color=no_color)
            raise typer.Exit(code=2)
        manifests = engine.list_snapshots()
        if not manifests:
            status_line("info", "cli.rollback.no_snapshots", lang=lang, no_color=no_color)
            return
        for item in manifests:
            unit = item.watchdog_unit or "-"
            status_line(
                "info",
                "cli.rollback.snapshot_entry",
                lang=lang,
                no_color=no_color,
                snapshot_id=item.snapshot_id,
                state=item.state,
                rule_id=item.rule_id,
                created=item.created_at.isoformat(),
                watchdog=unit,
            )
        return

    if (snapshot is None and not latest) or (snapshot is not None and latest):
        status_line("fail", "cli.rollback.specify_one", lang=lang, no_color=no_color)
        raise typer.Exit(code=2)

    try:
        res = engine.rollback(snapshot_id=snapshot, latest=latest, force=force)
    except (SnapshotNotFoundError, SafetyError) as exc:
        status_line("fail", "status.raw", lang=lang, no_color=no_color, message=str(exc))
        raise typer.Exit(code=1) from exc

    if not res.success:
        if res.error:
            status_line("fail", "status.raw", lang=lang, no_color=no_color, message=res.error)
        else:
            status_line("fail", "cli.rollback.failed", lang=lang, no_color=no_color)
        raise typer.Exit(code=1)

    _finalize_approved_request_for_snapshot(
        res.snapshot_id,
        action="rollback",
        final_state="rolled_back",
    )
    status_line("ok", "status.raw", lang=lang, no_color=no_color, message=res.message)


def _write_export_file(path: Path, content: str, *, mode: int, force: bool) -> None:
    if os.path.lexists(path) and not force:
        raise FileExistsError(f"Output file already exists: {path}. Pass --force to overwrite.")
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    os.chmod(path, mode)


@app.command("export")
def export_cmd(
    typer_ctx: typer.Context,
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="Export format: bash, ansible."),
    ],
    rule: Annotated[
        list[str] | None,
        typer.Option("--rule", help="Limit export to specific rule ID(s) (repeatable)."),
    ] = None,
    timeout: Annotated[
        int,
        typer.Option(
            "--timeout",
            help=f"Default rollback timer timeout in seconds (minimum {MIN_WATCHDOG_TIMEOUT}).",
        ),
    ] = DEFAULT_WATCHDOG_TIMEOUT,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write export to a file instead of stdout."),
    ] = None,
    force: Annotated[
        bool,
        typer.Option("--force", help="Overwrite --output if the file already exists."),
    ] = False,
) -> None:
    """Export host-independent hardening scripts (bash) or playbooks (ansible)."""
    state = _get_cli_state(typer_ctx)
    lang = state.lang
    no_color = state.no_color

    if output_format not in VALID_EXPORT_FORMATS:
        status_line(
            "fail",
            "cli.common.unsupported_format",
            lang=lang,
            no_color=no_color,
            format=output_format,
            expected="bash, ansible",
        )
        raise typer.Exit(code=2)

    try:
        validate_watchdog_timeout(timeout)
    except ValueError as exc:
        status_line("fail", "status.raw", lang=lang, no_color=no_color, message=str(exc))
        raise typer.Exit(code=2) from exc

    registry = RuleRegistry.discover()
    if rule:
        missing = [rid for rid in rule if rid not in registry]
        if missing:
            status_line(
                "fail",
                "cli.common.unknown_rules",
                lang=lang,
                no_color=no_color,
                rules=", ".join(missing),
            )
            raise typer.Exit(code=2)

    engine = Engine.for_export(registry=registry)
    rendered = engine.export(
        format=cast(ExportFormat, output_format),
        rule_ids=rule,
        timeout=timeout,
    )

    if output is None:
        typer.echo(rendered, nl=False)
        return

    _emit_lang_warnings(state.lang_warnings, lang=lang, no_color=no_color)

    file_mode = 0o700 if output_format == "bash" else 0o600
    try:
        _write_export_file(output, rendered, mode=file_mode, force=force)
    except FileExistsError as exc:
        status_line(
            "fail",
            "cli.export.file_exists",
            lang=lang,
            no_color=no_color,
            path=str(output),
        )
        raise typer.Exit(code=1) from exc
    except OSError as exc:
        status_line(
            "fail",
            "cli.export.write_failed",
            lang=lang,
            no_color=no_color,
            path=str(output),
            error=str(exc),
        )
        raise typer.Exit(code=1) from exc

    status_line(
        "ok",
        "cli.export.wrote_file",
        lang=lang,
        no_color=no_color,
        format=output_format,
        path=str(output),
        mode=f"{file_mode:04o}",
    )


@app.command()
def approve(
    typer_ctx: typer.Context,
    request_id: Annotated[
        str,
        typer.Argument(help="Request ID created by request_apply."),
    ],
    reject: Annotated[
        bool,
        typer.Option("--reject", help="Reject the pending request without applying."),
    ] = False,
    timeout: Annotated[
        int,
        typer.Option(
            "--timeout",
            help=f"Rollback timer timeout in seconds (minimum {MIN_WATCHDOG_TIMEOUT}).",
        ),
    ] = DEFAULT_WATCHDOG_TIMEOUT,
) -> None:
    """Review and approve (or reject) a pending agent apply request in a human terminal."""
    state = _get_cli_state(typer_ctx)
    lang = state.lang
    no_color = state.no_color

    try:
        validate_watchdog_timeout(timeout)
    except ValueError as exc:
        status_line("fail", "status.raw", lang=lang, no_color=no_color, message=str(exc))
        raise typer.Exit(code=2) from exc

    _emit_lang_warnings(state.lang_warnings, lang=lang, no_color=no_color)
    _require_root("approve", lang=lang, no_color=no_color)

    if not _is_interactive_tty():
        status_line("fail", "cli.approve.requires_tty", lang=lang, no_color=no_color)
        raise typer.Exit(code=2)

    if os.environ.get(MCP_SERVER_ENV_VAR):
        status_line(
            "fail",
            "cli.approve.refused_mcp_env",
            lang=lang,
            no_color=no_color,
            env_var=MCP_SERVER_ENV_VAR,
        )
        raise typer.Exit(code=2)

    ctx = _build_default_context()
    mcp_ancestor = find_mcp_ancestor_pid(ctx.fs)
    if mcp_ancestor is not None:
        status_line(
            "fail",
            "cli.approve.refused_mcp_ancestor",
            lang=lang,
            no_color=no_color,
            pid=mcp_ancestor,
        )
        raise typer.Exit(code=2)

    store = _build_request_store()
    audit = _build_audit_logger()
    action_name = "reject" if reject else "approve"
    audit_args = {"request_id": request_id, "reject": reject, "timeout": timeout}

    try:
        request = store.load_request(request_id, auto_expire=True)
    except (InvalidRequestIdError, RequestNotFoundError) as exc:
        audit.log(tool=action_name, arguments=audit_args, status="refused", request_id=request_id)
        status_line("fail", "status.raw", lang=lang, no_color=no_color, message=str(exc))
        raise typer.Exit(code=1) from exc

    if request.state == "expired":
        audit.log(tool=action_name, arguments=audit_args, status="expired", request_id=request_id)
        status_line(
            "fail",
            "cli.approve.request_expired",
            lang=lang,
            no_color=no_color,
            request_id=request_id,
        )
        raise typer.Exit(code=1)

    if request.state != "pending":
        audit.log(tool=action_name, arguments=audit_args, status="refused", request_id=request_id)
        status_line(
            "fail",
            "cli.approve.request_not_pending",
            lang=lang,
            no_color=no_color,
            request_id=request_id,
            state=request.state,
        )
        raise typer.Exit(code=1)

    if reject:
        try:
            store.mark_rejected(request_id)
        except RequestStateError as exc:
            audit.log(tool="reject", arguments=audit_args, status="failed", request_id=request_id)
            status_line("fail", "status.raw", lang=lang, no_color=no_color, message=str(exc))
            raise typer.Exit(code=1) from exc
        audit.log(tool="reject", arguments=audit_args, status="rejected", request_id=request_id)
        status_line(
            "ok",
            "cli.approve.rejected",
            lang=lang,
            no_color=no_color,
            request_id=request_id,
            rule_id=request.rule_id,
        )
        return

    registry = RuleRegistry.discover()
    if request.rule_id not in registry:
        reason = f"Unknown rule ID in request {request_id}: {request.rule_id}"
        store.mark_failed(request_id, reason)
        audit.log(tool="approve", arguments=audit_args, status="failed", request_id=request_id)
        status_line(
            "fail",
            "cli.approve.unknown_rule",
            lang=lang,
            no_color=no_color,
            request_id=request_id,
            rule_id=request.rule_id,
        )
        raise typer.Exit(code=1)

    rule_obj = registry.get(request.rule_id)
    engine = _build_engine(ctx, registry, watchdog_timeout=timeout, include_safety=True)
    try:
        engine.verify_install_path()
    except SafetyError as exc:
        store.mark_failed(request_id, str(exc))
        audit.log(tool="approve", arguments=audit_args, status="failed", request_id=request_id)
        status_line("fail", "status.raw", lang=lang, no_color=no_color, message=str(exc))
        raise typer.Exit(code=1) from exc

    # Verify requested preview_hash against the default-timeout preview from request_apply.
    base_preview = engine.preview(
        request.rule_id,
        ApplyOptions(watchdog_timeout=DEFAULT_WATCHDOG_TIMEOUT),
    )
    if base_preview is None:
        reason = (
            f"Rule '{request.rule_id}' is now compliant and no longer matches request {request_id}."
        )
        store.mark_failed(request_id, reason)
        audit.log(tool="approve", arguments=audit_args, status="failed", request_id=request_id)
        status_line(
            "fail",
            "cli.approve.now_compliant",
            lang=lang,
            no_color=no_color,
            rule_id=request.rule_id,
            request_id=request_id,
        )
        raise typer.Exit(code=1)

    if base_preview.blocked:
        block_detail = base_preview.block_reason or "pre-flight check failed"
        reason = f"Preview is now blocked ({block_detail})."
        store.mark_failed(request_id, reason)
        audit.log(tool="approve", arguments=audit_args, status="failed", request_id=request_id)
        display_detail = base_preview.block_reason or translate(
            "cli.approve.preflight_failed", lang=lang
        )
        status_line(
            "fail",
            "cli.approve.preview_blocked",
            lang=lang,
            no_color=no_color,
            detail=display_detail,
        )
        raise typer.Exit(code=1)

    if base_preview.preview_hash != request.preview_hash:
        reason = (
            "Refusing to apply: preview hash mismatch "
            f"(requested {request.preview_hash}, current {base_preview.preview_hash}). "
            "System state changed since the request was created."
        )
        store.mark_failed(request_id, reason)
        audit.log(tool="approve", arguments=audit_args, status="failed", request_id=request_id)
        status_line(
            "fail",
            "cli.approve.hash_mismatch",
            lang=lang,
            no_color=no_color,
            requested=request.preview_hash,
            current=base_preview.preview_hash,
        )
        raise typer.Exit(code=1)

    if timeout != DEFAULT_WATCHDOG_TIMEOUT:
        preview = engine.preview(request.rule_id, ApplyOptions(watchdog_timeout=timeout))
        if preview is None or preview.blocked:
            reason = (
                preview.block_reason
                if preview is not None and preview.block_reason
                else (
                    f"Rule '{request.rule_id}' preview could not be prepared "
                    f"for timeout {timeout}s."
                )
            )
            store.mark_failed(request_id, reason)
            audit.log(tool="approve", arguments=audit_args, status="failed", request_id=request_id)
            if preview is not None and preview.block_reason:
                status_line(
                    "fail",
                    "status.raw",
                    lang=lang,
                    no_color=no_color,
                    message=preview.block_reason,
                )
            else:
                status_line(
                    "fail",
                    "cli.approve.timeout_preview_failed",
                    lang=lang,
                    no_color=no_color,
                    rule_id=request.rule_id,
                    timeout=timeout,
                )
            raise typer.Exit(code=1)
        apply_expected_hash = preview.preview_hash
    else:
        preview = base_preview
        apply_expected_hash = request.preview_hash

    typer.echo(
        format_preview_text(
            preview,
            blast_radius=rule_obj.blast_radius,
            requires_deadman_switch=rule_obj.requires_deadman_switch,
            watchdog_timeout=timeout,
            lang=lang,
            color=False if no_color else None,
        ),
        nl=False,
        color=True,
    )

    if should_show_high_risk_notice(rule_obj.blast_radius):
        typer.echo(
            format_high_risk_notice(lang=lang, color=False if no_color else None),
            nl=False,
            color=True,
        )

    entered = _read_confirmation_line(
        translate("cli.approve.confirm_prompt", lang=lang, rule_id=request.rule_id)
    )
    if entered != request.rule_id:
        audit.log(tool="approve", arguments=audit_args, status="cancelled", request_id=request_id)
        status_line(
            "warn",
            "cli.approve.cancelled",
            lang=lang,
            no_color=no_color,
            rule_id=request.rule_id,
            request_id=request_id,
        )
        raise typer.Exit(code=1)

    options = ApplyOptions(
        watchdog_timeout=timeout,
        expected_preview_hash=apply_expected_hash,
    )
    try:
        result = engine.apply(request.rule_id, options)
    except SafetyError as exc:
        store.mark_failed(request_id, str(exc))
        audit.log(tool="approve", arguments=audit_args, status="failed", request_id=request_id)
        status_line("fail", "status.raw", lang=lang, no_color=no_color, message=str(exc))
        raise typer.Exit(code=1) from exc

    if result is None or not result.success:
        reason = (
            result.error if result is not None and result.error else None
        ) or f"Remediation failed for {request.rule_id}."
        store.mark_failed(request_id, reason)
        audit.log(tool="approve", arguments=audit_args, status="failed", request_id=request_id)
        if result is not None and result.error:
            status_line("fail", "status.raw", lang=lang, no_color=no_color, message=result.error)
        else:
            status_line(
                "fail",
                "cli.approve.apply_failed",
                lang=lang,
                no_color=no_color,
                rule_id=request.rule_id,
            )
        raise typer.Exit(code=1)

    store.mark_applied(
        request_id,
        snapshot_id=result.snapshot_id,
        watchdog_unit=result.watchdog_unit,
        watchdog_timeout=timeout,
    )
    audit.log(tool="approve", arguments=audit_args, status="applied", request_id=request_id)

    if result.watchdog_unit and result.snapshot_id:
        confirm_cmd = engine.format_command("confirm", result.snapshot_id)
        status_line(
            "ok",
            "cli.fix.applied",
            lang=lang,
            no_color=no_color,
            rule_id=result.rule_id,
            snapshot_id=result.snapshot_id,
        )
        status_line(
            "warn",
            "cli.fix.watchdog_armed",
            lang=lang,
            no_color=no_color,
            unit=result.watchdog_unit,
            timeout=timeout,
        )
        status_line(
            "warn",
            "cli.fix.confirm_instruction",
            lang=lang,
            no_color=no_color,
            command=confirm_cmd,
        )
        return

    status_line(
        "ok",
        "cli.fix.applied",
        lang=lang,
        no_color=no_color,
        rule_id=result.rule_id,
        snapshot_id=result.snapshot_id,
    )


@app.command("mcp")
def mcp_cmd(
    typer_ctx: typer.Context,
    allow_write: Annotated[
        bool,
        typer.Option(
            "--allow-write",
            help="Expose human-gated request_apply and get_request_status tools (requires root).",
        ),
    ] = False,
    no_redact: Annotated[
        bool,
        typer.Option(
            "--no-redact",
            help="Disable default redaction on tool results (logs a start-up warning).",
        ),
    ] = False,
) -> None:
    """Start the wargline MCP server over stdio."""
    state = _get_cli_state(typer_ctx)
    no_color = state.no_color

    try:
        import mcp as _mcp  # noqa: F401

        from wargline.mcp.server import run_mcp_stdio_server
    except ImportError as exc:
        status_line("fail", "cli.mcp.requires_extra", lang=DEFAULT_LANG, no_color=no_color)
        raise typer.Exit(code=2) from exc

    if allow_write:
        _require_root("mcp --allow-write", lang=DEFAULT_LANG, no_color=no_color)

    ctx = _build_default_context()
    registry = RuleRegistry.discover()
    engine = _build_engine(ctx, registry, include_safety=_is_root(), fresh_context=True)
    run_mcp_stdio_server(
        engine,
        allow_write=allow_write,
        redact=not no_redact,
        request_store=_build_request_store(),
        audit_logger=_build_audit_logger(),
    )


if __name__ == "__main__":
    app()

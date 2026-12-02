import asyncio
import contextlib
import importlib
import importlib.metadata
import os
import sys
from collections.abc import Sequence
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
    format_json,
    format_preview_json,
    format_preview_text,
    format_sarif,
    format_text,
)
from wargline.i18n import _find_locales_dir, load_locale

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
        if not catalog or "rules" not in catalog:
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


@app.callback()
def main(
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
) -> None:
    """wargline command group."""
    del version, self_test


def _is_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid() == 0) if callable(geteuid) else False


def _is_interactive_tty() -> bool:
    return bool(sys.stdin.isatty() and sys.stdout.isatty())


def _launch_wizard(
    *,
    watchdog_timeout: int = DEFAULT_WATCHDOG_TIMEOUT,
    allow_no_watchdog: bool = False,
) -> None:
    try:
        import textual  # noqa: F401

        from wargline.tui import run_wizard
    except ImportError as exc:
        typer.echo(
            "[FAIL] Interactive wizard requires Textual. Install it with: "
            "pip install 'wargline[tui]'",
            err=True,
        )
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
    run_wizard(engine, options=options)


def _require_root(command_name: str) -> None:
    if not _is_root():
        typer.echo(
            f"[FAIL] `wargline {command_name}` requires root privileges. Re-run with sudo.",
            err=True,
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
        str,
        typer.Option("--lang", help="Locale code for rule copy (default: en)."),
    ] = "en",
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
    if output_format not in _VALID_SCAN_FORMATS:
        typer.echo(
            f"[FAIL] Unsupported format '{output_format}'. Expected one of: text, json, sarif.",
            err=True,
        )
        raise typer.Exit(code=2)

    typed_layers: list[Layer] | None = None
    if layer:
        invalid_layers = [item for item in layer if item not in _VALID_LAYERS]
        if invalid_layers:
            typer.echo(
                f"[FAIL] Invalid layer(s): {', '.join(invalid_layers)}. "
                "Expected one of: access, network, services, system.",
                err=True,
            )
            raise typer.Exit(code=2)
        typed_layers = [cast(Layer, item) for item in layer]

    typed_fail_on: Severity | None = None
    if fail_on is not None:
        normalized_fail = fail_on.strip().lower()
        if normalized_fail not in _SEVERITY_RANK:
            typer.echo(
                f"[FAIL] Invalid --fail-on severity '{fail_on}'. "
                f"Expected one of: {', '.join(SEVERITY_ORDER)}.",
                err=True,
            )
            raise typer.Exit(code=2)
        typed_fail_on = cast(Severity, normalized_fail)

    registry = RuleRegistry.discover()
    if rule:
        missing = [rid for rid in rule if rid not in registry]
        if missing:
            typer.echo(f"[FAIL] Unknown rule ID(s): {', '.join(missing)}", err=True)
            raise typer.Exit(code=2)

    ctx = _build_default_context()
    engine = _build_engine(ctx, registry, include_safety=_is_root())
    report = engine.scan(layers=typed_layers, rule_ids=rule, lang=lang, redact=redact)

    if output_format == "json":
        typer.echo(format_json(report))
    elif output_format == "sarif":
        rules_map = {r.rule_id: r for r in registry.list_rules()}
        typer.echo(format_sarif(report, rules=rules_map))
    else:
        typer.echo(format_text(report), nl=False)

    if typed_fail_on is not None:
        threshold = _SEVERITY_RANK[typed_fail_on]
        if any(_SEVERITY_RANK[f.severity] >= threshold for f in report.findings):
            raise typer.Exit(code=1)

    if report.errors:
        raise typer.Exit(code=3)


@app.command()
def fix(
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
    try:
        validate_watchdog_timeout(timeout)
    except ValueError as exc:
        typer.echo(f"[FAIL] {exc}", err=True)
        raise typer.Exit(code=2) from exc

    if rule is None:
        if not non_interactive and not dry_run and _is_interactive_tty():
            _launch_wizard(watchdog_timeout=timeout, allow_no_watchdog=no_watchdog)
            return
        typer.echo(
            "[FAIL] `wargline fix` requires --rule when running non-interactively.",
            err=True,
        )
        raise typer.Exit(code=2)

    _require_root("fix")

    if output_format not in _VALID_PREVIEW_FORMATS:
        typer.echo(
            f"[FAIL] Unsupported format '{output_format}'. Expected one of: text, json.",
            err=True,
        )
        raise typer.Exit(code=2)

    registry = RuleRegistry.discover()
    if rule not in registry:
        typer.echo(f"[FAIL] Unknown rule ID: {rule}", err=True)
        raise typer.Exit(code=2)

    ctx = _build_default_context()
    engine = _build_engine(ctx, registry, watchdog_timeout=timeout, include_safety=True)
    options = ApplyOptions(watchdog_timeout=timeout, allow_no_watchdog=no_watchdog)

    if dry_run:
        preview = engine.preview(rule, options)
        if preview is None:
            typer.echo(f"[OK] Rule '{rule}' is already compliant; no changes needed.")
            return
        if output_format == "json":
            typer.echo(format_preview_json(preview))
        else:
            typer.echo(format_preview_text(preview), nl=False)
        return

    if no_watchdog:
        typer.echo(
            "[WARN] --no-watchdog enabled: apply may proceed without an automatic "
            "systemd rollback timer."
        )

    try:
        result = engine.apply(rule, options)
    except SafetyError as exc:
        typer.echo(f"[FAIL] {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if result is None:
        typer.echo(f"[OK] Rule '{rule}' is already compliant; no changes needed.")
        return

    if not result.success:
        typer.echo(f"[FAIL] {result.error or 'Remediation failed.'}", err=True)
        raise typer.Exit(code=1)

    if result.watchdog_unit and result.snapshot_id:
        confirm_cmd = engine.format_command("confirm", result.snapshot_id)
        typer.echo(f"[OK] Applied {result.rule_id} (snapshot: {result.snapshot_id}).")
        typer.echo(f"[WARN] Dead-man's switch '{result.watchdog_unit}' armed for {timeout}s.")
        typer.echo(f"Open a new SSH connection and run `{confirm_cmd}` before the timer expires.")
        return

    typer.echo(f"[OK] Applied {result.rule_id} (snapshot: {result.snapshot_id}).")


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
    _require_root("confirm")

    ctx = _build_default_context()
    engine = _build_engine(ctx, RuleRegistry.discover(), include_safety=True)
    try:
        result = engine.confirm(snapshot_id, console=console)
    except SafetyError as exc:
        typer.echo(f"[FAIL] {exc}", err=True)
        raise typer.Exit(code=1) from exc
    if not result.success:
        typer.echo(f"[FAIL] {result.error or 'Confirmation failed.'}", err=True)
        raise typer.Exit(code=1)

    _finalize_approved_request_for_snapshot(
        result.snapshot_id,
        action="confirm",
        final_state="confirmed",
    )
    typer.echo(f"[OK] {result.message}")


@app.command()
def rollback(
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
    _require_root("rollback")

    ctx = _build_default_context()
    engine = _build_engine(ctx, RuleRegistry.discover(), include_safety=True)

    if list_snapshots:
        if snapshot is not None or latest:
            typer.echo(
                "[FAIL] --list cannot be combined with --snapshot or --latest.",
                err=True,
            )
            raise typer.Exit(code=2)
        manifests = engine.list_snapshots()
        if not manifests:
            typer.echo("No snapshots found.")
            return
        for item in manifests:
            unit = item.watchdog_unit or "-"
            typer.echo(
                f"{item.snapshot_id}  state={item.state}  rule={item.rule_id}  "
                f"created={item.created_at.isoformat()}  watchdog={unit}"
            )
        return

    if (snapshot is None and not latest) or (snapshot is not None and latest):
        typer.echo(
            "[FAIL] Specify exactly one of --snapshot <id>, --latest, or --list.",
            err=True,
        )
        raise typer.Exit(code=2)

    try:
        res = engine.rollback(snapshot_id=snapshot, latest=latest, force=force)
    except (SnapshotNotFoundError, SafetyError) as exc:
        typer.echo(f"[FAIL] {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if not res.success:
        typer.echo(f"[FAIL] {res.error or 'Rollback failed.'}", err=True)
        raise typer.Exit(code=1)

    _finalize_approved_request_for_snapshot(
        res.snapshot_id,
        action="rollback",
        final_state="rolled_back",
    )
    typer.echo(f"[OK] {res.message}")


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
    if output_format not in VALID_EXPORT_FORMATS:
        typer.echo(
            f"[FAIL] Unsupported format '{output_format}'. Expected one of: bash, ansible.",
            err=True,
        )
        raise typer.Exit(code=2)

    try:
        validate_watchdog_timeout(timeout)
    except ValueError as exc:
        typer.echo(f"[FAIL] {exc}", err=True)
        raise typer.Exit(code=2) from exc

    registry = RuleRegistry.discover()
    if rule:
        missing = [rid for rid in rule if rid not in registry]
        if missing:
            typer.echo(f"[FAIL] Unknown rule ID(s): {', '.join(missing)}", err=True)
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

    file_mode = 0o700 if output_format == "bash" else 0o600
    try:
        _write_export_file(output, rendered, mode=file_mode, force=force)
    except FileExistsError as exc:
        typer.echo(f"[FAIL] {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except OSError as exc:
        typer.echo(f"[FAIL] Could not write export file {output}: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(f"[OK] Wrote {output_format} export to {output} (mode {file_mode:04o}).")


@app.command()
def approve(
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
    try:
        validate_watchdog_timeout(timeout)
    except ValueError as exc:
        typer.echo(f"[FAIL] {exc}", err=True)
        raise typer.Exit(code=2) from exc

    _require_root("approve")

    if not _is_interactive_tty():
        typer.echo(
            "[FAIL] `wargline approve` requires an interactive terminal "
            "(stdin and stdout must be TTYs).",
            err=True,
        )
        raise typer.Exit(code=2)

    if os.environ.get(MCP_SERVER_ENV_VAR):
        typer.echo(
            "[FAIL] Refusing to run `wargline approve` inside an MCP server environment "
            f"({MCP_SERVER_ENV_VAR} is set).",
            err=True,
        )
        raise typer.Exit(code=2)

    ctx = _build_default_context()
    mcp_ancestor = find_mcp_ancestor_pid(ctx.fs)
    if mcp_ancestor is not None:
        typer.echo(
            "[FAIL] Refusing to run `wargline approve`: wargline MCP server "
            f"(PID {mcp_ancestor}) is an ancestor process.",
            err=True,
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
        typer.echo(f"[FAIL] {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if request.state == "expired":
        audit.log(tool=action_name, arguments=audit_args, status="expired", request_id=request_id)
        typer.echo(f"[FAIL] Request {request_id} has expired.", err=True)
        raise typer.Exit(code=1)

    if request.state != "pending":
        audit.log(tool=action_name, arguments=audit_args, status="refused", request_id=request_id)
        typer.echo(
            f"[FAIL] Request {request_id} is in state '{request.state}'; "
            "only pending requests can be processed.",
            err=True,
        )
        raise typer.Exit(code=1)

    if reject:
        try:
            store.mark_rejected(request_id)
        except RequestStateError as exc:
            audit.log(tool="reject", arguments=audit_args, status="failed", request_id=request_id)
            typer.echo(f"[FAIL] {exc}", err=True)
            raise typer.Exit(code=1) from exc
        audit.log(tool="reject", arguments=audit_args, status="rejected", request_id=request_id)
        typer.echo(f"[OK] Rejected request {request_id} for rule {request.rule_id}.")
        return

    registry = RuleRegistry.discover()
    if request.rule_id not in registry:
        reason = f"Unknown rule ID in request {request_id}: {request.rule_id}"
        store.mark_failed(request_id, reason)
        audit.log(tool="approve", arguments=audit_args, status="failed", request_id=request_id)
        typer.echo(f"[FAIL] {reason}", err=True)
        raise typer.Exit(code=1)

    rule_obj = registry.get(request.rule_id)
    engine = _build_engine(ctx, registry, watchdog_timeout=timeout, include_safety=True)
    try:
        engine.verify_install_path()
    except SafetyError as exc:
        store.mark_failed(request_id, str(exc))
        audit.log(tool="approve", arguments=audit_args, status="failed", request_id=request_id)
        typer.echo(f"[FAIL] {exc}", err=True)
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
        typer.echo(f"[FAIL] {reason}", err=True)
        raise typer.Exit(code=1)

    if base_preview.blocked:
        block_detail = base_preview.block_reason or "pre-flight check failed"
        reason = f"Preview is now blocked ({block_detail})."
        store.mark_failed(request_id, reason)
        audit.log(tool="approve", arguments=audit_args, status="failed", request_id=request_id)
        typer.echo(f"[FAIL] {reason}", err=True)
        raise typer.Exit(code=1)

    if base_preview.preview_hash != request.preview_hash:
        reason = (
            "Refusing to apply: preview hash mismatch "
            f"(requested {request.preview_hash}, current {base_preview.preview_hash}). "
            "System state changed since the request was created."
        )
        store.mark_failed(request_id, reason)
        audit.log(tool="approve", arguments=audit_args, status="failed", request_id=request_id)
        typer.echo(f"[FAIL] {reason}", err=True)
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
            typer.echo(f"[FAIL] {reason}", err=True)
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
        ),
        nl=False,
    )

    entered = _read_confirmation_line(
        f"Type '{request.rule_id}' to approve and apply (anything else cancels): "
    )
    if entered != request.rule_id:
        audit.log(tool="approve", arguments=audit_args, status="cancelled", request_id=request_id)
        typer.echo(
            f"[WARN] Confirmation did not match '{request.rule_id}'; "
            f"request {request_id} remains pending.",
            err=True,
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
        typer.echo(f"[FAIL] {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if result is None or not result.success:
        reason = (
            result.error if result is not None and result.error else None
        ) or f"Remediation failed for {request.rule_id}."
        store.mark_failed(request_id, reason)
        audit.log(tool="approve", arguments=audit_args, status="failed", request_id=request_id)
        typer.echo(f"[FAIL] {reason}", err=True)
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
        typer.echo(f"[OK] Applied {result.rule_id} (snapshot: {result.snapshot_id}).")
        typer.echo(f"[WARN] Dead-man's switch '{result.watchdog_unit}' armed for {timeout}s.")
        typer.echo(f"Open a new SSH connection and run `{confirm_cmd}` before the timer expires.")
        return

    typer.echo(f"[OK] Applied {result.rule_id} (snapshot: {result.snapshot_id}).")


@app.command("mcp")
def mcp_cmd(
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
    try:
        import mcp as _mcp  # noqa: F401

        from wargline.mcp.server import run_mcp_stdio_server
    except ImportError as exc:
        typer.echo(
            "[FAIL] MCP server requires the mcp extra. Install it with: "
            "pip install 'wargline[mcp]'",
            err=True,
        )
        raise typer.Exit(code=2) from exc

    if allow_write:
        _require_root("mcp --allow-write")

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

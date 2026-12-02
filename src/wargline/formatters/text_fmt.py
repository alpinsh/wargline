import io
import os
import sys
from collections.abc import Mapping

from rich.console import Console
from rich.text import Text

from wargline.core.models import (
    LAYER_ORDER,
    SEVERITY_ORDER,
    BlastRadius,
    DiffPreview,
    EvidenceItem,
    Finding,
    Layer,
    ScanReport,
    Severity,
)

DEFAULT_TEXT_WIDTH = 100
MAX_EVIDENCE_LINES = 8

_SEVERITY_TAG: dict[Severity, str] = {
    "critical": "[CRIT]",
    "high": "[HIGH]",
    "medium": "[MED]",
    "low": "[LOW]",
    "info": "[INFO]",
}

_SEVERITY_STYLE: dict[Severity, str] = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
    "info": "dim",
}


def _resolve_color(
    *,
    color: bool | None,
    is_tty: bool | None,
    env: Mapping[str, str] | None,
) -> tuple[bool, bool, Mapping[str, str]]:
    active_env = os.environ if env is None else env
    tty = sys.stdout.isatty() if is_tty is None else is_tty
    no_color_env = bool(active_env.get("NO_COLOR"))
    if no_color_env or not tty:
        return False, tty, active_env
    return (True if color is None else color), tty, active_env


def _resolve_width(
    width: int | None,
    *,
    is_tty: bool,
    env: Mapping[str, str],
) -> int:
    if width is not None and width > 0:
        return width
    raw_cols = env.get("COLUMNS")
    if raw_cols:
        try:
            parsed = int(raw_cols)
            if parsed > 0:
                return parsed
        except ValueError:
            pass
    if is_tty:
        try:
            cols = os.get_terminal_size().columns
            if cols > 0:
                return cols
        except OSError:
            pass
    return DEFAULT_TEXT_WIDTH


def _make_console(
    buf: io.StringIO,
    *,
    use_color: bool,
    width: int,
) -> Console:
    return Console(
        file=buf,
        force_terminal=use_color,
        no_color=not use_color,
        color_system="standard" if use_color else None,
        width=width,
        soft_wrap=False,
        highlight=False,
    )


def _format_evidence_value(item: EvidenceItem) -> str:
    if isinstance(item.value, list):
        return ", ".join(str(v) for v in item.value)
    return str(item.value)


def _format_os_label(report: ScanReport) -> str:
    host = report.host
    if host.os_pretty_name:
        return host.os_pretty_name
    if host.os_version:
        return f"{host.os_id} {host.os_version}"
    return host.os_id or "unknown"


def _emit_finding(console: Console, finding: Finding, *, use_color: bool) -> None:
    tag = _SEVERITY_TAG[finding.severity]
    header = Text()
    header.append(tag, style=_SEVERITY_STYLE[finding.severity] if use_color else "")
    header.append(f" {finding.title} ({finding.rule_id})")
    console.print(header, markup=False)

    console.print(Text(f"  Summary: {finding.summary}"), markup=False)

    if finding.evidence:
        console.print(Text("  Evidence:"), markup=False)
        shown = finding.evidence[:MAX_EVIDENCE_LINES]
        for ev in shown:
            val_str = _format_evidence_value(ev)
            console.print(Text(f"    - {ev.label}: {val_str}"), markup=False)
        remaining = len(finding.evidence) - len(shown)
        if remaining > 0:
            console.print(Text(f"    +{remaining} more"), markup=False)

    if finding.mitre_attack:
        mitre_str = ", ".join(finding.mitre_attack)
        console.print(Text(f"  MITRE: {mitre_str}"), markup=False)

    if finding.explanation and finding.explanation.remediation_overview:
        console.print(
            Text(f"  Remediation: {finding.explanation.remediation_overview}"),
            markup=False,
        )


def format_text(
    report: ScanReport,
    *,
    color: bool | None = None,
    width: int | None = None,
    is_tty: bool | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Render a ScanReport as non-interactive Rich terminal output."""
    use_color, tty, active_env = _resolve_color(color=color, is_tty=is_tty, env=env)
    resolved_width = _resolve_width(width, is_tty=tty, env=active_env)
    buf = io.StringIO()
    console = _make_console(buf, use_color=use_color, width=resolved_width)

    os_label = _format_os_label(report)
    kernel_label = report.host.kernel or "unknown"
    session_label = report.host.session.kind
    root_label = "root" if report.host.is_root else "non-root"
    header = Text(
        f"Host: {report.host.hostname} | OS: {os_label} | Kernel: {kernel_label} | "
        f"Session: {session_label} | Privileges: {root_label}",
        style="bold" if use_color else "",
    )
    console.print(header, markup=False)

    by_layer: dict[Layer, list[Finding]] = {layer: [] for layer in LAYER_ORDER}
    for finding in report.findings:
        by_layer[finding.layer].append(finding)

    has_any = False
    for layer in LAYER_ORDER:
        layer_findings = by_layer[layer]
        if not layer_findings:
            continue
        has_any = True
        console.print()
        console.print(
            Text(f"== Layer: {layer} ==", style="bold" if use_color else ""),
            markup=False,
        )
        for idx, finding in enumerate(layer_findings):
            if idx > 0:
                console.print()
            _emit_finding(console, finding, use_color=use_color)

    if not has_any:
        console.print()
        console.print(Text("[OK] No findings reported."), markup=False)

    if report.warnings:
        console.print()
        console.print(
            Text("Warnings:", style="bold yellow" if use_color else ""),
            markup=False,
        )
        for warning in report.warnings:
            console.print(Text(f"  [WARN] {warning}"), markup=False)

    if report.errors:
        console.print()
        console.print(
            Text("Errors:", style="bold red" if use_color else ""),
            markup=False,
        )
        for rule_id, err_msg in sorted(report.errors.items()):
            console.print(Text(f"  [FAIL] {rule_id}: {err_msg}"), markup=False)

    summary_parts = [f"{report.summary.get(sev, 0)} {sev}" for sev in SEVERITY_ORDER]
    console.print()
    console.print(
        Text(", ".join(summary_parts), style="bold" if use_color else ""),
        markup=False,
    )

    return buf.getvalue()


def format_preview_text(
    preview: DiffPreview,
    *,
    blast_radius: BlastRadius | None = None,
    requires_deadman_switch: bool | None = None,
    watchdog_timeout: int | None = None,
    color: bool | None = None,
    width: int | None = None,
    is_tty: bool | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Render a DiffPreview as non-interactive Rich terminal output."""
    use_color, tty, active_env = _resolve_color(color=color, is_tty=is_tty, env=env)
    resolved_width = _resolve_width(width, is_tty=tty, env=active_env)
    buf = io.StringIO()
    console = _make_console(buf, use_color=use_color, width=resolved_width)

    status = "BLOCKED" if preview.blocked else "READY"
    header = Text(
        f"Preview: {preview.rule_id} [{status}]",
        style=("bold red" if preview.blocked else "bold green") if use_color else "",
    )
    console.print(header, markup=False)

    if preview.block_reason:
        console.print(Text(f"[FAIL] {preview.block_reason}"), markup=False)

    if blast_radius is not None:
        services_label = (
            ", ".join(blast_radius.restarts_services) if blast_radius.restarts_services else "none"
        )
        sessions_label = "yes" if blast_radius.disrupts_active_sessions else "no"
        console.print(Text("Blast radius:"), markup=False)
        console.print(Text(f"  Risk level: {blast_radius.risk_level}"), markup=False)
        console.print(Text(f"  Restarts services: {services_label}"), markup=False)
        console.print(Text(f"  Disrupts active sessions: {sessions_label}"), markup=False)

    if requires_deadman_switch is not None:
        if requires_deadman_switch:
            timeout_note = f" ({watchdog_timeout}s)" if watchdog_timeout is not None else ""
            console.print(
                Text(f"Watchdog: systemd rollback timer{timeout_note}"),
                markup=False,
            )
        else:
            console.print(Text("Watchdog: not required"), markup=False)

    if preview.warnings:
        console.print(Text("Warnings:"), markup=False)
        for warning in preview.warnings:
            console.print(Text(f"  [WARN] {warning}"), markup=False)

    if preview.file_diffs:
        console.print(Text("File changes:"), markup=False)
        for diff in preview.file_diffs:
            console.print(Text(f"  [{diff.action}] {diff.path}"), markup=False)
            for line in diff.unified_diff.splitlines():
                console.print(Text(f"    {line}"), markup=False)

    if preview.commands:
        console.print(Text("Commands:"), markup=False)
        for cmd in preview.commands:
            console.print(Text(f"  -> {cmd}"), markup=False)

    console.print(Text(f"Preview hash: {preview.preview_hash}"), markup=False)
    return buf.getvalue()

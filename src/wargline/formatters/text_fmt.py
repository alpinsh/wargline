import io
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import TextIO

from rich import box
from rich.console import Console
from rich.panel import Panel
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
from wargline.i18n import DEFAULT_LANG, translate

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

_RISK_STYLE: dict[str, str] = {
    "low": "green",
    "medium": "yellow",
    "high": "red",
    "critical": "red",
}

_RISK_KEY: dict[str, str] = {
    "low": "preview.risk_low",
    "medium": "preview.risk_medium",
    "high": "preview.risk_high",
    "critical": "preview.risk_critical",
}


def _resolve_color(
    *,
    color: bool | None,
    is_tty: bool | None,
    env: Mapping[str, str] | None,
    stream: TextIO | None = None,
) -> tuple[bool, bool, Mapping[str, str]]:
    active_env = os.environ if env is None else env
    target_stream = sys.stdout if stream is None else stream
    if is_tty is None:
        isatty_fn = getattr(target_stream, "isatty", None)
        tty = bool(isatty_fn()) if callable(isatty_fn) else False
    else:
        tty = is_tty
    no_color_env = bool(active_env.get("NO_COLOR"))
    if no_color_env or color is False:
        return False, tty, active_env
    if color is True:
        return True, tty, active_env
    return tty, tty, active_env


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
    soft_wrap: bool = False,
) -> Console:
    return Console(
        file=buf,
        force_terminal=use_color,
        no_color=not use_color,
        color_system="standard" if use_color else None,
        width=width,
        soft_wrap=soft_wrap,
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
    locales_dir: Path | None = None,
) -> str:
    """Render a ScanReport as non-interactive Rich terminal output."""
    use_color, tty, active_env = _resolve_color(color=color, is_tty=is_tty, env=env)
    resolved_width = _resolve_width(width, is_tty=tty, env=active_env)
    buf = io.StringIO()
    console = _make_console(buf, use_color=use_color, width=resolved_width)
    lang = report.lang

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
        ok_line = Text()
        ok_line.append("[OK]", style="green" if use_color else "")
        ok_line.append(f" {translate('status.no_findings', lang=lang, locales_dir=locales_dir)}")
        console.print(ok_line, markup=False)

    if report.warnings:
        console.print()
        console.print(
            Text(
                translate("preview.warnings_header", lang=lang, locales_dir=locales_dir),
                style="bold yellow" if use_color else "",
            ),
            markup=False,
        )
        for warning in report.warnings:
            warn_line = Text("  ")
            warn_line.append("[WARN]", style="yellow" if use_color else "")
            warn_line.append(f" {warning}")
            console.print(warn_line, markup=False)

    if report.errors:
        console.print()
        console.print(
            Text(
                translate("preview.errors_header", lang=lang, locales_dir=locales_dir),
                style="bold red" if use_color else "",
            ),
            markup=False,
        )
        for rule_id, err_msg in sorted(report.errors.items()):
            err_line = Text("  ")
            err_line.append("[FAIL]", style="red" if use_color else "")
            err_line.append(f" {rule_id}: {err_msg}")
            console.print(err_line, markup=False)

    summary_parts = [f"{report.summary.get(sev, 0)} {sev}" for sev in SEVERITY_ORDER]
    console.print()
    console.print(
        Text(", ".join(summary_parts), style="bold" if use_color else ""),
        markup=False,
    )

    return buf.getvalue()


def should_show_high_risk_notice(blast_radius: BlastRadius) -> bool:
    """Return True when a rule can disrupt active sessions or has high/critical risk."""
    return blast_radius.disrupts_active_sessions or blast_radius.risk_level in {
        "high",
        "critical",
    }


def format_high_risk_notice(
    *,
    lang: str = DEFAULT_LANG,
    locales_dir: Path | None = None,
    color: bool | None = None,
    width: int | None = None,
    is_tty: bool | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Render a red framed notice (ASCII box when color is off) for high-risk applies."""
    use_color, tty, active_env = _resolve_color(color=color, is_tty=is_tty, env=env)
    resolved_width = _resolve_width(width, is_tty=tty, env=active_env)
    buf = io.StringIO()
    console = _make_console(buf, use_color=use_color, width=resolved_width)

    title_text = translate("cli.approve.high_risk_title", lang=lang, locales_dir=locales_dir)
    body_text = translate("cli.approve.high_risk_notice", lang=lang, locales_dir=locales_dir)
    panel = Panel(
        Text(body_text),
        title=Text(f"[WARN] {title_text}", style="bold red" if use_color else ""),
        border_style="red" if use_color else "",
        box=box.ROUNDED if use_color else box.ASCII,
        expand=False,
    )
    console.print(panel)
    return buf.getvalue()


def format_preview_text(
    preview: DiffPreview,
    *,
    blast_radius: BlastRadius | None = None,
    requires_deadman_switch: bool | None = None,
    watchdog_timeout: int | None = None,
    lang: str = DEFAULT_LANG,
    locales_dir: Path | None = None,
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

    status_key = "preview.status_blocked" if preview.blocked else "preview.status_ready"
    status_label = translate(status_key, lang=lang, locales_dir=locales_dir)
    header = Text(
        translate(
            "preview.header",
            lang=lang,
            locales_dir=locales_dir,
            rule_id=preview.rule_id,
            status=status_label,
        ),
        style=("bold red" if preview.blocked else "bold green") if use_color else "",
    )
    console.print(header, markup=False)

    if preview.block_reason:
        block_line = Text()
        block_line.append("[FAIL]", style="red" if use_color else "")
        block_line.append(" ")
        block_line.append(
            translate(
                "preview.block_reason",
                lang=lang,
                locales_dir=locales_dir,
                reason=preview.block_reason,
            )
        )
        console.print(block_line, markup=False)

    if blast_radius is not None:
        has_services = bool(blast_radius.restarts_services)
        services_label = (
            ", ".join(blast_radius.restarts_services)
            if has_services
            else translate("preview.value_none", lang=lang, locales_dir=locales_dir)
        )
        sessions_key = (
            "preview.value_yes" if blast_radius.disrupts_active_sessions else "preview.value_no"
        )
        sessions_label = translate(sessions_key, lang=lang, locales_dir=locales_dir)
        risk_key = _RISK_KEY.get(blast_radius.risk_level)
        risk_label = (
            translate(risk_key, lang=lang, locales_dir=locales_dir)
            if risk_key is not None
            else blast_radius.risk_level
        )
        risk_style = _RISK_STYLE.get(blast_radius.risk_level, "") if use_color else ""

        console.print(
            Text(translate("preview.blast_radius_header", lang=lang, locales_dir=locales_dir)),
            markup=False,
        )

        risk_line = Text(
            f"  {translate('preview.risk_level_label', lang=lang, locales_dir=locales_dir)} "
        )
        risk_line.append(risk_label, style=risk_style)
        console.print(risk_line, markup=False)

        services_line = Text(
            f"  {translate('preview.restarts_services_label', lang=lang, locales_dir=locales_dir)} "
        )
        services_line.append(
            services_label,
            style="yellow" if (use_color and has_services) else "",
        )
        console.print(services_line, markup=False)

        sessions_line = Text(
            f"  {translate('preview.disrupts_sessions_label', lang=lang, locales_dir=locales_dir)} "
        )
        sessions_line.append(
            sessions_label,
            style="red" if (use_color and blast_radius.disrupts_active_sessions) else "",
        )
        console.print(sessions_line, markup=False)

    if requires_deadman_switch is not None:
        if requires_deadman_switch:
            if watchdog_timeout is not None:
                wd_text = translate(
                    "preview.watchdog_required_timeout",
                    lang=lang,
                    locales_dir=locales_dir,
                    timeout=watchdog_timeout,
                )
            else:
                wd_text = translate(
                    "preview.watchdog_required",
                    lang=lang,
                    locales_dir=locales_dir,
                )
            console.print(Text(wd_text, style="yellow" if use_color else ""), markup=False)
        else:
            console.print(
                Text(
                    translate(
                        "preview.watchdog_not_required",
                        lang=lang,
                        locales_dir=locales_dir,
                    )
                ),
                markup=False,
            )

    if preview.warnings:
        console.print(
            Text(
                translate("preview.warnings_header", lang=lang, locales_dir=locales_dir),
                style="bold yellow" if use_color else "",
            ),
            markup=False,
        )
        for warning in preview.warnings:
            warn_line = Text("  ")
            warn_line.append("[WARN]", style="yellow" if use_color else "")
            warn_line.append(f" {warning}")
            console.print(warn_line, markup=False)

    if preview.file_diffs:
        console.print(
            Text(translate("preview.file_changes_header", lang=lang, locales_dir=locales_dir)),
            markup=False,
        )
        for diff in preview.file_diffs:
            console.print(Text(f"  [{diff.action}] {diff.path}"), markup=False)
            for line in diff.unified_diff.splitlines():
                console.print(Text(f"    {line}"), markup=False)

    if preview.commands:
        console.print(
            Text(translate("preview.commands_header", lang=lang, locales_dir=locales_dir)),
            markup=False,
        )
        for cmd in preview.commands:
            console.print(Text(f"  -> {cmd}"), markup=False)

    console.print(
        Text(
            translate(
                "preview.hash_label",
                lang=lang,
                locales_dir=locales_dir,
                preview_hash=preview.preview_hash,
            )
        ),
        markup=False,
    )
    return buf.getvalue()

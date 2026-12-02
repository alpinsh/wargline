import asyncio
import contextlib
import os
import select
import signal
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import Any, ClassVar, Protocol, cast

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, VerticalScroll
from textual.events import Key
from textual.filter import Monochrome
from textual.screen import Screen
from textual.timer import Timer
from textual.widgets import Button, DataTable, Footer, Input, Static
from textual.worker import Worker, WorkerState

from wargline.core.commands import format_wargline_command
from wargline.core.context import SystemContext
from wargline.core.models import (
    LAYER_ORDER,
    ApplyOptions,
    ApplyResult,
    DiffPreview,
    EvidenceItem,
    Explanation,
    Finding,
    Layer,
    ScanReport,
    Severity,
    SnapshotManifest,
)
from wargline.core.safety import DEFAULT_WATCHDOG_TIMEOUT
from wargline.i18n import t

_SEVERITY_TAG: dict[Severity, str] = {
    "critical": "[CRIT]",
    "high": "[HIGH]",
    "medium": "[MED]",
    "low": "[LOW]",
    "info": "[INFO]",
}

_LAYER_CHOICES: tuple[str, ...] = ("all", *LAYER_ORDER)


class WizardEngine(Protocol):
    """Minimal engine interface consumed by the interactive wizard."""

    def scan(
        self,
        layers: Sequence[Layer] | None = None,
        rule_ids: Sequence[str] | None = None,
        lang: str = "en",
        *,
        redact: bool = False,
    ) -> ScanReport: ...

    def explain(
        self,
        rule_id: str,
        finding: Finding,
        lang: str = "en",
    ) -> Explanation: ...

    def preview(
        self,
        rule_id: str,
        options: ApplyOptions | None = None,
        *,
        finding: Finding | None = None,
    ) -> DiffPreview | None: ...

    def apply(
        self,
        rule_id: str,
        options: ApplyOptions | None = None,
        *,
        finding: Finding | None = None,
    ) -> ApplyResult | None: ...

    def list_snapshots(self) -> list[SnapshotManifest]: ...


def _format_evidence_value(item: EvidenceItem) -> str:
    val = item.value
    if type(val) is list:
        return ", ".join(str(v) for v in val)
    return str(val)


def _plain(text: str) -> Text:
    return Text(text, no_wrap=False)


def _is_stdin_terminal_alive() -> bool:
    """Return False when stdin is closed, no longer a TTY, deleted, or hung up."""
    if getattr(sys.stdin, "closed", False):
        return False
    try:
        fd = sys.stdin.fileno()
    except (AttributeError, OSError, ValueError):
        return False
    try:
        if not os.isatty(fd):
            return False
    except OSError:
        return False
    if sys.platform != "win32":
        try:
            st = os.fstat(fd)
            if st.st_nlink == 0:
                return False
        except OSError:
            return False
        poll_fn = getattr(select, "poll", None)
        if callable(poll_fn):
            try:
                poller = poll_fn()
                hup_mask = select.POLLERR | select.POLLHUP | select.POLLNVAL
                poller.register(fd, hup_mask)
                for _, revents in poller.poll(0):
                    if revents & hup_mask:
                        return False
            except OSError:
                return False
    return True


class FindingsListScreen(Screen[None]):
    """Screen 1: findings list with layer filter and armed/stale snapshot status."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("enter", "open_detail", t("tui.footer_detail"), key_display="enter", priority=True),
        Binding("f", "cycle_layer", t("tui.footer_filter")),
        Binding("r", "refresh_scan", t("tui.footer_refresh")),
        Binding("q", "request_quit", t("tui.footer_quit")),
        Binding("0", "filter_all", "All", show=False),
        Binding("1", "filter_access", "Access", show=False),
        Binding("2", "filter_network", "Network", show=False),
        Binding("3", "filter_services", "Services", show=False),
        Binding("4", "filter_system", "System", show=False),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._visible_findings: list[Finding] = []

    @property
    def wizard(self) -> "WarglineWizardApp":
        return cast("WarglineWizardApp", self.app)

    def compose(self) -> ComposeResult:
        yield Static("", id="list-header", classes="screen-header")
        yield Static("", id="snapshot-banner", classes="banner")
        yield Static("", id="layer-status", classes="sub-header")
        yield DataTable(id="findings-table", cursor_type="row")
        yield Static("", id="empty-findings", classes="empty-state")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#findings-table", DataTable)
        table.add_columns(
            t("tui.list.col_severity", lang=self.wizard.lang),
            t("tui.list.col_rule", lang=self.wizard.lang),
            t("tui.list.col_title", lang=self.wizard.lang),
        )
        self.wizard.refresh_state()
        self._render_view()
        table.focus()

    def on_screen_resume(self) -> None:
        self.wizard.refresh_snapshots()
        self._render_view()
        self.query_one("#findings-table", DataTable).focus()

    def _render_view(self) -> None:
        lang = self.wizard.lang
        report = self.wizard.report
        hostname = report.host.hostname if report is not None else "unknown"
        privileges = (
            t("tui.list.privileges_root", lang=lang)
            if self.wizard.is_root
            else t("tui.list.privileges_non_root", lang=lang)
        )

        all_findings = report.findings if report is not None else []
        layer_filter = self.wizard.layer_filter
        if layer_filter == "all":
            visible = list(all_findings)
        else:
            visible = [item for item in all_findings if item.layer == layer_filter]
        self._visible_findings = visible

        header_text = t(
            "tui.list.header",
            lang=lang,
            hostname=hostname,
            privileges=privileges,
            count=len(visible),
        )
        self.query_one("#list-header", Static).update(_plain(header_text))

        banner_lines: list[str] = []
        for snap in self.wizard.active_armed_snapshots:
            banner_lines.append(
                t(
                    "tui.list.armed_banner",
                    lang=lang,
                    snapshot_id=snap.snapshot_id,
                    rule_id=snap.rule_id,
                    confirm_command=self.wizard.format_command("confirm", snap.snapshot_id),
                    rollback_command=self.wizard.format_command(
                        "rollback", "--snapshot", snap.snapshot_id
                    ),
                )
            )
        for snap in self.wizard.stale_snapshots:
            banner_lines.append(
                t(
                    "tui.list.stale_banner",
                    lang=lang,
                    snapshot_id=snap.snapshot_id,
                    rule_id=snap.rule_id,
                    rollback_command=self.wizard.format_command(
                        "rollback", "--snapshot", snap.snapshot_id
                    ),
                )
            )
        banner = self.query_one("#snapshot-banner", Static)
        if banner_lines:
            banner.update(_plain("\n".join(banner_lines)))
            banner.display = True
        else:
            banner.update("")
            banner.display = False

        layer_label = t("tui.list.layer_all", lang=lang) if layer_filter == "all" else layer_filter
        self.query_one("#layer-status", Static).update(
            _plain(t("tui.list.layer_filter", lang=lang, layer=layer_label))
        )

        table = self.query_one("#findings-table", DataTable)
        table.clear(columns=False)
        for finding in visible:
            table.add_row(
                _SEVERITY_TAG[finding.severity],
                finding.rule_id,
                finding.title,
                key=finding.rule_id,
            )

        empty_widget = self.query_one("#empty-findings", Static)
        if visible:
            empty_widget.display = False
            table.display = True
        else:
            empty_widget.update(_plain(t("tui.list.empty", lang=lang)))
            empty_widget.display = True
            table.display = False

    def _selected_finding(self) -> Finding | None:
        if not self._visible_findings:
            return None
        table = self.query_one("#findings-table", DataTable)
        row_index = table.cursor_row
        if 0 <= row_index < len(self._visible_findings):
            return self._visible_findings[row_index]
        return self._visible_findings[0]

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        idx = event.cursor_row
        if 0 <= idx < len(self._visible_findings):
            self.app.push_screen(DetailScreen(self._visible_findings[idx]))

    def action_open_detail(self) -> None:
        finding = self._selected_finding()
        if finding is not None:
            self.app.push_screen(DetailScreen(finding))

    def _set_layer_filter(self, layer: str) -> None:
        self.wizard.layer_filter = layer
        self._render_view()

    def action_cycle_layer(self) -> None:
        idx = _LAYER_CHOICES.index(self.wizard.layer_filter)
        next_layer = _LAYER_CHOICES[(idx + 1) % len(_LAYER_CHOICES)]
        self._set_layer_filter(next_layer)

    def action_filter_all(self) -> None:
        self._set_layer_filter("all")

    def action_filter_access(self) -> None:
        self._set_layer_filter("access")

    def action_filter_network(self) -> None:
        self._set_layer_filter("network")

    def action_filter_services(self) -> None:
        self._set_layer_filter("services")

    def action_filter_system(self) -> None:
        self._set_layer_filter("system")

    def action_refresh_scan(self) -> None:
        self.wizard.refresh_state()
        self._render_view()

    async def action_request_quit(self) -> None:
        await self.wizard.action_quit()


class DetailScreen(Screen[None]):
    """Screen 2: localized explanation, blast radius, MITRE IDs, and evidence."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("p", "open_preview", t("tui.footer_preview")),
        Binding("b", "go_back", t("tui.footer_back")),
        Binding("escape", "go_back", t("tui.footer_back"), show=False),
        Binding("q", "request_quit", t("tui.footer_quit")),
    ]

    def __init__(self, finding: Finding) -> None:
        super().__init__()
        self.finding = finding

    @property
    def wizard(self) -> "WarglineWizardApp":
        return cast("WarglineWizardApp", self.app)

    def compose(self) -> ComposeResult:
        yield Static("", id="detail-header", classes="screen-header")
        with VerticalScroll(id="detail-scroll"):
            yield Static("", id="detail-body")
        with Horizontal(id="detail-actions", classes="action-bar"):
            yield Button(t("tui.detail.btn_back", lang="en"), id="btn-back")
            yield Button(t("tui.detail.btn_preview", lang="en"), id="btn-preview")
        yield Footer()

    def on_mount(self) -> None:
        lang = self.wizard.lang
        finding = self.finding
        explanation = finding.explanation or self.wizard.engine.explain(
            finding.rule_id, finding, lang=lang
        )

        self.query_one("#btn-back", Button).label = t("tui.detail.btn_back", lang=lang)
        self.query_one("#btn-preview", Button).label = t("tui.detail.btn_preview", lang=lang)

        header = t(
            "tui.detail.header",
            lang=lang,
            tag=_SEVERITY_TAG[finding.severity],
            title=explanation.title or finding.title,
            rule_id=finding.rule_id,
        )
        self.query_one("#detail-header", Static).update(_plain(header))

        mitre = ", ".join(explanation.mitre_attack or finding.mitre_attack) or t(
            "tui.detail.mitre_none", lang=lang
        )
        yes_str = t("tui.common.yes", lang=lang)
        no_str = t("tui.common.no", lang=lang)
        services_str = ", ".join(finding.blast_radius.restarts_services) or t(
            "tui.confirm.services_none", lang=lang
        )

        lines: list[str] = [
            t("tui.detail.meta", lang=lang, layer=finding.layer, mitre=mitre),
            "",
            t("tui.detail.section_risk", lang=lang),
            f"  {explanation.risk}",
            "",
            t("tui.detail.section_evidence_summary", lang=lang),
            f"  {explanation.evidence_summary}",
        ]

        if finding.evidence:
            lines.append("")
            lines.append(t("tui.detail.section_evidence", lang=lang))
            for ev in finding.evidence:
                src = f" ({ev.source})" if ev.source else ""
                lines.append(f"  - {ev.label}: {_format_evidence_value(ev)}{src}")

        lines.extend(
            [
                "",
                t("tui.detail.section_remediation", lang=lang),
                f"  {explanation.remediation_overview}",
                "",
                t("tui.detail.section_blast_radius", lang=lang),
                f"  {explanation.blast_radius_notes}",
                "  " + t("tui.detail.blast_services", lang=lang, services=services_str),
                "  "
                + t(
                    "tui.detail.blast_sessions",
                    lang=lang,
                    disrupts=(yes_str if finding.blast_radius.disrupts_active_sessions else no_str),
                ),
                "  "
                + t(
                    "tui.detail.blast_deadman",
                    lang=lang,
                    required=(yes_str if finding.requires_deadman_switch else no_str),
                ),
            ]
        )

        if finding.permission_notes:
            lines.append("")
            lines.append(t("tui.detail.section_permissions", lang=lang))
            for note in finding.permission_notes:
                lines.append(f"  - {note}")

        self.query_one("#detail-body", Static).update(_plain("\n".join(lines)))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-back":
            self.action_go_back()
        elif event.button.id == "btn-preview":
            self.action_open_preview()

    def action_open_preview(self) -> None:
        self.app.push_screen(PreviewScreen(self.finding))

    def action_go_back(self) -> None:
        self.app.pop_screen()

    async def action_request_quit(self) -> None:
        await self.wizard.action_quit()


class PreviewScreen(Screen[None]):
    """Screen 3: unified diffs, exact commands, warnings, and block/manual guidance."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("a", "open_confirm", t("tui.footer_confirm")),
        Binding("b", "go_back", t("tui.footer_back")),
        Binding("escape", "go_back", t("tui.footer_back"), show=False),
        Binding("q", "request_quit", t("tui.footer_quit")),
    ]

    def __init__(
        self,
        finding: Finding,
        *,
        preview: DiffPreview | None = None,
        notice: str | None = None,
    ) -> None:
        super().__init__()
        self.finding = finding
        self.current_preview: DiffPreview | None = preview
        self._has_loaded_preview = preview is not None
        self.notice: str | None = notice

    @property
    def wizard(self) -> "WarglineWizardApp":
        return cast("WarglineWizardApp", self.app)

    def compose(self) -> ComposeResult:
        yield Static("", id="preview-header", classes="screen-header")
        with VerticalScroll(id="preview-scroll"):
            yield Static("", id="preview-notice", classes="notice")
            yield Static("", id="preview-gate-banner", classes="banner")
            yield Static("", id="preview-body")
        with Horizontal(id="preview-actions", classes="action-bar"):
            yield Button(t("tui.preview.btn_back", lang="en"), id="btn-back")
            yield Button(
                t("tui.preview.btn_proceed", lang="en"),
                id="btn-proceed-confirm",
                disabled=True,
            )
        yield Footer()

    def on_mount(self) -> None:
        lang = self.wizard.lang
        self.query_one("#btn-back", Button).label = t("tui.preview.btn_back", lang=lang)
        self.query_one("#btn-proceed-confirm", Button).label = t(
            "tui.preview.btn_proceed", lang=lang
        )
        if not self._has_loaded_preview:
            self.current_preview = self.wizard.engine.preview(
                self.finding.rule_id,
                self.wizard.options,
                finding=self.finding,
            )
            self._has_loaded_preview = True
        self._render_preview()

    def reload_preview(self, new_preview: DiffPreview | None, *, notice: str | None = None) -> None:
        """Replace the displayed preview plan (for example after a hash mismatch)."""
        self.current_preview = new_preview
        self._has_loaded_preview = True
        self.notice = notice
        if self.is_mounted:
            self._render_preview()

    def _can_proceed_to_confirm(self) -> bool:
        return self.current_preview is not None and not self.current_preview.blocked

    def _render_preview(self) -> None:
        lang = self.wizard.lang
        preview = self.current_preview

        notice_widget = self.query_one("#preview-notice", Static)
        if self.notice:
            notice_widget.update(_plain(f"[WARN] {self.notice}"))
            notice_widget.display = True
        else:
            notice_widget.update("")
            notice_widget.display = False

        gate_banner = self.query_one("#preview-gate-banner", Static)
        gate_reason = self.wizard.preview_gate_notice(preview)
        if gate_reason:
            gate_banner.update(_plain(f"[WARN] {gate_reason}"))
            gate_banner.display = True
        else:
            gate_banner.update("")
            gate_banner.display = False

        proceed_btn = self.query_one("#btn-proceed-confirm", Button)
        proceed_btn.disabled = not self._can_proceed_to_confirm()

        if preview is None:
            self.query_one("#preview-header", Static).update(
                _plain(
                    t(
                        "tui.preview.header",
                        lang=lang,
                        rule_id=self.finding.rule_id,
                        status=t("tui.preview.status_blocked", lang=lang),
                    )
                )
            )
            self.query_one("#preview-body", Static).update(
                _plain(t("tui.preview.compliant", lang=lang, rule_id=self.finding.rule_id))
            )
            return

        status = (
            t("tui.preview.status_blocked", lang=lang)
            if preview.blocked
            else t("tui.preview.status_ready", lang=lang)
        )
        self.query_one("#preview-header", Static).update(
            _plain(t("tui.preview.header", lang=lang, rule_id=preview.rule_id, status=status))
        )

        lines: list[str] = []
        if preview.blocked:
            reason = preview.block_reason or t("tui.gate.blocked_default", lang=lang)
            lines.append(t("tui.preview.block_reason", lang=lang, reason=reason))
            lines.append(t("tui.preview.manual_guidance", lang=lang))
            lines.append("")

        if preview.warnings:
            lines.append(t("tui.preview.section_warnings", lang=lang))
            for warning in preview.warnings:
                lines.append(f"  [WARN] {warning}")
            lines.append("")

        if preview.file_diffs:
            lines.append(t("tui.preview.section_diffs", lang=lang))
            for diff in preview.file_diffs:
                lines.append(f"  [{diff.action}] {diff.path}")
                for diff_line in diff.unified_diff.splitlines():
                    lines.append(f"    {diff_line}")
            lines.append("")

        if preview.commands:
            lines.append(t("tui.preview.section_commands", lang=lang))
            for cmd in preview.commands:
                lines.append(f"  -> {cmd}")
            lines.append("")

        lines.append(t("tui.preview.hash_label", lang=lang, preview_hash=preview.preview_hash))
        self.query_one("#preview-body", Static).update(_plain("\n".join(lines)))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-back":
            self.action_go_back()
        elif event.button.id == "btn-proceed-confirm":
            self.action_open_confirm()

    def action_open_confirm(self) -> None:
        if not self._can_proceed_to_confirm() or self.current_preview is None:
            return
        self.app.push_screen(
            ConfirmScreen(
                finding=self.finding,
                reviewed_preview=self.current_preview,
                preview_screen=self,
            )
        )

    def action_go_back(self) -> None:
        self.app.pop_screen()

    async def action_request_quit(self) -> None:
        await self.wizard.action_quit()


class ConfirmScreen(Screen[None]):
    """Screen 4: safety gates, typed rule_id confirmation, and threaded apply worker."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "go_back", t("tui.footer_back")),
        Binding("ctrl+q", "request_quit", t("tui.footer_quit"), show=False, priority=True),
        Binding("ctrl+c", "request_quit", t("tui.footer_quit"), show=False, priority=True),
    ]

    def __init__(
        self,
        *,
        finding: Finding,
        reviewed_preview: DiffPreview,
        preview_screen: PreviewScreen,
    ) -> None:
        super().__init__()
        self.finding = finding
        self.reviewed_preview = reviewed_preview
        self.preview_screen = preview_screen
        self._gate_blocked = False
        self._hash_mismatch_pending = False

    @property
    def wizard(self) -> "WarglineWizardApp":
        return cast("WarglineWizardApp", self.app)

    def compose(self) -> ComposeResult:
        yield Static("", id="confirm-header", classes="screen-header")
        with VerticalScroll(id="confirm-scroll"):
            yield Static("", id="confirm-summary")
            yield Static("", id="confirm-gate-reason", classes="banner")
            yield Static("", id="confirm-applying-status", classes="notice")
        yield Static("", id="confirm-prompt")
        yield Input(placeholder=t("tui.confirm.input_placeholder", lang="en"), id="confirm-input")
        with Horizontal(id="confirm-actions", classes="action-bar"):
            yield Button(t("tui.confirm.btn_back", lang="en"), id="btn-back")
            yield Button(t("tui.confirm.btn_apply", lang="en"), id="btn-apply", disabled=True)
        yield Footer()

    def _effective_timeout(self) -> int:
        if self.wizard.options.watchdog_timeout is not None:
            return self.wizard.options.watchdog_timeout
        return DEFAULT_WATCHDOG_TIMEOUT

    def on_mount(self) -> None:
        lang = self.wizard.lang
        finding = self.finding
        preview = self.reviewed_preview

        self.query_one("#btn-back", Button).label = t("tui.confirm.btn_back", lang=lang)
        self.query_one("#btn-apply", Button).label = t("tui.confirm.btn_apply", lang=lang)
        self.query_one("#confirm-header", Static).update(
            _plain(t("tui.confirm.header", lang=lang, rule_id=finding.rule_id))
        )
        self.query_one("#confirm-prompt", Static).update(
            _plain(t("tui.confirm.prompt_type_id", lang=lang, rule_id=finding.rule_id))
        )
        self.query_one("#confirm-input", Input).placeholder = t(
            "tui.confirm.input_placeholder", lang=lang
        )
        self.query_one("#confirm-applying-status", Static).display = False

        file_items = [f"[{op.action}] {op.path}" for op in preview.file_operations] or [
            f"[{d.action}] {d.path}" for d in preview.file_diffs
        ]
        files_text = ", ".join(file_items) or t("tui.confirm.files_none", lang=lang)
        services_text = ", ".join(finding.blast_radius.restarts_services) or t(
            "tui.confirm.services_none", lang=lang
        )
        disrupts_text = (
            t("tui.common.yes", lang=lang)
            if finding.blast_radius.disrupts_active_sessions
            else t("tui.common.no", lang=lang)
        )
        if finding.requires_deadman_switch:
            timeout_key = (
                "tui.confirm.watchdog_seconds_optional"
                if self.wizard.options.allow_no_watchdog
                else "tui.confirm.watchdog_seconds"
            )
            watchdog_text = t(timeout_key, lang=lang, seconds=self._effective_timeout())
        else:
            watchdog_text = t("tui.confirm.watchdog_not_required", lang=lang)

        summary_lines = [
            t("tui.confirm.rule_line", lang=lang, rule_id=finding.rule_id, title=finding.title),
            t("tui.confirm.files_line", lang=lang, files=files_text),
            t("tui.confirm.services_line", lang=lang, services=services_text),
            t("tui.confirm.sessions_line", lang=lang, disrupts=disrupts_text),
            t("tui.confirm.watchdog_line", lang=lang, timeout=watchdog_text),
        ]
        self.query_one("#confirm-summary", Static).update(_plain("\n".join(summary_lines)))

        self._check_gates(on_open=True)
        if not self._hash_mismatch_pending:
            self.query_one("#confirm-input", Input).focus()

    def _set_gate_message(self, reason: str | None) -> None:
        gate_widget = self.query_one("#confirm-gate-reason", Static)
        if reason:
            gate_widget.update(_plain(f"[FAIL] {reason}"))
            gate_widget.display = True
        else:
            gate_widget.update("")
            gate_widget.display = False

    def _sync_apply_button(self) -> None:
        confirm_input = self.query_one("#confirm-input", Input)
        apply_btn = self.query_one("#btn-apply", Button)
        exact_match = confirm_input.value == self.finding.rule_id
        apply_btn.disabled = (
            (not exact_match)
            or self._gate_blocked
            or self._hash_mismatch_pending
            or self.wizard.is_applying
        )

    def _reject_and_reload_preview(self, fresh_preview: DiffPreview | None) -> None:
        notice = t("tui.confirm.hash_mismatch", lang=self.wizard.lang)
        self.preview_screen.reload_preview(fresh_preview, notice=notice)
        if self.app.screen is self:
            self.app.pop_screen()

    def _check_gates(self, *, on_open: bool) -> bool:
        can_apply, reason = self.wizard.evaluate_apply_gate(self.reviewed_preview)
        if not can_apply:
            self._gate_blocked = True
            self._set_gate_message(reason)
            self._sync_apply_button()
            return False

        # Re-detect the rule with fresh host state and verify preview_hash matches review.
        self.wizard.refresh_context()
        fresh = self.wizard.engine.preview(self.finding.rule_id, self.wizard.options)
        if (
            fresh is None
            or fresh.preview_hash != self.reviewed_preview.preview_hash
            or fresh.blocked
        ):
            self._gate_blocked = True
            self._hash_mismatch_pending = True
            self._sync_apply_button()
            if on_open:
                self.call_after_refresh(self._reject_and_reload_preview, fresh)
            else:
                self._reject_and_reload_preview(fresh)
            return False

        self._gate_blocked = False
        self._set_gate_message(None)
        self._sync_apply_button()
        return True

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "confirm-input":
            self._sync_apply_button()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "confirm-input":
            return
        if event.value != self.finding.rule_id:
            return
        self._attempt_apply()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-back":
            self.action_go_back()
        elif event.button.id == "btn-apply":
            self._attempt_apply()

    def on_key(self, event: Key) -> None:
        if self.wizard.is_applying and event.key in {"ctrl+c", "ctrl+q", "q", "escape"}:
            event.prevent_default()
            event.stop()

    def _attempt_apply(self) -> None:
        if self.wizard.is_applying:
            return
        confirm_input = self.query_one("#confirm-input", Input)
        if confirm_input.value != self.finding.rule_id:
            return
        if not self._check_gates(on_open=False):
            return

        self.wizard.is_applying = True
        confirm_input.disabled = True
        self.query_one("#btn-apply", Button).disabled = True
        self.query_one("#btn-back", Button).disabled = True

        status_widget = self.query_one("#confirm-applying-status", Static)
        status_widget.update(_plain(t("tui.confirm.applying_status", lang=self.wizard.lang)))
        status_widget.display = True

        self.run_worker(
            self._run_apply_sync,
            name="apply-worker",
            group="apply",
            thread=True,
            exclusive=True,
            exit_on_error=False,
        )

    def _run_apply_sync(self) -> ApplyResult | None:
        opts = self.wizard.options.model_copy(
            update={"expected_preview_hash": self.reviewed_preview.preview_hash}
        )
        return self.wizard.engine.apply(self.finding.rule_id, opts)

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        if event.worker.name != "apply-worker":
            return
        if event.state not in {WorkerState.SUCCESS, WorkerState.ERROR, WorkerState.CANCELLED}:
            return

        self.wizard.is_applying = False
        result: ApplyResult | None
        if event.state == WorkerState.SUCCESS:
            result = cast(ApplyResult | None, event.worker.result)
        else:
            err_text = str(event.worker.error) if event.worker.error is not None else ""
            result = ApplyResult(
                rule_id=self.finding.rule_id,
                success=False,
                error=err_text or t("tui.result.error_unknown", lang=self.wizard.lang),
            )

        if result is not None and result.success:
            self.wizard.applied_snapshot_id = result.snapshot_id or "applied"
            self.wizard.refresh_state()
        else:
            self.wizard.refresh_snapshots()

        if self.wizard.terminal_lost:
            self.wizard.exit()
            return

        confirm_command = (
            self.wizard.format_command("confirm", result.snapshot_id)
            if result is not None and result.success and result.snapshot_id
            else None
        )
        self.app.push_screen(
            ResultScreen(
                finding=self.finding,
                result=result,
                timeout_seconds=self._effective_timeout(),
                lang=self.wizard.lang,
                confirm_command=confirm_command,
            )
        )

    def action_go_back(self) -> None:
        if self.wizard.is_applying:
            return
        self.app.pop_screen()

    async def action_request_quit(self) -> None:
        await self.wizard.action_quit()


class _WizardFooter(Footer):
    """Footer that keeps screen key bindings visible even when mounted without app focus."""

    async def bindings_changed(self, screen: Screen[Any]) -> None:
        self._bindings_ready = True
        if self.is_attached and screen is self.screen:
            await self.recompose()


class ResultScreen(Screen[None]):
    """Screen 5: apply outcome, snapshot ID, timer unit, and confirm command."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("l", "back_to_list", t("tui.footer_list")),
        Binding("escape", "back_to_list", t("tui.footer_list"), show=False),
        Binding("q", "request_quit", t("tui.footer_quit")),
    ]

    def __init__(
        self,
        *,
        finding: Finding,
        result: ApplyResult | None,
        timeout_seconds: int,
        lang: str = "en",
        confirm_command: str | None = None,
    ) -> None:
        super().__init__()
        self.finding = finding
        self.result = result
        self.timeout_seconds = timeout_seconds
        self._lang = lang
        self._confirm_command = confirm_command

    @property
    def wizard(self) -> "WarglineWizardApp":
        return cast("WarglineWizardApp", self.app)

    def _build_header_and_body(self, lang: str) -> tuple[str, str]:
        result = self.result
        lines: list[str] = []
        if result is None:
            header = t("tui.result.header_compliant", lang=lang, rule_id=self.finding.rule_id)
            lines.append(t("tui.preview.compliant", lang=lang, rule_id=self.finding.rule_id))
        elif result.success:
            header = t("tui.result.header_success", lang=lang, rule_id=result.rule_id)
            if result.message:
                lines.append(result.message)
                lines.append("")
            if result.snapshot_id:
                lines.append(
                    t("tui.result.snapshot_line", lang=lang, snapshot_id=result.snapshot_id)
                )
            timer_label = result.watchdog_unit or t("tui.result.timer_none", lang=lang)
            lines.append(t("tui.result.timer_line", lang=lang, unit=timer_label))
            if result.snapshot_id:
                confirm_cmd = self._confirm_command or self.wizard.format_command(
                    "confirm", result.snapshot_id
                )
                lines.append("")
                lines.append(t("tui.result.confirm_command", lang=lang, command=confirm_cmd))
                lines.append(t("tui.result.confirm_instruction", lang=lang))
        else:
            header = t("tui.result.header_failure", lang=lang, rule_id=result.rule_id)
            err_msg = result.error or t("tui.result.error_unknown", lang=lang)
            lines.append(t("tui.result.error_line", lang=lang, error=err_msg))
            if result.snapshot_id:
                lines.append(
                    t("tui.result.snapshot_line", lang=lang, snapshot_id=result.snapshot_id)
                )
            lines.append(t("tui.result.snapshot_restored", lang=lang))
        return header, "\n".join(lines)

    def compose(self) -> ComposeResult:
        header, body = self._build_header_and_body(self._lang)
        yield Static(_plain(header), id="result-header", classes="screen-header")
        with VerticalScroll(id="result-scroll"):
            yield Static(_plain(body), id="result-body")
        with Horizontal(id="result-actions", classes="action-bar"):
            yield Button(t("tui.result.btn_back_list", lang=self._lang), id="btn-back-list")
            yield Button(t("tui.result.btn_quit", lang=self._lang), id="btn-quit")
        yield _WizardFooter()

    def on_mount(self) -> None:
        lang = self.wizard.lang
        header, body = self._build_header_and_body(lang)
        back_btn = self.query_one("#btn-back-list", Button)
        back_btn.label = t("tui.result.btn_back_list", lang=lang)
        self.query_one("#btn-quit", Button).label = t("tui.result.btn_quit", lang=lang)
        self.query_one("#result-header", Static).update(_plain(header))
        self.query_one("#result-body", Static).update(_plain(body))
        back_btn.focus()
        self.refresh_bindings()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-back-list":
            self.action_back_to_list()
        elif event.button.id == "btn-quit":
            self.app.call_later(self.wizard.action_quit)

    def action_back_to_list(self) -> None:
        # Return all the way to the root FindingsListScreen.
        while len(self.app.screen_stack) > 2:
            self.app.pop_screen()

    async def action_request_quit(self) -> None:
        await self.wizard.action_quit()


class WarglineWizardApp(App[None]):
    """Interactive Textual remediation wizard talking exclusively to Engine."""

    ENABLE_COMMAND_PALETTE: ClassVar[bool] = False

    CSS = """
    Screen {
        layout: vertical;
    }
    .screen-header {
        height: 1;
        text-style: bold;
        padding: 0 1;
    }
    .sub-header {
        height: 1;
        padding: 0 1;
    }
    .banner {
        height: auto;
        padding: 0 1;
    }
    .notice {
        height: auto;
        padding: 0 1;
        text-style: bold;
    }
    .empty-state {
        padding: 1;
    }
    #findings-table {
        height: 1fr;
    }
    VerticalScroll {
        height: 1fr;
        padding: 0 1;
    }
    #confirm-prompt {
        height: 1;
        padding: 0 1;
    }
    #confirm-input {
        height: 3;
        margin: 0 1;
    }
    .action-bar {
        height: 3;
        padding: 0 1;
    }
    .action-bar Button {
        margin-right: 1;
        min-width: 10;
    }
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("ctrl+c", "quit", "Quit", show=False, priority=True),
        Binding("ctrl+q", "quit", "Quit", show=False, priority=True),
    ]

    def __init__(
        self,
        engine: WizardEngine,
        *,
        options: ApplyOptions | None = None,
        lang: str = "en",
        env: Mapping[str, str] | None = None,
        terminal_alive_check: Callable[[], bool] | None = None,
        terminal_poll_interval: float = 1.0,
        install_signal_handlers: bool = True,
    ) -> None:
        active_env = os.environ if env is None else env
        want_no_color = bool(active_env.get("NO_COLOR"))
        super().__init__()
        self.title = t("tui.app_title", lang=lang)
        self.engine = engine
        self.options = options or ApplyOptions()
        self.lang = lang
        self.report: ScanReport | None = None
        self.active_armed_snapshots: list[SnapshotManifest] = []
        self.stale_snapshots: list[SnapshotManifest] = []
        self.applied_snapshot_id: str | None = None
        self.is_applying = False
        self.terminal_lost = False
        self.layer_filter = "all"
        self._terminal_alive_check = terminal_alive_check
        self._terminal_poll_interval = terminal_poll_interval
        self._install_signal_handlers = install_signal_handlers
        self._terminal_watch_timer: Timer | None = None
        self._sighup_registered_on_loop = False
        self._previous_sighup_handler: Any = None

        # Respect no-color.org: NO_COLOR disables color only when non-empty.
        if want_no_color and not self.no_color:
            self.no_color = True
            self._filters.append(Monochrome())
        elif not want_no_color and self.no_color:
            self.no_color = False
            self._filters = [f for f in self._filters if type(f) is not Monochrome]

    @property
    def is_root(self) -> bool:
        return bool(self.report is not None and self.report.host.is_root)

    def on_mount(self) -> None:
        self._install_terminal_watchers()
        self.push_screen(FindingsListScreen())

    def on_unmount(self) -> None:
        self._remove_terminal_watchers()

    def _install_terminal_watchers(self) -> None:
        sighup = getattr(signal, "SIGHUP", None)
        if (
            self._install_signal_handlers
            and sighup is not None
            and threading.current_thread() is threading.main_thread()
        ):
            try:
                loop = asyncio.get_running_loop()
                loop.add_signal_handler(sighup, self.notify_terminal_lost)
                self._sighup_registered_on_loop = True
            except (NotImplementedError, RuntimeError, ValueError):
                try:
                    self._previous_sighup_handler = signal.getsignal(sighup)
                    signal.signal(sighup, self._handle_sighup_signal)
                except (OSError, ValueError):
                    self._previous_sighup_handler = None

        if self._terminal_alive_check is not None or not self.is_headless:
            self._terminal_watch_timer = self.set_interval(
                self._terminal_poll_interval,
                self._poll_terminal_alive,
            )

    def _remove_terminal_watchers(self) -> None:
        if self._terminal_watch_timer is not None:
            self._terminal_watch_timer.stop()
            self._terminal_watch_timer = None

        sighup = getattr(signal, "SIGHUP", None)
        if sighup is None or threading.current_thread() is not threading.main_thread():
            return

        if self._sighup_registered_on_loop:
            with contextlib.suppress(RuntimeError, ValueError):
                asyncio.get_running_loop().remove_signal_handler(sighup)
            self._sighup_registered_on_loop = False
        elif self._previous_sighup_handler is not None:
            with contextlib.suppress(OSError, ValueError):
                signal.signal(sighup, self._previous_sighup_handler)
            self._previous_sighup_handler = None

    def _handle_sighup_signal(self, signum: int, frame: Any) -> None:
        del signum, frame
        with contextlib.suppress(RuntimeError):
            self.call_from_thread(self.notify_terminal_lost)

    def _poll_terminal_alive(self) -> None:
        if self.terminal_lost:
            return
        checker = self._terminal_alive_check or _is_stdin_terminal_alive
        try:
            alive = bool(checker())
        except (EOFError, OSError, ValueError):
            alive = False
        if not alive:
            self.notify_terminal_lost()

    def notify_terminal_lost(self) -> None:
        """Exit immediately when idle, or mark for exit right after an active apply finishes."""
        if self.terminal_lost:
            return
        self.terminal_lost = True
        if not self.is_applying:
            self.exit()

    def refresh_context(self) -> None:
        refresh = getattr(self.engine, "refresh_context", None)
        if callable(refresh):
            refresh()

    def refresh_state(self) -> None:
        self.refresh_context()
        self.report = self.engine.scan(lang=self.lang)
        self.refresh_snapshots()

    def refresh_snapshots(self) -> None:
        list_active = getattr(self.engine, "list_active_armed_snapshots", None)
        list_stale = getattr(self.engine, "list_stale_snapshots", None)
        if callable(list_active):
            self.active_armed_snapshots = list(list_active())
        else:
            self.active_armed_snapshots = [
                item for item in self.engine.list_snapshots() if item.state == "armed"
            ]
        if callable(list_stale):
            self.stale_snapshots = list(list_stale())
        else:
            self.stale_snapshots = []

    def format_command(self, *args: str) -> str:
        """Build a runnable wargline command via Engine (or the shared command helper)."""
        formatter = getattr(self.engine, "format_command", None)
        if callable(formatter):
            return str(formatter(*args))
        engine_ctx = getattr(self.engine, "ctx", None)
        sudo_user = self.report.host.sudo_user if self.report is not None else None
        return format_wargline_command(
            *args,
            ctx=engine_ctx if isinstance(engine_ctx, SystemContext) else None,
            is_root=self.is_root,
            sudo_user=sudo_user,
        )

    def preview_gate_notice(self, preview: DiffPreview | None) -> str | None:
        if preview is None or preview.blocked:
            return None
        can_apply, reason = self.evaluate_apply_gate(preview)
        return None if can_apply else reason

    def evaluate_apply_gate(self, preview: DiffPreview) -> tuple[bool, str | None]:
        """Evaluate root, active armed snapshot, single-apply, and preview block gates."""
        if not self.is_root:
            return False, t("tui.gate.not_root", lang=self.lang)
        self.refresh_snapshots()
        if self.active_armed_snapshots:
            snap = self.active_armed_snapshots[0]
            return (
                False,
                t(
                    "tui.gate.armed_snapshot",
                    lang=self.lang,
                    snapshot_id=snap.snapshot_id,
                    confirm_command=self.format_command("confirm", snap.snapshot_id),
                    rollback_command=self.format_command(
                        "rollback", "--snapshot", snap.snapshot_id
                    ),
                ),
            )
        if self.applied_snapshot_id is not None:
            return (
                False,
                t("tui.gate.already_applied", lang=self.lang, snapshot_id=self.applied_snapshot_id),
            )
        if preview.blocked:
            reason = preview.block_reason or t("tui.gate.blocked_default", lang=self.lang)
            return False, t("tui.gate.blocked", lang=self.lang, reason=reason)
        return True, None

    def on_key(self, event: Key) -> None:
        if self.is_applying and event.key in {"ctrl+c", "ctrl+q", "q", "escape"}:
            event.prevent_default()
            event.stop()

    async def action_quit(self) -> None:
        if self.is_applying:
            return
        self.exit()

    def action_help_quit(self) -> None:
        if self.is_applying:
            return
        self.exit()


def run_wizard(
    engine: WizardEngine,
    *,
    options: ApplyOptions | None = None,
    lang: str = "en",
) -> None:
    """Launch the interactive Textual wizard against the supplied Engine."""
    wizard_app = WarglineWizardApp(engine, options=options, lang=lang)
    wizard_app.run()

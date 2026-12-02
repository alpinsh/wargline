import asyncio
import errno
import threading
from collections.abc import Callable, Coroutine, Sequence
from datetime import UTC, datetime
from typing import Any

from textual.widgets import Button, DataTable, Footer, Input, Static
from textual.widgets._footer import FooterKey

from conftest import FakeFileSystem
from wargline.core.commands import format_wargline_command
from wargline.core.models import (
    ApplyOptions,
    ApplyResult,
    BlastRadius,
    DiffPreview,
    EvidenceItem,
    Explanation,
    FileDiff,
    FileOperation,
    Finding,
    HostInfo,
    Layer,
    ScanReport,
    SessionInfo,
    SnapshotManifest,
)
from wargline.tui import (
    ConfirmScreen,
    DetailScreen,
    FindingsListScreen,
    PreviewScreen,
    ResultScreen,
    WarglineWizardApp,
)

WIZARD_SIZE = (80, 24)


def _make_ssh_finding() -> Finding:
    return Finding(
        rule_id="ssh.hardening",
        layer="access",
        severity="critical",
        title="OpenSSH daemon hardening",
        summary="PermitRootLogin=yes, PasswordAuthentication=yes",
        mitre_attack=["T1110", "T1021.004"],
        evidence=[
            EvidenceItem(label="passwordauthentication", value="yes", source="sshd -T"),
            EvidenceItem(label="permitrootlogin", value="yes", source="sshd -T"),
        ],
        related_paths=["/etc/ssh/sshd_config"],
        blast_radius=BlastRadius(
            restarts_services=["ssh"],
            disrupts_active_sessions=False,
            risk_level="high",
            notes_key="rules.ssh_hardening.blast_radius",
        ),
        requires_deadman_switch=True,
        explanation=Explanation(
            rule_id="ssh.hardening",
            lang="en",
            title="OpenSSH daemon hardening",
            risk="Permissive SSH exposes remote login.",
            evidence_summary="Detected 2 non-compliant sshd settings.",
            remediation_overview="Write 00-wargline.conf and reload ssh.",
            blast_radius_notes="Reloads sshd without dropping active sessions.",
            mitre_attack=["T1110", "T1021.004"],
        ),
    )


def _make_docker_finding() -> Finding:
    return Finding(
        rule_id="firewall.docker_bypass",
        layer="network",
        severity="high",
        title="Docker wildcard published ports exposed",
        summary="1 container port published on 0.0.0.0 [firewall_bypassed]",
        mitre_attack=["T1190", "T1562.004"],
        evidence=[
            EvidenceItem(label="exposure_label", value="firewall_bypassed", source="netinfo"),
        ],
        blast_radius=BlastRadius(
            restarts_services=[],
            disrupts_active_sessions=False,
            risk_level="low",
            notes_key="rules.firewall_docker_bypass.blast_radius",
        ),
        requires_deadman_switch=False,
        explanation=Explanation(
            rule_id="firewall.docker_bypass",
            lang="en",
            title="Docker wildcard published ports exposed",
            risk="Published ports bypass ufw INPUT rules.",
            evidence_summary="1 wildcard container port.",
            remediation_overview="Bind container ports to 127.0.0.1.",
            blast_radius_notes="Read-only in v0.1.",
            mitre_attack=["T1190", "T1562.004"],
        ),
    )


def _make_sysctl_finding() -> Finding:
    return Finding(
        rule_id="system.sysctl_network",
        layer="system",
        severity="medium",
        title="Kernel network sysctl hardening",
        summary="Non-compliant runtime sysctl parameters: net.ipv4.conf.all.rp_filter=0",
        mitre_attack=["T1498", "T1557"],
        evidence=[
            EvidenceItem(
                label="net.ipv4.conf.all.rp_filter",
                value="0 (recommended: 1 or 2)",
                source="sysctl -n",
            ),
        ],
        blast_radius=BlastRadius(
            restarts_services=[],
            disrupts_active_sessions=False,
            risk_level="medium",
            notes_key="rules.sysctl_network.blast_radius",
        ),
        requires_deadman_switch=True,
        explanation=Explanation(
            rule_id="system.sysctl_network",
            lang="en",
            title="Kernel network sysctl hardening",
            risk="Permissive network sysctls increase spoofing risk.",
            evidence_summary="1 non-compliant sysctl key.",
            remediation_overview="Write 99-wargline.conf and load with sysctl -p.",
            blast_radius_notes="Updates kernel parameters with rollback timer.",
            mitre_attack=["T1498", "T1557"],
        ),
    )


def _make_ready_preview(
    rule_id: str = "ssh.hardening",
    *,
    diff_line: str = "+PasswordAuthentication no\n",
) -> DiffPreview:
    return DiffPreview(
        rule_id=rule_id,
        file_diffs=[
            FileDiff(
                path="/etc/ssh/sshd_config.d/00-wargline.conf",
                unified_diff=(
                    f"--- /dev/null\n+++ b/etc/ssh/sshd_config.d/00-wargline.conf\n{diff_line}"
                ),
                action="create",
            )
        ],
        file_operations=[
            FileOperation(
                path="/etc/ssh/sshd_config.d/00-wargline.conf",
                action="create",
                mode=0o600,
            )
        ],
        command_argvs=[["sshd", "-t"], ["systemctl", "try-reload-or-restart", "ssh"]],
        commands=["sshd -t", "systemctl try-reload-or-restart ssh"],
        warnings=[],
        blocked=False,
    )


def _make_blocked_preview(
    rule_id: str = "firewall.docker_bypass",
    *,
    reason: str = "Manual remediation only in v0.1.",
    warnings: list[str] | None = None,
) -> DiffPreview:
    return DiffPreview(
        rule_id=rule_id,
        file_diffs=[],
        file_operations=[],
        command_argvs=[],
        commands=[
            "iptables -I DOCKER-USER -i eth0 -m conntrack "
            "--ctorigdstport 6379 --ctdir ORIGINAL -j DROP"
        ],
        warnings=warnings or ["Bind published port(s) to 127.0.0.1:6379:6379."],
        blocked=True,
        block_reason=reason,
    )


class FakeWizardEngine:
    """In-memory Engine double for Textual pilot tests."""

    def __init__(
        self,
        *,
        findings: list[Finding] | None = None,
        is_root: bool = True,
        previews: dict[str, DiffPreview | None] | None = None,
        preview_handler: Callable[[str, ApplyOptions | None, Finding | None], DiffPreview | None]
        | None = None,
        apply_handler: Callable[[str, ApplyOptions | None], ApplyResult | None] | None = None,
        active_armed: list[SnapshotManifest] | None = None,
        stale: list[SnapshotManifest] | None = None,
    ) -> None:
        self.findings = list(
            findings
            if findings is not None
            else [_make_ssh_finding(), _make_docker_finding(), _make_sysctl_finding()]
        )
        self.is_root = is_root
        self.previews: dict[str, DiffPreview | None] = (
            dict(previews)
            if previews is not None
            else {
                "ssh.hardening": _make_ready_preview("ssh.hardening"),
                "firewall.docker_bypass": _make_blocked_preview("firewall.docker_bypass"),
                "system.sysctl_network": _make_ready_preview("system.sysctl_network"),
            }
        )
        self.preview_handler = preview_handler
        self.apply_handler = apply_handler
        self.active_armed: list[SnapshotManifest] = list(active_armed or [])
        self.stale: list[SnapshotManifest] = list(stale or [])
        self.apply_calls: list[str] = []
        self.apply_options: list[ApplyOptions | None] = []
        self.confirm_calls: list[str] = []
        self.preview_calls: list[tuple[str, bool]] = []

    def scan(
        self,
        layers: Sequence[Layer] | None = None,
        rule_ids: Sequence[str] | None = None,
        lang: str = "en",
        *,
        redact: bool = False,
    ) -> ScanReport:
        del redact
        items = list(self.findings)
        if layers is not None:
            layer_set = set(layers)
            items = [f for f in items if f.layer in layer_set]
        if rule_ids is not None:
            rule_set = set(rule_ids)
            items = [f for f in items if f.rule_id in rule_set]
        return ScanReport(
            version="0.1.0",
            lang=lang,
            scanned_at=datetime(2026, 11, 26, 12, 0, tzinfo=UTC),
            host=HostInfo(
                hostname="srv01",
                os_id="ubuntu",
                os_version="24.04",
                os_pretty_name="Ubuntu 24.04 LTS",
                kernel="6.8.0-generic",
                init_system="systemd",
                is_root=self.is_root,
                effective_user="root" if self.is_root else "ops",
                sudo_user="ops" if self.is_root else None,
                session=SessionInfo(kind="ssh", ssh_connection="192.0.2.42 55100 198.51.100.10 22"),
            ),
            rules_evaluated=[f.rule_id for f in items],
            findings=items,
        )

    def format_command(self, *args: str) -> str:
        fs = FakeFileSystem(
            files={"/opt/wargline/bin/wargline": "#!/opt/wargline/bin/python3.12\n"},
            dirs={"/usr/local/bin", "/opt/wargline/bin"},
            modes={"/opt/wargline/bin/wargline": 0o755},
            symlinks={"/usr/local/bin/wargline": "/opt/wargline/bin/wargline"},
        )
        return format_wargline_command(
            *args,
            fs=fs,
            argv0="/usr/local/bin/wargline",
            is_root=self.is_root,
            sudo_user="ops" if self.is_root else None,
            secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )

    def explain(self, rule_id: str, finding: Finding, lang: str = "en") -> Explanation:
        del rule_id, lang
        assert finding.explanation is not None
        return finding.explanation

    def preview(
        self,
        rule_id: str,
        options: ApplyOptions | None = None,
        *,
        finding: Finding | None = None,
    ) -> DiffPreview | None:
        self.preview_calls.append((rule_id, finding is not None))
        if self.preview_handler is not None:
            return self.preview_handler(rule_id, options, finding)
        return self.previews.get(rule_id)

    def apply(
        self,
        rule_id: str,
        options: ApplyOptions | None = None,
        *,
        finding: Finding | None = None,
    ) -> ApplyResult | None:
        del finding
        self.apply_calls.append(rule_id)
        self.apply_options.append(options)
        if self.apply_handler is not None:
            return self.apply_handler(rule_id, options)
        snap_id = "20261126T120000Z-a1b2c3d4"
        unit = f"wargline-rollback-{snap_id}.timer"
        self.active_armed.append(
            SnapshotManifest(
                snapshot_id=snap_id,
                rule_id=rule_id,
                created_at=datetime(2026, 11, 26, 12, 0, tzinfo=UTC),
                watchdog_unit=unit,
                state="armed",
            )
        )
        return ApplyResult(
            rule_id=rule_id,
            success=True,
            snapshot_id=snap_id,
            changed_files=["/etc/ssh/sshd_config.d/00-wargline.conf"],
            watchdog_unit=unit,
            message="Applied drop-in.",
        )

    def confirm(self, snapshot_id: str, *, console: bool = False) -> None:
        del console
        self.confirm_calls.append(snapshot_id)

    def list_snapshots(self) -> list[SnapshotManifest]:
        return [*self.active_armed, *self.stale]

    def list_active_armed_snapshots(self) -> list[SnapshotManifest]:
        return list(self.active_armed)

    def list_stale_snapshots(self) -> list[SnapshotManifest]:
        return list(self.stale)


def _static_text(widget: Static) -> str:
    """Extract plain text from a Textual Static across textual>=0.80,<2."""
    renderable = getattr(widget, "renderable", None)
    if renderable is not None:
        plain = getattr(renderable, "plain", None)
        return str(plain) if plain is not None else str(renderable)
    content = getattr(widget, "content", None)
    if content is not None:
        plain = getattr(content, "plain", None)
        return str(plain) if plain is not None else str(content)
    return str(widget.render())


def _run_with_timeout(coro: Coroutine[Any, Any, None], *, timeout: float = 15.0) -> None:
    asyncio.run(asyncio.wait_for(coro, timeout=timeout))


def test_tui_navigation_list_detail_preview_back() -> None:
    async def _run() -> None:
        engine = FakeWizardEngine()
        app = WarglineWizardApp(engine)
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            assert isinstance(app.screen, FindingsListScreen)
            table = app.screen.query_one("#findings-table", DataTable)
            assert table.row_count == 3

            # List -> Detail.
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, DetailScreen)
            detail_body = _static_text(app.screen.query_one("#detail-body", Static))
            assert "Permissive SSH exposes remote login." in detail_body
            assert "T1110, T1021.004" in detail_body
            assert "passwordauthentication" in detail_body

            # Detail -> Preview.
            await pilot.press("p")
            await pilot.pause()
            assert isinstance(app.screen, PreviewScreen)
            preview_body = _static_text(app.screen.query_one("#preview-body", Static))
            assert "00-wargline.conf" in preview_body
            assert "sshd -t" in preview_body
            assert "Preview hash:" in preview_body

            # Preview -> Back -> Detail -> Back -> List.
            await pilot.press("b")
            await pilot.pause()
            assert isinstance(app.screen, DetailScreen)

            await pilot.press("b")
            await pilot.pause()
            assert isinstance(app.screen, FindingsListScreen)

    _run_with_timeout(_run())


def test_tui_layer_filter() -> None:
    async def _run() -> None:
        engine = FakeWizardEngine()
        app = WarglineWizardApp(engine)
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            table = app.screen.query_one("#findings-table", DataTable)
            assert table.row_count == 3

            # Cycle to access -> 1 finding.
            await pilot.press("f")
            await pilot.pause()
            assert app.layer_filter == "access"
            assert table.row_count == 1
            assert table.get_row_at(0)[1] == "ssh.hardening"

            # Cycle to network -> 1 finding.
            await pilot.press("f")
            await pilot.pause()
            assert app.layer_filter == "network"
            assert table.row_count == 1
            assert table.get_row_at(0)[1] == "firewall.docker_bypass"

            # Cycle to services -> 0 findings (empty state shown).
            await pilot.press("f")
            await pilot.pause()
            assert app.layer_filter == "services"
            assert table.row_count == 0
            assert app.screen.query_one("#empty-findings", Static).display is True

            # Direct jump to system (4) -> 1 finding, then all (0) -> 3 findings.
            await pilot.press("4")
            await pilot.pause()
            assert app.layer_filter == "system"
            assert table.row_count == 1
            assert table.get_row_at(0)[1] == "system.sysctl_network"

            await pilot.press("0")
            await pilot.pause()
            assert app.layer_filter == "all"
            assert table.row_count == 3

    _run_with_timeout(_run())


def test_tui_readonly_and_blocked_preview_keep_apply_disabled() -> None:
    async def _run() -> None:
        engine = FakeWizardEngine(
            previews={
                "ssh.hardening": _make_blocked_preview(
                    "ssh.hardening",
                    reason="No valid authorized_keys found.",
                    warnings=["Install an SSH public key first."],
                ),
                "firewall.docker_bypass": _make_blocked_preview(
                    "firewall.docker_bypass",
                    reason="Manual remediation only in v0.1.",
                    warnings=["Bind published port(s) to 127.0.0.1:6379:6379."],
                ),
                "system.sysctl_network": _make_ready_preview("system.sysctl_network"),
            }
        )
        app = WarglineWizardApp(engine)
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()

            # 1. Blocked ssh.hardening preview keeps proceed/apply disabled.
            await pilot.press("enter")
            await pilot.pause()
            await pilot.press("p")
            await pilot.pause()
            assert isinstance(app.screen, PreviewScreen)
            proceed_btn = app.screen.query_one("#btn-proceed-confirm", Button)
            assert proceed_btn.disabled is True
            body = _static_text(app.screen.query_one("#preview-body", Static))
            assert "No valid authorized_keys found." in body
            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, PreviewScreen)

            # Go back to list and select read-only firewall.docker_bypass.
            await pilot.press("b")
            await pilot.press("b")
            await pilot.pause()
            await pilot.press("down")
            await pilot.press("enter")
            await pilot.pause()
            await pilot.press("p")
            await pilot.pause()
            assert isinstance(app.screen, PreviewScreen)
            proceed_btn = app.screen.query_one("#btn-proceed-confirm", Button)
            assert proceed_btn.disabled is True
            docker_body = _static_text(app.screen.query_one("#preview-body", Static))
            assert "Manual remediation" in docker_body
            assert "127.0.0.1:6379:6379" in docker_body
            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, PreviewScreen)
            assert engine.apply_calls == []

    _run_with_timeout(_run())


def test_tui_typed_confirmation_requires_exact_rule_id() -> None:
    async def _run() -> None:
        engine = FakeWizardEngine()
        app = WarglineWizardApp(engine)
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            await pilot.press("enter")
            await pilot.press("p")
            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)

            apply_btn = app.screen.query_one("#btn-apply", Button)
            confirm_input = app.screen.query_one("#confirm-input", Input)
            assert apply_btn.disabled is True
            assert confirm_input.placeholder == "Type the rule id"
            assert confirm_input.placeholder != "ssh.hardening"

            # Enter on empty input does nothing.
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)
            assert engine.apply_calls == []

            # Wrong text keeps Apply disabled and Enter does nothing.
            confirm_input.value = "ssh.wrong"
            await pilot.pause()
            assert apply_btn.disabled is True
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)
            assert engine.apply_calls == []

            # Exact rule_id enables Apply.
            confirm_input.value = "ssh.hardening"
            await pilot.pause()
            assert apply_btn.disabled is False

    _run_with_timeout(_run())


def test_tui_hash_mismatch_on_redetect_refuses_apply_and_reloads_preview() -> None:
    async def _run() -> None:
        preview_v1 = _make_ready_preview("ssh.hardening", diff_line="+PasswordAuthentication no\n")
        preview_v2 = _make_ready_preview(
            "ssh.hardening", diff_line="+PasswordAuthentication no\n+MaxAuthTries 3\n"
        )
        assert preview_v1.preview_hash != preview_v2.preview_hash
        state = {"current": preview_v1}

        def _preview_handler(
            rule_id: str, options: ApplyOptions | None, finding: Finding | None
        ) -> DiffPreview | None:
            del options, finding
            if rule_id == "ssh.hardening":
                return state["current"]
            return None

        engine = FakeWizardEngine(preview_handler=_preview_handler)
        app = WarglineWizardApp(engine)
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            await pilot.press("enter")
            await pilot.press("p")
            await pilot.pause()
            assert isinstance(app.screen, PreviewScreen)
            assert app.screen.current_preview is not None
            assert app.screen.current_preview.preview_hash == preview_v1.preview_hash

            # Open Confirm while preview still matches v1, type rule_id, then change system to v2.
            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)
            app.screen.query_one("#confirm-input", Input).value = "ssh.hardening"
            await pilot.pause()

            state["current"] = preview_v2
            await pilot.click("#btn-apply")
            await pilot.pause()

            # Refused apply, returned to PreviewScreen with notice and new preview plan.
            assert engine.apply_calls == []
            assert isinstance(app.screen, PreviewScreen)
            assert app.screen.current_preview is not None
            assert app.screen.current_preview.preview_hash == preview_v2.preview_hash
            notice_text = _static_text(app.screen.query_one("#preview-notice", Static))
            assert "The system changed since the preview; review the new plan" in notice_text
            body_text = _static_text(app.screen.query_one("#preview-body", Static))
            assert "MaxAuthTries 3" in body_text

    _run_with_timeout(_run())


def test_tui_not_root_disables_apply() -> None:
    async def _run() -> None:
        engine = FakeWizardEngine(is_root=False)
        app = WarglineWizardApp(engine)
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            await pilot.press("enter")
            await pilot.press("p")
            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)

            gate_text = _static_text(app.screen.query_one("#confirm-gate-reason", Static))
            assert "root" in gate_text.lower()

            app.screen.query_one("#confirm-input", Input).value = "ssh.hardening"
            await pilot.pause()
            assert app.screen.query_one("#btn-apply", Button).disabled is True
            await pilot.press("enter")
            await pilot.pause()
            assert engine.apply_calls == []

    _run_with_timeout(_run())


def test_tui_armed_snapshot_disables_apply_and_shows_id_and_commands() -> None:
    async def _run() -> None:
        armed_id = "20261126T120000Z-aaaa1111"
        stale_id = "20261125T100000Z-bbbb2222"
        armed_snap = SnapshotManifest(
            snapshot_id=armed_id,
            rule_id="ssh.hardening",
            created_at=datetime(2026, 11, 26, 12, 0, tzinfo=UTC),
            watchdog_unit=f"wargline-rollback-{armed_id}.timer",
            state="armed",
        )
        stale_snap = SnapshotManifest(
            snapshot_id=stale_id,
            rule_id="system.sysctl_network",
            created_at=datetime(2026, 11, 25, 10, 0, tzinfo=UTC),
            watchdog_unit=f"wargline-rollback-{stale_id}.timer",
            state="armed",
        )
        engine = FakeWizardEngine(active_armed=[armed_snap], stale=[stale_snap])
        app = WarglineWizardApp(engine)
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            assert isinstance(app.screen, FindingsListScreen)
            banner = _static_text(app.screen.query_one("#snapshot-banner", Static))
            assert armed_id in banner
            assert stale_id in banner

            await pilot.press("enter")
            await pilot.press("p")
            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)

            gate_text = _static_text(app.screen.query_one("#confirm-gate-reason", Static))
            assert armed_id in gate_text
            assert f"sudo wargline confirm {armed_id}" in gate_text
            assert f"sudo wargline rollback --snapshot {armed_id}" in gate_text

            app.screen.query_one("#confirm-input", Input).value = "ssh.hardening"
            await pilot.pause()
            assert app.screen.query_one("#btn-apply", Button).disabled is True
            await pilot.press("enter")
            await pilot.pause()
            assert engine.apply_calls == []

    _run_with_timeout(_run())


def test_tui_quit_and_ctrl_c_ignored_during_apply_worker_and_result_shows_confirm() -> None:
    async def _run() -> None:
        started = threading.Event()
        release = threading.Event()
        snap_id = "20261126T123000Z-deadbeef"
        timer_unit = f"wargline-rollback-{snap_id}.timer"

        def _blocking_apply(rule_id: str, options: ApplyOptions | None) -> ApplyResult:
            del options
            started.set()
            assert release.wait(timeout=5.0)
            return ApplyResult(
                rule_id=rule_id,
                success=True,
                snapshot_id=snap_id,
                changed_files=["/etc/ssh/sshd_config.d/00-wargline.conf"],
                watchdog_unit=timer_unit,
                message="Applied drop-in.",
            )

        engine = FakeWizardEngine(apply_handler=_blocking_apply)
        app = WarglineWizardApp(engine)
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            await pilot.press("enter")
            await pilot.press("p")
            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)

            app.screen.query_one("#confirm-input", Input).value = "ssh.hardening"
            await pilot.pause()
            await pilot.click("#btn-apply")

            # Wait for the worker thread to enter FakeWizardEngine.apply().
            assert await asyncio.to_thread(started.wait, 3.0)
            await pilot.pause()

            assert app.is_applying is True
            status_text = _static_text(app.screen.query_one("#confirm-applying-status", Static))
            expected_status = (
                "Applying. If this terminal is lost, the rollback timer "
                "restores the previous state."
            )
            assert status_text == expected_status

            # Quit bindings and Ctrl+C must be ignored while apply is running.
            await pilot.press("q")
            await pilot.press("ctrl+c")
            await pilot.press("ctrl+q")
            await pilot.press("escape")
            await pilot.pause()
            assert app.is_running is True
            assert app.is_applying is True
            assert isinstance(app.screen, ConfirmScreen)

            # Release worker and wait for ResultScreen to mount.
            release.set()
            for _ in range(100):
                await pilot.pause(0.02)
                if isinstance(app.screen, ResultScreen) and app.screen.is_mounted:
                    break
            await pilot.pause()

            assert app.is_applying is False
            assert isinstance(app.screen, ResultScreen)
            result_body = _static_text(app.screen.query_one("#result-body", Static))
            assert snap_id in result_body
            assert timer_unit in result_body
            assert f"sudo wargline confirm {snap_id}" in result_body
            assert "new SSH session" in result_body
            assert engine.confirm_calls == []

            # Going back to the list keeps apply disabled for the rest of the run.
            await pilot.press("l")
            await pilot.pause()
            assert isinstance(app.screen, FindingsListScreen)
            await pilot.press("enter")
            await pilot.press("p")
            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)
            app.screen.query_one("#confirm-input", Input).value = "ssh.hardening"
            await pilot.pause()
            assert app.screen.query_one("#btn-apply", Button).disabled is True

            # Ctrl+C works again once apply is finished.
            await pilot.press("ctrl+c")
            await pilot.pause()
            assert app.is_running is False

    _run_with_timeout(_run())


def test_tui_failed_apply_shows_error_and_returns_to_list() -> None:
    async def _run() -> None:
        def _failing_apply(rule_id: str, options: ApplyOptions | None) -> ApplyResult:
            del options
            return ApplyResult(
                rule_id=rule_id,
                success=False,
                snapshot_id="20261126T124500Z-00001111",
                error="sshd -t validation failed; snapshot restored.",
            )

        engine = FakeWizardEngine(apply_handler=_failing_apply)
        app = WarglineWizardApp(engine)
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            await pilot.press("enter")
            await pilot.press("p")
            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)

            app.screen.query_one("#confirm-input", Input).value = "ssh.hardening"
            await pilot.pause()
            await pilot.click("#btn-apply")
            for _ in range(100):
                await pilot.pause(0.02)
                if isinstance(app.screen, ResultScreen) and app.screen.is_mounted:
                    break
            await pilot.pause()

            assert isinstance(app.screen, ResultScreen)
            result_body = _static_text(app.screen.query_one("#result-body", Static))
            assert "sshd -t validation failed" in result_body
            assert "restored" in result_body.lower()

            # Back to list works and quit works afterwards.
            await pilot.press("l")
            await pilot.pause()
            assert isinstance(app.screen, FindingsListScreen)
            await pilot.press("q")
            await pilot.pause()
            assert app.is_running is False

    _run_with_timeout(_run())


def test_tui_respects_no_color_non_empty_only() -> None:
    engine = FakeWizardEngine()
    app_no_color = WarglineWizardApp(engine, env={"NO_COLOR": "1"})
    assert app_no_color.no_color is True

    app_empty_no_color = WarglineWizardApp(engine, env={"NO_COLOR": ""})
    assert app_empty_no_color.no_color is False


def test_tui_command_palette_disabled_ctrl_p_does_nothing() -> None:
    async def _run() -> None:
        assert WarglineWizardApp.ENABLE_COMMAND_PALETTE is False
        engine = FakeWizardEngine()
        app = WarglineWizardApp(engine)
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            assert isinstance(app.screen, FindingsListScreen)
            initial_depth = len(app.screen_stack)

            await pilot.press("ctrl+p")
            await pilot.pause()

            assert isinstance(app.screen, FindingsListScreen)
            assert len(app.screen_stack) == initial_depth

    _run_with_timeout(_run())


def test_tui_findings_list_footer_shows_enter_detail() -> None:
    async def _run() -> None:
        engine = FakeWizardEngine()
        app = WarglineWizardApp(engine)
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            assert isinstance(app.screen, FindingsListScreen)
            footer = app.screen.query_one(Footer)
            footer_keys = list(footer.query(FooterKey))
            pairs = [(fk.key_display, fk.description) for fk in footer_keys]
            assert ("enter", "Detail") in pairs

    _run_with_timeout(_run())


def test_tui_passes_reviewed_preview_hash_to_engine_apply() -> None:
    async def _run() -> None:
        engine = FakeWizardEngine()
        expected_preview = engine.previews["ssh.hardening"]
        assert expected_preview is not None
        app = WarglineWizardApp(engine)
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            await pilot.press("enter")
            await pilot.press("p")
            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)

            app.screen.query_one("#confirm-input", Input).value = "ssh.hardening"
            await pilot.pause()
            await pilot.click("#btn-apply")
            for _ in range(100):
                await pilot.pause(0.02)
                if isinstance(app.screen, ResultScreen) and app.screen.is_mounted:
                    break
            await pilot.pause()

            assert engine.apply_calls == ["ssh.hardening"]
            assert len(engine.apply_options) == 1
            passed_opts = engine.apply_options[0]
            assert passed_opts is not None
            assert passed_opts.expected_preview_hash == expected_preview.preview_hash

    _run_with_timeout(_run())


def test_tui_redetected_preview_becomes_blocked_with_same_hash_refuses_apply() -> None:
    async def _run() -> None:
        preview_ready = _make_ready_preview("ssh.hardening")
        preview_blocked_same_hash = preview_ready.model_copy(
            update={"blocked": True, "block_reason": "SSH authorized_keys removed."}
        )
        assert preview_blocked_same_hash.preview_hash == preview_ready.preview_hash
        state = {"current": preview_ready}

        def _preview_handler(
            rule_id: str, options: ApplyOptions | None, finding: Finding | None
        ) -> DiffPreview | None:
            del options, finding
            if rule_id == "ssh.hardening":
                return state["current"]
            return None

        engine = FakeWizardEngine(preview_handler=_preview_handler)
        app = WarglineWizardApp(engine)
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            await pilot.press("enter")
            await pilot.press("p")
            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)

            app.screen.query_one("#confirm-input", Input).value = "ssh.hardening"
            await pilot.pause()

            # Preview becomes blocked while keeping the exact same preview_hash.
            state["current"] = preview_blocked_same_hash
            await pilot.click("#btn-apply")
            await pilot.pause()

            assert engine.apply_calls == []
            assert isinstance(app.screen, PreviewScreen)
            assert app.screen.current_preview is not None
            assert app.screen.current_preview.blocked is True
            assert app.screen.query_one("#btn-proceed-confirm", Button).disabled is True

    _run_with_timeout(_run())


def test_tui_clicking_apply_while_worker_running_does_not_start_second_apply() -> None:
    async def _run() -> None:
        started = threading.Event()
        release = threading.Event()

        def _blocking_apply(rule_id: str, options: ApplyOptions | None) -> ApplyResult:
            del options
            started.set()
            assert release.wait(timeout=5.0)
            return ApplyResult(
                rule_id=rule_id,
                success=True,
                snapshot_id="20261126T123000Z-deadbeef",
                watchdog_unit="wargline-rollback-20261126T123000Z-deadbeef.timer",
                message="Applied drop-in.",
            )

        engine = FakeWizardEngine(apply_handler=_blocking_apply)
        app = WarglineWizardApp(engine)
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            await pilot.press("enter")
            await pilot.press("p")
            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)

            app.screen.query_one("#confirm-input", Input).value = "ssh.hardening"
            await pilot.pause()
            await pilot.click("#btn-apply")
            assert await asyncio.to_thread(started.wait, 3.0)
            await pilot.pause()

            # Attempt to trigger Apply again while the worker is still running.
            await pilot.click("#btn-apply")
            app.screen._attempt_apply()
            await pilot.pause()
            assert len(engine.apply_calls) == 1

            release.set()
            for _ in range(100):
                await pilot.pause(0.02)
                if isinstance(app.screen, ResultScreen) and app.screen.is_mounted:
                    break
            await pilot.pause()

            assert len(engine.apply_calls) == 1
            assert isinstance(app.screen, ResultScreen)

    _run_with_timeout(_run())


def test_tui_terminal_loss_exits_immediately_when_idle() -> None:
    async def _run() -> None:
        state = {"mode": "alive"}

        def _fake_terminal_check() -> bool:
            if state["mode"] == "eio":
                raise OSError(errno.EIO, "Input/output error")
            return state["mode"] == "alive"

        engine = FakeWizardEngine()
        app = WarglineWizardApp(
            engine,
            terminal_alive_check=_fake_terminal_check,
            terminal_poll_interval=0.05,
        )
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            assert app.is_running is True
            assert app.terminal_lost is False

            state["mode"] = "eio"
            for _ in range(50):
                await pilot.pause(0.03)
                if not app.is_running:
                    break

            assert app.terminal_lost is True
            assert app.is_running is False

    _run_with_timeout(_run())


def test_tui_terminal_loss_waits_for_active_apply_then_exits() -> None:
    async def _run() -> None:
        started = threading.Event()
        release = threading.Event()
        terminal_alive = {"ok": True}

        def _blocking_apply(rule_id: str, options: ApplyOptions | None) -> ApplyResult:
            del options
            started.set()
            assert release.wait(timeout=5.0)
            return ApplyResult(
                rule_id=rule_id,
                success=True,
                snapshot_id="20261126T123000Z-feedface",
                watchdog_unit="wargline-rollback-20261126T123000Z-feedface.timer",
                message="Applied drop-in.",
            )

        engine = FakeWizardEngine(apply_handler=_blocking_apply)
        app = WarglineWizardApp(
            engine,
            terminal_alive_check=lambda: terminal_alive["ok"],
            terminal_poll_interval=0.05,
        )
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            await pilot.press("enter")
            await pilot.press("p")
            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)

            app.screen.query_one("#confirm-input", Input).value = "ssh.hardening"
            await pilot.pause()
            await pilot.click("#btn-apply")
            assert await asyncio.to_thread(started.wait, 3.0)
            await pilot.pause()

            # Simulate terminal disappearing while apply is running.
            terminal_alive["ok"] = False
            for _ in range(20):
                await pilot.pause(0.03)
                if app.terminal_lost:
                    break

            assert app.terminal_lost is True
            assert app.is_applying is True
            assert app.is_running is True

            # Once apply completes, the wizard exits right away.
            release.set()
            for _ in range(100):
                await pilot.pause(0.02)
                if not app.is_running:
                    break

            assert engine.apply_calls == ["ssh.hardening"]
            assert app.is_applying is False
            assert app.is_running is False

    _run_with_timeout(_run())


def test_tui_rescan_after_apply_uses_fresh_context(tmp_path: Any) -> None:
    from pathlib import Path

    from conftest import FakeCommandRunner, FakeFileSystem, make_test_context
    from wargline.core.engine import Engine
    from wargline.core.models import CommandResult
    from wargline.core.registry import RuleRegistry
    from wargline.core.safety import LocalSafetyManager, LocalWritableFileSystem
    from wargline.rules.sysctl_network import SysctlNetworkRule

    wfs = LocalWritableFileSystem(root=Path(tmp_path), enforce_ownership=False)
    live: dict[str, str] = {
        "net.ipv4.tcp_syncookies": "1",
        "net.ipv4.conf.all.rp_filter": "0",
        "net.ipv4.conf.default.rp_filter": "2",
        "net.ipv4.conf.all.accept_redirects": "0",
        "net.ipv4.conf.default.accept_redirects": "0",
        "net.ipv4.conf.all.send_redirects": "0",
        "net.ipv4.conf.default.send_redirects": "0",
        "net.ipv4.conf.all.accept_source_route": "0",
        "net.ipv4.conf.default.accept_source_route": "0",
        "net.ipv4.conf.all.log_martians": "1",
        "net.ipv4.conf.default.log_martians": "1",
        "net.ipv6.conf.all.accept_redirects": "0",
        "net.ipv6.conf.default.accept_redirects": "0",
        "net.ipv6.conf.all.accept_source_route": "0",
        "net.ipv6.conf.default.accept_source_route": "0",
    }

    def handler(cmd: Sequence[str]) -> CommandResult:
        argv = list(cmd)
        if argv == ["systemd-detect-virt", "--container"]:
            return CommandResult(argv=argv, returncode=1, stdout="none\n")
        if argv[:2] == ["sysctl", "-n"] and len(argv) == 3:
            val = live.get(argv[2])
            if val is not None:
                return CommandResult(argv=argv, returncode=0, stdout=f"{val}\n")
        if argv[:2] == ["sysctl", "-p"] and len(argv) == 3:
            if wfs.exists(argv[2]):
                for raw in wfs.read_bytes(argv[2]).decode("utf-8").splitlines():
                    line = raw.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, _, v = line.partition("=")
                    live[k.strip()] = v.strip()
            return CommandResult(argv=argv, returncode=0)
        if argv[0] == "systemd-run":
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["systemctl", "is-active"] and len(argv) >= 3:
            if argv[2].endswith(".service"):
                return CommandResult(argv=argv, returncode=3, stdout="inactive\n")
            return CommandResult(argv=argv, returncode=0, stdout="active\n")
        return CommandResult(argv=argv, returncode=127, not_found=True)

    runner = FakeCommandRunner(handler=handler)
    ctx = make_test_context(runner=runner, fs=FakeFileSystem())
    registry = RuleRegistry()
    registry.register(SysctlNetworkRule())
    safety = LocalSafetyManager(fs=wfs, runner=runner)
    real_engine = Engine(ctx=ctx, registry=registry, safety=safety)

    async def _run() -> None:
        app = WarglineWizardApp(real_engine)
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            assert isinstance(app.screen, FindingsListScreen)
            assert app.report is not None
            assert len(app.report.findings) == 1

            await pilot.press("enter")
            await pilot.press("p")
            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)

            app.screen.query_one("#confirm-input", Input).value = "system.sysctl_network"
            await pilot.pause()
            await pilot.click("#btn-apply")
            for _ in range(100):
                await pilot.pause(0.02)
                if isinstance(app.screen, ResultScreen) and app.screen.is_mounted:
                    break
            await pilot.pause()

            assert isinstance(app.screen, ResultScreen)
            # After apply, returning to the findings list must reflect a fresh scan (0 findings).
            await pilot.press("l")
            await pilot.pause()
            assert isinstance(app.screen, FindingsListScreen)
            assert app.report is not None
            assert app.report.findings == []

    _run_with_timeout(_run())


def test_tui_result_screen_footer_shows_available_keys() -> None:
    from textual import events

    async def _run() -> None:
        started = threading.Event()
        release = threading.Event()

        def _slow_apply(rule_id: str, options: ApplyOptions | None) -> ApplyResult:
            del options
            started.set()
            assert release.wait(timeout=5.0)
            return ApplyResult(
                rule_id=rule_id,
                success=True,
                snapshot_id="20261126T123000Z-feedface",
                watchdog_unit="wargline-rollback-20261126T123000Z-feedface.timer",
                message="Applied drop-in.",
            )

        engine = FakeWizardEngine(apply_handler=_slow_apply)
        app = WarglineWizardApp(engine)
        async with app.run_test(size=WIZARD_SIZE) as pilot:
            await pilot.pause()
            await pilot.press("enter")
            await pilot.press("p")
            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)

            app.screen.query_one("#confirm-input", Input).value = "ssh.hardening"
            await pilot.pause()
            await pilot.click("#btn-apply")
            assert await asyncio.to_thread(started.wait, 3.0)

            # Simulate terminal losing focus while the apply worker runs (e.g. operator
            # opens a second SSH window to confirm), then ResultScreen is pushed.
            app.post_message(events.AppBlur())
            await pilot.pause()
            release.set()

            for _ in range(100):
                await pilot.pause(0.02)
                if isinstance(app.screen, ResultScreen) and app.screen.is_mounted:
                    break
            await pilot.pause()
            assert isinstance(app.screen, ResultScreen)

            footer = app.screen.query_one(Footer)
            footer_keys = list(footer.query(FooterKey))
            pairs = [(fk.key_display, fk.description) for fk in footer_keys]
            assert len(pairs) >= 2, f"Expected keys in ResultScreen footer, got {pairs!r}"
            assert ("l", "List") in pairs
            assert ("q", "Quit") in pairs

    _run_with_timeout(_run())

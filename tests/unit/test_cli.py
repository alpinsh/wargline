import json
import re
from collections.abc import Sequence
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import FakeCommandRunner, FakeFileSystem, make_test_context, read_fixture
from wargline import cli
from wargline.core.models import CommandResult, DiffPreview, ScanReport
from wargline.core.safety import LocalSafetyManager, LocalWritableFileSystem
from wargline.rules.ssh_hardening import SSHD_DROPIN_PATH

runner_cli = CliRunner()
_JOURNALCTL_CMD = (
    "journalctl",
    "-u",
    "ssh",
    "-u",
    "sshd",
    "--since",
    "24 hours ago",
    "--no-pager",
)


def _scan_fs() -> FakeFileSystem:
    return FakeFileSystem(
        files={
            "/etc/ssh/sshd_config": read_fixture("sshd_config_default.txt"),
            "/home/ops/.ssh/authorized_keys": read_fixture("authorized_keys_valid.txt"),
            "/lib/systemd/system/ssh.service": "[Unit]\nDescription=OpenSSH\n",
        },
        dirs={"/run/systemd/system", "/etc/ssh/sshd_config.d", "/home/ops"},
        modes={
            "/home/ops": 0o750,
            "/home/ops/.ssh": 0o700,
            "/home/ops/.ssh/authorized_keys": 0o600,
        },
        user_homes={"ops": "/home/ops"},
    )


def _make_apply_runner(
    *,
    watchdog_succeeds: bool = True,
) -> FakeCommandRunner:
    state: dict[str, bool] = {"dropin_written": False, "timer_stopped": False}

    def handler(cmd: Sequence[str]) -> CommandResult:
        argv = list(cmd)
        if argv == ["sshd", "-T"]:
            fixture = "sshd_T_hardened.txt" if state["dropin_written"] else "sshd_T_insecure.txt"
            return CommandResult(argv=argv, returncode=0, stdout=read_fixture(fixture))
        if argv == ["sshd", "-T", "-C", "user=ops,host=192.0.2.42,addr=192.0.2.42"]:
            return CommandResult(
                argv=argv, returncode=0, stdout=read_fixture("sshd_T_insecure.txt")
            )
        if argv == ["sshd", "-t"]:
            state["dropin_written"] = True
            return CommandResult(argv=argv, returncode=0)
        if tuple(argv) == _JOURNALCTL_CMD:
            return CommandResult(
                argv=argv, returncode=0, stdout=read_fixture("journalctl_ssh_24h.txt")
            )
        if argv[0] == "systemd-run":
            if watchdog_succeeds:
                return CommandResult(argv=argv, returncode=0)
            return CommandResult(
                argv=argv, returncode=1, stderr="System has not been booted with systemd"
            )
        if argv[:2] == ["systemctl", "is-active"]:
            if argv[2].endswith(".service"):
                return CommandResult(argv=argv, returncode=3, stdout="inactive\n")
            if state["timer_stopped"] or not watchdog_succeeds:
                return CommandResult(argv=argv, returncode=3, stdout="inactive\n")
            return CommandResult(argv=argv, returncode=0, stdout="active\n")
        if argv[:2] == ["systemctl", "stop"]:
            if argv[2].endswith(".timer"):
                state["timer_stopped"] = True
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] in (
            ["systemctl", "reset-failed"],
            ["systemctl", "try-reload-or-restart"],
        ):
            return CommandResult(argv=argv, returncode=0)
        return CommandResult(argv=argv, returncode=127, not_found=True)

    return FakeCommandRunner(handler=handler)


def test_cli_scan_json_outputs_valid_scan_report_without_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_runner = FakeCommandRunner(
        responses={
            ("sshd", "-T"): CommandResult(
                argv=["sshd", "-T"],
                returncode=0,
                stdout=read_fixture("sshd_T_insecure.txt"),
            ),
            _JOURNALCTL_CMD: CommandResult(
                argv=list(_JOURNALCTL_CMD),
                returncode=0,
                stdout=read_fixture("journalctl_ssh_24h.txt"),
            ),
        }
    )
    fake_ctx = make_test_context(
        runner=fake_runner, fs=_scan_fs(), is_root=False, effective_user="ops", sudo_user=None
    )
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    monkeypatch.setattr(cli, "_build_default_context", lambda: fake_ctx)

    result = runner_cli.invoke(cli.app, ["scan", "--format", "json"])
    assert result.exit_code == 0, result.output

    payload = json.loads(result.stdout)
    report = ScanReport.model_validate(payload)
    assert report.host.hostname == "srv01"
    assert report.rules_evaluated == [
        "firewall.docker_bypass",
        "services.exposed_ports",
        "ssh.hardening",
        "system.sudoers_audit",
        "system.sysctl_network",
        "system.unattended_upgrades",
    ]
    by_rule = {f.rule_id: f for f in report.findings}
    assert set(by_rule.keys()) == {"ssh.hardening", "system.sudoers_audit"}
    assert by_rule["ssh.hardening"].severity == "critical"
    assert by_rule["system.sudoers_audit"].severity == "info"
    assert by_rule["system.sudoers_audit"].metadata["permission_degraded"] is True


def test_cli_scan_rejects_unsupported_format_and_unknown_rule() -> None:
    bad_fmt = runner_cli.invoke(cli.app, ["scan", "--format", "xml"])
    assert bad_fmt.exit_code == 2

    bad_layer = runner_cli.invoke(cli.app, ["scan", "--format", "json", "--layer", "bogus"])
    assert bad_layer.exit_code == 2

    bad_rule = runner_cli.invoke(cli.app, ["scan", "--format", "json", "--rule", "no.such.rule"])
    assert bad_rule.exit_code == 2

    bad_fail_on = runner_cli.invoke(cli.app, ["scan", "--fail-on", "urgent"])
    assert bad_fail_on.exit_code == 2


def test_cli_mutating_commands_require_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_is_root", lambda: False)

    fix_res = runner_cli.invoke(cli.app, ["fix", "--rule", "ssh.hardening", "--dry-run"])
    assert fix_res.exit_code == 1
    assert "requires root" in fix_res.output

    confirm_res = runner_cli.invoke(cli.app, ["confirm", "20261125T180000Z-12345678"])
    assert confirm_res.exit_code == 1
    assert "requires root" in confirm_res.output

    rollback_res = runner_cli.invoke(cli.app, ["rollback", "--list"])
    assert rollback_res.exit_code == 1
    assert "requires root" in rollback_res.output


def test_cli_fix_dry_run_outputs_preview_json_and_makes_no_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_runner = _make_apply_runner()
    fake_ctx = make_test_context(runner=fake_runner, fs=_scan_fs())
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)

    monkeypatch.setattr(cli, "_is_root", lambda: True)
    monkeypatch.setattr(cli, "_build_default_context", lambda: fake_ctx)
    monkeypatch.setattr(
        cli,
        "_build_safety_manager",
        lambda ctx, watchdog_timeout=60: LocalSafetyManager(
            fs=wfs,
            runner=ctx.runner,
            ssh_connection=ctx.host.ssh_connection,
            session=ctx.host.session,
            watchdog_timeout=watchdog_timeout,
        ),
    )

    result = runner_cli.invoke(
        cli.app,
        ["fix", "--rule", "ssh.hardening", "--dry-run", "--format", "json", "--timeout", "90"],
    )
    assert result.exit_code == 0, result.output

    preview = DiffPreview.model_validate_json(result.stdout)
    assert preview.rule_id == "ssh.hardening"
    assert preview.file_operations[0].path == SSHD_DROPIN_PATH
    assert any("--on-active=90s" in argv for argv in preview.command_argvs)
    # Dry-run must not write drop-ins, snapshots, or lock files.
    assert list(tmp_path.iterdir()) == []
    assert not any(call[0] == "systemd-run" for call in fake_runner.calls)

    # Default --dry-run (without --format json) prints text preview.
    text_res = runner_cli.invoke(
        cli.app,
        ["fix", "--rule", "ssh.hardening", "--dry-run", "--timeout", "90"],
    )
    assert text_res.exit_code == 0, text_res.output
    assert "Preview: ssh.hardening" in text_res.stdout
    assert SSHD_DROPIN_PATH in text_res.stdout
    assert "Preview hash:" in text_res.stdout


def test_cli_fix_confirm_and_rollback_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    apply_ssh = "192.0.2.42 55100 198.51.100.10 22"
    new_ssh = "192.0.2.42 55199 198.51.100.10 22"
    fake_runner = _make_apply_runner()
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    current_ssh: dict[str, str | None] = {"value": apply_ssh}

    monkeypatch.setattr(cli, "_is_root", lambda: True)
    monkeypatch.setattr(
        cli,
        "_build_default_context",
        lambda: make_test_context(
            runner=fake_runner, fs=_scan_fs(), ssh_connection=current_ssh["value"]
        ),
    )
    monkeypatch.setattr(
        cli,
        "_build_safety_manager",
        lambda ctx, watchdog_timeout=60: LocalSafetyManager(
            fs=wfs,
            runner=ctx.runner,
            ssh_connection=ctx.host.ssh_connection,
            session=ctx.host.session,
            watchdog_timeout=watchdog_timeout,
        ),
    )

    fix_res = runner_cli.invoke(cli.app, ["fix", "--rule", "ssh.hardening", "--timeout", "45"])
    assert fix_res.exit_code == 0, fix_res.output
    assert "45s" in fix_res.stdout
    assert "Open a new SSH connection" in fix_res.stdout
    assert "sudo " in fix_res.stdout
    assert "wargline confirm " in fix_res.stdout
    assert "press Enter" not in fix_res.stdout
    assert wfs.exists(SSHD_DROPIN_PATH)

    safety = LocalSafetyManager(fs=wfs, runner=fake_runner)
    snapshots = safety.list_snapshots()
    assert len(snapshots) == 1
    snap_id = snapshots[0].snapshot_id
    assert snapshots[0].state == "armed"

    # List snapshots via CLI.
    list_res = runner_cli.invoke(cli.app, ["rollback", "--list"])
    assert list_res.exit_code == 0, list_res.output
    assert snap_id in list_res.stdout
    assert "state=armed" in list_res.stdout

    # Confirm from the SAME SSH session is refused.
    bad_confirm = runner_cli.invoke(cli.app, ["confirm", snap_id])
    assert bad_confirm.exit_code == 1
    assert "same SSH session" in bad_confirm.output

    # Confirm from a NEW SSH session succeeds and disarms timer.
    current_ssh["value"] = new_ssh
    ok_confirm = runner_cli.invoke(cli.app, ["confirm", snap_id])
    assert ok_confirm.exit_code == 0, ok_confirm.output
    assert safety.load_snapshot(snap_id).state == "confirmed"

    # Rollback --snapshot restores original state (deletes newly created drop-in).
    rb_res = runner_cli.invoke(cli.app, ["rollback", "--snapshot", snap_id, "--force"])
    assert rb_res.exit_code == 0, rb_res.output
    assert not wfs.exists(SSHD_DROPIN_PATH)
    assert safety.load_snapshot(snap_id).state == "rolled_back"

    # Confirm after rollback fails and reports that rollback already happened.
    late_confirm = runner_cli.invoke(cli.app, ["confirm", snap_id])
    assert late_confirm.exit_code == 1
    assert "Rollback already happened" in late_confirm.output

    # Rollback --latest is idempotent when invoked again.
    rb_latest = runner_cli.invoke(cli.app, ["rollback", "--latest", "--force"])
    assert rb_latest.exit_code == 0, rb_latest.output


def test_cli_fix_no_watchdog_warns_and_allows_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_runner = _make_apply_runner(watchdog_succeeds=False)
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)

    monkeypatch.setattr(cli, "_is_root", lambda: True)
    monkeypatch.setattr(
        cli,
        "_build_default_context",
        lambda: make_test_context(runner=fake_runner, fs=_scan_fs()),
    )
    monkeypatch.setattr(
        cli,
        "_build_safety_manager",
        lambda ctx, watchdog_timeout=60: LocalSafetyManager(
            fs=wfs,
            runner=ctx.runner,
            ssh_connection=ctx.host.ssh_connection,
            session=ctx.host.session,
            watchdog_timeout=watchdog_timeout,
        ),
    )

    res = runner_cli.invoke(cli.app, ["fix", "--rule", "ssh.hardening", "--no-watchdog"])
    assert res.exit_code == 0, res.output
    assert "[WARN]" in res.stdout
    assert wfs.exists(SSHD_DROPIN_PATH)
    # Without a watchdog timer, snapshot is marked confirmed so future applies are not blocked.
    safety = LocalSafetyManager(fs=wfs, runner=fake_runner)
    assert safety.list_snapshots()[0].state == "confirmed"


def test_cli_confirm_uses_proc_ancestor_session_when_sudo_strips_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from wargline.core.context import SystemContext

    fake_runner = _make_apply_runner()
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)

    def _make_proc_fs(client_port: int, sshd_pid: int, audit_sid: int) -> FakeFileSystem:
        base = _scan_fs()
        base.files.update(
            {
                "/etc/hostname": "srv01\n",
                "/etc/os-release": 'ID=ubuntu\nVERSION_ID="24.04"\n',
                "/proc/self/stat": "900 (python3) S 800 900 900 0 -1\n",
                "/proc/self/sessionid": f"{audit_sid}\n",
                "/proc/800/stat": "800 (sudo) S 700 800 800 0 -1\n",
                "/proc/800/environ": "USER=root\x00SUDO_USER=ops\x00",
                "/proc/700/stat": f"700 (bash) S {sshd_pid} 700 700 0 -1\n",
                "/proc/700/environ": (
                    f"SSH_CONNECTION=192.0.2.42 {client_port} 198.51.100.10 22\x00"
                ),
                f"/proc/{sshd_pid}/stat": f"{sshd_pid} (sshd-session) S 1 {sshd_pid} {sshd_pid}\n",
                "/proc/1/stat": "1 (systemd) S 0 1 1 0 -1\n",
            }
        )
        return base

    session_params: dict[str, int] = {"port": 55100, "sshd_pid": 200, "audit_sid": 42}

    def _build_ctx() -> SystemContext:
        # Environment intentionally omits SSH_CONNECTION (stock sudo Defaults env_reset).
        return SystemContext.collect(
            runner=fake_runner,
            fs=_make_proc_fs(
                session_params["port"], session_params["sshd_pid"], session_params["audit_sid"]
            ),
            env={"USER": "root", "SUDO_USER": "ops"},
            kernel="6.8.0",
            is_root=True,
        )

    monkeypatch.setattr(cli, "_is_root", lambda: True)
    monkeypatch.setattr(cli, "_build_default_context", _build_ctx)
    monkeypatch.setattr(
        cli,
        "_build_safety_manager",
        lambda ctx, watchdog_timeout=60: LocalSafetyManager(
            fs=wfs,
            runner=ctx.runner,
            session=ctx.host.session,
            watchdog_timeout=watchdog_timeout,
        ),
    )

    fix_res = runner_cli.invoke(cli.app, ["fix", "--rule", "ssh.hardening"])
    assert fix_res.exit_code == 0, fix_res.output
    safety = LocalSafetyManager(fs=wfs, runner=fake_runner)
    manifest = safety.list_snapshots()[0]
    assert manifest.session.kind == "ssh"
    assert manifest.session.ssh_connection == "192.0.2.42 55100 198.51.100.10 22"
    assert manifest.session.sshd_pid == 200
    assert manifest.session.audit_session_id == 42
    assert manifest.service_name == "ssh"
    assert ["systemctl", "try-reload-or-restart", "ssh"] in fake_runner.calls

    # Same session (even with stripped env) is refused.
    same_res = runner_cli.invoke(cli.app, ["confirm", manifest.snapshot_id])
    assert same_res.exit_code == 1
    assert "same SSH session" in same_res.output

    # New SSH session succeeds.
    session_params.update({"port": 55222, "sshd_pid": 201, "audit_sid": 43})
    new_res = runner_cli.invoke(cli.app, ["confirm", manifest.snapshot_id])
    assert new_res.exit_code == 0, new_res.output
    assert safety.load_snapshot(manifest.snapshot_id).state == "confirmed"


def test_cli_confirm_unresolved_sudo_requires_console_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from wargline.core.context import SystemContext

    fake_runner = _make_apply_runner()
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)

    def _build_ctx() -> SystemContext:
        # SUDO_USER set, no SSH_CONNECTION anywhere, no sshd ancestor -> unresolved.
        fs = _scan_fs()
        fs.files.update(
            {
                "/etc/hostname": "srv01\n",
                "/proc/self/stat": "900 (python3) S 800 900 900 0 -1\n",
                "/proc/800/stat": "800 (sudo) S 1 800 800 0 -1\n",
                "/proc/1/stat": "1 (systemd) S 0 1 1 0 -1\n",
            }
        )
        return SystemContext.collect(
            runner=fake_runner,
            fs=fs,
            env={"USER": "root", "SUDO_USER": "ops"},
            kernel="6.8.0",
            is_root=True,
        )

    monkeypatch.setattr(cli, "_is_root", lambda: True)
    monkeypatch.setattr(cli, "_build_default_context", _build_ctx)
    monkeypatch.setattr(
        cli,
        "_build_safety_manager",
        lambda ctx, watchdog_timeout=60: LocalSafetyManager(
            fs=wfs,
            runner=ctx.runner,
            session=ctx.host.session,
            watchdog_timeout=watchdog_timeout,
        ),
    )

    fix_res = runner_cli.invoke(cli.app, ["fix", "--rule", "ssh.hardening"])
    assert fix_res.exit_code == 0, fix_res.output
    safety = LocalSafetyManager(fs=wfs, runner=fake_runner)
    snap_id = safety.list_snapshots()[0].snapshot_id
    assert safety.load_snapshot(snap_id).session.kind == "unresolved"

    # Without --console, confirm refuses.
    refused = runner_cli.invoke(cli.app, ["confirm", snap_id])
    assert refused.exit_code == 1
    assert "--console" in refused.output

    # With --console, confirm succeeds.
    allowed = runner_cli.invoke(cli.app, ["confirm", snap_id, "--console"])
    assert allowed.exit_code == 0, allowed.output
    assert safety.load_snapshot(snap_id).state == "confirmed"


def test_cli_confirm_and_rollback_acquire_operation_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from wargline.core.models import RollbackResult, SafetyManager
    from wargline.core.registry import RuleRegistry
    from wargline.core.safety import LOCK_FILE_PATH, ApplyLockError

    apply_ssh = "192.0.2.42 55100 198.51.100.10 22"
    new_ssh = "192.0.2.42 55250 198.51.100.10 22"
    fake_runner = _make_apply_runner()
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    current_ssh: dict[str, str | None] = {"value": apply_ssh}

    monkeypatch.setattr(cli, "_is_root", lambda: True)
    monkeypatch.setattr(
        cli,
        "_build_default_context",
        lambda: make_test_context(
            runner=fake_runner, fs=_scan_fs(), ssh_connection=current_ssh["value"]
        ),
    )
    monkeypatch.setattr(
        cli,
        "_build_safety_manager",
        lambda ctx, watchdog_timeout=60: LocalSafetyManager(
            fs=wfs,
            runner=ctx.runner,
            session=ctx.host.session,
            watchdog_timeout=watchdog_timeout,
            lock_timeout=0.05,
            poll_interval=0.01,
        ),
    )

    fix_res = runner_cli.invoke(cli.app, ["fix", "--rule", "ssh.hardening"])
    assert fix_res.exit_code == 0, fix_res.output
    holder = LocalSafetyManager(fs=wfs, runner=fake_runner, lock_timeout=0.05, poll_interval=0.01)
    snap_id = holder.list_snapshots()[0].snapshot_id

    # Holding operation_lock blocks `cli.confirm` and `cli.rollback`.
    current_ssh["value"] = new_ssh
    with holder.operation_lock():
        confirm_blocked = runner_cli.invoke(cli.app, ["confirm", snap_id])
        assert confirm_blocked.exit_code == 1
        assert "Timed out" in confirm_blocked.output
        assert holder.load_snapshot(snap_id).state == "armed"

        rollback_blocked = runner_cli.invoke(
            cli.app, ["rollback", "--snapshot", snap_id, "--force"]
        )
        assert rollback_blocked.exit_code == 1
        assert "Timed out" in rollback_blocked.output
        assert holder.load_snapshot(snap_id).state == "armed"

    # Prove `cli.rollback` itself holds operation_lock while invoking rule.rollback,
    # even when the rule implementation does not acquire the lock internally.
    probe_fs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    lock_held_in_rule: dict[str, bool] = {"held": False}

    class _LockProbingRule:
        rule_id = "ssh.hardening"

        def rollback(self, sid: str, safety: SafetyManager) -> RollbackResult:
            del safety
            try:
                with probe_fs.acquire_lock(LOCK_FILE_PATH, blocking=False):
                    lock_held_in_rule["held"] = False
            except ApplyLockError:
                lock_held_in_rule["held"] = True
            return RollbackResult(snapshot_id=sid, success=True, message="probed")

    class _ProbingRegistry(RuleRegistry):
        def __contains__(self, rule_id: object) -> bool:
            return rule_id == "ssh.hardening"

        def get(self, rule_id: str) -> object:  # type: ignore[override]
            assert rule_id == "ssh.hardening"
            return _LockProbingRule()

    monkeypatch.setattr(RuleRegistry, "discover", classmethod(lambda cls: _ProbingRegistry()))
    rb_res = runner_cli.invoke(cli.app, ["rollback", "--snapshot", snap_id, "--force"])
    assert rb_res.exit_code == 0, rb_res.output
    assert lock_held_in_rule["held"] is True


def test_cli_scan_reports_stale_armed_snapshots_with_rollback_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from datetime import UTC, datetime, timedelta

    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    old_time = datetime.now(UTC) - timedelta(seconds=120)
    fake_runner = FakeCommandRunner(
        responses={
            ("sshd", "-T"): CommandResult(
                argv=["sshd", "-T"],
                returncode=0,
                stdout=read_fixture("sshd_T_hardened.txt"),
            ),
        }
    )
    safety = LocalSafetyManager(
        fs=wfs,
        runner=fake_runner,
        watchdog_timeout=60,
        clock=lambda: old_time,
    )
    stale_id = safety.create_snapshot("ssh.hardening", [SSHD_DROPIN_PATH], service_name="ssh")

    monkeypatch.setattr(cli, "_is_root", lambda: True)
    monkeypatch.setattr(
        cli,
        "_build_default_context",
        lambda: make_test_context(runner=fake_runner, fs=_scan_fs(), is_root=True),
    )
    monkeypatch.setattr(
        cli,
        "_build_safety_manager",
        lambda ctx, watchdog_timeout=60: LocalSafetyManager(
            fs=wfs,
            runner=ctx.runner,
            watchdog_timeout=watchdog_timeout,
        ),
    )

    res = runner_cli.invoke(cli.app, ["scan", "--format", "json", "--rule", "ssh.hardening"])
    assert res.exit_code == 0, res.output
    report = ScanReport.model_validate_json(res.stdout)
    assert any(
        stale_id in w and f"wargline rollback --snapshot {stale_id}" in w for w in report.warnings
    )


def test_cli_fix_dry_run_no_watchdog_marks_arm_command_continue_if_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_runner = _make_apply_runner()
    fake_ctx = make_test_context(runner=fake_runner, fs=_scan_fs())
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)

    monkeypatch.setattr(cli, "_is_root", lambda: True)
    monkeypatch.setattr(cli, "_build_default_context", lambda: fake_ctx)
    monkeypatch.setattr(
        cli,
        "_build_safety_manager",
        lambda ctx, watchdog_timeout=60: LocalSafetyManager(
            fs=wfs,
            runner=ctx.runner,
            ssh_connection=ctx.host.ssh_connection,
            session=ctx.host.session,
            watchdog_timeout=watchdog_timeout,
        ),
    )

    result = runner_cli.invoke(
        cli.app,
        [
            "fix",
            "--rule",
            "ssh.hardening",
            "--dry-run",
            "--format",
            "json",
            "--no-watchdog",
            "--timeout",
            "90",
        ],
    )
    assert result.exit_code == 0, result.output
    preview = DiffPreview.model_validate_json(result.stdout)
    assert any(
        argv[0] == "systemd-run" and "--on-active=90s" in argv for argv in preview.command_argvs
    )
    assert any(
        cmd.startswith("systemd-run ") and "continue if unavailable" in cmd
        for cmd in preview.commands
    )
    assert any("continue if unavailable" in w for w in preview.warnings)


def test_cli_scan_default_text_sarif_redact_repeatable_filters_and_exit_codes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from wargline.core.registry import RuleRegistry

    fake_runner = FakeCommandRunner(
        responses={
            ("sshd", "-T"): CommandResult(
                argv=["sshd", "-T"],
                returncode=0,
                stdout=read_fixture("sshd_T_insecure.txt"),
            ),
            _JOURNALCTL_CMD: CommandResult(
                argv=list(_JOURNALCTL_CMD),
                returncode=0,
                stdout=read_fixture("journalctl_ssh_24h.txt"),
            ),
        }
    )
    fake_ctx = make_test_context(
        runner=fake_runner, fs=_scan_fs(), is_root=False, effective_user="ops", sudo_user=None
    )
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    monkeypatch.setattr(cli, "_build_default_context", lambda: fake_ctx)

    # Default format is text and exit code is 0.
    text_res = runner_cli.invoke(
        cli.app,
        ["scan", "--layer", "access", "--layer", "system", "--lang", "zz"],
    )
    assert text_res.exit_code == 0, text_res.output
    assert "Host: srv01" in text_res.stdout
    assert "== Layer: access ==" in text_res.stdout
    assert "== Layer: system ==" in text_res.stdout
    assert "Unknown locale 'zz'" in text_res.stdout

    # SARIF output with --redact removes host/user/IPs.
    sarif_res = runner_cli.invoke(
        cli.app,
        ["scan", "--format", "sarif", "--rule", "ssh.hardening", "--redact"],
    )
    assert sarif_res.exit_code == 0, sarif_res.output
    sarif_doc = json.loads(sarif_res.stdout)
    assert sarif_doc["version"] == "2.1.0"
    assert "srv01" not in sarif_res.stdout
    assert "192.0.2.42" not in sarif_res.stdout

    # Exit code 1 when --fail-on threshold is reached (strictly above and exact boundary).
    fail_res = runner_cli.invoke(
        cli.app,
        ["scan", "--format", "json", "--rule", "ssh.hardening", "--fail-on", "high"],
    )
    assert fail_res.exit_code == 1

    fail_exact_crit = runner_cli.invoke(
        cli.app,
        ["scan", "--format", "json", "--rule", "ssh.hardening", "--fail-on", "critical"],
    )
    assert fail_exact_crit.exit_code == 1

    fail_exact_info = runner_cli.invoke(
        cli.app,
        ["scan", "--format", "json", "--rule", "system.sudoers_audit", "--fail-on", "info"],
    )
    assert fail_exact_info.exit_code == 1

    # Exit code 0 when --fail-on threshold is not reached (info finding vs low/high threshold).
    ok_low_res = runner_cli.invoke(
        cli.app,
        ["scan", "--format", "json", "--rule", "system.sudoers_audit", "--fail-on", "low"],
    )
    assert ok_low_res.exit_code == 0

    ok_res = runner_cli.invoke(
        cli.app,
        ["scan", "--format", "json", "--rule", "system.sudoers_audit", "--fail-on", "high"],
    )
    assert ok_res.exit_code == 0

    # Exit code 3 when a rule errors and --fail-on is not reached; exit code 1 when both happen.
    real_registry = RuleRegistry.discover()
    ssh_rule = real_registry.get("ssh.hardening")
    sudo_rule = real_registry.get("system.sudoers_audit")
    monkeypatch.setattr(
        sudo_rule, "detect", lambda ctx: (_ for _ in ()).throw(RuntimeError("boom"))
    )
    monkeypatch.setattr(RuleRegistry, "discover", classmethod(lambda cls: real_registry))
    assert ssh_rule.rule_id == "ssh.hardening"

    err_only = runner_cli.invoke(
        cli.app,
        ["scan", "--format", "json", "--rule", "system.sudoers_audit"],
    )
    assert err_only.exit_code == 3
    err_report = ScanReport.model_validate_json(err_only.stdout)
    assert err_report.errors == {"system.sudoers_audit": "boom"}

    both_fail_and_err = runner_cli.invoke(
        cli.app,
        [
            "scan",
            "--format",
            "json",
            "--rule",
            "ssh.hardening",
            "--rule",
            "system.sudoers_audit",
            "--fail-on",
            "high",
        ],
    )
    assert both_fail_and_err.exit_code == 1


def test_cli_fix_wizard_routing_tty_non_interactive_and_missing_textual(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import builtins
    import sys

    launched: list[tuple[object, object]] = []
    fake_runner = _make_apply_runner()
    fake_ctx = make_test_context(runner=fake_runner, fs=_scan_fs())

    monkeypatch.setattr(cli, "_is_root", lambda: True)
    monkeypatch.setattr(cli, "_build_default_context", lambda: fake_ctx)

    # 1. TTY without --rule and without --non-interactive opens the wizard.
    import wargline.tui as tui_mod

    monkeypatch.setattr(cli, "_is_interactive_tty", lambda: True)
    monkeypatch.setattr(
        tui_mod,
        "run_wizard",
        lambda engine, options=None, lang="en": launched.append((engine, options)),
    )
    tty_res = runner_cli.invoke(cli.app, ["fix", "--timeout", "45"])
    assert tty_res.exit_code == 0, tty_res.output
    assert len(launched) == 1
    assert launched[0][1].watchdog_timeout == 45  # type: ignore[attr-defined]

    # 2. --non-interactive without --rule does not open the wizard and exits 2.
    launched.clear()
    non_int_res = runner_cli.invoke(cli.app, ["fix", "--non-interactive"])
    assert non_int_res.exit_code == 2
    assert launched == []

    # 3. No TTY without --rule does not open the wizard and exits 2.
    monkeypatch.setattr(cli, "_is_interactive_tty", lambda: False)
    no_tty_res = runner_cli.invoke(cli.app, ["fix"])
    assert no_tty_res.exit_code == 2
    assert launched == []

    # 4. Missing textual on TTY fix prints install hint to stderr and exits 2.
    monkeypatch.setattr(cli, "_is_interactive_tty", lambda: True)
    real_import = builtins.__import__

    def _block_textual(
        name: str,
        globals_: object = None,
        locals_: object = None,
        fromlist: tuple[str, ...] = (),
        level: int = 0,
    ) -> object:
        if name == "textual" or name.startswith("textual.") or name == "wargline.tui":
            raise ModuleNotFoundError("No module named 'textual'")
        return real_import(name, globals_, locals_, fromlist, level)  # type: ignore[arg-type]

    for mod_name in [k for k in list(sys.modules) if k == "textual" or k.startswith("textual.")]:
        monkeypatch.delitem(sys.modules, mod_name, raising=False)
    monkeypatch.delitem(sys.modules, "wargline.tui", raising=False)
    monkeypatch.setattr(builtins, "__import__", _block_textual)

    missing_res = runner_cli.invoke(cli.app, ["fix"])
    assert missing_res.exit_code == 2
    assert "pip install 'wargline[tui]'" in missing_res.output


def test_cli_scan_and_noninteractive_fix_work_without_textual_installed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import builtins
    import sys

    real_import = builtins.__import__

    def _block_textual(
        name: str,
        globals_: object = None,
        locals_: object = None,
        fromlist: tuple[str, ...] = (),
        level: int = 0,
    ) -> object:
        if name == "textual" or name.startswith("textual.") or name == "wargline.tui":
            raise ModuleNotFoundError("No module named 'textual'")
        return real_import(name, globals_, locals_, fromlist, level)  # type: ignore[arg-type]

    for mod_name in [k for k in list(sys.modules) if k == "textual" or k.startswith("textual.")]:
        monkeypatch.delitem(sys.modules, mod_name, raising=False)
    monkeypatch.delitem(sys.modules, "wargline.tui", raising=False)
    monkeypatch.setattr(builtins, "__import__", _block_textual)

    fake_runner = _make_apply_runner()
    fake_ctx = make_test_context(runner=fake_runner, fs=_scan_fs())
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    monkeypatch.setattr(cli, "_is_root", lambda: True)
    monkeypatch.setattr(cli, "_build_default_context", lambda: fake_ctx)
    monkeypatch.setattr(
        cli,
        "_build_safety_manager",
        lambda ctx, watchdog_timeout=60: LocalSafetyManager(
            fs=wfs,
            runner=ctx.runner,
            ssh_connection=ctx.host.ssh_connection,
            session=ctx.host.session,
            watchdog_timeout=watchdog_timeout,
        ),
    )

    scan_res = runner_cli.invoke(cli.app, ["scan", "--format", "json", "--rule", "ssh.hardening"])
    assert scan_res.exit_code == 0, scan_res.output
    report = ScanReport.model_validate_json(scan_res.stdout)
    assert report.findings[0].rule_id == "ssh.hardening"

    dry_res = runner_cli.invoke(cli.app, ["fix", "--rule", "ssh.hardening", "--dry-run"])
    assert dry_res.exit_code == 0, dry_res.output
    assert "Preview: ssh.hardening" in dry_res.stdout

    apply_res = runner_cli.invoke(cli.app, ["fix", "--rule", "ssh.hardening", "--non-interactive"])
    assert apply_res.exit_code == 0, apply_res.output
    assert "sudo " in apply_res.stdout
    assert "wargline confirm " in apply_res.stdout


def test_cli_self_test_is_hidden_from_help() -> None:
    help_res = runner_cli.invoke(cli.app, ["--help"])
    assert help_res.exit_code == 0, help_res.output
    assert "--self-test" not in help_res.stdout
    assert "self-test" not in help_res.stdout.lower()


def test_cli_self_test_runs_without_root_and_reports_each_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "_is_root", lambda: False)

    def _forbidden_context() -> object:
        raise AssertionError("--self-test must not collect real host context")

    monkeypatch.setattr(cli, "_build_default_context", _forbidden_context)

    res = runner_cli.invoke(cli.app, ["--self-test"])
    assert res.exit_code == 0, res.output
    lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    assert len(lines) == 5
    assert all(line.startswith("[OK] ") for line in lines)
    assert any("rules:" in line for line in lines)
    assert any(
        "imports:" in line and "wargline.tui" in line and "wargline.mcp.server" in line
        for line in lines
    )
    assert any("locales:" in line and "en.yaml" in line for line in lines)
    assert any(
        "data:" in line and "high_risk_ports.yaml" in line and "gtfobins_sudo.yaml" in line
        for line in lines
    )
    assert any("tui:" in line and "headless" in line for line in lines)


def test_cli_self_test_exits_1_on_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        cli,
        "run_self_test",
        lambda: (_ for _ in ()).throw(RuntimeError("missing locale en.yaml")),
    )
    res = runner_cli.invoke(cli.app, ["--self-test"])
    assert res.exit_code == 1
    assert "[FAIL]" in res.output
    assert "missing locale en.yaml" in res.output


def test_cli_self_test_fails_when_registry_missing_expected_rules(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from wargline.core.registry import RuleRegistry
    from wargline.rules.sudoers_audit import SudoersAuditRule

    partial_registry = RuleRegistry()
    partial_registry.register(SudoersAuditRule())
    monkeypatch.setattr(RuleRegistry, "discover", classmethod(lambda cls: partial_registry))

    res = runner_cli.invoke(cli.app, ["--self-test"])
    assert res.exit_code == 1, res.output
    assert "[FAIL]" in res.output
    assert "rules:" in res.output


def test_cli_self_test_fails_when_registry_has_unexpected_extra_rule(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from typing import ClassVar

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

    class _ExtraRule(BaseRule):
        rule_id: ClassVar[str] = "system.unexpected_extra"
        layer: ClassVar[Layer] = "system"
        severity: ClassVar[Severity] = "low"
        mitre_attack: ClassVar[list[str]] = []
        requires_deadman_switch: ClassVar[bool] = False
        blast_radius: ClassVar[BlastRadius] = BlastRadius(notes_key="stub")

        def detect(self, ctx: object) -> Finding | None:
            del ctx
            return None

        def explain(self, finding: Finding, lang: str = "en") -> Explanation:
            raise NotImplementedError

        def preview(
            self,
            ctx: object,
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
            ctx: object,
            finding: Finding,
            safety: SafetyManager,
            *,
            allow_no_watchdog: bool = False,
        ) -> ApplyResult:
            del ctx, finding, safety, allow_no_watchdog
            raise NotImplementedError

        def rollback(self, snapshot_id: str, safety: SafetyManager) -> RollbackResult:
            raise NotImplementedError

    extra_registry = RuleRegistry.discover()
    extra_registry.register(_ExtraRule())
    monkeypatch.setattr(RuleRegistry, "discover", classmethod(lambda cls: extra_registry))

    res = runner_cli.invoke(cli.app, ["--self-test"])
    assert res.exit_code == 1, res.output
    assert "[FAIL]" in res.output
    assert "rules:" in res.output


def test_cli_global_no_color_removes_ansi_from_status_lines_and_preview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import wargline.formatters.text_fmt as text_fmt_mod

    fake_runner = _make_apply_runner()
    fake_ctx = make_test_context(runner=fake_runner, fs=_scan_fs())
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)

    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setattr(cli, "_is_root", lambda: True)
    monkeypatch.setattr(cli, "_build_default_context", lambda: fake_ctx)
    monkeypatch.setattr(
        cli,
        "_build_safety_manager",
        lambda ctx, watchdog_timeout=60: LocalSafetyManager(
            fs=wfs,
            runner=ctx.runner,
            ssh_connection=ctx.host.ssh_connection,
            session=ctx.host.session,
            watchdog_timeout=watchdog_timeout,
        ),
    )

    real_resolve = text_fmt_mod._resolve_color

    def _tty_resolve(*, color, is_tty, env, stream=None):  # type: ignore[no-untyped-def]
        return real_resolve(color=color, is_tty=True, env=env, stream=stream)

    monkeypatch.setattr(text_fmt_mod, "_resolve_color", _tty_resolve)
    import wargline.formatters.status as status_mod

    monkeypatch.setattr(status_mod, "_resolve_color", _tty_resolve)

    # Without --no-color on a TTY, preview and status lines include ANSI colors.
    colored_preview = runner_cli.invoke(
        cli.app, ["fix", "--rule", "ssh.hardening", "--dry-run", "--timeout", "60"]
    )
    assert colored_preview.exit_code == 0, colored_preview.output
    assert "\x1b[" in colored_preview.stdout

    # With --no-color, preview has no ANSI codes.
    plain_preview = runner_cli.invoke(
        cli.app, ["--no-color", "fix", "--rule", "ssh.hardening", "--dry-run", "--timeout", "60"]
    )
    assert plain_preview.exit_code == 0, plain_preview.output
    assert "\x1b[" not in plain_preview.output
    assert "Preview: ssh.hardening [READY]" in plain_preview.stdout

    # With --no-color, error status line has no ANSI codes.
    plain_fail = runner_cli.invoke(cli.app, ["--no-color", "fix", "--rule", "no.such.rule"])
    assert plain_fail.exit_code == 2
    assert "[FAIL]" in plain_fail.output
    assert "\x1b[" not in plain_fail.output

    # With --no-color, non-interactive apply status lines and high-risk notice have no ANSI codes.
    plain_apply = runner_cli.invoke(
        cli.app,
        ["--no-color", "fix", "--rule", "ssh.hardening", "--non-interactive", "--timeout", "60"],
    )
    assert plain_apply.exit_code == 0, plain_apply.output
    assert "\x1b[" not in plain_apply.output
    assert "Session disruption risk" in plain_apply.stdout
    assert "[OK]" in plain_apply.stdout
    assert "[WARN]" in plain_apply.stdout


def test_cli_global_lang_help_scan_override_and_wizard_lang(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import wargline.i18n as i18n_mod
    import wargline.tui as tui_mod

    i18n_mod.clear_locale_cache()
    locales_dir = tmp_path / "locales"
    locales_dir.mkdir()
    en_text = (Path(__file__).resolve().parents[2] / "locales" / "en.yaml").read_text(
        encoding="utf-8"
    )
    (locales_dir / "en.yaml").write_text(en_text, encoding="utf-8")
    (locales_dir / "tr.yaml").write_text(
        "meta:\n  lang: tr\n"
        "cli:\n"
        "  common:\n"
        "    unknown_rule: 'Bilinmeyen kural kimliği: {rule_id}'\n"
        "preview:\n"
        "  warnings_header: 'Uyar\u0131lar:'\n"
        "  errors_header: 'Hatalar:'\n"
        "rules:\n"
        "  ssh_hardening:\n"
        "    title: 'OpenSSH arka plan program\u0131 sertleştirmesi'\n"
        "    risk: 'Risk'\n"
        "    evidence_summary: >-\n"
        "      Özet {issue_count} {settings} {telemetry_summary} {preflight_summary}\n"
        "    remediation_overview: 'Düzeltme özeti'\n"
        "    blast_radius: 'Etki alan\u0131'\n"
        "    telemetry_available: >-\n"
        "      {failed_connections}/{failed_auth_events}/{unique_ips}/{source}\n"
        "    telemetry_unavailable: 'yok ({reason})'\n"
        "    preflight_ok: 'haz\u0131r ({users})'\n"
        "    preflight_blocked: 'engelli ({reason})'\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(i18n_mod, "_find_locales_dir", lambda: locales_dir)

    # WARGLINE_LANG is documented in --help.
    help_res = runner_cli.invoke(cli.app, ["--help"])
    assert help_res.exit_code == 0, help_res.output
    # Typer forces color under GITHUB_ACTIONS, so strip ANSI before matching option names.
    help_text = re.sub(r"\x1b\[[0-9;]*m", "", help_res.stdout)
    assert "WARGLINE_LANG" in help_text
    assert "--lang" in help_text
    assert "--no-color" in help_text

    # Global --lang localizes CLI status messages.
    monkeypatch.setattr(cli, "_is_root", lambda: True)
    bad_rule = runner_cli.invoke(cli.app, ["--lang", "tr", "fix", "--rule", "no.such.rule"])
    assert bad_rule.exit_code == 2
    assert "Bilinmeyen kural kimliği: no.such.rule" in bad_rule.output

    # scan --lang overrides global --lang; JSON stays English even under WARGLINE_LANG=tr.
    fake_runner = FakeCommandRunner(
        responses={
            ("sshd", "-T"): CommandResult(
                argv=["sshd", "-T"],
                returncode=0,
                stdout=read_fixture("sshd_T_insecure.txt"),
            ),
            _JOURNALCTL_CMD: CommandResult(
                argv=list(_JOURNALCTL_CMD),
                returncode=0,
                stdout=read_fixture("journalctl_ssh_24h.txt"),
            ),
        }
    )
    fake_ctx = make_test_context(
        runner=fake_runner, fs=_scan_fs(), is_root=False, effective_user="ops", sudo_user=None
    )
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    monkeypatch.setattr(cli, "_build_default_context", lambda: fake_ctx)
    monkeypatch.setenv("WARGLINE_LANG", "tr")

    tr_scan = runner_cli.invoke(cli.app, ["scan", "--rule", "ssh.hardening"])
    assert tr_scan.exit_code == 0, tr_scan.output
    assert "Düzeltme özeti" in tr_scan.stdout

    en_override = runner_cli.invoke(
        cli.app, ["--lang", "tr", "scan", "--rule", "ssh.hardening", "--lang", "en"]
    )
    assert en_override.exit_code == 0, en_override.output
    assert "Write an OpenSSH drop-in file" in en_override.stdout

    json_scan = runner_cli.invoke(cli.app, ["scan", "--format", "json", "--rule", "ssh.hardening"])
    assert json_scan.exit_code == 0, json_scan.output
    assert "\x1b[" not in json_scan.stdout
    parsed_json = ScanReport.model_validate_json(json_scan.stdout)
    assert parsed_json.lang == "en"
    assert parsed_json.findings[0].explanation is not None
    assert "OpenSSH drop-in" in parsed_json.findings[0].explanation.remediation_overview

    # Explicit global --lang on JSON localizes rule copy.
    explicit_json_scan = runner_cli.invoke(
        cli.app, ["--lang", "tr", "scan", "--format", "json", "--rule", "ssh.hardening"]
    )
    assert explicit_json_scan.exit_code == 0, explicit_json_scan.output
    parsed_explicit = ScanReport.model_validate_json(explicit_json_scan.stdout)
    assert parsed_explicit.lang == "tr"
    assert parsed_explicit.findings[0].explanation is not None
    assert "Düzeltme özeti" in parsed_explicit.findings[0].explanation.remediation_overview

    # TUI wizard receives the resolved language.
    captured_langs: list[str] = []
    monkeypatch.setattr(cli, "_is_interactive_tty", lambda: True)
    monkeypatch.setattr(
        tui_mod,
        "run_wizard",
        lambda engine, options=None, lang="en": captured_langs.append(lang),
    )
    wiz_res = runner_cli.invoke(cli.app, ["fix"])
    assert wiz_res.exit_code == 0, wiz_res.output
    assert captured_langs == ["tr"]


def test_cli_machine_outputs_and_exports_have_no_ansi_when_color_forced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setenv("CLICOLOR_FORCE", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)

    fake_runner = FakeCommandRunner(
        responses={
            ("sshd", "-T"): CommandResult(
                argv=["sshd", "-T"],
                returncode=0,
                stdout=read_fixture("sshd_T_insecure.txt"),
            ),
            _JOURNALCTL_CMD: CommandResult(
                argv=list(_JOURNALCTL_CMD),
                returncode=0,
                stdout=read_fixture("journalctl_ssh_24h.txt"),
            ),
        }
    )
    fake_ctx = make_test_context(
        runner=fake_runner, fs=_scan_fs(), is_root=False, effective_user="ops", sudo_user=None
    )
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    monkeypatch.setattr(cli, "_build_default_context", lambda: fake_ctx)

    for args in (
        ["scan", "--format", "json", "--rule", "ssh.hardening"],
        ["scan", "--format", "sarif", "--rule", "ssh.hardening"],
        ["export", "--format", "bash"],
        ["export", "--format", "ansible"],
    ):
        res = runner_cli.invoke(cli.app, args)
        assert res.exit_code == 0, res.output
        assert "\x1b[" not in res.stdout


def test_cli_self_test_loads_every_catalog_in_locales_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import wargline.i18n as i18n_mod

    i18n_mod.clear_locale_cache()
    en_text = (Path(__file__).resolve().parents[2] / "locales" / "en.yaml").read_text(
        encoding="utf-8"
    )
    (tmp_path / "en.yaml").write_text(en_text, encoding="utf-8")
    (tmp_path / "tr.yaml").write_text(en_text.replace("lang: en", "lang: tr", 1), encoding="utf-8")
    monkeypatch.setattr(cli, "_find_locales_dir", lambda: tmp_path)
    monkeypatch.setattr(i18n_mod, "_find_locales_dir", lambda: tmp_path)

    res = runner_cli.invoke(cli.app, ["--self-test"])
    assert res.exit_code == 0, res.output
    assert any("en.yaml" in line and "tr.yaml" in line for line in res.stdout.splitlines())


def test_cli_machine_formats_localize_only_on_explicit_lang_and_warn_in_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import wargline.i18n as i18n_mod

    i18n_mod.clear_locale_cache()
    locales_dir = tmp_path / "locales"
    locales_dir.mkdir()
    en_text = (Path(__file__).resolve().parents[2] / "locales" / "en.yaml").read_text(
        encoding="utf-8"
    )
    (locales_dir / "en.yaml").write_text(en_text, encoding="utf-8")
    (locales_dir / "xx.yaml").write_text(
        "meta:\n  lang: xx\n"
        "rules:\n"
        "  ssh_hardening:\n"
        "    title: 'XX SSH Title'\n"
        "    risk: 'XX SSH Risk Copy'\n"
        "    evidence_summary: 'XX Evidence {issue_count}'\n"
        "    remediation_overview: 'XX Remediation Copy'\n"
        "    blast_radius: 'XX Blast Radius'\n"
        "    telemetry_available: >-\n"
        "      {failed_connections}/{failed_auth_events}/{unique_ips}/{source}\n"
        "    telemetry_unavailable: 'xx-none ({reason})'\n"
        "    preflight_ok: 'xx-ok ({users})'\n"
        "    preflight_blocked: 'xx-blocked ({reason})'\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(i18n_mod, "_find_locales_dir", lambda: locales_dir)

    fake_runner = FakeCommandRunner(
        responses={
            ("sshd", "-T"): CommandResult(
                argv=["sshd", "-T"],
                returncode=0,
                stdout=read_fixture("sshd_T_insecure.txt"),
            ),
            _JOURNALCTL_CMD: CommandResult(
                argv=list(_JOURNALCTL_CMD),
                returncode=0,
                stdout=read_fixture("journalctl_ssh_24h.txt"),
            ),
        }
    )
    fake_ctx = make_test_context(
        runner=fake_runner, fs=_scan_fs(), is_root=False, effective_user="ops", sudo_user=None
    )
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    monkeypatch.setattr(cli, "_build_default_context", lambda: fake_ctx)
    for var in ("WARGLINE_LANG", "LC_ALL", "LC_MESSAGES", "LANG"):
        monkeypatch.delenv(var, raising=False)

    # Explicit scan --lang xx --format json localizes rule copy.
    scan_xx_json = runner_cli.invoke(
        cli.app, ["scan", "--lang", "xx", "--format", "json", "--rule", "ssh.hardening"]
    )
    assert scan_xx_json.exit_code == 0, scan_xx_json.output
    rep_scan_xx = ScanReport.model_validate_json(scan_xx_json.stdout)
    assert rep_scan_xx.lang == "xx"
    assert rep_scan_xx.warnings == []
    assert rep_scan_xx.findings[0].explanation is not None
    assert rep_scan_xx.findings[0].explanation.remediation_overview == "XX Remediation Copy"
    assert rep_scan_xx.findings[0].explanation.risk == "XX SSH Risk Copy"

    # Global --lang xx scan --format json localizes rule copy too.
    global_xx_json = runner_cli.invoke(
        cli.app, ["--lang", "xx", "scan", "--format", "json", "--rule", "ssh.hardening"]
    )
    assert global_xx_json.exit_code == 0, global_xx_json.output
    rep_global_xx = ScanReport.model_validate_json(global_xx_json.stdout)
    assert rep_global_xx.lang == "xx"
    assert rep_global_xx.warnings == []
    assert rep_global_xx.findings[0].explanation is not None
    assert rep_global_xx.findings[0].explanation.remediation_overview == "XX Remediation Copy"

    # Explicit scan --lang xx --format sarif localizes SARIF rule copy.
    scan_xx_sarif = runner_cli.invoke(
        cli.app, ["scan", "--lang", "xx", "--format", "sarif", "--rule", "ssh.hardening"]
    )
    assert scan_xx_sarif.exit_code == 0, scan_xx_sarif.output
    sarif_xx = json.loads(scan_xx_sarif.stdout)
    assert sarif_xx["runs"][0]["tool"]["driver"]["rules"][0]["fullDescription"]["text"] == (
        "XX SSH Risk Copy"
    )

    # WARGLINE_LANG=xx does not affect JSON or SARIF.
    monkeypatch.setenv("WARGLINE_LANG", "xx")
    env_wl_json = runner_cli.invoke(
        cli.app, ["scan", "--format", "json", "--rule", "ssh.hardening"]
    )
    assert env_wl_json.exit_code == 0, env_wl_json.output
    rep_wl_json = ScanReport.model_validate_json(env_wl_json.stdout)
    assert rep_wl_json.lang == "en"
    assert rep_wl_json.findings[0].explanation is not None
    assert "OpenSSH drop-in" in rep_wl_json.findings[0].explanation.remediation_overview

    env_wl_sarif = runner_cli.invoke(
        cli.app, ["scan", "--format", "sarif", "--rule", "ssh.hardening"]
    )
    assert env_wl_sarif.exit_code == 0, env_wl_sarif.output
    sarif_wl = json.loads(env_wl_sarif.stdout)
    sarif_wl_desc = sarif_wl["runs"][0]["tool"]["driver"]["rules"][0]["fullDescription"]["text"]
    assert "XX SSH Risk Copy" not in sarif_wl_desc

    # LANG=xx_XX.UTF-8 does not affect JSON or SARIF.
    monkeypatch.delenv("WARGLINE_LANG", raising=False)
    monkeypatch.setenv("LANG", "xx_XX.UTF-8")
    env_lang_json = runner_cli.invoke(
        cli.app, ["scan", "--format", "json", "--rule", "ssh.hardening"]
    )
    assert env_lang_json.exit_code == 0, env_lang_json.output
    rep_lang_json = ScanReport.model_validate_json(env_lang_json.stdout)
    assert rep_lang_json.lang == "en"
    assert rep_lang_json.findings[0].explanation is not None
    assert "OpenSSH drop-in" in rep_lang_json.findings[0].explanation.remediation_overview

    env_lang_sarif = runner_cli.invoke(
        cli.app, ["scan", "--format", "sarif", "--rule", "ssh.hardening"]
    )
    assert env_lang_sarif.exit_code == 0, env_lang_sarif.output
    sarif_lang = json.loads(env_lang_sarif.stdout)
    sarif_lang_desc = sarif_lang["runs"][0]["tool"]["driver"]["rules"][0]["fullDescription"]["text"]
    assert "XX SSH Risk Copy" not in sarif_lang_desc

    # Unknown explicit code (scan or global) -> English plus warning in JSON warnings, not terminal.
    for argv in (
        ["scan", "--lang", "zz", "--format", "json", "--rule", "ssh.hardening"],
        ["--lang", "zz", "scan", "--format", "json", "--rule", "ssh.hardening"],
    ):
        unknown_res = runner_cli.invoke(cli.app, argv)
        assert unknown_res.exit_code == 0, unknown_res.output
        assert unknown_res.stderr == ""
        rep_unknown = ScanReport.model_validate_json(unknown_res.stdout)
        assert rep_unknown.lang == "en"
        assert any("zz" in w and "en" in w for w in rep_unknown.warnings)
        assert rep_unknown.findings[0].explanation is not None
        assert "OpenSSH drop-in" in rep_unknown.findings[0].explanation.remediation_overview

import hashlib
import os
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from conftest import FakeCommandRunner
from wargline.core.models import CommandResult, FileOperation, SafetyManager, SessionInfo
from wargline.core.safety import (
    SNAPSHOT_ID_PLACEHOLDER,
    ApplyLockError,
    ArmedSnapshotError,
    LocalSafetyManager,
    LocalWritableFileSystem,
    RuntimeRestoreError,
    SnapshotIntegrityError,
    UnsafePathError,
    build_deadman_arm_argv,
    build_execution_plan,
)

FIXED_NOW = datetime(2026, 11, 25, 18, 0, 0, tzinfo=UTC)
DROPIN_SSH = "/etc/ssh/sshd_config.d/00-wargline.conf"
DROPIN_SYSCTL = "/etc/sysctl.d/99-wargline.conf"


def _make_safety(
    tmp_path: Path,
    *,
    runner: FakeCommandRunner | None = None,
    ssh_connection: str | None = "192.0.2.42 55100 198.51.100.10 22",
    session: SessionInfo | None = None,
    python_executable: str | None = None,
    watchdog_timeout: int = 60,
    lock_timeout: float = 0.2,
    service_wait_timeout: float = 0.5,
    poll_interval: float = 0.01,
    now: datetime = FIXED_NOW,
) -> tuple[LocalSafetyManager, LocalWritableFileSystem]:
    fs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    safety = LocalSafetyManager(
        fs=fs,
        runner=runner or FakeCommandRunner(),
        ssh_connection=ssh_connection if session is None else None,
        session=session,
        python_executable=python_executable,
        watchdog_timeout=watchdog_timeout,
        lock_timeout=lock_timeout,
        service_wait_timeout=service_wait_timeout,
        poll_interval=poll_interval,
        clock=lambda: now,
    )
    return safety, fs


def test_local_safety_manager_satisfies_protocol(tmp_path: Path) -> None:
    safety, _ = _make_safety(tmp_path)
    assert isinstance(safety, SafetyManager)


def test_snapshot_and_restore_deletes_new_file_restores_existing_and_is_idempotent(
    tmp_path: Path,
) -> None:
    safety, fs = _make_safety(tmp_path)

    # Pre-create one existing file; leave DROPIN_SSH absent before snapshot.
    original_sysctl = "net.ipv4.tcp_syncookies = 0\n"
    fs.atomic_write_bytes(DROPIN_SYSCTL, original_sysctl.encode("utf-8"), mode=0o644)

    snap_id = safety.create_snapshot("ssh.hardening", [DROPIN_SSH, DROPIN_SYSCTL])
    manifest = safety.load_snapshot(snap_id)

    assert manifest.rule_id == "ssh.hardening"
    assert manifest.state == "armed"
    assert manifest.ssh_connection == "192.0.2.42 55100 198.51.100.10 22"
    assert manifest.watchdog_unit is None
    assert fs.recorded_modes["/var/lib/wargline"] == 0o700
    assert fs.recorded_modes["/var/lib/wargline/snapshots"] == 0o700
    assert fs.recorded_modes[f"/var/lib/wargline/snapshots/{snap_id}"] == 0o700
    assert fs.recorded_modes[f"/var/lib/wargline/snapshots/{snap_id}/manifest.json"] == 0o600
    assert fs.recorded_ownership[f"/var/lib/wargline/snapshots/{snap_id}/manifest.json"] == (0, 0)

    by_path = {entry.path: entry for entry in manifest.files}
    assert by_path[DROPIN_SSH].existed is False
    assert by_path[DROPIN_SYSCTL].existed is True
    assert by_path[DROPIN_SYSCTL].sha256 == hashlib.sha256(original_sysctl.encode()).hexdigest()

    # Apply new drop-in and modify existing file.
    safety.write_dropin(DROPIN_SSH, "PermitRootLogin no\n", mode=0o644)
    safety.write_dropin(DROPIN_SYSCTL, "net.ipv4.tcp_syncookies = 1\n", mode=0o644)
    assert fs.exists(DROPIN_SSH)
    assert fs.read_bytes(DROPIN_SYSCTL) == b"net.ipv4.tcp_syncookies = 1\n"

    # First restore deletes newly created file and puts back original content.
    restored_first = safety.restore_snapshot(snap_id)
    assert set(restored_first) == {DROPIN_SSH, DROPIN_SYSCTL}
    assert not fs.exists(DROPIN_SSH)
    assert fs.read_bytes(DROPIN_SYSCTL) == original_sysctl.encode("utf-8")
    assert safety.load_snapshot(snap_id).state == "rolled_back"

    # Second restore must be completely safe and idempotent.
    restored_second = safety.restore_snapshot(snap_id)
    assert set(restored_second) == {DROPIN_SSH, DROPIN_SYSCTL}
    assert not fs.exists(DROPIN_SSH)
    assert fs.read_bytes(DROPIN_SYSCTL) == original_sysctl.encode("utf-8")
    assert safety.load_snapshot(snap_id).state == "rolled_back"


def test_restore_fails_on_backup_sha256_corruption(tmp_path: Path) -> None:
    safety, fs = _make_safety(tmp_path)
    fs.atomic_write_bytes(DROPIN_SSH, b"PasswordAuthentication yes\n", mode=0o644)
    snap_id = safety.create_snapshot("ssh.hardening", [DROPIN_SSH])
    manifest = safety.load_snapshot(snap_id)
    backup_rel = manifest.files[0].backup_file
    assert backup_rel is not None

    # Corrupt stored backup content on disk.
    backup_real = fs.resolve_path(f"/var/lib/wargline/snapshots/{snap_id}/{backup_rel}")
    backup_real.write_bytes(b"corrupted content\n")

    with pytest.raises(SnapshotIntegrityError):
        safety.restore_snapshot(snap_id)
    assert safety.load_snapshot(snap_id).state == "failed"


def test_write_dropin_enforces_allowlist(tmp_path: Path) -> None:
    safety, _ = _make_safety(tmp_path)

    # Allowed paths succeed.
    safety.write_dropin(DROPIN_SSH, "PermitRootLogin no\n", mode=0o644)
    safety.write_dropin(DROPIN_SYSCTL, "net.ipv4.tcp_syncookies = 1\n", mode=0o644)

    # Disallowed paths must raise UnsafePathError.
    disallowed = [
        "/etc/ssh/sshd_config",
        "/etc/passwd",
        "/etc/sudoers.d/00-wargline",
        "/etc/ssh/sshd_config.d/../sshd_config",
        "/etc/sysctl.d/../../etc/shadow",
        "etc/ssh/sshd_config.d/00-wargline.conf",
        "/etc/ssh/sshd_config.d/",
    ]
    for bad_path in disallowed:
        with pytest.raises(UnsafePathError):
            safety.write_dropin(bad_path, "bad\n")


def test_write_dropin_refuses_symlinks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    safety, fs = _make_safety(tmp_path)
    fs.mkdir("/etc/ssh/sshd_config.d", mode=0o755)
    real_dropin = fs.resolve_path(DROPIN_SSH)
    decoy = tmp_path / "decoy.conf"
    decoy.write_text("original decoy\n", encoding="utf-8")

    # Test with a real OS symlink when permitted by the platform/environment.
    real_symlink_created = False
    try:
        os.symlink(decoy, real_dropin)
        real_symlink_created = True
    except OSError:
        real_symlink_created = False

    if real_symlink_created:
        with pytest.raises(UnsafePathError, match="symlink"):
            safety.write_dropin(DROPIN_SSH, "PermitRootLogin no\n")
        assert decoy.read_text(encoding="utf-8") == "original decoy\n"
    else:
        # Simulate both direct target symlink and symlinked parent directory.
        monkeypatch.setattr(fs, "is_symlink", lambda p: p == DROPIN_SSH)
        with pytest.raises(UnsafePathError, match="symlink"):
            safety.write_dropin(DROPIN_SSH, "PermitRootLogin no\n")

        monkeypatch.setattr(fs, "is_symlink", lambda p: p == "/etc/ssh/sshd_config.d")
        with pytest.raises(UnsafePathError, match="symlink"):
            safety.write_dropin(DROPIN_SSH, "PermitRootLogin no\n")


def test_global_lock_prevents_concurrent_applies(tmp_path: Path) -> None:
    first, _ = _make_safety(tmp_path)
    second, _ = _make_safety(tmp_path)

    with first.apply_lock():
        with pytest.raises(ApplyLockError), second.apply_lock():
            pass
        with pytest.raises(ApplyLockError):
            second.create_snapshot("ssh.hardening", [DROPIN_SSH])

    # Lock is released once the first context exits.
    with second.apply_lock():
        pass


def test_refuses_new_apply_while_any_snapshot_is_armed(tmp_path: Path) -> None:
    safety, _ = _make_safety(tmp_path)
    snap_id = safety.create_snapshot("ssh.hardening", [DROPIN_SSH])
    assert safety.load_snapshot(snap_id).state == "armed"

    with pytest.raises(ArmedSnapshotError):
        safety.create_snapshot("ssh.hardening", [DROPIN_SSH])

    with pytest.raises(ArmedSnapshotError), safety.apply_lock():
        pass

    # Once rolled back (or confirmed), a new apply is permitted.
    safety.restore_snapshot(snap_id)
    second_id = safety.create_snapshot("ssh.hardening", [DROPIN_SSH])
    assert second_id != snap_id


def test_arm_deadman_switch_uses_absolute_execstart_and_verifies_active(tmp_path: Path) -> None:
    snap_id = "20261125T180000Z-abcd1234"
    unit_base = f"wargline-rollback-{snap_id}"
    timer_unit = f"{unit_base}.timer"
    abs_python = os.path.abspath(sys.executable)

    expected_arm_argv = [
        "systemd-run",
        f"--unit={unit_base}",
        "--on-active=45s",
        "--timer-property=AccuracySec=1s",
        "--collect",
        abs_python,
        "-m",
        "wargline",
        "rollback",
        "--snapshot",
        snap_id,
        "--force",
    ]
    runner = FakeCommandRunner(
        responses={
            tuple(expected_arm_argv): CommandResult(argv=expected_arm_argv, returncode=0),
            ("systemctl", "is-active", timer_unit): CommandResult(
                argv=["systemctl", "is-active", timer_unit],
                returncode=0,
                stdout="active\n",
            ),
        }
    )
    safety, _ = _make_safety(tmp_path, runner=runner)

    armed_unit = safety.arm_deadman_switch(snap_id, timeout_seconds=45)
    assert armed_unit == timer_unit
    assert runner.calls == [
        expected_arm_argv,
        ["systemctl", "is-active", timer_unit],
    ]
    # Ensure ExecStart never relies on bare `wargline` in PATH.
    assert os.path.isabs(expected_arm_argv[5])
    assert expected_arm_argv[5:] == [
        abs_python,
        "-m",
        "wargline",
        "rollback",
        "--snapshot",
        snap_id,
        "--force",
    ]


def test_arm_deadman_switch_returns_none_when_is_active_fails(tmp_path: Path) -> None:
    snap_id = "20261125T180000Z-deadbeef"
    timer_unit = f"wargline-rollback-{snap_id}.timer"
    arm_argv = build_deadman_arm_argv(snap_id, timeout_seconds=60)

    runner = FakeCommandRunner(
        responses={
            tuple(arm_argv): CommandResult(argv=arm_argv, returncode=0),
            ("systemctl", "is-active", timer_unit): CommandResult(
                argv=["systemctl", "is-active", timer_unit],
                returncode=3,
                stdout="inactive\n",
            ),
        }
    )
    safety, _ = _make_safety(tmp_path, runner=runner)

    assert safety.arm_deadman_switch(snap_id) is None


def test_watchdog_timeout_enforces_minimum_30_seconds(tmp_path: Path) -> None:
    safety, _ = _make_safety(tmp_path)
    with pytest.raises(ValueError, match="30"):
        safety.arm_deadman_switch("20261125T180000Z-11112222", timeout_seconds=29)
    with pytest.raises(ValueError, match="30"):
        LocalSafetyManager(root=tmp_path, watchdog_timeout=10)


def test_disarm_stops_and_resets_both_units_and_verifies_inactive(tmp_path: Path) -> None:
    unit_base = "wargline-rollback-20261125T180000Z-aa11bb22"
    timer_unit = f"{unit_base}.timer"
    service_unit = f"{unit_base}.service"

    runner_ok = FakeCommandRunner(
        responses={
            ("systemctl", "stop", timer_unit): CommandResult(
                argv=["systemctl", "stop", timer_unit], returncode=0
            ),
            ("systemctl", "stop", service_unit): CommandResult(
                argv=["systemctl", "stop", service_unit], returncode=0
            ),
            ("systemctl", "reset-failed", timer_unit): CommandResult(
                argv=["systemctl", "reset-failed", timer_unit], returncode=0
            ),
            ("systemctl", "reset-failed", service_unit): CommandResult(
                argv=["systemctl", "reset-failed", service_unit], returncode=0
            ),
            ("systemctl", "is-active", timer_unit): CommandResult(
                argv=["systemctl", "is-active", timer_unit], returncode=3, stdout="inactive\n"
            ),
        }
    )
    safety_ok, _ = _make_safety(tmp_path, runner=runner_ok)
    assert safety_ok.disarm_deadman_switch(timer_unit) is True
    assert runner_ok.calls == [
        ["systemctl", "stop", timer_unit],
        ["systemctl", "stop", service_unit],
        ["systemctl", "reset-failed", timer_unit],
        ["systemctl", "reset-failed", service_unit],
        ["systemctl", "is-active", timer_unit],
    ]

    # If the timer is still active after stop, disarm must return False.
    runner_still_active = FakeCommandRunner(
        responses={
            ("systemctl", "stop", timer_unit): CommandResult(
                argv=["systemctl", "stop", timer_unit], returncode=0
            ),
            ("systemctl", "stop", service_unit): CommandResult(
                argv=["systemctl", "stop", service_unit], returncode=0
            ),
            ("systemctl", "reset-failed", timer_unit): CommandResult(
                argv=["systemctl", "reset-failed", timer_unit], returncode=0
            ),
            ("systemctl", "reset-failed", service_unit): CommandResult(
                argv=["systemctl", "reset-failed", service_unit], returncode=0
            ),
            ("systemctl", "is-active", timer_unit): CommandResult(
                argv=["systemctl", "is-active", timer_unit], returncode=0, stdout="active\n"
            ),
        }
    )
    safety_stuck, _ = _make_safety(tmp_path, runner=runner_still_active)
    assert safety_stuck.disarm_deadman_switch(timer_unit) is False


def _make_watchdog_runner() -> FakeCommandRunner:
    stopped: set[str] = set()

    def _handler(cmd: list[str] | tuple[str, ...]) -> CommandResult:
        argv = list(cmd)
        if argv[0] == "systemd-run":
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["systemctl", "stop"] and len(argv) >= 3:
            stopped.add(argv[2])
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["systemctl", "is-active"] and len(argv) >= 3:
            if argv[2].endswith(".service") or argv[2] in stopped:
                return CommandResult(argv=argv, returncode=3, stdout="inactive\n")
            return CommandResult(argv=argv, returncode=0, stdout="active\n")
        return CommandResult(argv=argv, returncode=0)

    return FakeCommandRunner(handler=_handler)


def test_confirm_requires_different_ssh_connection_and_allows_local_console(tmp_path: Path) -> None:
    apply_ssh = "192.0.2.42 55100 198.51.100.10 22"
    new_port_ssh = "192.0.2.42 55101 198.51.100.10 22"

    runner = _make_watchdog_runner()
    safety, _ = _make_safety(tmp_path, runner=runner, ssh_connection=apply_ssh)
    snap_id = safety.create_snapshot("ssh.hardening", [DROPIN_SSH])
    unit = safety.arm_deadman_switch(snap_id)
    assert unit is not None

    # Same SSH_CONNECTION must be refused and snapshot remains armed.
    same_res = safety.confirm_snapshot(snap_id, current_ssh_connection=apply_ssh)
    assert same_res.success is False
    assert same_res.error is not None
    assert "same SSH session" in same_res.error
    assert safety.load_snapshot(snap_id).state == "armed"

    # Different client port counts as a new connection and succeeds.
    new_res = safety.confirm_snapshot(snap_id, current_ssh_connection=new_port_ssh)
    assert new_res.success is True
    assert safety.load_snapshot(snap_id).state == "confirmed"

    # Different client address also counts as a new connection.
    safety_addr, _ = _make_safety(
        tmp_path,
        runner=_make_watchdog_runner(),
        ssh_connection=apply_ssh,
        now=FIXED_NOW + timedelta(seconds=2),
    )
    snap_addr = safety_addr.create_snapshot("ssh.hardening", [DROPIN_SSH])
    assert safety_addr.arm_deadman_switch(snap_addr) is not None
    addr_res = safety_addr.confirm_snapshot(
        snap_addr, current_ssh_connection="203.0.113.9 55100 198.51.100.10 22"
    )
    assert addr_res.success is True
    assert safety_addr.load_snapshot(snap_addr).state == "confirmed"

    # Local console apply (SSH_CONNECTION is None) allows confirm from anywhere.
    runner_local = FakeCommandRunner(
        handler=lambda cmd: CommandResult(argv=list(cmd), returncode=0)
    )
    safety_local, _ = _make_safety(
        tmp_path,
        runner=runner_local,
        ssh_connection=None,
        now=FIXED_NOW + timedelta(seconds=5),
    )
    local_snap = safety_local.create_snapshot("ssh.hardening", [DROPIN_SSH])
    local_res = safety_local.confirm_snapshot(local_snap, current_ssh_connection=None)
    assert local_res.success is True
    assert safety_local.load_snapshot(local_snap).state == "confirmed"


def test_confirm_fails_when_timer_already_fired_and_rolled_back(tmp_path: Path) -> None:
    safety, _ = _make_safety(tmp_path, ssh_connection="192.0.2.42 55100 198.51.100.10 22")
    snap_id = safety.create_snapshot("ssh.hardening", [DROPIN_SSH])
    safety.write_dropin(DROPIN_SSH, "PermitRootLogin no\n")

    # Simulate systemd rollback timer firing before operator confirms.
    safety.restore_snapshot(snap_id)

    res = safety.confirm_snapshot(
        snap_id, current_ssh_connection="192.0.2.42 55200 198.51.100.10 22"
    )
    assert res.success is False
    assert res.rolled_back is True
    assert res.error is not None
    assert "Rollback already happened" in res.error


def test_build_execution_plan_matches_placeholder_and_allowlist() -> None:
    plan = build_execution_plan(
        "ssh.hardening",
        file_operations=[FileOperation(path=DROPIN_SSH, action="create", mode=0o644)],
        validation_argvs=[["sshd", "-t"], ["sshd", "-T"]],
        requires_deadman_switch=True,
        timeout_seconds=90,
        service_name="ssh",
    )
    assert plan.file_operations == [FileOperation(path=DROPIN_SSH, action="create", mode=0o644)]
    assert plan.watchdog_arm_argv is not None
    assert f"--unit=wargline-rollback-{SNAPSHOT_ID_PLACEHOLDER}" in plan.watchdog_arm_argv
    assert "--on-active=90s" in plan.watchdog_arm_argv
    assert plan.reload_argv == ["systemctl", "try-reload-or-restart", "ssh"]
    assert len(plan.command_argvs) == 5


def test_symlinked_parent_dir_refused_for_snapshot_write_and_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    safety, fs = _make_safety(tmp_path)
    fs.atomic_write_bytes(DROPIN_SSH, b"PermitRootLogin yes\n", mode=0o644)
    snap_existing = safety.create_snapshot("ssh.hardening", [DROPIN_SSH], service_name="ssh")
    safety.mark_snapshot_confirmed(snap_existing)

    # Second snapshot where target did not exist.
    fs.remove_file(DROPIN_SSH)
    snap_new = safety.create_snapshot("ssh.hardening", [DROPIN_SSH], service_name="ssh")
    safety.write_dropin(DROPIN_SSH, "PermitRootLogin no\n")
    safety.mark_snapshot_confirmed(snap_new)

    # Replace /etc/ssh/sshd_config.d with a real symlink if permitted, else patch is_symlink
    # (never patching has_symlink_component so walking ancestor components is always exercised).
    parent_real = fs.resolve_path("/etc/ssh/sshd_config.d")
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    real_parent_symlink = False
    try:
        backup_dir = tmp_path / "orig_dropin_dir"
        parent_real.rename(backup_dir)
        os.symlink(outside_dir, parent_real, target_is_directory=True)
        real_parent_symlink = True
    except OSError:
        if not parent_real.exists() and (tmp_path / "orig_dropin_dir").exists():
            (tmp_path / "orig_dropin_dir").rename(parent_real)
        monkeypatch.setattr(fs, "is_symlink", lambda p: p == "/etc/ssh/sshd_config.d")

    assert real_parent_symlink or fs.is_symlink("/etc/ssh/sshd_config.d")

    with pytest.raises(UnsafePathError, match="symlink"):
        safety.write_dropin(DROPIN_SSH, "PermitRootLogin no\n")

    with pytest.raises(UnsafePathError, match="symlink"):
        safety.create_snapshot("ssh.hardening", [DROPIN_SSH])

    with pytest.raises(UnsafePathError, match="symlink"):
        safety.restore_snapshot(snap_existing)

    with pytest.raises(UnsafePathError, match="symlink"):
        safety.restore_snapshot(snap_new)


def test_restore_fails_on_post_restore_sha256_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    safety, fs = _make_safety(tmp_path)
    fs.atomic_write_bytes(DROPIN_SSH, b"PasswordAuthentication yes\n", mode=0o644)
    snap_id = safety.create_snapshot("ssh.hardening", [DROPIN_SSH], service_name="ssh")

    orig_read_bytes = fs.read_bytes

    def tampered_read_bytes(path: str) -> bytes:
        if path == DROPIN_SSH:
            return b"corrupted after atomic replace\n"
        return orig_read_bytes(path)

    monkeypatch.setattr(fs, "read_bytes", tampered_read_bytes)

    with pytest.raises(SnapshotIntegrityError, match="Post-restore SHA-256"):
        safety.restore_snapshot(snap_id)
    assert safety.load_snapshot(snap_id).state == "failed"


def test_confirm_refuses_matching_sshd_pid_audit_sessionid_and_unresolved_without_console(
    tmp_path: Path,
) -> None:
    # 1. Matching sshd_pid alone blocks confirm even when SSH_CONNECTION differs or is absent.
    s1, _ = _make_safety(
        tmp_path,
        runner=_make_watchdog_runner(),
        session=SessionInfo(kind="ssh", ssh_connection=None, sshd_pid=200, audit_session_id=10),
    )
    snap1 = s1.create_snapshot("ssh.hardening", [DROPIN_SSH])
    assert s1.arm_deadman_switch(snap1) is not None

    bad_pid = s1.confirm_snapshot(
        snap1,
        current_session=SessionInfo(kind="ssh", sshd_pid=200, audit_session_id=99),
        console=True,  # --console must not bypass a known same-SSH session.
    )
    assert bad_pid.success is False
    assert bad_pid.error is not None
    assert "sshd ancestor PID" in bad_pid.error

    # 2. Matching audit_session_id alone blocks confirm.
    bad_audit = s1.confirm_snapshot(
        snap1,
        current_session=SessionInfo(kind="ssh", sshd_pid=300, audit_session_id=10),
    )
    assert bad_audit.success is False
    assert bad_audit.error is not None
    assert "audit sessionid" in bad_audit.error

    # Different sshd_pid and audit_session_id succeeds.
    ok_new = s1.confirm_snapshot(
        snap1,
        current_session=SessionInfo(kind="ssh", sshd_pid=301, audit_session_id=11),
    )
    assert ok_new.success is True

    # 3. Unresolved sudo apply refuses confirm unless --console is explicitly passed.
    s2, _ = _make_safety(
        tmp_path,
        runner=_make_watchdog_runner(),
        session=SessionInfo(kind="unresolved"),
        now=FIXED_NOW + timedelta(seconds=10),
    )
    snap2 = s2.create_snapshot("ssh.hardening", [DROPIN_SSH])
    assert s2.arm_deadman_switch(snap2) is not None

    refused_unresolved = s2.confirm_snapshot(snap2, current_session=SessionInfo(kind="unresolved"))
    assert refused_unresolved.success is False
    assert refused_unresolved.error is not None
    assert "--console" in refused_unresolved.error
    assert s2.load_snapshot(snap2).state == "armed"

    allowed_console = s2.confirm_snapshot(
        snap2, current_session=SessionInfo(kind="unresolved"), console=True
    )
    assert allowed_console.success is True
    assert s2.load_snapshot(snap2).state == "confirmed"


def test_confirm_waits_for_running_rollback_service_instead_of_stopping_it(tmp_path: Path) -> None:
    apply_session = SessionInfo(
        kind="ssh",
        ssh_connection="192.0.2.42 55100 198.51.100.10 22",
        sshd_pid=200,
        audit_session_id=42,
    )
    new_session = SessionInfo(
        kind="ssh",
        ssh_connection="192.0.2.42 55200 198.51.100.10 22",
        sshd_pid=201,
        audit_session_id=43,
    )
    state: dict[str, int] = {"service_checks": 0}
    holder: dict[str, LocalSafetyManager | str] = {}

    def handler(cmd: list[str] | tuple[str, ...]) -> CommandResult:
        argv = list(cmd)
        if argv[0] == "systemd-run":
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["systemctl", "is-active"] and argv[2].endswith(".timer"):
            return CommandResult(argv=argv, returncode=0, stdout="active\n")
        if argv[:2] == ["systemctl", "is-active"] and argv[2].endswith(".service"):
            state["service_checks"] += 1
            if state["service_checks"] == 1:
                return CommandResult(argv=argv, returncode=0, stdout="activating\n")
            if state["service_checks"] == 2:
                # Simulate the rollback service completing restore before exiting.
                mgr = holder["safety"]
                snap = holder["snap_id"]
                assert isinstance(mgr, LocalSafetyManager) and isinstance(snap, str)
                mgr.restore_snapshot(snap)
                return CommandResult(argv=argv, returncode=0, stdout="active\n")
            return CommandResult(argv=argv, returncode=3, stdout="inactive\n")
        return CommandResult(argv=argv, returncode=0)

    runner = FakeCommandRunner(handler=handler)
    safety, _ = _make_safety(tmp_path, runner=runner, session=apply_session)
    snap_id = safety.create_snapshot("ssh.hardening", [DROPIN_SSH], service_name="ssh")
    safety.write_dropin(DROPIN_SSH, "PermitRootLogin no\n")
    unit = safety.arm_deadman_switch(snap_id)
    assert unit is not None
    holder["safety"] = safety
    holder["snap_id"] = snap_id

    res = safety.confirm_snapshot(snap_id, current_session=new_session)
    assert res.success is False
    assert res.rolled_back is True
    assert res.error is not None
    assert "Rollback already happened" in res.error
    # Must NOT have issued systemctl stop on the running rollback service.
    service_unit = unit.replace(".timer", ".service")
    assert ["systemctl", "stop", service_unit] not in runner.calls
    assert safety.load_snapshot(snap_id).state == "rolled_back"


def test_operation_lock_blocks_until_release_and_times_out_when_held(tmp_path: Path) -> None:
    holder, _ = _make_safety(tmp_path, lock_timeout=0.5, poll_interval=0.01)
    waiter, _ = _make_safety(tmp_path, lock_timeout=0.5, poll_interval=0.01)
    short_waiter, _ = _make_safety(tmp_path, lock_timeout=0.05, poll_interval=0.01)

    snap_id = holder.create_snapshot("ssh.hardening", [DROPIN_SSH], service_name="ssh")
    holder.write_dropin(DROPIN_SSH, "PermitRootLogin no\n")

    # Holding lock past short_waiter's timeout raises ApplyLockError.
    with holder.operation_lock(), pytest.raises(ApplyLockError, match="Timed out"):
        short_waiter.restore_snapshot(snap_id)

    # Holding lock briefly then releasing allows blocking waiter to succeed.
    acquired_event = threading.Event()

    def hold_briefly() -> None:
        with holder.operation_lock():
            acquired_event.set()
            time.sleep(0.08)

    thread = threading.Thread(target=hold_briefly)
    thread.start()
    acquired_event.wait(timeout=1.0)
    restored = waiter.restore_snapshot(snap_id)
    thread.join(timeout=1.0)
    assert restored == [DROPIN_SSH]
    assert waiter.load_snapshot(snap_id).state == "rolled_back"


def test_confirm_snapshot_acquires_and_holds_operation_lock(tmp_path: Path) -> None:
    from wargline.core.safety import LOCK_FILE_PATH

    apply_session = SessionInfo(
        kind="ssh",
        ssh_connection="192.0.2.42 55100 198.51.100.10 22",
        sshd_pid=200,
        audit_session_id=42,
    )
    new_session = SessionInfo(
        kind="ssh",
        ssh_connection="192.0.2.42 55200 198.51.100.10 22",
        sshd_pid=201,
        audit_session_id=43,
    )

    probe_fs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    lock_held_during_stop: dict[str, bool] = {"held": False}
    stopped: set[str] = set()

    def _probing_handler(cmd: list[str] | tuple[str, ...]) -> CommandResult:
        argv = list(cmd)
        if argv[0] == "systemd-run":
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["systemctl", "stop"] and len(argv) >= 3:
            stopped.add(argv[2])
            if argv[2].endswith(".timer"):
                try:
                    with probe_fs.acquire_lock(LOCK_FILE_PATH, blocking=False):
                        lock_held_during_stop["held"] = False
                except ApplyLockError:
                    lock_held_during_stop["held"] = True
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["systemctl", "is-active"] and len(argv) >= 3:
            if argv[2].endswith(".service") or argv[2] in stopped:
                return CommandResult(argv=argv, returncode=3, stdout="inactive\n")
            return CommandResult(argv=argv, returncode=0, stdout="active\n")
        return CommandResult(argv=argv, returncode=0)

    holder, _ = _make_safety(
        tmp_path,
        runner=FakeCommandRunner(handler=_probing_handler),
        session=apply_session,
        lock_timeout=0.5,
        poll_interval=0.01,
    )
    short_waiter, _ = _make_safety(
        tmp_path,
        runner=FakeCommandRunner(handler=_probing_handler),
        session=new_session,
        lock_timeout=0.05,
        poll_interval=0.01,
    )
    waiter, _ = _make_safety(
        tmp_path,
        runner=FakeCommandRunner(handler=_probing_handler),
        session=new_session,
        lock_timeout=0.5,
        poll_interval=0.01,
    )

    snap_id = holder.create_snapshot("ssh.hardening", [DROPIN_SSH], service_name="ssh")
    assert holder.arm_deadman_switch(snap_id) is not None

    # 1. confirm_snapshot times out with ApplyLockError while holder holds operation_lock.
    with holder.operation_lock(), pytest.raises(ApplyLockError, match="Timed out"):
        short_waiter.confirm_snapshot(snap_id, current_session=new_session)
    assert holder.load_snapshot(snap_id).state == "armed"

    # 2. confirm_snapshot waits for holder to release, then holds the lock during timer disarm.
    acquired_event = threading.Event()

    def hold_briefly() -> None:
        with holder.operation_lock():
            acquired_event.set()
            time.sleep(0.08)

    thread = threading.Thread(target=hold_briefly)
    thread.start()
    acquired_event.wait(timeout=1.0)
    res = waiter.confirm_snapshot(snap_id, current_session=new_session)
    thread.join(timeout=1.0)

    assert res.success is True
    assert lock_held_during_stop["held"] is True
    assert waiter.load_snapshot(snap_id).state == "confirmed"


def test_ssh_rule_rollback_holds_operation_lock_across_restore_and_reload(tmp_path: Path) -> None:
    from wargline.core.safety import LOCK_FILE_PATH
    from wargline.rules.ssh_hardening import SSHHardeningRule

    probe_fs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    lock_held_during_reload: dict[str, bool] = {"held": False}

    def _reload_probe(cmd: list[str] | tuple[str, ...]) -> CommandResult:
        argv = list(cmd)
        if argv[:2] == ["systemctl", "try-reload-or-restart"]:
            try:
                with probe_fs.acquire_lock(LOCK_FILE_PATH, blocking=False):
                    lock_held_during_reload["held"] = False
            except ApplyLockError:
                lock_held_during_reload["held"] = True
            return CommandResult(argv=argv, returncode=0)
        return CommandResult(argv=argv, returncode=0)

    holder, _ = _make_safety(tmp_path, lock_timeout=0.05, poll_interval=0.01)
    rollback_mgr, _ = _make_safety(
        tmp_path,
        runner=FakeCommandRunner(handler=_reload_probe),
        lock_timeout=0.05,
        poll_interval=0.01,
    )
    snap_id = holder.create_snapshot("ssh.hardening", [DROPIN_SSH], service_name="ssh")
    holder.write_dropin(DROPIN_SSH, "PermitRootLogin no\n")

    rule = SSHHardeningRule()
    # Holding operation_lock prevents rule.rollback from running.
    with holder.operation_lock(), pytest.raises(ApplyLockError, match="Timed out"):
        rule.rollback(snap_id, rollback_mgr)

    # Without contention, rule.rollback holds operation_lock through reload_service.
    res = rule.rollback(snap_id, rollback_mgr)
    assert res.success is True
    assert lock_held_during_reload["held"] is True
    assert rollback_mgr.load_snapshot(snap_id).state == "rolled_back"


def test_write_dropin_allows_only_apt_20auto_upgrades(tmp_path: Path) -> None:
    safety, fs = _make_safety(tmp_path)
    apt_allowed = "/etc/apt/apt.conf.d/20auto-upgrades"

    safety.write_dropin(
        apt_allowed,
        'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n',
        mode=0o644,
    )
    assert fs.exists(apt_allowed)

    disallowed_apt = [
        "/etc/apt/apt.conf.d/50unattended-upgrades",
        "/etc/apt/apt.conf.d/docker-disable-periodic-update",
        "/etc/apt/apt.conf.d/99-custom",
        "/etc/apt/apt.conf.d/20auto-upgrades.bak",
        "/etc/apt/apt.conf.d/20auto-upgrades/nested",
        "/etc/apt/apt.conf.d/",
        "/etc/apt/apt.conf",
    ]
    for bad_path in disallowed_apt:
        with pytest.raises(UnsafePathError):
            safety.write_dropin(bad_path, 'APT::Periodic::Enable "1";\n')


def test_snapshot_runtime_values_restore_order_and_verification(tmp_path: Path) -> None:
    live_sysctl: dict[str, str] = {
        "net.ipv4.conf.all.rp_filter": "2",
        "net.ipv4.conf.all.log_martians": "1",
    }
    file_deleted_before_sysctl_w: list[bool] = []
    fs_holder: dict[str, LocalWritableFileSystem] = {}

    def _handler(cmd: list[str] | tuple[str, ...]) -> CommandResult:
        argv = list(cmd)
        if argv[:2] == ["sysctl", "-w"] and len(argv) == 3:
            key, _, val = argv[2].partition("=")
            # File must already be restored/deleted before runtime values are written back.
            file_deleted_before_sysctl_w.append(not fs_holder["fs"].exists(DROPIN_SYSCTL))
            live_sysctl[key] = val
            return CommandResult(argv=argv, returncode=0, stdout=f"{key} = {val}\n")
        if argv[:2] == ["sysctl", "-n"] and len(argv) == 3:
            key = argv[2]
            return CommandResult(argv=argv, returncode=0, stdout=f"{live_sysctl[key]}\n")
        return CommandResult(argv=argv, returncode=127, not_found=True)

    runner = FakeCommandRunner(handler=_handler)
    safety, fs = _make_safety(tmp_path, runner=runner)
    fs_holder["fs"] = fs

    prev_runtime = {
        "net.ipv4.conf.all.rp_filter": "0",
        "net.ipv4.conf.all.log_martians": "0",
    }
    snap_id = safety.create_snapshot(
        "system.sysctl_network",
        [DROPIN_SYSCTL],
        runtime_values=prev_runtime,
    )
    manifest = safety.load_snapshot(snap_id)
    assert manifest.runtime_values == prev_runtime

    safety.write_dropin(DROPIN_SYSCTL, "net.ipv4.conf.all.rp_filter = 2\n", mode=0o644)
    assert fs.exists(DROPIN_SYSCTL)

    restored = safety.restore_snapshot(snap_id)
    assert restored == [DROPIN_SYSCTL]
    assert not fs.exists(DROPIN_SYSCTL)
    assert all(file_deleted_before_sysctl_w)
    assert live_sysctl == prev_runtime
    assert runner.calls == [
        ["sysctl", "-w", "net.ipv4.conf.all.rp_filter=0"],
        ["sysctl", "-w", "net.ipv4.conf.all.log_martians=0"],
        ["sysctl", "-n", "net.ipv4.conf.all.rp_filter"],
        ["sysctl", "-n", "net.ipv4.conf.all.log_martians"],
    ]
    assert safety.load_snapshot(snap_id).state == "rolled_back"


def test_snapshot_runtime_values_restore_fails_on_verify_mismatch(tmp_path: Path) -> None:
    def _stuck_handler(cmd: list[str] | tuple[str, ...]) -> CommandResult:
        argv = list(cmd)
        if argv[:2] == ["sysctl", "-w"]:
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["sysctl", "-n"]:
            # Kernel still reports 2 instead of expected restored 0.
            return CommandResult(argv=argv, returncode=0, stdout="2\n")
        return CommandResult(argv=argv, returncode=127, not_found=True)

    safety, fs = _make_safety(tmp_path, runner=FakeCommandRunner(handler=_stuck_handler))
    snap_id = safety.create_snapshot(
        "system.sysctl_network",
        [DROPIN_SYSCTL],
        runtime_values={"net.ipv4.conf.all.rp_filter": "0"},
    )
    safety.write_dropin(DROPIN_SYSCTL, "net.ipv4.conf.all.rp_filter = 2\n", mode=0o644)

    with pytest.raises(RuntimeRestoreError, match=r"net\.ipv4\.conf\.all\.rp_filter"):
        safety.restore_snapshot(snap_id)
    assert not fs.exists(DROPIN_SYSCTL)
    assert safety.load_snapshot(snap_id).state == "failed"


def test_stale_armed_snapshots_do_not_block_new_applies(tmp_path: Path) -> None:
    # 1. Armed snapshot whose watchdog timer is inactive is stale and does not block apply.
    timer_active = {"value": True}

    def _timer_handler(cmd: list[str] | tuple[str, ...]) -> CommandResult:
        argv = list(cmd)
        if argv[0] == "systemd-run":
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["systemctl", "is-active"] and len(argv) >= 3:
            if argv[2].endswith(".timer") and timer_active["value"]:
                return CommandResult(argv=argv, returncode=0, stdout="active\n")
            return CommandResult(argv=argv, returncode=3, stdout="inactive\n")
        return CommandResult(argv=argv, returncode=0)

    case1 = tmp_path / "case1"
    case1.mkdir()
    safety_timer, _ = _make_safety(
        case1,
        runner=FakeCommandRunner(handler=_timer_handler),
        watchdog_timeout=60,
    )
    snap1 = safety_timer.create_snapshot("ssh.hardening", [DROPIN_SSH])
    assert safety_timer.arm_deadman_switch(snap1) is not None

    # While timer is active, new apply is refused.
    assert safety_timer.find_stale_snapshots() == []
    with pytest.raises(ArmedSnapshotError):
        safety_timer.ensure_no_armed_snapshots()

    # Once timer is inactive, snapshot is stale and new apply succeeds.
    timer_active["value"] = False
    stale = safety_timer.find_stale_snapshots()
    assert [m.snapshot_id for m in stale] == [snap1]
    snap2 = safety_timer.create_snapshot("ssh.hardening", [DROPIN_SSH])
    assert snap2 != snap1

    # 2. Armed snapshot with NO watchdog unit becomes stale once older than its timeout.
    now_box = {"now": FIXED_NOW}
    case2 = tmp_path / "case2"
    case2.mkdir()
    fs2 = LocalWritableFileSystem(root=case2, enforce_ownership=False)
    safety_age = LocalSafetyManager(
        fs=fs2,
        runner=FakeCommandRunner(),
        watchdog_timeout=30,
        clock=lambda: now_box["now"],
    )
    snap_no_wd = safety_age.create_snapshot("system.sysctl_network", [DROPIN_SYSCTL])
    assert safety_age.find_stale_snapshots() == []
    with pytest.raises(ArmedSnapshotError):
        safety_age.ensure_no_armed_snapshots()

    now_box["now"] = FIXED_NOW + timedelta(seconds=31)
    stale_age = safety_age.find_stale_snapshots()
    assert [m.snapshot_id for m in stale_age] == [snap_no_wd]
    snap_after = safety_age.create_snapshot("system.sysctl_network", [DROPIN_SYSCTL])
    assert snap_after != snap_no_wd


def test_is_snapshot_stale_false_when_timer_inactive_but_rollback_service_active(
    tmp_path: Path,
) -> None:
    state: dict[str, bool] = {"timer_active": True, "service_active": False}

    def _handler(cmd: list[str] | tuple[str, ...]) -> CommandResult:
        argv = list(cmd)
        if argv[0] == "systemd-run":
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["systemctl", "is-active"] and len(argv) >= 3:
            if argv[2].endswith(".timer"):
                if state["timer_active"]:
                    return CommandResult(argv=argv, returncode=0, stdout="active\n")
                return CommandResult(argv=argv, returncode=3, stdout="inactive\n")
            if argv[2].endswith(".service"):
                if state["service_active"]:
                    return CommandResult(argv=argv, returncode=0, stdout="active\n")
                return CommandResult(argv=argv, returncode=3, stdout="inactive\n")
        return CommandResult(argv=argv, returncode=0)

    safety, _ = _make_safety(tmp_path, runner=FakeCommandRunner(handler=_handler))
    snap_id = safety.create_snapshot("ssh.hardening", [DROPIN_SSH])
    assert safety.arm_deadman_switch(snap_id) is not None
    manifest = safety.load_snapshot(snap_id)

    # Timer fired and became inactive, while the rollback service is still actively running.
    state["timer_active"] = False
    state["service_active"] = True
    assert safety.is_snapshot_stale(manifest) is False
    assert safety.find_stale_snapshots() == []
    with pytest.raises(ArmedSnapshotError, match="Refusing apply while snapshot"):
        safety.ensure_no_armed_snapshots()

    # Once the rollback service also becomes inactive, the snapshot is stale.
    state["service_active"] = False
    assert safety.is_snapshot_stale(manifest) is True
    assert [m.snapshot_id for m in safety.find_stale_snapshots()] == [snap_id]


def test_install_path_check_refuses_user_venv_writable_parent_and_resolves_symlinks(
    tmp_path: Path,
) -> None:
    from conftest import FakeFileSystem
    from wargline.core.safety import (
        UnsafeInstallPathError,
        build_rollback_exec_argv,
        check_install_path_security,
    )

    pkg_dir = "/opt/wargline/lib/python3.12/site-packages/wargline"
    root_interp = "/opt/wargline/bin/python3"

    # 1. Root-owned tree with no group/world write bits is allowed.
    good_fs = FakeFileSystem(
        files={root_interp: "", f"{pkg_dir}/__init__.py": ""},
        dirs={"/", "/opt", "/opt/wargline", "/opt/wargline/bin", pkg_dir},
    )
    check_install_path_security(
        good_fs,
        python_executable=root_interp,
        package_dir=pkg_dir,
        is_frozen=False,
    )

    # 2. User-owned venv is refused and arm_deadman_switch never invokes systemd-run.
    user_interp = "/home/ops/venv/bin/python3"
    user_pkg = "/home/ops/venv/lib/python3.12/site-packages/wargline"
    user_fs = FakeFileSystem(
        files={user_interp: "", f"{user_pkg}/__init__.py": ""},
        dirs={"/", "/home", "/home/ops", "/home/ops/venv", "/home/ops/venv/bin", user_pkg},
        uids={
            "/home/ops": 1000,
            "/home/ops/venv": 1000,
            "/home/ops/venv/bin": 1000,
            user_interp: 1000,
            user_pkg: 1000,
        },
    )
    with pytest.raises(UnsafeInstallPathError) as exc_user:
        check_install_path_security(
            user_fs,
            python_executable=user_interp,
            package_dir=user_pkg,
            is_frozen=False,
        )
    msg_user = str(exc_user.value)
    assert user_interp in msg_user
    assert "/opt/wargline" in msg_user
    assert "release binary" in msg_user
    assert "root-owned venv" in msg_user
    assert "root-owned pipx install" in msg_user
    assert 'README "Install"' in msg_user
    assert "pipx install --global" not in msg_user

    runner = FakeCommandRunner(
        handler=lambda cmd: CommandResult(
            argv=list(cmd),
            returncode=0,
            stdout="active\n" if list(cmd)[:2] == ["systemctl", "is-active"] else "",
        )
    )
    bad_root = tmp_path / "bad"
    bad_root.mkdir()
    safety_bad = LocalSafetyManager(
        fs=LocalWritableFileSystem(root=bad_root, enforce_ownership=False),
        runner=runner,
        python_executable=user_interp,
        read_fs=user_fs,
        package_dir=user_pkg,
        is_frozen=False,
        check_install_path=True,
    )
    snap_bad = safety_bad.create_snapshot("ssh.hardening", [DROPIN_SSH])
    with pytest.raises(UnsafeInstallPathError, match="/opt/wargline"):
        safety_bad.arm_deadman_switch(snap_bad)
    assert not any(call[0] == "systemd-run" for call in runner.calls)

    # 3. Group-writable parent directory is refused naming that parent.
    gw_fs = FakeFileSystem(
        files={root_interp: "", f"{pkg_dir}/__init__.py": ""},
        dirs={"/", "/opt", "/opt/wargline", "/opt/wargline/bin", pkg_dir},
        modes={"/opt/wargline": 0o775},
    )
    with pytest.raises(UnsafeInstallPathError) as exc_gw:
        check_install_path_security(
            gw_fs,
            python_executable=root_interp,
            package_dir=pkg_dir,
            is_frozen=False,
        )
    assert "/opt/wargline" in str(exc_gw.value)

    # 4. Symlinked interpreter is resolved through symlinks before checking ownership/modes.
    real_bad_target = "/home/ops/.local/bin/python3.12"
    sym_bad_fs = FakeFileSystem(
        files={root_interp: "", real_bad_target: "", f"{pkg_dir}/__init__.py": ""},
        dirs={"/", "/opt", "/opt/wargline", "/opt/wargline/bin", pkg_dir, "/home/ops/.local/bin"},
        uids={
            "/home/ops": 1000,
            "/home/ops/.local": 1000,
            "/home/ops/.local/bin": 1000,
            real_bad_target: 1000,
        },
        symlinks={root_interp: real_bad_target},
    )
    with pytest.raises(UnsafeInstallPathError) as exc_sym:
        check_install_path_security(
            sym_bad_fs,
            python_executable=root_interp,
            package_dir=pkg_dir,
            is_frozen=False,
        )
    assert real_bad_target in str(exc_sym.value)

    sym_good_fs = FakeFileSystem(
        files={root_interp: "", "/usr/bin/python3.12": "", f"{pkg_dir}/__init__.py": ""},
        dirs={"/", "/opt", "/opt/wargline", "/opt/wargline/bin", "/usr", "/usr/bin", pkg_dir},
        symlinks={root_interp: "/usr/bin/python3.12"},
    )
    check_install_path_security(
        sym_good_fs,
        python_executable=root_interp,
        package_dir=pkg_dir,
        is_frozen=False,
    )

    # 5. Frozen build checks binary path only and omits -m wargline in ExecStart.
    frozen_fs = FakeFileSystem(
        files={"/usr/local/bin/wargline": ""},
        dirs={"/", "/usr", "/usr/local", "/usr/local/bin"},
    )
    check_install_path_security(
        frozen_fs,
        python_executable="/usr/local/bin/wargline",
        package_dir="/home/ops/ignored_pkg",
        is_frozen=True,
    )
    assert build_rollback_exec_argv(
        "snap-01",
        python_executable="/usr/local/bin/wargline",
        is_frozen=True,
    ) == ["/usr/local/bin/wargline", "rollback", "--snapshot", "snap-01", "--force"]


def test_install_path_check_catches_unresolved_venv_pyvenv_cfg_and_world_writable_parent() -> None:
    from conftest import FakeFileSystem
    from wargline.core.safety import UnsafeInstallPathError, check_install_path_security

    root_pkg = "/opt/wargline/lib/python3.12/site-packages/wargline"
    real_py = "/usr/bin/python3.12"

    # 1. Bypass layout: /tmp/u owned by nobody (uid 65534), /tmp/u/bin/python symlinked to
    #    root-owned /usr/bin/python3.12, and package linked to root-owned tree -> REFUSED.
    bypass_fs = FakeFileSystem(
        files={
            real_py: "",
            "/tmp/u/bin/python": "",
            "/tmp/u/pyvenv.cfg": "home = /usr/bin\n",
            f"{root_pkg}/__init__.py": "",
        },
        dirs={"/", "/tmp", "/tmp/u", "/tmp/u/bin", "/usr", "/usr/bin", root_pkg},
        modes={
            "/tmp": 0o1777,
            "/tmp/u": 0o755,
            "/tmp/u/bin": 0o755,
            "/tmp/u/bin/python": 0o777,
            "/tmp/u/pyvenv.cfg": 0o644,
        },
        uids={
            "/tmp": 0,
            "/tmp/u": 65534,
            "/tmp/u/bin": 65534,
            "/tmp/u/bin/python": 65534,
            "/tmp/u/pyvenv.cfg": 65534,
        },
        symlinks={"/tmp/u/bin/python": real_py},
    )
    with pytest.raises(UnsafeInstallPathError) as exc_bypass:
        check_install_path_security(
            bypass_fs,
            python_executable="/tmp/u/bin/python",
            package_dir=root_pkg,
            sys_prefix="/tmp/u",
            is_frozen=False,
        )
    assert "/tmp/u" in str(exc_bypass.value)

    # 2. Root-owned /opt/wargline venv whose bin/python is a Linux symlink (lstat mode 0777, uid 0)
    #    pointing to root-owned /usr/bin/python3.12, with root-owned 0644 pyvenv.cfg -> ALLOWED.
    good_venv_fs = FakeFileSystem(
        files={
            real_py: "",
            "/opt/wargline/bin/python": "",
            "/opt/wargline/pyvenv.cfg": "home = /usr/bin\n",
            f"{root_pkg}/__init__.py": "",
        },
        dirs={"/", "/opt", "/opt/wargline", "/opt/wargline/bin", "/usr", "/usr/bin", root_pkg},
        modes={
            "/opt/wargline/bin/python": 0o777,
            "/opt/wargline/pyvenv.cfg": 0o644,
        },
        uids={
            "/opt/wargline/bin/python": 0,
            "/opt/wargline/pyvenv.cfg": 0,
        },
        symlinks={"/opt/wargline/bin/python": real_py},
    )
    check_install_path_security(
        good_venv_fs,
        python_executable="/opt/wargline/bin/python",
        package_dir=root_pkg,
        sys_prefix="/opt/wargline",
        is_frozen=False,
    )

    # 3. Root-owned venv with a user-writable pyvenv.cfg -> REFUSED naming pyvenv.cfg.
    bad_cfg_fs = FakeFileSystem(
        files={
            real_py: "",
            "/opt/wargline/bin/python": "",
            "/opt/wargline/pyvenv.cfg": "home = /usr/bin\n",
            f"{root_pkg}/__init__.py": "",
        },
        dirs={"/", "/opt", "/opt/wargline", "/opt/wargline/bin", "/usr", "/usr/bin", root_pkg},
        modes={
            "/opt/wargline/bin/python": 0o777,
            "/opt/wargline/pyvenv.cfg": 0o664,
        },
        uids={
            "/opt/wargline/bin/python": 0,
            "/opt/wargline/pyvenv.cfg": 0,
        },
        symlinks={"/opt/wargline/bin/python": real_py},
    )
    with pytest.raises(UnsafeInstallPathError) as exc_cfg:
        check_install_path_security(
            bad_cfg_fs,
            python_executable="/opt/wargline/bin/python",
            package_dir=root_pkg,
            sys_prefix="/opt/wargline",
            is_frozen=False,
        )
    assert "/opt/wargline/pyvenv.cfg" in str(exc_cfg.value)

    # 4. Root-owned venv under a sticky world-writable parent (/tmp) -> REFUSED naming /tmp.
    sticky_parent_fs = FakeFileSystem(
        files={
            real_py: "",
            "/tmp/wargline/bin/python": "",
            "/tmp/wargline/pyvenv.cfg": "home = /usr/bin\n",
            f"{root_pkg}/__init__.py": "",
        },
        dirs={"/", "/tmp", "/tmp/wargline", "/tmp/wargline/bin", "/usr", "/usr/bin", root_pkg},
        modes={
            "/tmp": 0o1777,
            "/tmp/wargline": 0o755,
            "/tmp/wargline/bin": 0o755,
            "/tmp/wargline/bin/python": 0o777,
            "/tmp/wargline/pyvenv.cfg": 0o644,
        },
        uids={
            "/tmp": 0,
            "/tmp/wargline": 0,
            "/tmp/wargline/bin": 0,
            "/tmp/wargline/bin/python": 0,
            "/tmp/wargline/pyvenv.cfg": 0,
        },
        symlinks={"/tmp/wargline/bin/python": real_py},
    )
    with pytest.raises(UnsafeInstallPathError) as exc_tmp:
        check_install_path_security(
            sticky_parent_fs,
            python_executable="/tmp/wargline/bin/python",
            package_dir=root_pkg,
            sys_prefix="/tmp/wargline",
            is_frozen=False,
        )
    assert "/tmp" in str(exc_tmp.value)


def test_frozen_install_path_check_and_execstart_with_meipass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from conftest import FakeFileSystem
    from wargline.core.safety import (
        UnsafeInstallPathError,
        build_rollback_exec_argv,
        check_install_path_security,
    )

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", "/usr/local/bin/wargline")
    monkeypatch.setattr(sys, "_MEIPASS", "/opt/wargline/_internal", raising=False)

    # 1. Root-owned frozen one-directory layout under /opt/wargline passes.
    good_frozen_fs = FakeFileSystem(
        files={
            "/usr/local/bin/wargline": "",
            "/opt/wargline/wargline": "",
            "/opt/wargline/_internal/libpython3.12.so.1.0": "",
        },
        dirs={
            "/",
            "/usr",
            "/usr/local",
            "/usr/local/bin",
            "/opt",
            "/opt/wargline",
            "/opt/wargline/_internal",
        },
        modes={
            "/usr/local/bin/wargline": 0o777,
            "/opt/wargline/wargline": 0o755,
            "/opt/wargline": 0o755,
            "/opt/wargline/_internal": 0o755,
        },
        symlinks={"/usr/local/bin/wargline": "/opt/wargline/wargline"},
    )
    check_install_path_security(good_frozen_fs)

    # Frozen ExecStart uses the binary directly without `-m wargline`.
    assert build_rollback_exec_argv("snap-frozen") == [
        "/usr/local/bin/wargline",
        "rollback",
        "--snapshot",
        "snap-frozen",
        "--force",
    ]

    ok_root = tmp_path / "frozen_ok"
    ok_root.mkdir()
    ok_runner = _make_watchdog_runner()
    safety_ok = LocalSafetyManager(
        fs=LocalWritableFileSystem(root=ok_root, enforce_ownership=False),
        runner=ok_runner,
        read_fs=good_frozen_fs,
        check_install_path=True,
    )
    snap_ok = safety_ok.create_snapshot("system.sysctl_network", [DROPIN_SYSCTL])
    assert safety_ok.arm_deadman_switch(snap_ok) is not None
    systemd_calls = [call for call in ok_runner.calls if call and call[0] == "systemd-run"]
    assert len(systemd_calls) == 1
    assert systemd_calls[0][-5:] == [
        "/usr/local/bin/wargline",
        "rollback",
        "--snapshot",
        snap_ok,
        "--force",
    ]
    assert "-m" not in systemd_calls[0]

    # 2. Simulated one-file extraction under world-writable /tmp/_MEIxxxx is refused.
    monkeypatch.setattr(sys, "executable", "/opt/wargline/wargline")
    monkeypatch.setattr(sys, "_MEIPASS", "/tmp/_MEI9f8a7b", raising=False)
    onefile_fs = FakeFileSystem(
        files={
            "/opt/wargline/wargline": "",
            "/tmp/_MEI9f8a7b/libpython3.12.so.1.0": "",
        },
        dirs={
            "/",
            "/opt",
            "/opt/wargline",
            "/tmp",
            "/tmp/_MEI9f8a7b",
        },
        modes={
            "/opt/wargline": 0o755,
            "/opt/wargline/wargline": 0o755,
            "/tmp": 0o1777,
            "/tmp/_MEI9f8a7b": 0o700,
        },
        uids={
            "/opt/wargline": 0,
            "/opt/wargline/wargline": 0,
            "/tmp": 0,
            "/tmp/_MEI9f8a7b": 0,
        },
    )
    with pytest.raises(UnsafeInstallPathError) as exc_tmp:
        check_install_path_security(onefile_fs)
    msg_tmp = str(exc_tmp.value)
    assert "/tmp" in msg_tmp
    assert "world-writable" in msg_tmp
    assert "rollback timer runs as root" in msg_tmp

    bad_root = tmp_path / "frozen_bad"
    bad_root.mkdir()
    bad_runner = _make_watchdog_runner()
    safety_bad = LocalSafetyManager(
        fs=LocalWritableFileSystem(root=bad_root, enforce_ownership=False),
        runner=bad_runner,
        read_fs=onefile_fs,
        check_install_path=True,
    )
    snap_bad = safety_bad.create_snapshot("system.sysctl_network", [DROPIN_SYSCTL])
    with pytest.raises(UnsafeInstallPathError, match="/tmp"):
        safety_bad.arm_deadman_switch(snap_bad)
    assert not any(call[0] == "systemd-run" for call in bad_runner.calls)

    # 3. Group-writable _internal bundle directory is refused even if binary is root-owned.
    monkeypatch.setattr(sys, "_MEIPASS", "/opt/wargline/_internal", raising=False)
    writable_bundle_fs = FakeFileSystem(
        files={
            "/opt/wargline/wargline": "",
            "/opt/wargline/_internal/libpython3.12.so.1.0": "",
        },
        dirs={"/", "/opt", "/opt/wargline", "/opt/wargline/_internal"},
        modes={
            "/opt/wargline": 0o755,
            "/opt/wargline/wargline": 0o755,
            "/opt/wargline/_internal": 0o775,
        },
    )
    with pytest.raises(UnsafeInstallPathError, match="/opt/wargline/_internal"):
        check_install_path_security(writable_bundle_fs)

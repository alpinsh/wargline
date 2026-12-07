import json
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import FakeCommandRunner, FakeFileSystem, make_test_context, read_fixture
from wargline import cli
from wargline.core.engine import Engine
from wargline.core.models import CommandResult, DiffPreview, PreviewSummary
from wargline.core.registry import RuleRegistry
from wargline.core.requests import (
    AUDIT_LOG_PATH,
    MCP_SERVER_ENV_VAR,
    AuditLogger,
    RequestStore,
    build_preview_summary,
)
from wargline.core.safety import LocalSafetyManager, LocalWritableFileSystem
from wargline.rules.ssh_hardening import SSHD_DROPIN_PATH

cli_runner = CliRunner()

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


class _Clock:
    def __init__(self, start: datetime | None = None) -> None:
        self.current = start or datetime(2026, 11, 28, 12, 0, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.current

    def advance(self, *, minutes: int = 0) -> None:
        self.current = self.current + timedelta(minutes=minutes)


def _ssh_fs(*, extra_files: dict[str, str] | None = None) -> FakeFileSystem:
    files = {
        "/etc/ssh/sshd_config": read_fixture("sshd_config_default.txt"),
        "/home/ops/.ssh/authorized_keys": read_fixture("authorized_keys_valid.txt"),
        "/lib/systemd/system/ssh.service": "[Unit]\nDescription=OpenSSH\n",
        **(extra_files or {}),
    }
    return FakeFileSystem(
        files=files,
        dirs={"/run/systemd/system", "/etc/ssh/sshd_config.d", "/home/ops"},
        modes={
            "/home/ops": 0o750,
            "/home/ops/.ssh": 0o700,
            "/home/ops/.ssh/authorized_keys": 0o600,
        },
        user_homes={"ops": "/home/ops"},
    )


def _ssh_runner() -> FakeCommandRunner:
    state: dict[str, bool] = {"dropin_written": False}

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
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["systemctl", "is-active"]:
            if argv[2].endswith(".service"):
                return CommandResult(argv=argv, returncode=3, stdout="inactive\n")
            return CommandResult(argv=argv, returncode=0, stdout="active\n")
        if argv[:2] in (
            ["systemctl", "stop"],
            ["systemctl", "reset-failed"],
            ["systemctl", "try-reload-or-restart"],
        ):
            return CommandResult(argv=argv, returncode=0)
        return CommandResult(argv=argv, returncode=127, not_found=True)

    return FakeCommandRunner(handler=handler)


def _setup_approve_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    fs: FakeFileSystem | None = None,
    runner: FakeCommandRunner | None = None,
    clock: _Clock | None = None,
    is_root: bool = True,
    is_tty: bool = True,
) -> tuple[RequestStore, LocalWritableFileSystem, Path, DiffPreview, _Clock]:
    clk = clock or _Clock()
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    store = RequestStore(fs=wfs, clock=clk)
    audit_root = tmp_path / "audit"
    audit = AuditLogger(root=audit_root, clock=clk, enforce_ownership=False)
    active_runner = runner or _ssh_runner()
    active_fs = fs or _ssh_fs()
    ctx = make_test_context(runner=active_runner, fs=active_fs)

    monkeypatch.delenv(MCP_SERVER_ENV_VAR, raising=False)
    monkeypatch.setattr(cli, "_is_root", lambda: is_root)
    monkeypatch.setattr(cli, "_is_interactive_tty", lambda: is_tty)
    monkeypatch.setattr(cli, "_build_default_context", lambda: ctx)
    monkeypatch.setattr(cli, "_build_request_store", lambda: store)
    monkeypatch.setattr(cli, "_build_audit_logger", lambda: audit)
    monkeypatch.setattr(
        cli,
        "_build_safety_manager",
        lambda c, watchdog_timeout=60: LocalSafetyManager(
            fs=wfs,
            runner=c.runner,
            ssh_connection=c.host.ssh_connection,
            session=c.host.session,
            watchdog_timeout=watchdog_timeout,
            clock=clk,
        ),
    )

    eng = Engine(
        ctx=ctx,
        registry=RuleRegistry.discover(),
        safety=LocalSafetyManager(
            fs=wfs,
            runner=ctx.runner,
            ssh_connection=ctx.host.ssh_connection,
            session=ctx.host.session,
            clock=clk,
        ),
    )
    preview = eng.preview("ssh.hardening")
    assert preview is not None
    audit_file = audit_root / AUDIT_LOG_PATH.lstrip("/")
    return store, wfs, audit_file, preview, clk


def test_approve_requires_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    res = cli_runner.invoke(cli.app, ["approve", "req-20261128T120000Z-aaaa1111"])
    assert res.exit_code == 1
    assert "requires root" in res.output


def test_approve_refusals_non_tty_env_and_ancestry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Non-TTY refusal (exit 2).
    _setup_approve_env(tmp_path / "tty", monkeypatch, is_tty=False)
    non_tty = cli_runner.invoke(cli.app, ["approve", "req-20261128T120000Z-aaaa1111"])
    assert non_tty.exit_code == 2
    assert "TTY" in non_tty.output

    # Same TTY refusal applies to --reject.
    non_tty_reject = cli_runner.invoke(
        cli.app, ["approve", "req-20261128T120000Z-aaaa1111", "--reject"]
    )
    assert non_tty_reject.exit_code == 2
    assert "TTY" in non_tty_reject.output

    # 2. WARGLINE_MCP_SERVER env refusal (exit 2).
    _setup_approve_env(tmp_path / "env", monkeypatch, is_tty=True)
    monkeypatch.setenv(MCP_SERVER_ENV_VAR, "1")
    env_refusal = cli_runner.invoke(cli.app, ["approve", "req-20261128T120000Z-aaaa1111"])
    assert env_refusal.exit_code == 2
    assert MCP_SERVER_ENV_VAR in env_refusal.output

    # 3. MCP server ancestor PID refusal via fake /proc tree (exit 2).
    proc_fs = _ssh_fs(
        extra_files={
            "/proc/self/stat": "500 (wargline) S 400 500 500 0 -1\n",
            "/proc/400/stat": "400 (sudo) S 300 400 400 0 -1\n",
            "/proc/300/stat": "300 (python3) S 1 300 300 0 -1\n",
            "/run/wargline/mcp-300.pid": "300\n",
        }
    )
    _setup_approve_env(tmp_path / "anc", monkeypatch, fs=proc_fs, is_tty=True)
    anc_refusal = cli_runner.invoke(cli.app, ["approve", "req-20261128T120000Z-aaaa1111"])
    assert anc_refusal.exit_code == 2
    assert "ancestor process" in anc_refusal.output
    assert "300" in anc_refusal.output

    # Same ancestry refusal applies to --reject.
    anc_reject = cli_runner.invoke(
        cli.app, ["approve", "req-20261128T120000Z-aaaa1111", "--reject"]
    )
    assert anc_reject.exit_code == 2
    assert "ancestor process" in anc_reject.output


def test_approve_missing_expired_and_non_pending_requests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, _, _, preview, clk = _setup_approve_env(tmp_path, monkeypatch)

    # Missing request.
    missing = cli_runner.invoke(cli.app, ["approve", "req-20261128T120000Z-deadbeef"])
    assert missing.exit_code == 1
    assert "not found" in missing.output.lower()

    # Expired request.
    req_exp = store.create_request(
        rule_id="ssh.hardening",
        preview_hash=preview.preview_hash,
        preview_summary=PreviewSummary(),
    )
    clk.advance(minutes=11)
    expired = cli_runner.invoke(cli.app, ["approve", req_exp.request_id])
    assert expired.exit_code == 1
    assert "expired" in expired.output.lower()

    # Non-pending (already rejected) request.
    req_rej = store.create_request(
        rule_id="ssh.hardening",
        preview_hash=preview.preview_hash,
        preview_summary=PreviewSummary(),
    )
    store.mark_rejected(req_rej.request_id)
    non_pending = cli_runner.invoke(cli.app, ["approve", req_rej.request_id])
    assert non_pending.exit_code == 1
    assert "rejected" in non_pending.output.lower()


def test_approve_hash_mismatch_marks_request_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, _, _, _, _ = _setup_approve_env(tmp_path, monkeypatch)
    req = store.create_request(
        rule_id="ssh.hardening",
        preview_hash="0" * 64,
        preview_summary=PreviewSummary(),
    )

    res = cli_runner.invoke(cli.app, ["approve", req.request_id])
    assert res.exit_code == 1
    assert "hash mismatch" in res.output.lower()

    updated = store.load_request(req.request_id, auto_expire=False)
    assert updated.state == "failed"
    assert updated.error is not None
    assert "hash mismatch" in updated.error.lower()


def test_approve_wrong_typed_rule_id_keeps_request_pending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, wfs, _, preview, _ = _setup_approve_env(tmp_path, monkeypatch)
    req = store.create_request(
        rule_id="ssh.hardening",
        preview_hash=preview.preview_hash,
        preview_summary=build_preview_summary(preview),
    )

    res = cli_runner.invoke(cli.app, ["approve", req.request_id], input="wrong.rule\n")
    assert res.exit_code == 1
    assert "remains pending" in res.output
    assert not wfs.exists(SSHD_DROPIN_PATH)

    reloaded = store.load_request(req.request_id, auto_expire=False)
    assert reloaded.state == "pending"


def test_approve_success_calls_engine_apply_with_expected_hash_and_records_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, wfs, audit_file, preview, _ = _setup_approve_env(tmp_path, monkeypatch)
    req = store.create_request(
        rule_id="ssh.hardening",
        preview_hash=preview.preview_hash,
        preview_summary=build_preview_summary(preview),
    )

    captured_hashes: list[str | None] = []
    real_apply = Engine.apply

    def _spy_apply(self: Engine, rule_id: str, options=None, *, finding=None):  # type: ignore[no-untyped-def]
        captured_hashes.append(options.expected_preview_hash if options is not None else None)
        return real_apply(self, rule_id, options, finding=finding)

    monkeypatch.setattr(Engine, "apply", _spy_apply)

    res = cli_runner.invoke(cli.app, ["approve", req.request_id], input="ssh.hardening\n")
    assert res.exit_code == 0, res.output
    # Preview displayed diffs, commands, blast radius, and watchdog before applying.
    assert "Preview: ssh.hardening" in res.stdout
    assert "Blast radius:" in res.stdout
    assert "Watchdog:" in res.stdout
    assert SSHD_DROPIN_PATH in res.stdout
    assert "Open a new SSH connection" in res.stdout
    assert "sudo " in res.stdout
    assert "wargline confirm " in res.stdout

    assert captured_hashes == [preview.preview_hash]
    assert wfs.exists(SSHD_DROPIN_PATH)

    updated = store.load_request(req.request_id, auto_expire=False)
    assert updated.state == "applied"
    assert updated.snapshot_id is not None
    assert updated.watchdog_unit is not None

    audit_entries = [
        json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()
    ]
    assert audit_entries[-1]["tool"] == "approve"
    assert audit_entries[-1]["status"] == "applied"
    assert audit_entries[-1]["request_id"] == req.request_id


def test_approve_reject_marks_rejected_without_showing_preview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, wfs, audit_file, preview, _ = _setup_approve_env(tmp_path, monkeypatch)
    req = store.create_request(
        rule_id="ssh.hardening",
        preview_hash=preview.preview_hash,
        preview_summary=build_preview_summary(preview),
    )

    res = cli_runner.invoke(cli.app, ["approve", req.request_id, "--reject"])
    assert res.exit_code == 0, res.output
    assert "Rejected request" in res.stdout
    assert "Preview:" not in res.stdout
    assert "Blast radius:" not in res.stdout
    assert not wfs.exists(SSHD_DROPIN_PATH)

    updated = store.load_request(req.request_id, auto_expire=False)
    assert updated.state == "rejected"

    audit_entries = [
        json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()
    ]
    assert audit_entries[-1]["tool"] == "reject"
    assert audit_entries[-1]["status"] == "rejected"
    assert audit_entries[-1]["request_id"] == req.request_id


def test_approve_refuses_unsafe_install_path_before_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, wfs, audit_file, preview, clk = _setup_approve_env(tmp_path, monkeypatch)
    user_interp = "/home/ops/venv/bin/python3"
    user_pkg = "/home/ops/venv/lib/python3.12/site-packages/wargline"
    bad_read_fs = FakeFileSystem(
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
    monkeypatch.setattr(
        cli,
        "_build_safety_manager",
        lambda c, watchdog_timeout=60: LocalSafetyManager(
            fs=wfs,
            runner=c.runner,
            ssh_connection=c.host.ssh_connection,
            session=c.host.session,
            watchdog_timeout=watchdog_timeout,
            clock=clk,
            python_executable=user_interp,
            read_fs=bad_read_fs,
            package_dir=user_pkg,
            is_frozen=False,
            check_install_path=True,
        ),
    )

    req = store.create_request(
        rule_id="ssh.hardening",
        preview_hash=preview.preview_hash,
        preview_summary=build_preview_summary(preview),
    )
    res = cli_runner.invoke(cli.app, ["approve", req.request_id], input="ssh.hardening\n")
    assert res.exit_code == 1
    assert user_interp in res.output
    assert "/opt/wargline" in res.output
    assert not wfs.exists(SSHD_DROPIN_PATH)

    updated = store.load_request(req.request_id, auto_expire=False)
    assert updated.state == "failed"
    assert updated.error is not None
    assert "/opt/wargline" in updated.error

    audit_entries = [
        json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()
    ]
    assert audit_entries[-1]["tool"] == "approve"
    assert audit_entries[-1]["status"] == "failed"
    assert audit_entries[-1]["request_id"] == req.request_id


def test_approve_timeout_option_passed_to_engine_printed_and_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, wfs, _, preview, _ = _setup_approve_env(tmp_path, monkeypatch)
    req = store.create_request(
        rule_id="ssh.hardening",
        preview_hash=preview.preview_hash,
        preview_summary=build_preview_summary(preview),
    )

    # Minimum timeout enforced (exit 2).
    bad = cli_runner.invoke(cli.app, ["approve", req.request_id, "--timeout", "10"])
    assert bad.exit_code == 2
    assert "30s" in bad.output

    captured_timeouts: list[int | None] = []
    real_apply = Engine.apply

    def _spy_apply(self: Engine, rule_id: str, options=None, *, finding=None):  # type: ignore[no-untyped-def]
        captured_timeouts.append(options.watchdog_timeout if options is not None else None)
        return real_apply(self, rule_id, options, finding=finding)

    monkeypatch.setattr(Engine, "apply", _spy_apply)

    res = cli_runner.invoke(
        cli.app,
        ["approve", req.request_id, "--timeout", "90"],
        input="ssh.hardening\n",
    )
    assert res.exit_code == 0, res.output
    assert captured_timeouts == [90]
    assert "armed for 90s" in res.stdout
    assert wfs.exists(SSHD_DROPIN_PATH)

    updated = store.load_request(req.request_id, auto_expire=False)
    assert updated.state == "applied"
    assert updated.watchdog_timeout == 90


def test_confirm_and_rollback_update_approved_request_state_and_append_audit_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Confirm after approve updates request state to confirmed and appends audit entry.
    c1_dir = tmp_path / "c1"
    c1_dir.mkdir()
    store1, _, audit_file1, preview1, _ = _setup_approve_env(c1_dir, monkeypatch)
    req1 = store1.create_request(
        rule_id="ssh.hardening",
        preview_hash=preview1.preview_hash,
        preview_summary=build_preview_summary(preview1),
    )
    res_app1 = cli_runner.invoke(cli.app, ["approve", req1.request_id], input="ssh.hardening\n")
    assert res_app1.exit_code == 0, res_app1.output
    applied1 = store1.load_request(req1.request_id, auto_expire=False)
    assert applied1.snapshot_id is not None

    # Confirm from a new SSH session (different client port).
    new_session_runner = FakeCommandRunner(
        handler=lambda cmd: CommandResult(
            argv=list(cmd),
            returncode=3 if list(cmd)[:2] == ["systemctl", "is-active"] else 0,
            stdout="inactive\n" if list(cmd)[:2] == ["systemctl", "is-active"] else "",
        )
    )
    new_ctx = make_test_context(
        runner=new_session_runner,
        fs=_ssh_fs(),
        ssh_connection="192.0.2.42 55999 198.51.100.10 22",
    )
    monkeypatch.setattr(cli, "_build_default_context", lambda: new_ctx)

    res_confirm = cli_runner.invoke(cli.app, ["confirm", applied1.snapshot_id])
    assert res_confirm.exit_code == 0, res_confirm.output

    confirmed = store1.load_request(req1.request_id, auto_expire=False)
    assert confirmed.state == "confirmed"
    entries1 = [json.loads(line) for line in audit_file1.read_text(encoding="utf-8").splitlines()]
    assert entries1[-1]["tool"] == "confirm"
    assert entries1[-1]["status"] == "confirmed"
    assert entries1[-1]["request_id"] == req1.request_id

    # 2. Timer-driven rollback (--force) sets state to rolled_back and appends an audit entry.
    c2_dir = tmp_path / "c2"
    c2_dir.mkdir()
    store2, _, audit_file2, preview2, _ = _setup_approve_env(c2_dir, monkeypatch)
    req2 = store2.create_request(
        rule_id="ssh.hardening",
        preview_hash=preview2.preview_hash,
        preview_summary=build_preview_summary(preview2),
    )
    res_app2 = cli_runner.invoke(cli.app, ["approve", req2.request_id], input="ssh.hardening\n")
    assert res_app2.exit_code == 0, res_app2.output
    applied2 = store2.load_request(req2.request_id, auto_expire=False)
    assert applied2.snapshot_id is not None

    res_rb = cli_runner.invoke(cli.app, ["rollback", "--snapshot", applied2.snapshot_id, "--force"])
    assert res_rb.exit_code == 0, res_rb.output

    rolled = store2.load_request(req2.request_id, auto_expire=False)
    assert rolled.state == "rolled_back"
    entries2 = [json.loads(line) for line in audit_file2.read_text(encoding="utf-8").splitlines()]
    assert entries2[-1]["tool"] == "rollback"
    assert entries2[-1]["status"] == "rolled_back"
    assert entries2[-1]["request_id"] == req2.request_id


def _unattended_upgrades_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[RequestStore, LocalWritableFileSystem, DiffPreview]:
    from wargline.core.models import CommandResult as CR

    state: dict[str, bool] = {"written": False}

    def handler(cmd: Sequence[str]) -> CR:
        argv = list(cmd)
        if argv == ["dpkg-query", "-W", "-f=${Status}", "unattended-upgrades"]:
            return CR(argv=argv, returncode=0, stdout="install ok installed")
        if argv == ["systemctl", "is-enabled", "apt-daily-upgrade.timer"]:
            return CR(argv=argv, returncode=0, stdout="enabled\n")
        if argv == ["apt-config", "dump", "APT::Periodic"]:
            fixture = (
                "apt_config_dump_periodic_enabled.txt"
                if state["written"]
                else "apt_config_dump_periodic_disabled.txt"
            )
            return CR(argv=argv, returncode=0, stdout=read_fixture(fixture))
        return CR(argv=argv, returncode=127, not_found=True)

    fs = FakeFileSystem(
        files={"/etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "0";\n'},
        dirs={"/etc/apt/apt.conf.d", "/run/systemd/system"},
    )
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    real_write = wfs.atomic_write_bytes

    def _tracking_write(path: str, data: bytes, **kwargs: object) -> None:
        if path.endswith("20auto-upgrades"):
            state["written"] = True
        real_write(path, data, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(wfs, "atomic_write_bytes", _tracking_write)

    clk = _Clock()
    store = RequestStore(fs=wfs, clock=clk)
    audit = AuditLogger(root=tmp_path / "audit", clock=clk, enforce_ownership=False)
    runner = FakeCommandRunner(handler=handler)
    ctx = make_test_context(runner=runner, fs=fs, os_id="ubuntu")

    monkeypatch.delenv(MCP_SERVER_ENV_VAR, raising=False)
    monkeypatch.setattr(cli, "_is_root", lambda: True)
    monkeypatch.setattr(cli, "_is_interactive_tty", lambda: True)
    monkeypatch.setattr(cli, "_build_default_context", lambda: ctx)
    monkeypatch.setattr(cli, "_build_request_store", lambda: store)
    monkeypatch.setattr(cli, "_build_audit_logger", lambda: audit)
    monkeypatch.setattr(
        cli,
        "_build_safety_manager",
        lambda c, watchdog_timeout=60: LocalSafetyManager(
            fs=wfs,
            runner=c.runner,
            ssh_connection=c.host.ssh_connection,
            session=c.host.session,
            watchdog_timeout=watchdog_timeout,
            clock=clk,
        ),
    )

    eng = Engine(
        ctx=ctx,
        registry=RuleRegistry.discover(),
        safety=LocalSafetyManager(
            fs=wfs,
            runner=ctx.runner,
            ssh_connection=ctx.host.ssh_connection,
            session=ctx.host.session,
            clock=clk,
        ),
    )
    preview = eng.preview("system.unattended_upgrades")
    assert preview is not None
    return store, wfs, preview


def test_approve_shows_framed_notice_for_high_risk_and_session_disrupting_rules_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from wargline.core.models import BlastRadius

    # 1. High-risk rule (ssh.hardening): notice is shown directly above confirmation prompt.
    high_dir = tmp_path / "high"
    high_dir.mkdir()
    store_high, _, _, preview_high, _ = _setup_approve_env(high_dir, monkeypatch)
    req_high = store_high.create_request(
        rule_id="ssh.hardening",
        preview_hash=preview_high.preview_hash,
        preview_summary=build_preview_summary(preview_high),
    )
    res_high = cli_runner.invoke(
        cli.app,
        ["--no-color", "approve", req_high.request_id],
        input="ssh.hardening\n",
    )
    assert res_high.exit_code == 0, res_high.output
    assert "\x1b[" not in res_high.output
    assert "Session disruption risk" in res_high.stdout
    normalized_high = " ".join(line.strip("| ").strip() for line in res_high.stdout.splitlines())
    assert "may drop the current SSH session" in normalized_high
    assert "rollback timer restores the system" in normalized_high
    # Framed with ASCII box when color is off, positioned between preview hash and prompt.
    assert "+-" in res_high.stdout
    pos_hash = res_high.stdout.index("Preview hash:")
    pos_notice = res_high.stdout.index("Session disruption risk")
    pos_prompt = res_high.stdout.index("Type 'ssh.hardening' to approve and apply")
    assert pos_hash < pos_notice < pos_prompt

    # 2. Low-risk rule (system.unattended_upgrades): notice is NOT shown.
    low_dir = tmp_path / "low"
    low_dir.mkdir()
    store_low, _, preview_low = _unattended_upgrades_env(low_dir, monkeypatch)
    req_low = store_low.create_request(
        rule_id="system.unattended_upgrades",
        preview_hash=preview_low.preview_hash,
        preview_summary=build_preview_summary(preview_low),
    )
    res_low = cli_runner.invoke(
        cli.app,
        ["approve", req_low.request_id],
        input="system.unattended_upgrades\n",
    )
    assert res_low.exit_code == 0, res_low.output
    assert "Session disruption risk" not in res_low.stdout
    assert "may drop the current SSH session" not in res_low.stdout

    # 3. Medium-risk rule with disrupts_active_sessions=True: notice IS shown.
    sess_dir = tmp_path / "session_disrupt"
    sess_dir.mkdir()
    store_sess, _, preview_sess = _unattended_upgrades_env(sess_dir, monkeypatch)
    req_sess = store_sess.create_request(
        rule_id="system.unattended_upgrades",
        preview_hash=preview_sess.preview_hash,
        preview_summary=build_preview_summary(preview_sess),
    )
    reg = RuleRegistry.discover()
    low_rule = reg.get("system.unattended_upgrades")
    monkeypatch.setattr(
        low_rule,
        "blast_radius",
        BlastRadius(
            restarts_services=[],
            disrupts_active_sessions=True,
            risk_level="medium",
            notes_key="rules.unattended_upgrades.blast_radius",
        ),
    )
    monkeypatch.setattr(RuleRegistry, "discover", classmethod(lambda cls: reg))
    res_sess = cli_runner.invoke(
        cli.app,
        ["approve", req_sess.request_id],
        input="system.unattended_upgrades\n",
    )
    assert res_sess.exit_code == 0, res_sess.output
    assert "Session disruption risk" in res_sess.stdout
    assert "may drop the current SSH session" in res_sess.stdout


def test_approve_translates_prompt_and_notice_but_requires_exact_rule_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import wargline.i18n as i18n_mod

    i18n_mod.clear_locale_cache()
    locales_dir = tmp_path / "locales"
    locales_dir.mkdir()
    (locales_dir / "en.yaml").write_text(
        (Path(__file__).resolve().parents[2] / "locales" / "en.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (locales_dir / "tr.yaml").write_text(
        "meta:\n  lang: tr\n"
        "cli:\n"
        "  approve:\n"
        "    high_risk_title: 'Oturum kesinti riski'\n"
        "    high_risk_notice: 'Bu değişiklik mevcut SSH oturumunu düşürebilir.'\n"
        "    confirm_prompt: \"Onaylamak için '{rule_id}' yaz\u0131n: \"\n"
        "    cancelled: \"'{rule_id}' eşleşmedi; istek {request_id} beklemede kald\u0131.\"\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(i18n_mod, "_find_locales_dir", lambda: locales_dir)

    work_dir = tmp_path / "work"
    work_dir.mkdir()
    store, wfs, _, preview, _ = _setup_approve_env(work_dir, monkeypatch)
    req = store.create_request(
        rule_id="ssh.hardening",
        preview_hash=preview.preview_hash,
        preview_summary=build_preview_summary(preview),
    )

    # Non-matching confirmation cancels even with translated prompt.
    wrong = cli_runner.invoke(
        cli.app,
        ["--lang", "tr", "approve", req.request_id],
        input="evet\n",
    )
    assert wrong.exit_code == 1
    assert "Oturum kesinti riski" in wrong.stdout
    assert "Onaylamak için 'ssh.hardening' yaz\u0131n:" in wrong.stdout
    assert "beklemede kald\u0131" in wrong.stdout
    assert not wfs.exists(SSHD_DROPIN_PATH)

    # Exact rule_id still succeeds.
    ok = cli_runner.invoke(
        cli.app,
        ["--lang", "tr", "approve", req.request_id],
        input="ssh.hardening\n",
    )
    assert ok.exit_code == 0, ok.output
    assert wfs.exists(SSHD_DROPIN_PATH)

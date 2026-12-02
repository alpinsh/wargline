import asyncio
import json
import sys
from collections.abc import Sequence
from pathlib import Path

import pytest
from textual.widgets import Input, Static
from typer.testing import CliRunner

from conftest import FakeCommandRunner, FakeFileSystem, make_test_context, read_fixture
from wargline import cli
from wargline.core.engine import Engine
from wargline.core.models import CommandResult, SessionInfo
from wargline.core.registry import RuleRegistry
from wargline.core.requests import (
    MCP_SERVER_ENV_VAR,
    AuditLogger,
    RequestStore,
    build_preview_summary,
)
from wargline.core.safety import LocalSafetyManager, LocalWritableFileSystem
from wargline.tui import ConfirmScreen, ResultScreen, WarglineWizardApp

cli_runner = CliRunner()

UBUNTU_SECURE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
RHEL_SECURE_PATH = "/sbin:/bin:/usr/sbin:/usr/bin"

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


def _cvtsudoers_json(secure_path: str | None) -> str:
    options: list[dict[str, object]] = [{"env_reset": True}]
    if secure_path is not None:
        options.append({"secure_path": secure_path})
    return json.dumps({"Defaults": [{"Options": options}]})


def _make_ssh_fs(*, symlink_in_usr_bin: bool = False) -> FakeFileSystem:
    symlinks = {"/usr/local/bin/wargline": "/opt/wargline/bin/wargline"}
    if symlink_in_usr_bin:
        symlinks["/usr/bin/wargline"] = "/opt/wargline/bin/wargline"
    return FakeFileSystem(
        files={
            "/etc/ssh/sshd_config": read_fixture("sshd_config_default.txt"),
            "/home/ops/.ssh/authorized_keys": read_fixture("authorized_keys_valid.txt"),
            "/root/.ssh/authorized_keys": read_fixture("authorized_keys_valid.txt"),
            "/lib/systemd/system/ssh.service": "[Unit]\nDescription=OpenSSH\n",
            "/opt/wargline/bin/wargline": "#!/opt/wargline/bin/python3.12\n",
        },
        dirs={
            "/run/systemd/system",
            "/etc/ssh/sshd_config.d",
            "/home/ops",
            "/root",
            "/usr/local/bin",
            "/usr/bin",
            "/opt/wargline/bin",
        },
        modes={
            "/home/ops": 0o750,
            "/home/ops/.ssh": 0o700,
            "/home/ops/.ssh/authorized_keys": 0o600,
            "/root": 0o700,
            "/root/.ssh": 0o700,
            "/root/.ssh/authorized_keys": 0o600,
            "/opt/wargline/bin/wargline": 0o755,
        },
        symlinks=symlinks,
        user_homes={"ops": "/home/ops", "root": "/root"},
    )


def _make_ssh_runner(
    *, secure_path: str | None, cvtsudoers_present: bool = True
) -> FakeCommandRunner:
    state: dict[str, bool] = {"dropin_written": False}

    def handler(cmd: Sequence[str]) -> CommandResult:
        argv = list(cmd)
        if argv == ["cvtsudoers", "-f", "json", "/etc/sudoers"]:
            if not cvtsudoers_present:
                return CommandResult(argv=argv, returncode=127, not_found=True)
            return CommandResult(argv=argv, returncode=0, stdout=_cvtsudoers_json(secure_path))
        if argv == ["sshd", "-T"]:
            fixture = "sshd_T_hardened.txt" if state["dropin_written"] else "sshd_T_insecure.txt"
            return CommandResult(argv=argv, returncode=0, stdout=read_fixture(fixture))
        if argv[:3] == ["sshd", "-T", "-C"]:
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


def _wire_fix_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    secure_path: str | None,
    cvtsudoers_present: bool = True,
    sudo_user: str | None = "ops",
    argv0: str = "/usr/local/bin/wargline",
    symlink_in_usr_bin: bool = False,
) -> LocalWritableFileSystem:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    runner = _make_ssh_runner(secure_path=secure_path, cvtsudoers_present=cvtsudoers_present)
    fs = _make_ssh_fs(symlink_in_usr_bin=symlink_in_usr_bin)
    ctx = make_test_context(
        runner=runner,
        fs=fs,
        is_root=True,
        effective_user="root",
        sudo_user=sudo_user,
    )

    monkeypatch.setattr(sys, "argv", [argv0, "fix"])
    monkeypatch.setattr(cli, "_is_root", lambda: True)
    monkeypatch.setattr(cli, "_build_default_context", lambda: ctx)
    monkeypatch.setattr(
        cli,
        "_build_safety_manager",
        lambda c, watchdog_timeout=60: LocalSafetyManager(
            fs=wfs,
            runner=c.runner,
            read_fs=c.fs,
            ssh_connection=c.host.ssh_connection,
            session=c.host.session,
            watchdog_timeout=watchdog_timeout,
            check_install_path=False,
        ),
    )
    return wfs


def test_fix_ubuntu_secure_path_prints_sudo_wargline_confirm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _wire_fix_cli(tmp_path, monkeypatch, secure_path=UBUNTU_SECURE_PATH)
    res = cli_runner.invoke(cli.app, ["fix", "--rule", "ssh.hardening", "--timeout", "45"])
    assert res.exit_code == 0, res.output
    assert "`sudo wargline confirm " in res.stdout


def test_fix_rhel_secure_path_prints_absolute_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _wire_fix_cli(tmp_path, monkeypatch, secure_path=RHEL_SECURE_PATH)
    res = cli_runner.invoke(cli.app, ["fix", "--rule", "ssh.hardening", "--timeout", "45"])
    assert res.exit_code == 0, res.output
    assert "`sudo /opt/wargline/bin/wargline confirm " in res.stdout
    assert "`sudo wargline confirm " not in res.stdout


def test_fix_root_without_sudo_user_omits_sudo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    live_sysctl: dict[str, str] = {
        "net.ipv4.tcp_syncookies": "1",
        "net.ipv4.conf.all.rp_filter": "0",
        "net.ipv4.conf.default.rp_filter": "0",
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
        if argv == ["cvtsudoers", "-f", "json", "/etc/sudoers"]:
            return CommandResult(
                argv=argv, returncode=0, stdout=_cvtsudoers_json(UBUNTU_SECURE_PATH)
            )
        if argv == ["systemd-detect-virt", "--container"]:
            return CommandResult(argv=argv, returncode=1, stdout="none\n")
        if argv[:2] == ["sysctl", "-n"] and len(argv) == 3:
            val = live_sysctl.get(argv[2])
            if val is None:
                return CommandResult(argv=argv, returncode=255, stderr="cannot stat")
            return CommandResult(argv=argv, returncode=0, stdout=f"{val}\n")
        if argv[:2] == ["sysctl", "-p"] and len(argv) == 3:
            text = wfs.read_bytes(argv[2]).decode("utf-8")
            for raw in text.splitlines():
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, _, v = line.partition("=")
                live_sysctl[k.strip()] = v.strip()
            return CommandResult(argv=argv, returncode=0)
        if argv[0] == "systemd-run":
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["systemctl", "is-active"]:
            if argv[2].endswith(".service"):
                return CommandResult(argv=argv, returncode=3, stdout="inactive\n")
            return CommandResult(argv=argv, returncode=0, stdout="active\n")
        return CommandResult(argv=argv, returncode=127, not_found=True)

    fs = _make_ssh_fs()
    ctx = make_test_context(
        runner=FakeCommandRunner(handler=handler),
        fs=fs,
        is_root=True,
        effective_user="root",
        sudo_user=None,
    )
    monkeypatch.setattr(sys, "argv", ["/usr/local/bin/wargline", "fix"])
    monkeypatch.setattr(cli, "_is_root", lambda: True)
    monkeypatch.setattr(cli, "_build_default_context", lambda: ctx)
    monkeypatch.setattr(
        cli,
        "_build_safety_manager",
        lambda c, watchdog_timeout=60: LocalSafetyManager(
            fs=wfs,
            runner=c.runner,
            read_fs=c.fs,
            ssh_connection=c.host.ssh_connection,
            session=c.host.session,
            watchdog_timeout=watchdog_timeout,
            check_install_path=False,
        ),
    )

    res = cli_runner.invoke(cli.app, ["fix", "--rule", "system.sysctl_network", "--timeout", "45"])
    assert res.exit_code == 0, res.output
    assert "`wargline confirm " in res.stdout
    assert "sudo " not in res.stdout


def test_fix_unknown_secure_path_prints_absolute_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _wire_fix_cli(
        tmp_path,
        monkeypatch,
        secure_path=None,
        cvtsudoers_present=False,
    )
    res = cli_runner.invoke(cli.app, ["fix", "--rule", "ssh.hardening", "--timeout", "45"])
    assert res.exit_code == 0, res.output
    assert "`sudo /opt/wargline/bin/wargline confirm " in res.stdout
    assert "`sudo wargline confirm " not in res.stdout


def test_approve_uses_command_helper_for_rhel_secure_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    store = RequestStore(fs=wfs)
    audit = AuditLogger(root=tmp_path / "audit", enforce_ownership=False)
    runner = _make_ssh_runner(secure_path=RHEL_SECURE_PATH)
    fs = _make_ssh_fs()
    ctx = make_test_context(
        runner=runner,
        fs=fs,
        is_root=True,
        effective_user="root",
        sudo_user="ops",
    )

    monkeypatch.delenv(MCP_SERVER_ENV_VAR, raising=False)
    monkeypatch.setattr(sys, "argv", ["/usr/local/bin/wargline", "approve"])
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
            read_fs=c.fs,
            ssh_connection=c.host.ssh_connection,
            session=c.host.session,
            watchdog_timeout=watchdog_timeout,
            check_install_path=False,
        ),
    )

    eng = Engine(
        ctx=ctx,
        registry=RuleRegistry.discover(),
        safety=LocalSafetyManager(
            fs=wfs,
            runner=ctx.runner,
            read_fs=ctx.fs,
            ssh_connection=ctx.host.ssh_connection,
            session=ctx.host.session,
            check_install_path=False,
        ),
    )
    preview = eng.preview("ssh.hardening")
    assert preview is not None
    req = store.create_request(
        rule_id="ssh.hardening",
        preview_hash=preview.preview_hash,
        preview_summary=build_preview_summary(preview),
    )

    res = cli_runner.invoke(cli.app, ["approve", req.request_id], input="ssh.hardening\n")
    assert res.exit_code == 0, res.output
    assert "`sudo /opt/wargline/bin/wargline confirm " in res.stdout
    assert "`sudo wargline confirm " not in res.stdout


def test_wizard_result_screen_uses_command_helper_for_rhel_secure_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _run() -> None:
        wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
        runner = _make_ssh_runner(secure_path=RHEL_SECURE_PATH)
        fs = _make_ssh_fs()
        ctx = make_test_context(
            runner=runner,
            fs=fs,
            is_root=True,
            effective_user="root",
            sudo_user="ops",
        )
        safety = LocalSafetyManager(
            fs=wfs,
            runner=runner,
            read_fs=fs,
            ssh_connection=ctx.host.ssh_connection,
            session=SessionInfo(kind="ssh", ssh_connection=ctx.host.ssh_connection),
            check_install_path=False,
        )
        engine = Engine(ctx=ctx, registry=RuleRegistry.discover(), safety=safety)

        monkeypatch.setattr(sys, "argv", ["/usr/local/bin/wargline", "fix"])
        app = WarglineWizardApp(engine)
        async with app.run_test(size=(80, 24)) as pilot:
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
            body = str(app.screen.query_one("#result-body", Static).render())
            assert "sudo /opt/wargline/bin/wargline confirm " in body
            assert "sudo wargline confirm " not in body

    asyncio.run(asyncio.wait_for(_run(), timeout=10.0))


def test_format_wargline_command_variants() -> None:
    from wargline.core.commands import format_wargline_command

    fs = _make_ssh_fs()

    # 1. Ubuntu secure_path with script symlinked in /usr/local/bin -> bare wargline.
    ctx_ubuntu = make_test_context(
        runner=_make_ssh_runner(secure_path=UBUNTU_SECURE_PATH),
        fs=fs,
        is_root=True,
        sudo_user="ops",
    )
    assert (
        format_wargline_command(
            "confirm", "snap-1", ctx=ctx_ubuntu, argv0="/usr/local/bin/wargline"
        )
        == "sudo wargline confirm snap-1"
    )

    # 2. RHEL secure_path without /usr/local/bin -> resolved absolute path.
    ctx_rhel = make_test_context(
        runner=_make_ssh_runner(secure_path=RHEL_SECURE_PATH),
        fs=fs,
        is_root=True,
        sudo_user="ops",
    )
    assert (
        format_wargline_command("confirm", "snap-1", ctx=ctx_rhel, argv0="/usr/local/bin/wargline")
        == "sudo /opt/wargline/bin/wargline confirm snap-1"
    )

    # 3. RHEL secure_path with symlink in /usr/bin -> bare wargline.
    ctx_rhel_usr_bin = make_test_context(
        runner=_make_ssh_runner(secure_path=RHEL_SECURE_PATH),
        fs=_make_ssh_fs(symlink_in_usr_bin=True),
        is_root=True,
        sudo_user="ops",
    )
    assert (
        format_wargline_command(
            "confirm", "snap-1", ctx=ctx_rhel_usr_bin, argv0="/usr/bin/wargline"
        )
        == "sudo wargline confirm snap-1"
    )

    # 4. Root without SUDO_USER -> no sudo prefix.
    ctx_root = make_test_context(
        runner=_make_ssh_runner(secure_path=RHEL_SECURE_PATH),
        fs=fs,
        is_root=True,
        sudo_user=None,
    )
    assert (
        format_wargline_command("confirm", "snap-1", ctx=ctx_root, argv0="/usr/local/bin/wargline")
        == "/opt/wargline/bin/wargline confirm snap-1"
    )

    # 5. Unknown secure_path (cvtsudoers unavailable) -> resolved absolute path.
    ctx_unknown = make_test_context(
        runner=_make_ssh_runner(secure_path=None, cvtsudoers_present=False),
        fs=fs,
        is_root=True,
        sudo_user="ops",
    )
    assert (
        format_wargline_command(
            "confirm", "snap-1", ctx=ctx_unknown, argv0="/usr/local/bin/wargline"
        )
        == "sudo /opt/wargline/bin/wargline confirm snap-1"
    )

    # 6. Started via `-m wargline` -> `<sys.executable> -m wargline`.
    assert (
        format_wargline_command(
            "confirm",
            "snap-1",
            ctx=ctx_ubuntu,
            argv0="/opt/wargline/lib/python3.12/site-packages/wargline/__main__.py",
            python_executable="/opt/wargline/bin/python3.12",
        )
        == "sudo /opt/wargline/bin/python3.12 -m wargline confirm snap-1"
    )

    # 7. Frozen build -> binary path when outside secure_path, bare wargline when inside.
    fs_frozen = FakeFileSystem(
        files={"/opt/wargline/wargline": ""},
        dirs={"/opt/wargline", "/usr/bin"},
        modes={"/opt/wargline/wargline": 0o755},
    )
    ctx_frozen = make_test_context(
        runner=_make_ssh_runner(secure_path=RHEL_SECURE_PATH),
        fs=fs_frozen,
        is_root=True,
        sudo_user="ops",
    )
    assert (
        format_wargline_command(
            "confirm",
            "snap-1",
            ctx=ctx_frozen,
            python_executable="/opt/wargline/wargline",
            is_frozen=True,
        )
        == "sudo /opt/wargline/wargline confirm snap-1"
    )

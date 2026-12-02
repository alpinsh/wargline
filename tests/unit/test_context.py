import subprocess
from pathlib import Path
from typing import Any

import pytest

from conftest import FakeCommandRunner, FakeFileSystem
from wargline.core.context import (
    LocalFileSystem,
    SubprocessCommandRunner,
    SystemContext,
    resolve_session,
)
from wargline.core.models import CommandResult


def test_collect_parses_os_release_hostname_init_and_env() -> None:
    fs = FakeFileSystem(
        files={
            "/etc/hostname": "srv01\n",
            "/etc/os-release": (
                'NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n'
            ),
        },
        dirs={"/run/systemd/system"},
    )
    runner = FakeCommandRunner()
    ctx = SystemContext.collect(
        runner=runner,
        fs=fs,
        env={
            "USER": "root",
            "SUDO_USER": "ops",
            "SSH_CONNECTION": "192.0.2.42 54000 198.51.100.10 22",
            "SSH_AUTH_SOCK": "/tmp/ssh-agent.sock",
        },
        kernel="6.8.0-generic",
        is_root=True,
    )

    assert ctx.host.hostname == "srv01"
    assert ctx.host.os_id == "ubuntu"
    assert ctx.host.os_version == "24.04"
    assert ctx.host.init_system == "systemd"
    assert ctx.host.is_root is True
    assert ctx.host.sudo_user == "ops"
    assert ctx.host.ssh_connection == "192.0.2.42 54000 198.51.100.10 22"
    assert ctx.host.ssh_auth_sock_present is True


def test_command_runner_results_are_cached() -> None:
    runner = FakeCommandRunner(
        responses={
            ("sshd", "-T"): CommandResult(
                argv=["sshd", "-T"], returncode=0, stdout="permitrootlogin no\n"
            )
        }
    )
    ctx = SystemContext.collect(
        runner=runner,
        fs=FakeFileSystem(files={"/etc/hostname": "srv01\n"}),
        env={"USER": "ops"},
        kernel="6.8.0",
        is_root=False,
    )

    first = ctx.run_command(["sshd", "-T"])
    second = ctx.run_command(["sshd", "-T"])
    uncached = ctx.run_command(["sshd", "-T"], use_cache=False)

    assert first == second == uncached
    assert len(runner.calls) == 2


def test_detects_non_systemd_init_gracefully() -> None:
    fs = FakeFileSystem(
        files={"/etc/hostname": "srv01\n"},
        dirs={"/etc/init.d"},
    )
    ctx = SystemContext.collect(
        runner=FakeCommandRunner(),
        fs=fs,
        env={"USER": "ops"},
        kernel="6.8.0",
        is_root=False,
    )
    assert ctx.host.init_system == "sysvinit"


def test_subprocess_runner_forces_c_locale(monkeypatch: pytest.MonkeyPatch) -> None:
    captured_env: dict[str, str] = {}

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal captured_env
        captured_env = dict(kwargs["env"])
        return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    res = SubprocessCommandRunner().run(["echo", "ok"])
    assert res.returncode == 0
    assert captured_env["LC_ALL"] == "C"
    assert captured_env["LANG"] == "C"


def test_local_filesystem_read_tail_caps_bytes_and_skips_partial_line(tmp_path: Path) -> None:
    log = tmp_path / "auth.log"
    log.write_text("line1-old\nline2-middle\nline3-newest\n", encoding="utf-8")

    fs = LocalFileSystem()
    text, err = fs.read_tail(str(log), max_bytes=20)
    assert err is None
    assert text is not None
    assert "line1-old" not in text
    assert text.strip() == "line3-newest"


def test_resolve_session_walks_proc_ancestors_when_sudo_strips_ssh_connection() -> None:
    fs = FakeFileSystem(
        files={
            "/etc/hostname": "srv01\n",
            "/proc/self/stat": "500 (python3) S 400 500 500 0 -1\n",
            "/proc/self/sessionid": "42\n",
            # Include spaces and parentheses in comm to verify rfind(')') parsing.
            "/proc/400/stat": "400 (sudo (root)) S 300 400 400 0 -1\n",
            "/proc/400/environ": "USER=root\x00SUDO_USER=ops\x00",
            "/proc/300/stat": "300 (bash) S 200 300 300 0 -1\n",
            "/proc/300/environ": (
                "HOME=/home/ops\x00SSH_CONNECTION=192.0.2.42 55100 198.51.100.10 22\x00"
            ),
            "/proc/200/stat": "200 (sshd-session) S 100 200 200 0 -1\n",
            "/proc/100/stat": "100 (sshd) S 1 100 100 0 -1\n",
            "/proc/1/stat": "1 (systemd) S 0 1 1 0 -1\n",
        }
    )
    # No SSH_CONNECTION in env (stock Debian/Ubuntu sudoers Defaults env_reset).
    ctx = SystemContext.collect(
        runner=FakeCommandRunner(),
        fs=fs,
        env={"USER": "root", "SUDO_USER": "ops"},
        kernel="6.8.0",
        is_root=True,
    )
    assert ctx.host.ssh_connection == "192.0.2.42 55100 198.51.100.10 22"
    assert ctx.host.session.kind == "ssh"
    assert ctx.host.session.ssh_connection == "192.0.2.42 55100 198.51.100.10 22"
    assert ctx.host.session.sshd_pid == 200
    assert ctx.host.session.audit_session_id == 42


def test_resolve_session_handles_unresolved_sudo_console_and_disabled_audit() -> None:
    # SUDO_USER set with no SSH_CONNECTION and no sshd ancestor -> unresolved.
    fs_unresolved = FakeFileSystem(
        files={
            "/proc/self/stat": "500 (wargline) S 400 500 500 0 -1\n",
            "/proc/self/sessionid": "4294967295\n",
            "/proc/400/stat": "400 (sudo) S 300 400 400 0 -1\n",
            "/proc/400/environ": "USER=root\x00SUDO_USER=ops\x00",
            "/proc/300/stat": "300 (bash) S 1 300 300 0 -1\n",
            "/proc/300/environ": "HOME=/home/ops\x00",
            "/proc/1/stat": "1 (systemd) S 0 1 1 0 -1\n",
        }
    )
    unresolved = resolve_session(fs_unresolved, {"USER": "root", "SUDO_USER": "ops"})
    assert unresolved.kind == "unresolved"
    assert unresolved.ssh_connection is None
    assert unresolved.sshd_pid is None
    assert unresolved.audit_session_id is None

    # Direct local console (no SUDO_USER, no SSH) -> console.
    console = resolve_session(fs_unresolved, {"USER": "root"})
    assert console.kind == "console"
    assert console.ssh_connection is None
    assert console.sshd_pid is None
    assert console.audit_session_id is None


def test_container_detection_signals_on_system_context() -> None:
    # 1. /.dockerenv marker.
    ctx_docker = SystemContext.collect(
        runner=FakeCommandRunner(),
        fs=FakeFileSystem(files={"/.dockerenv": ""}),
        env={"USER": "root"},
        kernel="6.8.0",
        is_root=True,
    )
    assert ctx_docker.is_container is True
    assert ctx_docker.container_reason == "/.dockerenv exists"

    # 2. /run/.containerenv marker.
    ctx_podman = SystemContext.collect(
        runner=FakeCommandRunner(),
        fs=FakeFileSystem(files={"/run/.containerenv": ""}),
        env={"USER": "root"},
        kernel="6.8.0",
        is_root=True,
    )
    assert ctx_podman.is_container is True
    assert ctx_podman.container_reason == "/run/.containerenv exists"

    # 3. /proc/sys mounted read-only in /proc/mounts.
    ctx_ro_mounts = SystemContext.collect(
        runner=FakeCommandRunner(),
        fs=FakeFileSystem(
            files={
                "/proc/mounts": (
                    "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
                    "proc /proc/sys proc ro,nosuid,nodev,noexec,relatime 0 0\n"
                )
            }
        ),
        env={"USER": "root"},
        kernel="6.8.0",
        is_root=True,
    )
    assert ctx_ro_mounts.is_container is True
    assert ctx_ro_mounts.container_reason == "/proc/sys is mounted read-only"

    # 4. /proc/sys mounted read-only in /proc/self/mountinfo.
    ctx_ro_mountinfo = SystemContext.collect(
        runner=FakeCommandRunner(),
        fs=FakeFileSystem(
            files={
                "/proc/self/mountinfo": (
                    "79 70 0:20 /sys /proc/sys ro,nosuid,nodev,noexec,relatime "
                    "- proc proc rw,nosuid,nodev,noexec,relatime\n"
                )
            }
        ),
        env={"USER": "root"},
        kernel="6.8.0",
        is_root=True,
    )
    assert ctx_ro_mountinfo.is_container is True

    # 5. systemd-detect-virt --container returning a container name.
    ctx_virt = SystemContext.collect(
        runner=FakeCommandRunner(
            responses={
                ("systemd-detect-virt", "--container"): CommandResult(
                    argv=["systemd-detect-virt", "--container"],
                    returncode=0,
                    stdout="lxc\n",
                )
            }
        ),
        fs=FakeFileSystem(
            files={"/proc/mounts": "proc /proc/sys proc rw,nosuid,nodev,noexec,relatime 0 0\n"}
        ),
        env={"USER": "root"},
        kernel="6.8.0",
        is_root=True,
    )
    assert ctx_virt.is_container is True
    assert ctx_virt.container_reason is not None
    assert "lxc" in ctx_virt.container_reason

    # 6. Bare-metal / VM host: rw /proc/sys, no marker files, systemd-detect-virt returns none.
    ctx_host = SystemContext.collect(
        runner=FakeCommandRunner(
            responses={
                ("systemd-detect-virt", "--container"): CommandResult(
                    argv=["systemd-detect-virt", "--container"],
                    returncode=1,
                    stdout="none\n",
                )
            }
        ),
        fs=FakeFileSystem(
            files={"/proc/mounts": "proc /proc/sys proc rw,nosuid,nodev,noexec,relatime 0 0\n"}
        ),
        env={"USER": "root"},
        kernel="6.8.0",
        is_root=True,
    )
    assert ctx_host.is_container is False
    assert ctx_host.container_reason is None

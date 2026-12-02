import contextlib
import getpass
import os
import platform
import socket
import stat
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Protocol

from wargline.core.models import (
    CommandResult,
    FileStat,
    HostInfo,
    InitSystem,
    SessionInfo,
    SessionKind,
)

_AUDIT_SESSION_UNSET = 4294967295
_SSHD_PROCESS_NAMES: frozenset[str] = frozenset({"sshd", "sshd-session"})


class CommandRunner(Protocol):
    """Read-only command execution abstraction for OS telemetry collection."""

    def run(self, argv: Sequence[str], *, timeout: float = 10.0) -> CommandResult: ...


class ReadOnlyFileSystem(Protocol):
    """Read-only filesystem abstraction for unit-testable system inspection."""

    def exists(self, path: str) -> bool: ...

    def is_dir(self, path: str) -> bool: ...

    def read_text(self, path: str) -> tuple[str | None, str | None]: ...

    def read_tail(self, path: str, max_bytes: int) -> tuple[str | None, str | None]: ...

    def list_dir(self, path: str) -> list[str]: ...

    def stat(self, path: str) -> FileStat | None: ...

    def lstat(self, path: str) -> FileStat | None: ...

    def stat_mode(self, path: str) -> int | None: ...

    def realpath(self, path: str) -> str: ...

    def get_user_home(self, username: str) -> str | None: ...

    def get_user_uid(self, username: str) -> int | None: ...

    def get_user_groups(self, username: str) -> list[str] | None: ...


class SubprocessCommandRunner:
    """Executes OS commands without a shell and captures structured output."""

    def run(self, argv: Sequence[str], *, timeout: float = 10.0) -> CommandResult:
        cmd = list(argv)
        # Force POSIX C locale so parsed diagnostics and config output are never localized.
        child_env = dict(os.environ)
        child_env["LC_ALL"] = "C"
        child_env["LANG"] = "C"
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout,
                env=child_env,
            )
            return CommandResult(
                argv=cmd,
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                permission_denied=_looks_like_permission_error(proc.returncode, proc.stderr),
            )
        except FileNotFoundError:
            return CommandResult(
                argv=cmd,
                returncode=127,
                stderr=f"command not found: {cmd[0] if cmd else ''}",
                not_found=True,
            )
        except PermissionError as exc:
            return CommandResult(
                argv=cmd,
                returncode=126,
                stderr=str(exc),
                permission_denied=True,
            )
        except subprocess.TimeoutExpired:
            return CommandResult(
                argv=cmd,
                returncode=124,
                stderr=f"command timed out after {timeout}s",
            )


class LocalFileSystem:
    """Read-only view of the local POSIX/host filesystem."""

    def exists(self, path: str) -> bool:
        try:
            return Path(path).exists()
        except OSError:
            return False

    def is_dir(self, path: str) -> bool:
        try:
            return Path(path).is_dir()
        except OSError:
            return False

    def read_text(self, path: str) -> tuple[str | None, str | None]:
        try:
            return Path(path).read_text(encoding="utf-8", errors="replace"), None
        except FileNotFoundError:
            return None, "not_found"
        except PermissionError:
            return None, "permission_denied"
        except OSError as exc:
            return None, str(exc)

    def read_tail(self, path: str, max_bytes: int) -> tuple[str | None, str | None]:
        try:
            with Path(path).open("rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                if size > max_bytes > 0:
                    fh.seek(size - max_bytes)
                    # Discard the first partial line when seeking mid-file.
                    fh.readline()
                else:
                    fh.seek(0)
                data = fh.read()
            return data.decode("utf-8", errors="replace"), None
        except FileNotFoundError:
            return None, "not_found"
        except PermissionError:
            return None, "permission_denied"
        except OSError as exc:
            return None, str(exc)

    def list_dir(self, path: str) -> list[str]:
        try:
            return sorted(entry.name for entry in Path(path).iterdir())
        except OSError:
            return []

    def stat(self, path: str) -> FileStat | None:
        try:
            st = Path(path).stat()
            return FileStat(mode=stat.S_IMODE(st.st_mode), uid=st.st_uid)
        except OSError:
            return None

    def lstat(self, path: str) -> FileStat | None:
        try:
            st = os.lstat(path)
            return FileStat(
                mode=stat.S_IMODE(st.st_mode),
                uid=st.st_uid,
                is_symlink=stat.S_ISLNK(st.st_mode),
            )
        except OSError:
            return None

    def stat_mode(self, path: str) -> int | None:
        st = self.stat(path)
        return st.mode if st is not None else None

    def realpath(self, path: str) -> str:
        return os.path.realpath(path)

    def get_user_home(self, username: str) -> str | None:
        if sys.platform != "win32":
            import pwd

            try:
                return pwd.getpwnam(username).pw_dir
            except KeyError:
                return None
        return None

    def get_user_uid(self, username: str) -> int | None:
        if sys.platform != "win32":
            import pwd

            try:
                return pwd.getpwnam(username).pw_uid
            except KeyError:
                return None
        return None

    def get_user_groups(self, username: str) -> list[str] | None:
        if sys.platform != "win32":
            import grp
            import pwd

            try:
                pw = pwd.getpwnam(username)
            except KeyError:
                return None

            groups: set[str] = set()
            with contextlib.suppress(KeyError):
                groups.add(grp.getgrgid(pw.pw_gid).gr_name)
            for group in grp.getgrall():
                if username in group.gr_mem:
                    groups.add(group.gr_name)
            return sorted(groups)
        return None


class SystemContext:
    """Read-only system telemetry facade shared across rules during a scan."""

    def __init__(
        self,
        *,
        host: HostInfo,
        runner: CommandRunner,
        fs: ReadOnlyFileSystem,
    ) -> None:
        self.host = host
        self.runner = runner
        self.fs = fs
        self._cmd_cache: dict[tuple[str, ...], CommandResult] = {}
        self._initial_container_status: tuple[bool, str | None] | None = (
            (True, host.container_reason or "container") if host.is_container else None
        )
        self._container_status: tuple[bool, str | None] | None = self._initial_container_status

    def clear_caches(self) -> None:
        """Clear cached command results and derived container detection state."""
        self._cmd_cache.clear()
        self._container_status = self._initial_container_status
        if self._initial_container_status is None:
            self.host.is_container = False
            self.host.container_reason = None

    @classmethod
    def collect(
        cls,
        *,
        runner: CommandRunner | None = None,
        fs: ReadOnlyFileSystem | None = None,
        env: Mapping[str, str] | None = None,
        hostname: str | None = None,
        kernel: str | None = None,
        is_root: bool | None = None,
        effective_user: str | None = None,
        pid: int | None = None,
    ) -> "SystemContext":
        active_runner: CommandRunner = runner or SubprocessCommandRunner()
        active_fs: ReadOnlyFileSystem = fs or LocalFileSystem()
        active_env: Mapping[str, str] = os.environ if env is None else env

        os_id, os_version, os_pretty = _parse_os_release(active_fs)
        init_system = _detect_init_system(active_fs)
        resolved_hostname = hostname or _detect_hostname(active_fs)
        resolved_kernel = kernel if kernel is not None else platform.release()

        if is_root is None:
            geteuid = getattr(os, "geteuid", None)
            resolved_root = bool(geteuid() == 0) if callable(geteuid) else False
        else:
            resolved_root = is_root

        resolved_user = (
            effective_user
            if effective_user is not None
            else (active_env.get("USER") or _safe_getuser())
        )
        sudo_user = active_env.get("SUDO_USER") or None
        session = resolve_session(active_fs, active_env, pid=pid)
        fs_container, fs_container_reason = _detect_container_fs(active_fs)

        host = HostInfo(
            hostname=resolved_hostname,
            os_id=os_id,
            os_version=os_version,
            os_pretty_name=os_pretty,
            kernel=resolved_kernel,
            init_system=init_system,
            is_root=resolved_root,
            effective_user=resolved_user,
            sudo_user=sudo_user,
            ssh_connection=session.ssh_connection,
            session=session,
            ssh_auth_sock_present=bool(active_env.get("SSH_AUTH_SOCK")),
            is_container=fs_container,
            container_reason=fs_container_reason,
        )
        return cls(host=host, runner=active_runner, fs=active_fs)

    def run_command(
        self,
        argv: Sequence[str],
        *,
        timeout: float = 10.0,
        use_cache: bool = True,
    ) -> CommandResult:
        key = tuple(argv)
        if use_cache and key in self._cmd_cache:
            return self._cmd_cache[key]
        result = self.runner.run(argv, timeout=timeout)
        if use_cache:
            self._cmd_cache[key] = result
        return result

    def read_file(self, path: str) -> str | None:
        content, _ = self.fs.read_text(path)
        return content

    def read_file_with_error(self, path: str) -> tuple[str | None, str | None]:
        return self.fs.read_text(path)

    def read_tail_with_error(self, path: str, *, max_bytes: int) -> tuple[str | None, str | None]:
        return self.fs.read_tail(path, max_bytes)

    def file_exists(self, path: str) -> bool:
        return self.fs.exists(path)

    def is_dir(self, path: str) -> bool:
        return self.fs.is_dir(path)

    def list_dir(self, path: str) -> list[str]:
        return self.fs.list_dir(path)

    def stat(self, path: str) -> FileStat | None:
        return self.fs.stat(path)

    def lstat(self, path: str) -> FileStat | None:
        return self.fs.lstat(path)

    def stat_mode(self, path: str) -> int | None:
        return self.fs.stat_mode(path)

    def realpath(self, path: str) -> str:
        return self.fs.realpath(path)

    def get_user_home(self, username: str) -> str | None:
        return self.fs.get_user_home(username)

    def get_user_uid(self, username: str) -> int | None:
        return self.fs.get_user_uid(username)

    def get_user_groups(self, username: str) -> list[str] | None:
        return self.fs.get_user_groups(username)

    @property
    def is_container(self) -> bool:
        """Return True when the host appears to be running inside a container."""
        return self._resolve_container()[0]

    @property
    def container_reason(self) -> str | None:
        """Return the detected container signal, or None on a non-container host."""
        return self._resolve_container()[1]

    def _resolve_container(self) -> tuple[bool, str | None]:
        if self._container_status is None:
            is_cont, reason = detect_container(self.fs, self.run_command)
            self._container_status = (is_cont, reason)
            if is_cont:
                self.host.is_container = True
                self.host.container_reason = reason
        return self._container_status


def _looks_like_permission_error(returncode: int, stderr: str) -> bool:
    if returncode == 0:
        return False
    lower = stderr.lower()
    return (
        "permission denied" in lower
        or "operation not permitted" in lower
        or "could not load host key" in lower
        or "insufficient permissions" in lower
    )


def _parse_os_release(fs: ReadOnlyFileSystem) -> tuple[str, str, str]:
    content, _ = fs.read_text("/etc/os-release")
    if not content:
        return "unknown", "", ""

    values: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        values[key.strip()] = val.strip().strip('"').strip("'")

    return (
        values.get("ID", "unknown"),
        values.get("VERSION_ID", ""),
        values.get("PRETTY_NAME", ""),
    )


def _detect_init_system(fs: ReadOnlyFileSystem) -> InitSystem:
    # /run/systemd/system exists only when PID 1 booted with systemd.
    if fs.is_dir("/run/systemd/system"):
        return "systemd"
    if fs.exists("/run/openrc/softlevel"):
        return "openrc"
    if fs.is_dir("/etc/init.d"):
        return "sysvinit"
    return "unknown"


def _detect_hostname(fs: ReadOnlyFileSystem) -> str:
    content, _ = fs.read_text("/etc/hostname")
    if content:
        first_line = content.strip().splitlines()[0].strip()
        if first_line:
            return first_line
    try:
        return socket.gethostname()
    except OSError:
        return "unknown"


def resolve_session(
    fs: ReadOnlyFileSystem,
    env: Mapping[str, str],
    *,
    pid: int | None = None,
) -> SessionInfo:
    """Resolve the active SSH or console session across sudo env_reset boundaries."""
    ssh_connection = (env.get("SSH_CONNECTION") or "").strip() or None
    sudo_user = (env.get("SUDO_USER") or "").strip() or None
    audit_session_id = _read_audit_session_id(fs)
    sshd_pid: int | None = None

    start_pid: int | None = pid
    start_ppid: int | None = None
    if start_pid is None:
        self_stat, _ = fs.read_text("/proc/self/stat")
        if self_stat:
            parsed_self = _parse_proc_stat(self_stat)
            if parsed_self is not None:
                start_pid, _, start_ppid = parsed_self
        if start_pid is None:
            start_pid = os.getpid()

    if start_ppid is None and start_pid > 1:
        stat_text, _ = fs.read_text(f"/proc/{start_pid}/stat")
        if stat_text:
            parsed = _parse_proc_stat(stat_text)
            if parsed is not None:
                _, _, start_ppid = parsed

    visited: set[int] = {start_pid}
    current_pid = start_ppid
    while current_pid is not None and current_pid > 1 and current_pid not in visited:
        visited.add(current_pid)
        stat_text, _ = fs.read_text(f"/proc/{current_pid}/stat")
        if not stat_text:
            break
        parsed = _parse_proc_stat(stat_text)
        if parsed is None:
            break
        _, comm, ppid = parsed

        if sshd_pid is None and comm in _SSHD_PROCESS_NAMES:
            sshd_pid = current_pid

        if ssh_connection is None:
            env_text, _ = fs.read_text(f"/proc/{current_pid}/environ")
            if env_text:
                ssh_connection = _extract_env_var_from_proc_environ(env_text, "SSH_CONNECTION")

        if ssh_connection is not None and sshd_pid is not None:
            break

        if ppid <= 1:
            break
        current_pid = ppid

    kind: SessionKind
    if ssh_connection is not None or sshd_pid is not None:
        kind = "ssh"
    elif sudo_user is not None:
        # Stock sudo strips SSH_CONNECTION; refuse to treat an unresolved sudo call as console.
        kind = "unresolved"
    else:
        kind = "console"

    return SessionInfo(
        kind=kind,
        ssh_connection=ssh_connection,
        sshd_pid=sshd_pid,
        audit_session_id=audit_session_id,
    )


def _parse_proc_stat(stat_text: str) -> tuple[int, str, int] | None:
    # /proc/<pid>/stat wraps comm in parentheses; use rfind because comm may contain ')'.
    open_idx = stat_text.find("(")
    close_idx = stat_text.rfind(")")
    if open_idx <= 0 or close_idx <= open_idx:
        return None
    try:
        pid = int(stat_text[:open_idx].strip())
    except ValueError:
        return None
    comm = stat_text[open_idx + 1 : close_idx]
    rest = stat_text[close_idx + 1 :].split()
    if len(rest) < 2:
        return None
    try:
        ppid = int(rest[1])
    except ValueError:
        return None
    return pid, comm, ppid


def _extract_env_var_from_proc_environ(raw: str, key: str) -> str | None:
    prefix = f"{key}="
    for entry in raw.split("\x00"):
        if entry.startswith(prefix):
            val = entry[len(prefix) :].strip()
            if val:
                return val
    return None


def _read_audit_session_id(fs: ReadOnlyFileSystem) -> int | None:
    raw, _ = fs.read_text("/proc/self/sessionid")
    if not raw:
        return None
    try:
        value = int(raw.strip())
    except ValueError:
        return None
    if value < 0 or value == _AUDIT_SESSION_UNSET:
        return None
    return value


def _safe_getuser() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return ""


def _is_proc_sys_readonly(fs: ReadOnlyFileSystem) -> bool:
    mountinfo, _ = fs.read_text("/proc/self/mountinfo")
    if mountinfo:
        last_ro: bool | None = None
        for raw_line in mountinfo.splitlines():
            left, sep, right = raw_line.partition(" - ")
            if not sep:
                continue
            left_fields = left.split()
            right_fields = right.split()
            if len(left_fields) >= 6 and left_fields[4] == "/proc/sys":
                mount_opts = left_fields[5].split(",")
                super_opts = right_fields[2].split(",") if len(right_fields) >= 3 else []
                last_ro = ("ro" in mount_opts) or ("ro" in super_opts)
        if last_ro is not None:
            return last_ro

    for mounts_path in ("/proc/mounts", "/proc/self/mounts"):
        mounts, _ = fs.read_text(mounts_path)
        if not mounts:
            continue
        last_ro = None
        for raw_line in mounts.splitlines():
            fields = raw_line.split()
            if len(fields) >= 4 and fields[1] == "/proc/sys":
                last_ro = "ro" in fields[3].split(",")
        if last_ro is not None:
            return last_ro

    return False


def _detect_container_fs(fs: ReadOnlyFileSystem) -> tuple[bool, str | None]:
    if fs.exists("/.dockerenv"):
        return True, "/.dockerenv exists"
    if fs.exists("/run/.containerenv"):
        return True, "/run/.containerenv exists"
    if _is_proc_sys_readonly(fs):
        return True, "/proc/sys is mounted read-only"
    return False, None


def detect_container(
    fs: ReadOnlyFileSystem,
    run_command: Callable[[Sequence[str]], CommandResult],
) -> tuple[bool, str | None]:
    """Detect container environments from marker files, read-only /proc/sys, or systemd."""
    fs_detected, fs_reason = _detect_container_fs(fs)
    if fs_detected:
        return True, fs_reason

    virt = run_command(["systemd-detect-virt", "--container"])
    if not virt.not_found and virt.returncode == 0:
        name = virt.stdout.strip()
        if name and name.lower() != "none":
            return True, f"systemd-detect-virt --container reported {name}"

    return False, None

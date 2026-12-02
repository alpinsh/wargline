import contextlib
import hashlib
import os
import posixpath
import re
import secrets
import stat
import sys
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict

from wargline.core.commands import format_wargline_command, resolve_python_executable
from wargline.core.context import (
    CommandRunner,
    LocalFileSystem,
    ReadOnlyFileSystem,
    SubprocessCommandRunner,
)
from wargline.core.models import (
    CommandResult,
    ConfirmResult,
    ExecutionPlan,
    FileOperation,
    FileStat,
    SessionInfo,
    SnapshotFileEntry,
    SnapshotManifest,
    SnapshotState,
)

STATE_ROOT = "/var/lib/wargline"
SNAPSHOTS_DIR = "/var/lib/wargline/snapshots"
LOCK_FILE_PATH = "/run/wargline.lock"
ALLOWED_DROPIN_DIRS: tuple[str, ...] = (
    "/etc/ssh/sshd_config.d",
    "/etc/sysctl.d",
)
ALLOWED_DROPIN_FILES: tuple[str, ...] = ("/etc/apt/apt.conf.d/20auto-upgrades",)
DEFAULT_WATCHDOG_TIMEOUT = 60
MIN_WATCHDOG_TIMEOUT = 30
DEFAULT_LOCK_TIMEOUT = 5.0
DEFAULT_SERVICE_WAIT_TIMEOUT = 10.0
DEFAULT_POLL_INTERVAL = 0.05
SNAPSHOT_ID_PLACEHOLDER = "<snapshot-id>"
WATCHDOG_UNIT_PREFIX = "wargline-rollback-"

_SNAPSHOT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


class SafetyError(RuntimeError):
    """Base error for safety manager failures."""


class UnsafePathError(SafetyError, ValueError):
    """Raised when a target path violates the drop-in allowlist or symlink rules."""


class ApplyLockError(SafetyError):
    """Raised when another apply holds the global lock."""


class ArmedSnapshotError(SafetyError):
    """Raised when a new apply is attempted while a snapshot is still armed."""


class SnapshotNotFoundError(SafetyError, FileNotFoundError):
    """Raised when a requested snapshot ID or manifest does not exist."""


class SnapshotIntegrityError(SafetyError):
    """Raised when a snapshot backup or restored file fails SHA-256 verification."""


class RuntimeRestoreError(SafetyError):
    """Raised when restoring or verifying sysctl runtime values fails."""


class UnsafeInstallPathError(SafetyError):
    """Raised when the interpreter or wargline package tree is writable by non-root."""


class FileOwnershipStat(BaseModel):
    """POSIX mode, UID, and GID metadata for a single filesystem entry."""

    model_config = ConfigDict(frozen=True)

    mode: int
    uid: int
    gid: int


@runtime_checkable
class WritableFileSystem(Protocol):
    """Writable filesystem abstraction supporting a configurable root prefix."""

    def exists(self, path: str) -> bool: ...

    def lexists(self, path: str) -> bool: ...

    def is_symlink(self, path: str) -> bool: ...

    def has_symlink_component(self, path: str) -> bool: ...

    def is_dir(self, path: str) -> bool: ...

    def list_dir(self, path: str) -> list[str]: ...

    def lstat(self, path: str) -> FileOwnershipStat | None: ...

    def read_bytes(self, path: str) -> bytes: ...

    def mkdir(self, path: str, *, mode: int = 0o700, uid: int = 0, gid: int = 0) -> None: ...

    def atomic_write_bytes(
        self,
        path: str,
        data: bytes,
        *,
        mode: int,
        uid: int = 0,
        gid: int = 0,
    ) -> None: ...

    def remove_file(self, path: str) -> bool: ...

    def acquire_lock(
        self,
        path: str,
        *,
        blocking: bool = False,
        timeout: float = 0.0,
        poll_interval: float = DEFAULT_POLL_INTERVAL,
    ) -> AbstractContextManager[None]: ...


def _normalize_posix_path(path: str) -> str:
    if not path or "\x00" in path or "\\" in path:
        raise UnsafePathError(f"Invalid target path: {path!r}")
    if not path.startswith("/"):
        raise UnsafePathError(f"Path must be absolute: {path!r}")
    parts = [part for part in path.split("/") if part]
    if any(part in {".", ".."} for part in parts):
        raise UnsafePathError(f"Path must not contain dot segments: {path!r}")
    return "/" + "/".join(parts) if parts else "/"


def _validate_snapshot_id(snapshot_id: str) -> str:
    if not snapshot_id or not _SNAPSHOT_ID_RE.match(snapshot_id) or ".." in snapshot_id:
        raise UnsafePathError(f"Invalid snapshot ID: {snapshot_id!r}")
    return snapshot_id


def validate_dropin_path(
    path: str,
    *,
    allowed_dirs: Sequence[str] = ALLOWED_DROPIN_DIRS,
    allowed_files: Sequence[str] = ALLOWED_DROPIN_FILES,
) -> str:
    """Validate that a target is an allowlisted file or resides under an allowlisted directory."""
    normalized = _normalize_posix_path(path)
    parent = posixpath.dirname(normalized)
    name = posixpath.basename(normalized)
    if not name:
        raise UnsafePathError(f"Drop-in target must be a file, not a directory: {path!r}")

    normalized_files = tuple(_normalize_posix_path(f) for f in allowed_files)
    if normalized in normalized_files:
        return normalized

    normalized_allowed = tuple(_normalize_posix_path(d).rstrip("/") for d in allowed_dirs)
    for allowed in normalized_allowed:
        if parent == allowed or parent.startswith(f"{allowed}/"):
            return normalized

    allowed_display = ", ".join([*(f"{d}/" for d in normalized_allowed), *normalized_files])
    raise UnsafePathError(
        f"Refusing to write outside drop-in allowlist ({allowed_display}): {path!r}"
    )


def validate_watchdog_timeout(timeout_seconds: int) -> int:
    """Enforce the minimum rollback timer duration."""
    if timeout_seconds < MIN_WATCHDOG_TIMEOUT:
        raise ValueError(
            f"Watchdog timeout must be at least {MIN_WATCHDOG_TIMEOUT}s, got {timeout_seconds}s."
        )
    return timeout_seconds


def _default_package_dir() -> str:
    return str(Path(__file__).resolve().parent.parent)


def _iter_ancestors_to_root(path: str) -> list[str]:
    """Return path followed by every parent directory up to `/`."""
    cleaned = path.strip()
    if not cleaned:
        return []
    if cleaned.startswith("/"):
        current = posixpath.normpath(cleaned)
        chain: list[str] = []
        while True:
            chain.append(current)
            if current == "/":
                break
            parent = posixpath.dirname(current)
            if parent == current:
                break
            current = parent
        return chain
    # Fallback for non-POSIX paths (e.g. native Windows paths when not mocked).
    p = Path(cleaned)
    return [str(p), *(str(parent) for parent in p.parents)]


def check_install_path_security(
    fs: ReadOnlyFileSystem,
    *,
    python_executable: str | None = None,
    package_dir: str | None = None,
    sys_prefix: str | None = None,
    is_frozen: bool | None = None,
    meipass: str | None = None,
) -> None:
    """Verify interpreter, venv/bundle tree, and all parents up to `/`.

    The rollback timer executes the unresolved `sys.executable -m wargline` (or frozen binary)
    as root. For source/venv installs Python reads `<sys.prefix>/pyvenv.cfg` and imports the
    package tree; for frozen builds PyInstaller loads modules from `sys._MEIPASS`. Every entry
    along both the unresolved and resolved path trees must be owned by root and not group/world
    writable (including sticky world-writable directories such as `/tmp`).
    """
    frozen = bool(getattr(sys, "frozen", False)) if is_frozen is None else is_frozen
    raw_interp = resolve_python_executable(python_executable)
    resolved_interp = fs.realpath(raw_interp)

    recommendation = (
        "Install wargline in a root-owned location: the release binary under "
        "`/opt/wargline`, a root-owned venv, or a root-owned pipx install "
        '(see README "Install").'
    )

    def _validate_stat(candidate: str, st: FileStat | None) -> None:
        if st is None:
            raise UnsafeInstallPathError(
                f"Refusing to arm rollback timer: cannot inspect install path `{candidate}`. "
                f"{recommendation}"
            )
        reasons: list[str] = []
        if st.uid != 0:
            reasons.append(f"owned by uid {st.uid} (expected 0/root)")
        # On POSIX/Linux, lstat on a symlink reports mode 0o777; symlink safety is governed
        # by symlink ownership plus parent directory permissions, and target stat checks.
        if not st.is_symlink:
            if (st.mode & 0o020) != 0:
                reasons.append(f"group-writable (mode 0o{st.mode:04o})")
            if (st.mode & 0o002) != 0:
                reasons.append(f"world-writable (mode 0o{st.mode:04o})")
        if reasons:
            raise UnsafeInstallPathError(
                f"Refusing to arm rollback timer: unsafe install path `{candidate}` "
                f"({', '.join(reasons)}). The rollback timer runs as root. {recommendation}"
            )

    checked_lstat: set[str] = set()
    checked_stat: set[str] = set()

    def _check_unresolved_chain(path: str) -> None:
        for candidate in _iter_ancestors_to_root(path):
            if candidate in checked_lstat:
                continue
            checked_lstat.add(candidate)
            st = fs.lstat(candidate)
            _validate_stat(candidate, st)
            if st is not None and st.is_symlink:
                _check_resolved_chain(fs.realpath(candidate))

    def _check_resolved_chain(path: str) -> None:
        for candidate in _iter_ancestors_to_root(path):
            if candidate in checked_stat:
                continue
            checked_stat.add(candidate)
            _validate_stat(candidate, fs.stat(candidate))

    # 1. Unresolved executable symlink/file and its parent chain, plus resolved chain.
    _check_unresolved_chain(raw_interp)
    _check_resolved_chain(resolved_interp)

    if frozen:
        # 2. Frozen bundle directory (sys._MEIPASS, e.g. <install dir>/_internal) and all parents.
        effective_meipass: str | None = meipass
        if effective_meipass is None:
            raw_meipass = getattr(sys, "_MEIPASS", None)
            if isinstance(raw_meipass, str) and raw_meipass.strip():
                effective_meipass = raw_meipass
        if effective_meipass:
            _check_unresolved_chain(effective_meipass)
            _check_resolved_chain(fs.realpath(effective_meipass))
    else:
        # 2. sys.prefix (and its parent chain) plus <sys.prefix>/pyvenv.cfg when present.
        effective_prefix: str | None = sys_prefix
        if effective_prefix is None:
            if python_executable is None:
                effective_prefix = sys.prefix
            elif (
                raw_interp.startswith("/")
                and posixpath.basename(posixpath.dirname(raw_interp)) == "bin"
            ):
                candidate_prefix = posixpath.dirname(posixpath.dirname(raw_interp))
                if candidate_prefix and candidate_prefix != "/":
                    effective_prefix = candidate_prefix

        if effective_prefix:
            _check_unresolved_chain(effective_prefix)
            _check_resolved_chain(fs.realpath(effective_prefix))
            pyvenv_cfg = (
                posixpath.join(effective_prefix, "pyvenv.cfg")
                if effective_prefix.startswith("/")
                else os.path.join(effective_prefix, "pyvenv.cfg")
            )
            if fs.lstat(pyvenv_cfg) is not None or fs.exists(pyvenv_cfg):
                _check_unresolved_chain(pyvenv_cfg)
                _check_resolved_chain(fs.realpath(pyvenv_cfg))

        # 3. Package directory (both unresolved and resolved chains).
        raw_pkg = package_dir if package_dir is not None else _default_package_dir()
        _check_unresolved_chain(raw_pkg)
        _check_resolved_chain(fs.realpath(raw_pkg))


def watchdog_unit_base(snapshot_id: str) -> str:
    """Return the transient systemd unit base name for a snapshot."""
    return f"{WATCHDOG_UNIT_PREFIX}{snapshot_id}"


def watchdog_timer_unit(snapshot_id: str) -> str:
    """Return the transient systemd timer unit name for a snapshot."""
    return f"{watchdog_unit_base(snapshot_id)}.timer"


def build_rollback_exec_argv(
    snapshot_id: str,
    *,
    python_executable: str | None = None,
    is_frozen: bool | None = None,
) -> list[str]:
    """Build the absolute-interpreter ExecStart argv used by the rollback timer."""
    interpreter = resolve_python_executable(python_executable)
    frozen = bool(getattr(sys, "frozen", False)) if is_frozen is None else is_frozen
    if frozen:
        return [interpreter, "rollback", "--snapshot", snapshot_id, "--force"]
    return [interpreter, "-m", "wargline", "rollback", "--snapshot", snapshot_id, "--force"]


def build_deadman_arm_argv(
    snapshot_id: str,
    *,
    timeout_seconds: int = DEFAULT_WATCHDOG_TIMEOUT,
    python_executable: str | None = None,
    is_frozen: bool | None = None,
) -> list[str]:
    """Build the exact systemd-run argv to arm the transient rollback timer."""
    validated_timeout = validate_watchdog_timeout(timeout_seconds)
    exec_argv = build_rollback_exec_argv(
        snapshot_id,
        python_executable=python_executable,
        is_frozen=is_frozen,
    )
    return [
        "systemd-run",
        f"--unit={watchdog_unit_base(snapshot_id)}",
        f"--on-active={validated_timeout}s",
        "--timer-property=AccuracySec=1s",
        "--collect",
        *exec_argv,
    ]


def build_deadman_verify_argv(snapshot_id: str) -> list[str]:
    """Build the exact systemctl argv used to verify the rollback timer is active."""
    return ["systemctl", "is-active", watchdog_timer_unit(snapshot_id)]


def build_reload_service_argv(service_name: str) -> list[str]:
    """Build the exact systemctl argv used to reload a target service."""
    # Ubuntu 22.10+ uses socket-activated ssh.service, which may be inactive while
    # ssh.socket listens; try-reload-or-restart reloads active units and no-ops inactive ones.
    return ["systemctl", "try-reload-or-restart", service_name]


def build_execution_plan(
    rule_id: str,
    *,
    file_operations: Sequence[FileOperation],
    validation_argvs: Sequence[Sequence[str]] = (),
    requires_deadman_switch: bool = False,
    timeout_seconds: int = DEFAULT_WATCHDOG_TIMEOUT,
    service_name: str | None = None,
    post_watchdog_argvs: Sequence[Sequence[str]] = (),
    snapshot_id: str = SNAPSHOT_ID_PLACEHOLDER,
    python_executable: str | None = None,
    is_frozen: bool | None = None,
    allowed_dropin_dirs: Sequence[str] = ALLOWED_DROPIN_DIRS,
    allowed_dropin_files: Sequence[str] = ALLOWED_DROPIN_FILES,
) -> ExecutionPlan:
    """Construct the canonical file operations and shell argvs shared by preview and apply."""
    validated_ops: list[FileOperation] = []
    for op in file_operations:
        norm_path = validate_dropin_path(
            op.path,
            allowed_dirs=allowed_dropin_dirs,
            allowed_files=allowed_dropin_files,
        )
        validated_ops.append(FileOperation(path=norm_path, action=op.action, mode=op.mode))

    validations = [list(argv) for argv in validation_argvs]
    command_argvs: list[list[str]] = []

    # Arm and verify the dead-man's switch before writing files, validating, or reloading
    # so systemd still rolls back on SIGKILL or power loss.
    watchdog_arm: list[str] | None = None
    watchdog_verify: list[str] | None = None
    if requires_deadman_switch:
        watchdog_arm = build_deadman_arm_argv(
            snapshot_id,
            timeout_seconds=timeout_seconds,
            python_executable=python_executable,
            is_frozen=is_frozen,
        )
        watchdog_verify = build_deadman_verify_argv(snapshot_id)
        command_argvs.append(watchdog_arm)
        command_argvs.append(watchdog_verify)

    command_argvs.extend(validations)

    reload_argv: list[str] | None = None
    if service_name:
        reload_argv = build_reload_service_argv(service_name)
        command_argvs.append(reload_argv)

    post_argvs = [list(argv) for argv in post_watchdog_argvs]
    command_argvs.extend(post_argvs)

    return ExecutionPlan(
        rule_id=rule_id,
        file_operations=validated_ops,
        validation_argvs=validations,
        watchdog_arm_argv=watchdog_arm,
        watchdog_verify_argv=watchdog_verify,
        reload_argv=reload_argv,
        post_watchdog_argvs=post_argvs,
        command_argvs=command_argvs,
    )


class LocalWritableFileSystem:
    """Writable local filesystem rooted at a configurable prefix (default `/`)."""

    def __init__(
        self,
        root: Path | None = None,
        *,
        enforce_ownership: bool | None = None,
    ) -> None:
        self.root: Path = Path("/") if root is None else Path(root)
        if enforce_ownership is None:
            if sys.platform != "win32":
                self.enforce_ownership = self.root == Path("/") or os.geteuid() == 0
            else:
                self.enforce_ownership = False
        else:
            self.enforce_ownership = enforce_ownership
        # Recorded POSIX modes and ownership allow deterministic assertions across OSes.
        self.recorded_modes: dict[str, int] = {}
        self.recorded_ownership: dict[str, tuple[int, int]] = {}

    def resolve_path(self, path: str) -> Path:
        """Map an absolute logical POSIX path underneath the configured root prefix."""
        normalized = _normalize_posix_path(path)
        parts = PurePosixPath(normalized).parts[1:]
        resolved = self.root.joinpath(*parts) if parts else self.root
        return resolved

    def exists(self, path: str) -> bool:
        try:
            return self.resolve_path(path).exists()
        except (OSError, UnsafePathError):
            return False

    def lexists(self, path: str) -> bool:
        try:
            return os.path.lexists(self.resolve_path(path))
        except (OSError, UnsafePathError):
            return False

    def is_symlink(self, path: str) -> bool:
        try:
            real = self.resolve_path(path)
            if real.is_symlink():
                return True
            if sys.platform == "win32":
                is_junction = getattr(real, "is_junction", None)
                if callable(is_junction) and bool(is_junction()):
                    return True
            return False
        except (OSError, UnsafePathError):
            return False

    def has_symlink_component(self, path: str) -> bool:
        """Check whether the target or any interior ancestor below root is a symlink."""
        normalized = _normalize_posix_path(path)
        parts = PurePosixPath(normalized).parts[1:]
        prefix = ""
        for part in parts:
            prefix = f"{prefix}/{part}"
            if self.is_symlink(prefix):
                return True
        return False

    def is_dir(self, path: str) -> bool:
        try:
            real = self.resolve_path(path)
            return real.is_dir() and not self.is_symlink(path)
        except (OSError, UnsafePathError):
            return False

    def list_dir(self, path: str) -> list[str]:
        try:
            real = self.resolve_path(path)
            return sorted(entry.name for entry in real.iterdir())
        except (OSError, UnsafePathError):
            return []

    def lstat(self, path: str) -> FileOwnershipStat | None:
        try:
            st = os.lstat(self.resolve_path(path))
            return FileOwnershipStat(
                mode=stat.S_IMODE(st.st_mode),
                uid=st.st_uid,
                gid=st.st_gid,
            )
        except (OSError, UnsafePathError):
            return None

    def read_bytes(self, path: str) -> bytes:
        normalized = _normalize_posix_path(path)
        if self.has_symlink_component(normalized):
            raise UnsafePathError(f"Refusing to read through symlink: {normalized}")
        return self.resolve_path(normalized).read_bytes()

    def mkdir(self, path: str, *, mode: int = 0o700, uid: int = 0, gid: int = 0) -> None:
        normalized = _normalize_posix_path(path)
        parts = PurePosixPath(normalized).parts[1:]
        current_logical = ""
        for idx, part in enumerate(parts):
            current_logical = f"{current_logical}/{part}"
            if self.is_symlink(current_logical):
                raise UnsafePathError(f"Refusing to traverse symlink directory: {current_logical}")
            real = self.resolve_path(current_logical)
            is_leaf = idx == len(parts) - 1
            if not real.exists():
                real.mkdir(mode=mode if is_leaf else 0o755)
                if is_leaf:
                    self._apply_permissions(real, current_logical, mode=mode, uid=uid, gid=gid)
            elif is_leaf:
                if not real.is_dir():
                    raise UnsafePathError(f"Expected directory at {current_logical}")
                self._apply_permissions(real, current_logical, mode=mode, uid=uid, gid=gid)

    def atomic_write_bytes(
        self,
        path: str,
        data: bytes,
        *,
        mode: int,
        uid: int = 0,
        gid: int = 0,
    ) -> None:
        normalized = _normalize_posix_path(path)
        if self.has_symlink_component(normalized):
            raise UnsafePathError(f"Refusing to write through symlink: {normalized}")

        target_real = self.resolve_path(normalized)
        parent_logical = posixpath.dirname(normalized)
        parent_real = target_real.parent
        if not parent_real.exists():
            self.mkdir(parent_logical, mode=0o755, uid=0, gid=0)
        elif not parent_real.is_dir():
            raise UnsafePathError(f"Parent path is not a directory: {parent_logical}")

        tmp_name = f".{target_real.name}.wargline.{secrets.token_hex(6)}.tmp"
        tmp_real = parent_real / tmp_name

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if sys.platform != "win32":
            flags |= os.O_NOFOLLOW
        else:
            flags |= getattr(os, "O_BINARY", 0)

        fd = os.open(tmp_real, flags, 0o600)
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                chunk = os.write(fd, view[written:])
                if chunk <= 0:
                    raise OSError(f"Short write while staging {normalized}")
                written += chunk
            os.fsync(fd)
        except Exception:
            os.close(fd)
            with contextlib.suppress(OSError):
                tmp_real.unlink()
            raise
        os.close(fd)

        try:
            self._apply_permissions(tmp_real, normalized, mode=mode, uid=uid, gid=gid)
            if self.is_symlink(normalized):
                raise UnsafePathError(f"Refusing to write through symlink: {normalized}")
            os.replace(tmp_real, target_real)
            self._fsync_dir(parent_real)
        except Exception:
            with contextlib.suppress(OSError):
                tmp_real.unlink()
            raise

    def remove_file(self, path: str) -> bool:
        normalized = _normalize_posix_path(path)
        parent = posixpath.dirname(normalized)
        if parent != "/" and self.has_symlink_component(parent):
            raise UnsafePathError(f"Refusing to remove file beneath symlink parent: {normalized}")
        if self.is_symlink(normalized):
            raise UnsafePathError(f"Refusing to remove symlink at target path: {normalized}")
        real = self.resolve_path(normalized)
        if not os.path.lexists(real):
            return False
        if real.is_dir():
            raise UnsafePathError(f"Refusing to delete directory as file: {normalized}")
        real.unlink()
        self._fsync_dir(real.parent)
        return True

    @contextlib.contextmanager
    def acquire_lock(
        self,
        path: str,
        *,
        blocking: bool = False,
        timeout: float = 0.0,
        poll_interval: float = DEFAULT_POLL_INTERVAL,
    ) -> Iterator[None]:
        normalized = _normalize_posix_path(path)
        if self.has_symlink_component(normalized):
            raise UnsafePathError(f"Refusing to open lock through symlink: {normalized}")
        parent = posixpath.dirname(normalized)
        if not self.exists(parent):
            self.mkdir(parent, mode=0o755, uid=0, gid=0)

        real = self.resolve_path(normalized)
        flags = os.O_RDWR | os.O_CREAT
        if sys.platform != "win32":
            flags |= os.O_NOFOLLOW
        fd = os.open(real, flags, 0o600)
        locked = False
        deadline = time.monotonic() + max(0.0, timeout)
        try:
            while True:
                try:
                    self._try_lock_fd(fd)
                    locked = True
                    break
                except OSError as exc:
                    if not blocking:
                        raise ApplyLockError(
                            f"Another wargline apply holds lock {normalized}."
                        ) from exc
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ApplyLockError(
                            f"Timed out after {timeout:.1f}s waiting for lock {normalized}."
                        ) from exc
                    time.sleep(min(poll_interval, remaining))
            yield
        finally:
            if locked:
                self._unlock_fd(fd)
            os.close(fd)

    @staticmethod
    def _try_lock_fd(fd: int) -> None:
        if sys.platform != "win32":
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        else:
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)

    @staticmethod
    def _unlock_fd(fd: int) -> None:
        if sys.platform != "win32":
            import fcntl

            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
        else:
            import msvcrt

            with contextlib.suppress(OSError):
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)

    def _apply_permissions(
        self,
        real: Path,
        logical_path: str,
        *,
        mode: int,
        uid: int,
        gid: int,
    ) -> None:
        os.chmod(real, mode)
        self.recorded_modes[logical_path] = mode
        self.recorded_ownership[logical_path] = (uid, gid)
        if self.enforce_ownership and sys.platform != "win32":
            os.chown(real, uid, gid)

    @staticmethod
    def _fsync_dir(directory: Path) -> None:
        if sys.platform == "win32":
            return
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)


class LocalSafetyManager:
    """Concrete SafetyManager handling snapshots, atomic drop-ins, locking, and systemd timers."""

    def __init__(
        self,
        *,
        fs: WritableFileSystem | None = None,
        runner: CommandRunner | None = None,
        root: Path | None = None,
        ssh_connection: str | None = None,
        session: SessionInfo | None = None,
        python_executable: str | None = None,
        read_fs: ReadOnlyFileSystem | None = None,
        package_dir: str | None = None,
        sys_prefix: str | None = None,
        is_frozen: bool | None = None,
        meipass: str | None = None,
        check_install_path: bool | None = None,
        watchdog_timeout: int = DEFAULT_WATCHDOG_TIMEOUT,
        lock_timeout: float = DEFAULT_LOCK_TIMEOUT,
        service_wait_timeout: float = DEFAULT_SERVICE_WAIT_TIMEOUT,
        poll_interval: float = DEFAULT_POLL_INTERVAL,
        clock: Callable[[], datetime] | None = None,
        allowed_dropin_dirs: Sequence[str] = ALLOWED_DROPIN_DIRS,
        allowed_dropin_files: Sequence[str] = ALLOWED_DROPIN_FILES,
        command_formatter: Callable[..., str] | None = None,
    ) -> None:
        self.fs: WritableFileSystem = (
            fs if fs is not None else LocalWritableFileSystem(root=root or Path("/"))
        )
        self.runner: CommandRunner = runner if runner is not None else SubprocessCommandRunner()
        if session is not None:
            self.session = session
            self.ssh_connection = session.ssh_connection
        elif ssh_connection is not None:
            self.session = SessionInfo(kind="ssh", ssh_connection=ssh_connection)
            self.ssh_connection = ssh_connection
        else:
            self.session = SessionInfo(kind="console")
            self.ssh_connection = None
        self.python_executable: str = resolve_python_executable(python_executable)
        self._read_fs: ReadOnlyFileSystem = read_fs if read_fs is not None else LocalFileSystem()
        self._command_formatter: Callable[..., str] | None = command_formatter
        self._package_dir: str | None = package_dir
        self._sys_prefix: str | None = (
            sys_prefix
            if sys_prefix is not None
            else (sys.prefix if python_executable is None else None)
        )
        self._is_frozen: bool | None = is_frozen
        self._meipass: str | None = meipass
        if check_install_path is not None:
            self._check_install_path = check_install_path
        elif read_fs is not None:
            self._check_install_path = True
        else:
            self._check_install_path = (
                isinstance(self.fs, LocalWritableFileSystem)
                and self.fs.root == Path("/")
                and sys.platform != "win32"
            )
        self.watchdog_timeout: int = validate_watchdog_timeout(watchdog_timeout)
        self.lock_timeout: float = lock_timeout
        self.service_wait_timeout: float = service_wait_timeout
        self.poll_interval: float = poll_interval
        self._clock: Callable[[], datetime] = clock or (lambda: datetime.now(UTC))
        self.allowed_dropin_dirs: tuple[str, ...] = tuple(allowed_dropin_dirs)
        self.allowed_dropin_files: tuple[str, ...] = tuple(allowed_dropin_files)
        self._lock_depth: int = 0

    @contextlib.contextmanager
    def apply_lock(self) -> Iterator[None]:
        """Acquire the global apply lock (non-blocking) and refuse if a snapshot is armed."""
        if self._lock_depth > 0:
            self._lock_depth += 1
            try:
                yield
            finally:
                self._lock_depth -= 1
            return

        with self.fs.acquire_lock(LOCK_FILE_PATH, blocking=False):
            self.ensure_no_armed_snapshots()
            self._lock_depth += 1
            try:
                yield
            finally:
                self._lock_depth -= 1

    @contextlib.contextmanager
    def operation_lock(self, *, timeout: float | None = None) -> Iterator[None]:
        """Acquire the global lock (blocking with timeout) for rollback and confirm."""
        if self._lock_depth > 0:
            self._lock_depth += 1
            try:
                yield
            finally:
                self._lock_depth -= 1
            return

        effective_timeout = self.lock_timeout if timeout is None else timeout
        with self.fs.acquire_lock(
            LOCK_FILE_PATH,
            blocking=True,
            timeout=effective_timeout,
            poll_interval=self.poll_interval,
        ):
            self._lock_depth += 1
            try:
                yield
            finally:
                self._lock_depth -= 1

    def plan_apply(
        self,
        rule_id: str,
        *,
        file_operations: Sequence[FileOperation],
        validation_argvs: Sequence[Sequence[str]] = (),
        requires_deadman_switch: bool = False,
        timeout_seconds: int | None = None,
        service_name: str | None = None,
        post_watchdog_argvs: Sequence[Sequence[str]] = (),
        snapshot_id: str = SNAPSHOT_ID_PLACEHOLDER,
    ) -> ExecutionPlan:
        """Build the shared execution plan for preview and apply."""
        effective_timeout = self.watchdog_timeout if timeout_seconds is None else timeout_seconds
        return build_execution_plan(
            rule_id,
            file_operations=file_operations,
            validation_argvs=validation_argvs,
            requires_deadman_switch=requires_deadman_switch,
            timeout_seconds=effective_timeout,
            service_name=service_name,
            post_watchdog_argvs=post_watchdog_argvs,
            snapshot_id=snapshot_id,
            python_executable=self.python_executable,
            is_frozen=self._is_frozen,
            allowed_dropin_dirs=self.allowed_dropin_dirs,
            allowed_dropin_files=self.allowed_dropin_files,
        )

    def verify_install_path(self) -> None:
        """Verify interpreter and package tree are root-owned and not group/world writable."""
        if not self._check_install_path:
            return
        check_install_path_security(
            self._read_fs,
            python_executable=self.python_executable,
            package_dir=self._package_dir,
            sys_prefix=self._sys_prefix,
            is_frozen=self._is_frozen,
            meipass=self._meipass,
        )

    def create_snapshot(
        self,
        rule_id: str,
        paths: Sequence[str],
        *,
        service_name: str | None = None,
        runtime_values: Mapping[str, str] | None = None,
        watchdog_timeout: int | None = None,
    ) -> str:
        """Capture target file state and metadata under /var/lib/wargline/snapshots/."""
        with self.apply_lock():
            self.ensure_no_armed_snapshots()
            return self._create_snapshot_locked(
                rule_id,
                paths,
                service_name=service_name,
                runtime_values=runtime_values,
                watchdog_timeout=watchdog_timeout,
            )

    def _create_snapshot_locked(
        self,
        rule_id: str,
        paths: Sequence[str],
        *,
        service_name: str | None = None,
        runtime_values: Mapping[str, str] | None = None,
        watchdog_timeout: int | None = None,
    ) -> str:
        now = self._clock().astimezone(UTC)
        effective_timeout = validate_watchdog_timeout(
            self.watchdog_timeout if watchdog_timeout is None else watchdog_timeout
        )
        snapshot_id = f"{now.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"
        snapshot_dir = self._snapshot_dir(snapshot_id)
        files_dir = f"{snapshot_dir}/files"

        self.fs.mkdir(STATE_ROOT, mode=0o700, uid=0, gid=0)
        self.fs.mkdir(SNAPSHOTS_DIR, mode=0o700, uid=0, gid=0)
        self.fs.mkdir(snapshot_dir, mode=0o700, uid=0, gid=0)
        self.fs.mkdir(files_dir, mode=0o700, uid=0, gid=0)

        entries: list[SnapshotFileEntry] = []
        seen: set[str] = set()
        for idx, raw_path in enumerate(paths):
            norm_path = _normalize_posix_path(raw_path)
            if norm_path in seen:
                continue
            seen.add(norm_path)

            if self.fs.has_symlink_component(norm_path):
                raise UnsafePathError(f"Refusing to snapshot symlink path: {norm_path}")

            if self.fs.lexists(norm_path):
                if self.fs.is_dir(norm_path):
                    raise UnsafePathError(f"Refusing to snapshot directory as file: {norm_path}")
                content = self.fs.read_bytes(norm_path)
                digest = hashlib.sha256(content).hexdigest()
                meta = self.fs.lstat(norm_path)
                backup_rel = f"files/{idx:03d}.bak"
                self.fs.atomic_write_bytes(
                    f"{snapshot_dir}/{backup_rel}",
                    content,
                    mode=0o600,
                    uid=0,
                    gid=0,
                )
                entries.append(
                    SnapshotFileEntry(
                        path=norm_path,
                        existed=True,
                        mode=meta.mode if meta is not None else 0o644,
                        uid=meta.uid if meta is not None else 0,
                        gid=meta.gid if meta is not None else 0,
                        sha256=digest,
                        backup_file=backup_rel,
                    )
                )
            else:
                entries.append(SnapshotFileEntry(path=norm_path, existed=False))

        manifest = SnapshotManifest(
            snapshot_id=snapshot_id,
            rule_id=rule_id,
            created_at=now,
            ssh_connection=self.session.ssh_connection,
            session=self.session,
            service_name=service_name,
            watchdog_unit=None,
            watchdog_timeout=effective_timeout,
            state="armed",
            files=entries,
            runtime_values=dict(runtime_values) if runtime_values else {},
        )
        self._save_manifest(manifest)
        return snapshot_id

    def write_dropin(self, path: str, content: str, mode: int = 0o644) -> None:
        """Atomically write a drop-in configuration file within the explicit allowlist."""
        norm_path = validate_dropin_path(
            path,
            allowed_dirs=self.allowed_dropin_dirs,
            allowed_files=self.allowed_dropin_files,
        )
        if self.fs.has_symlink_component(norm_path):
            raise UnsafePathError(f"Refusing to write through symlink: {norm_path}")

        parent = posixpath.dirname(norm_path)
        if not self.fs.exists(parent):
            self.fs.mkdir(parent, mode=0o755, uid=0, gid=0)
        self.fs.atomic_write_bytes(
            norm_path,
            content.encode("utf-8"),
            mode=mode,
            uid=0,
            gid=0,
        )

    def validate_command(self, argv: Sequence[str]) -> CommandResult:
        """Execute a validation command via CommandRunner."""
        return self.runner.run(argv)

    def arm_deadman_switch(
        self,
        snapshot_id: str,
        timeout_seconds: int | None = None,
    ) -> str | None:
        """Arm a transient systemd rollback timer and verify it is active."""
        _validate_snapshot_id(snapshot_id)
        self.verify_install_path()
        effective_timeout = validate_watchdog_timeout(
            self.watchdog_timeout if timeout_seconds is None else timeout_seconds
        )
        arm_argv = build_deadman_arm_argv(
            snapshot_id,
            timeout_seconds=effective_timeout,
            python_executable=self.python_executable,
            is_frozen=self._is_frozen,
        )
        arm_res = self.runner.run(arm_argv)
        if arm_res.returncode != 0 or arm_res.not_found:
            return None

        verify_res = self.runner.run(build_deadman_verify_argv(snapshot_id))
        if verify_res.returncode != 0 or verify_res.stdout.strip() != "active":
            return None

        timer_unit = watchdog_timer_unit(snapshot_id)
        if self._manifest_exists(snapshot_id):
            manifest = self.load_snapshot(snapshot_id)
            updated = manifest.model_copy(
                update={
                    "watchdog_unit": timer_unit,
                    "watchdog_timeout": effective_timeout,
                    "state": "armed",
                }
            )
            self._save_manifest(updated)
        return timer_unit

    def disarm_deadman_switch(self, unit_name: str) -> bool:
        """Stop and reset-failed the transient timer and service, confirming inactivity."""
        base = unit_name
        for suffix in (".timer", ".service"):
            if base.endswith(suffix):
                base = base[: -len(suffix)]
                break
        timer_unit = f"{base}.timer"
        service_unit = f"{base}.service"

        self.runner.run(["systemctl", "stop", timer_unit])
        self.runner.run(["systemctl", "stop", service_unit])
        self.runner.run(["systemctl", "reset-failed", timer_unit])
        self.runner.run(["systemctl", "reset-failed", service_unit])

        return self._is_timer_inactive(timer_unit)

    def _is_timer_inactive(self, timer_unit: str) -> bool:
        status = self.runner.run(["systemctl", "is-active", timer_unit])
        if status.not_found or status.permission_denied:
            return False
        state_text = status.stdout.strip()
        return not (status.returncode == 0 or state_text in {"active", "activating"})

    def reload_service(self, service_name: str) -> CommandResult:
        """Reload a systemd service unit."""
        return self.runner.run(build_reload_service_argv(service_name))

    def restore_snapshot(self, snapshot_id: str) -> list[str]:
        """Idempotently restore original files, delete newly created files, and verify SHA-256."""
        with self.operation_lock():
            manifest = self.load_snapshot(snapshot_id)
            snapshot_dir = self._snapshot_dir(manifest.snapshot_id)
            restored: list[str] = []

            try:
                for entry in manifest.files:
                    if entry.existed:
                        if not entry.backup_file or not entry.sha256:
                            raise SnapshotIntegrityError(
                                f"Snapshot {snapshot_id} is missing backup metadata "
                                f"for {entry.path}"
                            )
                        backup_path = f"{snapshot_dir}/{entry.backup_file}"
                        original_bytes = self.fs.read_bytes(backup_path)
                        backup_digest = hashlib.sha256(original_bytes).hexdigest()
                        if backup_digest != entry.sha256:
                            raise SnapshotIntegrityError(
                                f"Backup SHA-256 mismatch for {entry.path} in "
                                f"snapshot {snapshot_id}"
                            )

                        if self.fs.has_symlink_component(entry.path):
                            raise UnsafePathError(
                                f"Refusing to restore through symlink: {entry.path}"
                            )

                        self.fs.atomic_write_bytes(
                            entry.path,
                            original_bytes,
                            mode=entry.mode if entry.mode is not None else 0o644,
                            uid=entry.uid if entry.uid is not None else 0,
                            gid=entry.gid if entry.gid is not None else 0,
                        )

                        verified_bytes = self.fs.read_bytes(entry.path)
                        verified_digest = hashlib.sha256(verified_bytes).hexdigest()
                        if verified_digest != entry.sha256:
                            raise SnapshotIntegrityError(
                                f"Post-restore SHA-256 verification failed for {entry.path}"
                            )
                    else:
                        self.fs.remove_file(entry.path)
                    restored.append(entry.path)

                if manifest.runtime_values:
                    self._restore_runtime_values(manifest.snapshot_id, manifest.runtime_values)
            except Exception:
                with contextlib.suppress(Exception):
                    self._set_snapshot_state(manifest.snapshot_id, "failed")
                raise

            self._set_snapshot_state(manifest.snapshot_id, "rolled_back")
            return restored

    def _restore_runtime_values(
        self,
        snapshot_id: str,
        runtime_values: Mapping[str, str],
    ) -> None:
        # Removing a sysctl drop-in does not revert live kernel state; write every saved
        # runtime value back with `sysctl -w` and then verify each key with `sysctl -n`.
        errors: list[str] = []
        for key, value in runtime_values.items():
            write_res = self.runner.run(["sysctl", "-w", f"{key}={value}"])
            if write_res.returncode != 0 or write_res.not_found:
                detail = write_res.stderr.strip() or f"exit code {write_res.returncode}"
                errors.append(f"sysctl -w {key}={value} failed ({detail})")

        for key, expected in runtime_values.items():
            verify_res = self.runner.run(["sysctl", "-n", key])
            if verify_res.returncode != 0 or verify_res.not_found:
                detail = verify_res.stderr.strip() or f"exit code {verify_res.returncode}"
                errors.append(f"sysctl -n {key} verification failed ({detail})")
                continue
            actual = verify_res.stdout.strip()
            if actual != expected.strip():
                errors.append(f"{key}={actual!r} after restore (expected {expected.strip()!r})")

        if errors:
            raise RuntimeRestoreError(
                f"Failed to restore runtime sysctl values for snapshot {snapshot_id}: "
                + "; ".join(errors)
            )

    def confirm_snapshot(
        self,
        snapshot_id: str,
        *,
        current_ssh_connection: str | None = None,
        current_session: SessionInfo | None = None,
        console: bool = False,
    ) -> ConfirmResult:
        """Confirm an armed apply from a new SSH session and disarm its rollback timer."""
        try:
            initial_manifest = self.load_snapshot(snapshot_id)
        except (SnapshotNotFoundError, UnsafePathError) as exc:
            return ConfirmResult(snapshot_id=snapshot_id, success=False, error=str(exc))

        if initial_manifest.state == "rolled_back":
            return self._rolled_back_confirm_result(initial_manifest)

        # Check whether the rollback service is already running before taking the lock so
        # we never deadlock with or SIGTERM an in-progress rollback.
        if initial_manifest.watchdog_unit:
            _, service_unit = self._split_watchdog_units(initial_manifest.watchdog_unit)
            if self._is_unit_running(service_unit):
                return self._wait_for_running_rollback(snapshot_id, service_unit)

        service_running_under_lock: str | None = None
        with self.operation_lock():
            manifest = self.load_snapshot(snapshot_id)
            if manifest.state == "rolled_back":
                return self._rolled_back_confirm_result(manifest)
            if manifest.state == "confirmed":
                return ConfirmResult(
                    snapshot_id=snapshot_id,
                    success=False,
                    watchdog_unit=manifest.watchdog_unit,
                    error=f"Snapshot {snapshot_id} is already confirmed.",
                )
            if manifest.state != "armed":
                return ConfirmResult(
                    snapshot_id=snapshot_id,
                    success=False,
                    watchdog_unit=manifest.watchdog_unit,
                    error=f"Snapshot {snapshot_id} is in state '{manifest.state}'; cannot confirm.",
                )

            session_err = self._check_confirm_session(
                manifest,
                current_ssh_connection=current_ssh_connection,
                current_session=current_session,
                console=console,
            )
            if session_err is not None:
                return ConfirmResult(
                    snapshot_id=snapshot_id,
                    success=False,
                    watchdog_unit=manifest.watchdog_unit,
                    error=session_err,
                )

            if manifest.watchdog_unit:
                timer_unit, service_unit = self._split_watchdog_units(manifest.watchdog_unit)
                if self._is_unit_running(service_unit):
                    service_running_under_lock = service_unit
                else:
                    # Stop the timer first so it cannot trigger the service while we verify.
                    self.runner.run(["systemctl", "stop", timer_unit])
                    if self._is_unit_running(service_unit):
                        service_running_under_lock = service_unit
                    else:
                        self.runner.run(["systemctl", "stop", service_unit])
                        self.runner.run(["systemctl", "reset-failed", timer_unit])
                        self.runner.run(["systemctl", "reset-failed", service_unit])
                        disarmed = self._is_timer_inactive(timer_unit)
                        refreshed = self.load_snapshot(snapshot_id)
                        if refreshed.state == "rolled_back":
                            return self._rolled_back_confirm_result(refreshed)
                        if not disarmed:
                            return ConfirmResult(
                                snapshot_id=snapshot_id,
                                success=False,
                                watchdog_unit=manifest.watchdog_unit,
                                error=(
                                    f"Failed to disarm rollback timer '{manifest.watchdog_unit}'; "
                                    "timer is still active or could not be verified."
                                ),
                            )

            if service_running_under_lock is None:
                self._set_snapshot_state(snapshot_id, "confirmed")
                return ConfirmResult(
                    snapshot_id=snapshot_id,
                    success=True,
                    watchdog_unit=manifest.watchdog_unit,
                    message=f"Confirmed snapshot {snapshot_id} and disarmed rollback timer.",
                )

        return self._wait_for_running_rollback(snapshot_id, service_running_under_lock)

    def _wait_for_running_rollback(self, snapshot_id: str, service_unit: str) -> ConfirmResult:
        deadline = time.monotonic() + max(0.0, self.service_wait_timeout)
        while self._is_unit_running(service_unit):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(self.poll_interval, remaining))

        with self.operation_lock():
            manifest = self.load_snapshot(snapshot_id)
            if manifest.state == "rolled_back":
                return self._rolled_back_confirm_result(manifest)
            return ConfirmResult(
                snapshot_id=snapshot_id,
                success=False,
                watchdog_unit=manifest.watchdog_unit,
                rolled_back=True,
                error=(
                    f"Rollback service '{service_unit}' already started for snapshot "
                    f"{snapshot_id} (state: {manifest.state}); confirmation failed."
                ),
            )

    def _is_unit_running(self, unit_name: str) -> bool:
        status = self.runner.run(["systemctl", "is-active", unit_name])
        if status.not_found or status.permission_denied:
            return False
        state_text = status.stdout.strip()
        return state_text in {"active", "activating"}

    @staticmethod
    def _split_watchdog_units(unit_name: str) -> tuple[str, str]:
        base = unit_name
        for suffix in (".timer", ".service"):
            if base.endswith(suffix):
                base = base[: -len(suffix)]
                break
        return f"{base}.timer", f"{base}.service"

    @staticmethod
    def _rolled_back_confirm_result(manifest: SnapshotManifest) -> ConfirmResult:
        return ConfirmResult(
            snapshot_id=manifest.snapshot_id,
            success=False,
            watchdog_unit=manifest.watchdog_unit,
            rolled_back=True,
            error=(
                f"Rollback already happened for snapshot {manifest.snapshot_id}; "
                "confirmation failed."
            ),
        )

    def _format_command(self, *args: str) -> str:
        if self._command_formatter is not None:
            return self._command_formatter(*args)
        return format_wargline_command(
            *args,
            runner=self.runner,
            fs=self._read_fs,
            python_executable=self.python_executable,
            is_frozen=self._is_frozen,
        )

    def _check_confirm_session(
        self,
        manifest: SnapshotManifest,
        *,
        current_ssh_connection: str | None,
        current_session: SessionInfo | None,
        console: bool,
    ) -> str | None:
        # Comparing session identity guards against operator shortcuts (confirming in the same
        # terminal without testing a fresh SSH login), not against a root attacker.
        if current_session is not None:
            current = current_session
        elif current_ssh_connection is not None:
            current = SessionInfo(kind="ssh", ssh_connection=current_ssh_connection)
        else:
            current = SessionInfo(kind="console")

        recorded = manifest.session
        recorded_ssh = (recorded.ssh_connection or manifest.ssh_connection or "").strip() or None
        recorded_kind = recorded.kind
        if recorded_ssh is not None and recorded_kind == "console":
            recorded_kind = "ssh"

        if recorded_kind == "unresolved":
            if console:
                return None
            confirm_console_cmd = self._format_command("confirm", manifest.snapshot_id, "--console")
            return (
                "Apply session could not be resolved (sudo without an identifiable SSH session). "
                "Refusing to confirm; if you are confirming from a local console, run "
                f"`{confirm_console_cmd}`."
            )

        if recorded_kind == "console":
            return None

        current_ssh = (current.ssh_connection or "").strip() or None
        if recorded_ssh is not None and current_ssh is not None and recorded_ssh == current_ssh:
            confirm_cmd = self._format_command("confirm", manifest.snapshot_id)
            return (
                "Refusing to confirm from the same SSH session that ran apply "
                "(matching SSH_CONNECTION). Open a new SSH connection and run "
                f"`{confirm_cmd}`."
            )

        if (
            recorded.sshd_pid is not None
            and current.sshd_pid is not None
            and recorded.sshd_pid == current.sshd_pid
        ):
            confirm_cmd = self._format_command("confirm", manifest.snapshot_id)
            return (
                "Refusing to confirm from the same SSH session that ran apply "
                "(matching sshd ancestor PID). Open a new SSH connection and run "
                f"`{confirm_cmd}`."
            )

        if (
            recorded.audit_session_id is not None
            and current.audit_session_id is not None
            and recorded.audit_session_id == current.audit_session_id
        ):
            confirm_cmd = self._format_command("confirm", manifest.snapshot_id)
            return (
                "Refusing to confirm from the same SSH session that ran apply "
                "(matching audit sessionid). Open a new SSH connection and run "
                f"`{confirm_cmd}`."
            )

        return None

    def mark_snapshot_confirmed(self, snapshot_id: str) -> None:
        """Mark a snapshot confirmed (used after successful --no-watchdog applies)."""
        self._set_snapshot_state(snapshot_id, "confirmed")

    def mark_snapshot_failed(self, snapshot_id: str) -> None:
        """Mark a snapshot failed after unexpected exception recovery."""
        self._set_snapshot_state(snapshot_id, "failed")

    def is_snapshot_stale(self, manifest: SnapshotManifest) -> bool:
        """Return True if an armed snapshot's watchdog timer is inactive or timed out."""
        if manifest.state != "armed":
            return False

        if manifest.watchdog_unit:
            timer_unit, service_unit = self._split_watchdog_units(manifest.watchdog_unit)
            timer_status = self.runner.run(["systemctl", "is-active", timer_unit])
            if not timer_status.not_found and not timer_status.permission_denied:
                timer_state = timer_status.stdout.strip()
                if timer_status.returncode == 0 or timer_state in {"active", "activating"}:
                    return False
                return not self._is_unit_running(service_unit)

        age_seconds = (
            self._clock().astimezone(UTC) - manifest.created_at.astimezone(UTC)
        ).total_seconds()
        return age_seconds > manifest.watchdog_timeout

    def find_stale_snapshots(self) -> list[SnapshotManifest]:
        """Return armed snapshots that are stale and no longer actively protected."""
        return [item for item in self.find_armed_snapshots() if self.is_snapshot_stale(item)]

    def find_active_armed_snapshots(self) -> list[SnapshotManifest]:
        """Return armed snapshots that are still active (not stale)."""
        return [item for item in self.find_armed_snapshots() if not self.is_snapshot_stale(item)]

    def load_snapshot(self, snapshot_id: str) -> SnapshotManifest:
        """Read and validate a snapshot's manifest.json."""
        valid_id = _validate_snapshot_id(snapshot_id)
        manifest_path = self._manifest_path(valid_id)
        if not self.fs.lexists(manifest_path):
            raise SnapshotNotFoundError(f"Snapshot not found: {snapshot_id}")
        raw = self.fs.read_bytes(manifest_path).decode("utf-8")
        return SnapshotManifest.model_validate_json(raw)

    def list_snapshots(self) -> list[SnapshotManifest]:
        """Return all stored snapshot manifests, newest first."""
        if not self.fs.is_dir(SNAPSHOTS_DIR):
            return []
        manifests: list[SnapshotManifest] = []
        for name in self.fs.list_dir(SNAPSHOTS_DIR):
            if not _SNAPSHOT_ID_RE.match(name):
                continue
            manifest_path = self._manifest_path(name)
            if not self.fs.lexists(manifest_path):
                continue
            with contextlib.suppress(Exception):
                raw = self.fs.read_bytes(manifest_path).decode("utf-8")
                manifests.append(SnapshotManifest.model_validate_json(raw))
        manifests.sort(key=lambda item: (item.created_at, item.snapshot_id), reverse=True)
        return manifests

    def get_latest_snapshot(self) -> SnapshotManifest | None:
        """Return the most recent snapshot manifest, or None if none exist."""
        manifests = self.list_snapshots()
        return manifests[0] if manifests else None

    def find_armed_snapshots(self) -> list[SnapshotManifest]:
        """Return all snapshots currently in state 'armed'."""
        return [item for item in self.list_snapshots() if item.state == "armed"]

    def ensure_no_armed_snapshots(self) -> None:
        """Refuse new applies while any previous non-stale snapshot remains armed."""
        armed = self.find_active_armed_snapshots()
        if armed:
            ids = ", ".join(item.snapshot_id for item in armed)
            raise ArmedSnapshotError(
                f"Refusing apply while snapshot(s) remain armed: {ids}. "
                "Confirm or roll back the active snapshot first."
            )

    def _snapshot_dir(self, snapshot_id: str) -> str:
        return f"{SNAPSHOTS_DIR}/{snapshot_id}"

    def _manifest_path(self, snapshot_id: str) -> str:
        return f"{self._snapshot_dir(snapshot_id)}/manifest.json"

    def _manifest_exists(self, snapshot_id: str) -> bool:
        return self.fs.lexists(self._manifest_path(snapshot_id))

    def _save_manifest(self, manifest: SnapshotManifest) -> None:
        payload = (manifest.model_dump_json(indent=2) + "\n").encode("utf-8")
        self.fs.atomic_write_bytes(
            self._manifest_path(manifest.snapshot_id),
            payload,
            mode=0o600,
            uid=0,
            gid=0,
        )

    def _set_snapshot_state(self, snapshot_id: str, state: SnapshotState) -> None:
        manifest = self.load_snapshot(snapshot_id)
        updated = manifest.model_copy(update={"state": state})
        self._save_manifest(updated)

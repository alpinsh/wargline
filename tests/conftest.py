from collections.abc import Callable, Mapping, Sequence
from pathlib import Path, PurePosixPath

from wargline.core.context import SystemContext
from wargline.core.models import CommandResult, FileStat, HostInfo

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def read_fixture(name: str) -> str:
    return (FIXTURES_DIR / name).read_text(encoding="utf-8")


class FakeCommandRunner:
    """Deterministic CommandRunner double for unit tests."""

    def __init__(
        self,
        responses: dict[tuple[str, ...], CommandResult] | None = None,
        *,
        handler: Callable[[Sequence[str]], CommandResult] | None = None,
    ) -> None:
        self.responses: dict[tuple[str, ...], CommandResult] = dict(responses or {})
        self.handler = handler
        self.calls: list[list[str]] = []

    def run(self, argv: Sequence[str], *, timeout: float = 10.0) -> CommandResult:
        del timeout
        cmd = list(argv)
        self.calls.append(cmd)
        key = tuple(cmd)
        if key in self.responses:
            return self.responses[key]
        if self.handler is not None:
            return self.handler(cmd)
        return CommandResult(
            argv=cmd,
            returncode=127,
            stderr=f"command not found: {cmd[0] if cmd else ''}",
            not_found=True,
        )


class FakeFileSystem:
    """In-memory read-only filesystem double with POSIX mode, UID, and group simulation."""

    def __init__(
        self,
        files: dict[str, str] | None = None,
        *,
        dirs: set[str] | None = None,
        modes: dict[str, int] | None = None,
        uids: dict[str, int] | None = None,
        unstatable: set[str] | None = None,
        unreadable: set[str] | None = None,
        symlinks: dict[str, str] | None = None,
        user_homes: dict[str, str] | None = None,
        user_uids: dict[str, int] | None = None,
        user_groups: dict[str, list[str]] | None = None,
    ) -> None:
        self.files: dict[str, str] = dict(files or {})
        self.dirs: set[str] = set(dirs or set())
        self.modes: dict[str, int] = dict(modes or {})
        self.uids: dict[str, int] = dict(uids or {})
        self.unstatable: set[str] = set(unstatable or set())
        self.unreadable: set[str] = set(unreadable or set())
        self.symlinks: dict[str, str] = dict(symlinks or {})
        self.user_homes: dict[str, str] = dict(user_homes or {})
        self.user_uids: dict[str, int] = {"root": 0, "ops": 1000, **(user_uids or {})}
        self.user_groups: dict[str, list[str]] = dict(user_groups or {})

        for file_path in self.files:
            parent = str(PurePosixPath(file_path).parent)
            while parent and parent != "/":
                self.dirs.add(parent)
                parent = str(PurePosixPath(parent).parent)

    def exists(self, path: str) -> bool:
        return path in self.files or path in self.dirs or path in self.unreadable

    def is_dir(self, path: str) -> bool:
        return path in self.dirs

    def read_text(self, path: str) -> tuple[str | None, str | None]:
        if path in self.unreadable:
            return None, "permission_denied"
        if path not in self.files:
            return None, "not_found"
        return self.files[path], None

    def read_tail(self, path: str, max_bytes: int) -> tuple[str | None, str | None]:
        content, err = self.read_text(path)
        if content is None:
            return None, err
        raw = content.encode("utf-8")
        if len(raw) <= max_bytes or max_bytes <= 0:
            return content, None
        sliced = raw[-max_bytes:]
        newline_idx = sliced.find(b"\n")
        if newline_idx != -1:
            sliced = sliced[newline_idx + 1 :]
        return sliced.decode("utf-8", errors="replace"), None

    def list_dir(self, path: str) -> list[str]:
        normalized = path.rstrip("/") or "/"
        entries: set[str] = set()
        for candidate in (*self.files.keys(), *self.dirs):
            p = PurePosixPath(candidate)
            if str(p.parent) == normalized and candidate != normalized:
                entries.add(p.name)
        return sorted(entries)

    def stat(self, path: str) -> FileStat | None:
        resolved = self.realpath(path)
        if resolved in self.unstatable or path in self.unstatable:
            return None
        if resolved in self.modes:
            mode = self.modes[resolved]
        elif resolved in self.files:
            mode = 0o644
        elif resolved in self.dirs or resolved == "/":
            mode = 0o755
        else:
            return None

        uid = self.uids[resolved] if resolved in self.uids else self._infer_default_uid(resolved)
        return FileStat(mode=mode, uid=uid, is_symlink=False)

    def lstat(self, path: str) -> FileStat | None:
        import posixpath

        norm = posixpath.normpath(path) if path.startswith("/") else path
        if norm in self.unstatable or path in self.unstatable:
            return None
        # Resolve only parent directory symlinks, never the leaf entry itself.
        if norm != "/" and norm.startswith("/"):
            parent_real = self.realpath(posixpath.dirname(norm))
            leaf = posixpath.basename(norm)
            candidate = posixpath.normpath(posixpath.join(parent_real, leaf))
        else:
            candidate = norm
        if candidate in self.unstatable:
            return None
        is_sym = candidate in self.symlinks
        if candidate in self.modes:
            mode = self.modes[candidate]
        elif is_sym:
            mode = 0o777
        elif candidate in self.files:
            mode = 0o644
        elif candidate in self.dirs or candidate == "/":
            mode = 0o755
        else:
            return None

        uid = self.uids[candidate] if candidate in self.uids else self._infer_default_uid(candidate)
        return FileStat(mode=mode, uid=uid, is_symlink=is_sym)

    def realpath(self, path: str) -> str:
        import posixpath

        current = posixpath.normpath(path) if path.startswith("/") else path
        for _ in range(40):
            if current in self.symlinks:
                target = self.symlinks[current]
                current = (
                    posixpath.normpath(target)
                    if target.startswith("/")
                    else posixpath.normpath(posixpath.join(posixpath.dirname(current), target))
                )
                continue
            # Also resolve symlinked ancestor prefixes.
            replaced = False
            parts = current.split("/")
            prefix = ""
            for idx in range(1, len(parts)):
                prefix = f"{prefix}/{parts[idx]}"
                if prefix in self.symlinks:
                    target = self.symlinks[prefix]
                    rest = "/".join(parts[idx + 1 :])
                    base = (
                        posixpath.normpath(target)
                        if target.startswith("/")
                        else posixpath.normpath(posixpath.join(posixpath.dirname(prefix), target))
                    )
                    current = posixpath.normpath(f"{base}/{rest}") if rest else base
                    replaced = True
                    break
            if not replaced:
                break
        return current

    def _infer_default_uid(self, path: str) -> int:
        for user, home in self.user_homes.items():
            clean_home = home.rstrip("/")
            if path == clean_home or path.startswith(f"{clean_home}/"):
                return self.user_uids.get(user, 0)
        return 0

    def stat_mode(self, path: str) -> int | None:
        st = self.stat(path)
        return st.mode if st is not None else None

    def get_user_home(self, username: str) -> str | None:
        return self.user_homes.get(username)

    def get_user_uid(self, username: str) -> int | None:
        return self.user_uids.get(username)

    def get_user_groups(self, username: str) -> list[str] | None:
        return self.user_groups.get(username)


class FakeSafetyManager:
    """In-memory SafetyManager double recording snapshot, validation, watchdog, and rollback."""

    def __init__(
        self,
        *,
        validate_results: dict[tuple[str, ...], CommandResult] | None = None,
        reload_results: dict[str, CommandResult] | None = None,
        watchdog_unit: str | None = "wargline-rollback-snap01.timer",
    ) -> None:
        self.validate_results = dict(validate_results or {})
        self.reload_results = dict(reload_results or {})
        self.watchdog_unit = watchdog_unit
        self.snapshots: dict[str, list[str]] = {}
        self.snapshot_services: dict[str, str | None] = {}
        self.snapshot_runtime_values: dict[str, dict[str, str]] = {}
        self.written_files: dict[str, tuple[str, int]] = {}
        self.restored_snapshots: list[str] = []
        self.failed_snapshots: list[str] = []
        self.armed_watchdogs: list[str] = []
        self.disarmed_watchdogs: list[str] = []
        self.reloaded_services: list[str] = []
        self.events: list[str] = []

    def create_snapshot(
        self,
        rule_id: str,
        paths: Sequence[str],
        *,
        service_name: str | None = None,
        runtime_values: Mapping[str, str] | None = None,
    ) -> str:
        snapshot_id = f"20261125-snap-{len(self.snapshots) + 1:02d}"
        self.snapshots[snapshot_id] = list(paths)
        self.snapshot_services[snapshot_id] = service_name
        self.snapshot_runtime_values[snapshot_id] = dict(runtime_values) if runtime_values else {}
        self.events.append(f"snapshot:{rule_id}:{snapshot_id}")
        return snapshot_id

    def write_dropin(self, path: str, content: str, mode: int = 0o644) -> None:
        self.written_files[path] = (content, mode)
        self.events.append(f"write:{path}:{oct(mode)}")

    def validate_command(self, argv: Sequence[str]) -> CommandResult:
        cmd = list(argv)
        self.events.append(f"validate:{' '.join(cmd)}")
        key = tuple(cmd)
        if key in self.validate_results:
            return self.validate_results[key]
        return CommandResult(argv=cmd, returncode=0)

    def arm_deadman_switch(self, snapshot_id: str, timeout_seconds: int = 60) -> str | None:
        del timeout_seconds
        self.events.append(f"arm:{snapshot_id}")
        if self.watchdog_unit:
            self.armed_watchdogs.append(self.watchdog_unit)
        return self.watchdog_unit

    def disarm_deadman_switch(self, unit_name: str) -> bool:
        self.events.append(f"disarm:{unit_name}")
        self.disarmed_watchdogs.append(unit_name)
        return True

    def reload_service(self, service_name: str) -> CommandResult:
        self.events.append(f"reload:{service_name}")
        self.reloaded_services.append(service_name)
        if service_name in self.reload_results:
            return self.reload_results[service_name]
        return CommandResult(
            argv=["systemctl", "try-reload-or-restart", service_name], returncode=0
        )

    def restore_snapshot(self, snapshot_id: str) -> list[str]:
        self.events.append(f"restore:{snapshot_id}")
        self.restored_snapshots.append(snapshot_id)
        return list(self.snapshots.get(snapshot_id, []))

    def mark_snapshot_failed(self, snapshot_id: str) -> None:
        self.events.append(f"failed:{snapshot_id}")
        self.failed_snapshots.append(snapshot_id)


def make_test_context(
    *,
    runner: FakeCommandRunner | None = None,
    fs: FakeFileSystem | None = None,
    os_id: str = "ubuntu",
    is_root: bool = True,
    effective_user: str = "root",
    sudo_user: str | None = "ops",
    ssh_connection: str | None = "192.0.2.42 55100 198.51.100.10 22",
    init_system: str = "systemd",
) -> SystemContext:
    host = HostInfo(
        hostname="srv01",
        os_id=os_id,
        os_version="24.04",
        os_pretty_name="Ubuntu 24.04 LTS",
        kernel="6.8.0-generic",
        init_system=init_system,  # type: ignore[arg-type]
        is_root=is_root,
        effective_user=effective_user,
        sudo_user=sudo_user,
        ssh_connection=ssh_connection,
        ssh_auth_sock_present=False,
    )
    return SystemContext(
        host=host,
        runner=runner or FakeCommandRunner(),
        fs=fs or FakeFileSystem(),
    )

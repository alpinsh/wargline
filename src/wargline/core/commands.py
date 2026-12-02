import json
import os
import posixpath
import shlex
import shutil
import sys
from collections.abc import Mapping
from typing import Any

from wargline.core.context import (
    CommandRunner,
    LocalFileSystem,
    ReadOnlyFileSystem,
    SubprocessCommandRunner,
    SystemContext,
)

SUDOERS_PATH = "/etc/sudoers"


class _UnsetType:
    pass


_UNSET = _UnsetType()


def resolve_python_executable(python_executable: str | None = None) -> str:
    """Return an absolute interpreter path without resolving venv symlinks."""
    raw = python_executable if python_executable is not None else sys.executable
    if not raw:
        raise ValueError("Could not determine Python executable path for rollback ExecStart.")
    # Preserve unresolved venv symlinks so pyvenv.cfg activates under systemd's minimal PATH.
    if raw.startswith("/"):
        return posixpath.normpath(raw)
    if python_executable is not None and not os.path.isabs(raw):
        raise ValueError(f"Python executable path must be absolute: {raw!r}")
    return os.path.abspath(raw)


def parse_sudoers_secure_path(data: Mapping[str, Any]) -> str | None:
    """Extract effective global Defaults secure_path from cvtsudoers JSON output."""
    raw_defaults = data.get("Defaults")
    if not isinstance(raw_defaults, list):
        return None

    secure_path: str | None = None
    for entry in raw_defaults:
        if not isinstance(entry, dict):
            continue
        raw_binding = entry.get("Binding")
        if isinstance(raw_binding, list) and len(raw_binding) > 0:
            continue
        options = entry.get("Options")
        if not isinstance(options, list):
            continue
        for opt in options:
            if not isinstance(opt, dict) or "secure_path" not in opt:
                continue
            val = opt["secure_path"]
            if isinstance(val, str):
                cleaned = val.strip()
                secure_path = cleaned or None
            elif val is False:
                secure_path = None
    return secure_path


def read_sudoers_secure_path(
    *,
    ctx: SystemContext | None = None,
    runner: CommandRunner | None = None,
) -> str | None:
    """Read global sudoers secure_path via cvtsudoers JSON (cached when ctx is supplied)."""
    if ctx is not None:
        res = ctx.run_command(["cvtsudoers", "-f", "json", SUDOERS_PATH])
    else:
        active_runner = runner if runner is not None else SubprocessCommandRunner()
        res = active_runner.run(["cvtsudoers", "-f", "json", SUDOERS_PATH])
    if res.not_found or res.returncode != 0:
        return None
    try:
        parsed = json.loads(res.stdout)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None
    return parse_sudoers_secure_path(parsed)


def _basename_any(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def _looks_like_wargline_script(basename: str) -> bool:
    lower = basename.lower()
    return lower in {"wargline", "wargline.exe", "wargline-script.py"} or lower.startswith(
        "wargline"
    )


def resolve_wargline_entrypoint(
    *,
    fs: ReadOnlyFileSystem,
    argv0: str | None = None,
    python_executable: str | None = None,
    is_frozen: bool | None = None,
) -> tuple[list[str], str | None]:
    """Return (fallback_argv, resolved_executable_path) for the currently running wargline."""
    frozen = bool(getattr(sys, "frozen", False)) if is_frozen is None else is_frozen
    if frozen:
        binary = resolve_python_executable(python_executable)
        resolved_bin = fs.realpath(binary)
        return [resolved_bin], resolved_bin

    explicit_argv0 = argv0 is not None
    raw_argv0 = argv0 if argv0 is not None else (sys.argv[0] if sys.argv else "")
    base = _basename_any(raw_argv0)

    is_dash_m = raw_argv0 == "-m" or base == "__main__.py"
    if not explicit_argv0 and not is_dash_m:
        main_mod = sys.modules.get("__main__")
        main_spec = getattr(main_mod, "__spec__", None)
        if main_spec is not None and getattr(main_spec, "name", None) == "wargline.__main__":
            is_dash_m = True

    if is_dash_m or not raw_argv0 or (not explicit_argv0 and not _looks_like_wargline_script(base)):
        interpreter = resolve_python_executable(python_executable)
        return [interpreter, "-m", "wargline"], None

    if raw_argv0.startswith("/"):
        abs_script = posixpath.normpath(raw_argv0)
    elif os.path.isabs(raw_argv0):
        abs_script = os.path.abspath(raw_argv0)
    else:
        located = shutil.which(raw_argv0)
        abs_script = located if located else os.path.abspath(raw_argv0)

    resolved_script = fs.realpath(abs_script)
    return [resolved_script], resolved_script


def _matches_in_secure_path(
    fs: ReadOnlyFileSystem,
    secure_path: str | None,
    target_realpath: str | None,
) -> bool:
    if not secure_path or not target_realpath:
        return False
    for raw_dir in secure_path.split(":"):
        directory = raw_dir.strip()
        if not directory:
            continue
        candidate = posixpath.join(directory, "wargline")
        if fs.stat(candidate) is None:
            continue
        resolved_candidate = fs.realpath(candidate)
        if fs.is_dir(resolved_candidate):
            continue
        # Stop at the first matching entry in secure_path, mirroring sudo's PATH search.
        return resolved_candidate == target_realpath
    return False


def format_wargline_command(
    *args: str,
    ctx: SystemContext | None = None,
    runner: CommandRunner | None = None,
    fs: ReadOnlyFileSystem | None = None,
    argv0: str | None = None,
    python_executable: str | None = None,
    is_frozen: bool | None = None,
    is_root: bool | None = None,
    sudo_user: str | _UnsetType | None = _UNSET,
    secure_path: str | _UnsetType | None = _UNSET,
) -> str:
    """Build a runnable printed wargline command for the current user and sudo secure_path."""
    active_fs: ReadOnlyFileSystem = (
        fs if fs is not None else (ctx.fs if ctx is not None else LocalFileSystem())
    )

    if is_root is not None:
        effective_is_root = is_root
    elif ctx is not None:
        effective_is_root = ctx.host.is_root
    else:
        geteuid = getattr(os, "geteuid", None)
        effective_is_root = bool(geteuid() == 0) if callable(geteuid) else False

    if not isinstance(sudo_user, _UnsetType):
        effective_sudo_user = sudo_user
    elif ctx is not None:
        effective_sudo_user = ctx.host.sudo_user
    else:
        effective_sudo_user = os.environ.get("SUDO_USER") or None

    use_sudo = not (effective_is_root and not effective_sudo_user)

    if not isinstance(secure_path, _UnsetType):
        effective_secure_path = secure_path
    else:
        effective_secure_path = read_sudoers_secure_path(ctx=ctx, runner=runner)

    fallback_argv, target_realpath = resolve_wargline_entrypoint(
        fs=active_fs,
        argv0=argv0,
        python_executable=python_executable,
        is_frozen=is_frozen,
    )

    cmd_prefix = (
        ["wargline"]
        if _matches_in_secure_path(active_fs, effective_secure_path, target_realpath)
        else fallback_argv
    )
    tokens = (["sudo"] if use_sudo else []) + cmd_prefix + list(args)
    return shlex.join(tokens)

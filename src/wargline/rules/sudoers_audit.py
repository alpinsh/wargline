import fnmatch
import json
import posixpath
import re
import shlex
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, ClassVar, Literal, NamedTuple

import yaml
from pydantic import BaseModel, ConfigDict

from wargline.core.commands import format_wargline_command
from wargline.core.context import SystemContext
from wargline.core.models import (
    ApplyResult,
    BlastRadius,
    DiffPreview,
    EvidenceItem,
    Explanation,
    ExportPlan,
    FileStat,
    Finding,
    Layer,
    RollbackResult,
    SafetyManager,
    Severity,
)
from wargline.i18n import t
from wargline.rules.base import BaseRule

SUDOERS_PATH = "/etc/sudoers"
SUDOERS_D_DIR = "/etc/sudoers.d"
CLOUD_INIT_SUDOERS_PATH = "/etc/sudoers.d/90-cloud-init-users"
USER_GTFOBINS_SUDO_PATH = "/etc/wargline/gtfobins_sudo.yaml"

RISKY_ENV_KEEP_VARS: frozenset[str] = frozenset(
    {
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "PYTHONPATH",
        "PERL5LIB",
        "BASH_ENV",
    }
)

_EDITOR_BINARIES: frozenset[str] = frozenset({"vi", "vim", "nano"})
_INTERPRETER_PATTERNS: tuple[str, ...] = ("python*", "perl*", "ruby*", "node*", "lua", "php")
_INTERPRETER_VALUE_FLAGS: frozenset[str] = frozenset({"-c", "-e", "-m", "-r", "-I", "-W", "-X"})
_SYSTEMCTL_EDITOR_SUBCOMMANDS: frozenset[str] = frozenset({"edit", "help"})
_SYSTEMCTL_PAGING_EXACT: frozenset[str] = frozenset({"status", "show", "cat"})
_SYSTEMCTL_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-H",
        "--host",
        "-M",
        "--machine",
        "-n",
        "--lines",
        "-o",
        "--output",
        "-t",
        "--type",
        "-p",
        "--property",
        "-s",
        "--signal",
        "--state",
        "--root",
        "--kill-who",
    }
)
_GROUP_WORLD_WRITE_MASK = 0o022
_SEVERITY_RANK: dict[Severity, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

_SYNTAX_ERROR_RE = re.compile(
    r"^(?P<file>[^:\n]+):(?P<line>\d+)(?::(?P<col>\d+))?:\s*syntax error\b",
    re.IGNORECASE | re.MULTILINE,
)
_LEGACY_SYNTAX_ERROR_RE = re.compile(
    r">>>\s*(?P<file>[^:\n]+):\s*syntax error near line\s+(?P<line>\d+)",
    re.IGNORECASE,
)
_DEFAULTS_LINE_RE = re.compile(r"^Defaults(?:[:@>!]\S+)?\s+(?P<rest>.+)$")
_DEFAULTS_BINDING_RE = re.compile(r"^Defaults[:@>!](\S+)\s+(.+)$")
_USER_ALIAS_RE = re.compile(r"^User_Alias\s+([A-Za-z0-9_]+)\s*=\s*(.+)$")
_ALIAS_LINE_RE = re.compile(r"^(?:User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias)\b")
_RULE_LINE_RE = re.compile(r"^(?P<principal>\S+)\s+(?P<hosts>[^=\s]+)\s*=\s*(?P<rhs>.+)$")
_RUNAS_PREFIX_RE = re.compile(r"^\((?P<runas>[^)]*)\)\s*(?P<rest>.*)$")
_TAG_PREFIX_RE = re.compile(
    r"^(?P<tag>NOPASSWD|PASSWD|NOEXEC|EXEC|SETENV|NOSETENV|LOG_INPUT|NOLOG_INPUT|"
    r"LOG_OUTPUT|NOLOG_OUTPUT|MAIL|NOMAIL|FOLLOW|NOFOLLOW|INTERCEPT|NOINTERCEPT|"
    r"SHA(?:224|256|384|512):[0-9a-fA-F+/=]+)\s*:\s*(?P<rest>.*)$"
)


GtfobinsMode = Literal["always", "args"]


class GtfobinsEntry(BaseModel):
    """Single GTFOBins sudo escalation pattern loaded from YAML."""

    model_config = ConfigDict(frozen=True)

    basename: str
    reason: str
    mode: GtfobinsMode = "always"

    def matches(self, binary_basename: str) -> bool:
        if not binary_basename or binary_basename == "sudoedit":
            return False
        return fnmatch.fnmatchcase(binary_basename, self.basename)


class Principal(NamedTuple):
    """Normalized sudoers user or group principal."""

    kind: Literal["username", "usergroup", "netgroup", "userid", "other"]
    name: str
    negated: bool = False

    @property
    def display(self) -> str:
        prefix = "!" if self.negated else ""
        if self.kind == "usergroup":
            return f"{prefix}%{self.name}"
        if self.kind == "netgroup":
            return f"{prefix}+{self.name}"
        return f"{prefix}{self.name}"


class ResolvedCommand(NamedTuple):
    """Single command expanded from a Cmnd_Spec or Command_Alias."""

    command: str
    negated: bool = False
    via_alias: str | None = None


@dataclass
class _BindingState:
    key: tuple[tuple[str, str, bool], ...]
    entries: list[tuple[str, str, bool]]
    display: str
    env_reset: bool | None = None
    env_keep: list[str] = field(default_factory=list)
    authenticate: bool | None = None


def _max_severity(current: Severity, candidate: Severity) -> Severity:
    return candidate if _SEVERITY_RANK[candidate] > _SEVERITY_RANK[current] else current


def _packaged_gtfobins_path() -> Path:
    return Path(__file__).resolve().parent.parent / "data" / "gtfobins_sudo.yaml"


def _parse_gtfobins_yaml(raw_text: str) -> list[GtfobinsEntry]:
    data = yaml.safe_load(raw_text)
    if not isinstance(data, dict):
        return []
    raw_entries = data.get("binaries")
    if not isinstance(raw_entries, list):
        return []

    entries: list[GtfobinsEntry] = []
    for item in raw_entries:
        if not isinstance(item, dict):
            continue
        basename = str(item.get("basename", "")).strip()
        reason = str(item.get("reason", "")).strip()
        raw_mode = str(item.get("mode", "always")).strip().lower()
        mode: GtfobinsMode = "args" if raw_mode == "args" else "always"
        if not basename or not reason:
            continue
        entries.append(GtfobinsEntry(basename=basename, reason=reason, mode=mode))
    return entries


def load_gtfobins_sudo(
    ctx: SystemContext | None = None,
    *,
    user_override_path: str = USER_GTFOBINS_SUDO_PATH,
) -> list[GtfobinsEntry]:
    """Load packaged gtfobins_sudo.yaml and merge any user-supplied extensions."""
    packaged_path = _packaged_gtfobins_path()
    base_entries = (
        _parse_gtfobins_yaml(packaged_path.read_text(encoding="utf-8"))
        if packaged_path.is_file()
        else []
    )
    merged: dict[str, GtfobinsEntry] = {entry.basename: entry for entry in base_entries}

    if ctx is not None:
        extra_text = ctx.read_file(user_override_path)
        if extra_text:
            for entry in _parse_gtfobins_yaml(extra_text):
                merged[entry.basename] = entry

    return list(merged.values())


def match_gtfobins_binary(
    binary_path: str,
    entries: list[GtfobinsEntry],
) -> GtfobinsEntry | None:
    """Match a command path by basename against GTFOBins entries; sudoedit never matches."""
    cleaned = binary_path.strip()
    if not cleaned:
        return None
    basename = PurePosixPath(cleaned).name
    if not basename or basename == "sudoedit" or basename.upper() == "ALL":
        return None

    glob_match: GtfobinsEntry | None = None
    for entry in entries:
        if entry.basename == basename:
            return entry
        if (
            glob_match is None
            and ("*" in entry.basename or "?" in entry.basename)
            and entry.matches(basename)
        ):
            glob_match = entry
    return glob_match


def _split_args_tokens(args: str) -> list[str]:
    try:
        return shlex.split(args)
    except ValueError:
        return args.split()


def _is_interpreter_basename(basename: str) -> bool:
    return any(fnmatch.fnmatchcase(basename, pat) for pat in _INTERPRETER_PATTERNS)


def _extract_systemctl_subcommand(tokens: list[str]) -> str | None:
    skip_next = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok == "--":
            continue
        if tok in _SYSTEMCTL_VALUE_FLAGS:
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        return tok
    return None


def _systemctl_subcommand_pages(subcommand: str | None) -> bool:
    if not subcommand:
        return False
    return (
        subcommand in _SYSTEMCTL_PAGING_EXACT
        or subcommand.startswith("list-")
        or subcommand.startswith("log")
    )


def _extract_fixed_script_arg(tokens: list[str]) -> str | None:
    skip_next = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok == "--":
            continue
        if tok in _INTERPRETER_VALUE_FLAGS:
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        return tok
    return None


def evaluate_gtfobins_command(
    binary_path: str,
    args: str,
    entries: list[GtfobinsEntry],
) -> tuple[GtfobinsEntry | None, str | None]:
    """Evaluate GTFOBins escalation risk taking mode, wildcards, and pagers into account.

    Returns (matching_entry, fixed_script_arg) or (None, None) when safe under fixed args.
    """
    gtfo = match_gtfobins_binary(binary_path, entries)
    if gtfo is None:
        return None, None

    basename = PurePosixPath(binary_path.strip()).name
    # In sudoers, an entry with no argument list permits arbitrary arguments; explicit ""
    # forbids arguments and counts as fixed.
    has_fixed_args = bool(args) and not _has_argument_wildcard(args)
    tokens = _split_args_tokens(args) if has_fixed_args and args != '""' else []

    if basename == "journalctl":
        if has_fixed_args and "--no-pager" in tokens:
            return None, None
        return gtfo, None

    if basename == "systemctl":
        if not has_fixed_args:
            return gtfo, None
        subcommand = _extract_systemctl_subcommand(tokens)
        # `systemctl edit` spawns an editor and `systemctl help` invokes man even with --no-pager.
        if subcommand in _SYSTEMCTL_EDITOR_SUBCOMMANDS:
            return gtfo, None
        if "--no-pager" in tokens:
            return None, None
        if _systemctl_subcommand_pages(subcommand):
            return gtfo, None
        return None, None

    if gtfo.mode == "args":
        if has_fixed_args:
            return None, None
        return gtfo, None

    if _is_interpreter_basename(basename) and has_fixed_args and args != '""':
        script_arg = _extract_fixed_script_arg(tokens)
        return gtfo, script_arg

    return gtfo, None


def _is_ignored_sudoers_d_name(name: str) -> bool:
    # sudo ignores files in /etc/sudoers.d whose names contain '.' or end in '~'.
    return "." in name or name.endswith("~")


def _split_command_and_args(raw_command: str) -> tuple[str, str]:
    stripped = raw_command.strip()
    if not stripped:
        return "", ""
    parts = stripped.split(None, 1)
    if len(parts) == 1:
        return parts[0], ""
    return parts[0], parts[1].strip()


def _has_argument_wildcard(args: str) -> bool:
    if not args or args == '""':
        return False
    return "*" in args or "?" in args or ("[" in args and "]" in args)


def _is_permission_error_output(stderr: str) -> bool:
    lower = stderr.lower()
    return (
        "permission denied" in lower
        or "operation not permitted" in lower
        or ("unable to open" in lower and "permission" in lower)
    )


def _extract_syntax_error_location(stderr: str) -> tuple[str, str, int] | None:
    if "syntax error" not in stderr.lower():
        return None
    match = _SYNTAX_ERROR_RE.search(stderr)
    if match:
        path = match.group("file").strip()
        line = int(match.group("line"))
        return f"{path}:{line}", path, line
    legacy = _LEGACY_SYNTAX_ERROR_RE.search(stderr)
    if legacy:
        path = legacy.group("file").strip()
        line = int(legacy.group("line"))
        return f"{path}:{line}", path, line
    return f"{SUDOERS_PATH}:1", SUDOERS_PATH, 1


def _resolve_user_list(
    items: list[dict[str, Any]],
    user_aliases: Mapping[str, list[dict[str, Any]]],
    *,
    parent_negated: bool = False,
    visited: frozenset[str] = frozenset(),
) -> list[Principal]:
    resolved: list[Principal] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        negated = parent_negated ^ bool(item.get("negated", False))
        if "useralias" in item:
            alias_name = str(item["useralias"])
            if alias_name in user_aliases and alias_name not in visited:
                resolved.extend(
                    _resolve_user_list(
                        user_aliases[alias_name],
                        user_aliases,
                        parent_negated=negated,
                        visited=visited | {alias_name},
                    )
                )
            else:
                resolved.append(Principal("other", alias_name, negated))
        elif "username" in item:
            resolved.append(Principal("username", str(item["username"]), negated))
        elif "usergroup" in item:
            resolved.append(Principal("usergroup", str(item["usergroup"]), negated))
        elif "netgroup" in item:
            resolved.append(Principal("netgroup", str(item["netgroup"]), negated))
        elif "userid" in item:
            resolved.append(Principal("userid", f"#{item['userid']}", negated))
    return resolved


def _resolve_host_list(
    items: list[dict[str, Any]],
    host_aliases: Mapping[str, list[dict[str, Any]]],
    *,
    parent_negated: bool = False,
    visited: frozenset[str] = frozenset(),
) -> list[tuple[str, bool]]:
    resolved: list[tuple[str, bool]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        negated = parent_negated ^ bool(item.get("negated", False))
        if "hostalias" in item:
            alias_name = str(item["hostalias"])
            if alias_name in host_aliases and alias_name not in visited:
                resolved.extend(
                    _resolve_host_list(
                        host_aliases[alias_name],
                        host_aliases,
                        parent_negated=negated,
                        visited=visited | {alias_name},
                    )
                )
            else:
                resolved.append((alias_name, negated))
        else:
            for key in ("hostname", "networkaddr", "netgroup"):
                if key in item:
                    resolved.append((str(item[key]), negated))
                    break
    return resolved


def _resolve_runas_users(
    items: list[dict[str, Any]],
    runas_aliases: Mapping[str, list[dict[str, Any]]],
    *,
    parent_negated: bool = False,
    visited: frozenset[str] = frozenset(),
) -> list[tuple[str, str, bool]]:
    resolved: list[tuple[str, str, bool]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        negated = parent_negated ^ bool(item.get("negated", False))
        if "runasalias" in item:
            alias_name = str(item["runasalias"])
            if alias_name in runas_aliases and alias_name not in visited:
                resolved.extend(
                    _resolve_runas_users(
                        runas_aliases[alias_name],
                        runas_aliases,
                        parent_negated=negated,
                        visited=visited | {alias_name},
                    )
                )
            else:
                resolved.append(("other", alias_name, negated))
        elif "username" in item:
            resolved.append(("username", str(item["username"]), negated))
        elif "usergroup" in item:
            resolved.append(("usergroup", str(item["usergroup"]), negated))
        elif "userid" in item:
            resolved.append(("userid", str(item["userid"]), negated))
    return resolved


def _cmnd_spec_runs_as_root(
    cmnd_spec: dict[str, Any],
    runas_aliases: Mapping[str, list[dict[str, Any]]],
) -> bool:
    raw_users = cmnd_spec.get("runasusers")
    raw_groups = cmnd_spec.get("runasgroups")
    if not raw_users:
        # Omitting both runas user and group defaults to root; (:group) alone runs as caller.
        return not raw_groups
    if not isinstance(raw_users, list):
        return False
    resolved = _resolve_runas_users(raw_users, runas_aliases)
    for kind, value, negated in resolved:
        if negated:
            continue
        if kind == "username" and value in {"root", "ALL", "#0"}:
            return True
        if kind == "userid" and value in {"0", "#0"}:
            return True
    return False


def _resolve_commands(
    items: list[dict[str, Any]],
    cmnd_aliases: Mapping[str, list[dict[str, Any]]],
    *,
    parent_negated: bool = False,
    via_alias: str | None = None,
    visited: frozenset[str] = frozenset(),
) -> list[ResolvedCommand]:
    resolved: list[ResolvedCommand] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        negated = parent_negated ^ bool(item.get("negated", False))
        if "cmndalias" in item:
            alias_name = str(item["cmndalias"])
            if alias_name in cmnd_aliases and alias_name not in visited:
                resolved.extend(
                    _resolve_commands(
                        cmnd_aliases[alias_name],
                        cmnd_aliases,
                        parent_negated=negated,
                        via_alias=via_alias or alias_name,
                        visited=visited | {alias_name},
                    )
                )
            else:
                resolved.append(ResolvedCommand(alias_name, negated, via_alias))
        elif "command" in item:
            resolved.append(ResolvedCommand(str(item["command"]), negated, via_alias))
    return resolved


def _resolve_binding_entries(
    binding: list[dict[str, Any]],
    user_aliases: Mapping[str, list[dict[str, Any]]],
    host_aliases: Mapping[str, list[dict[str, Any]]],
    runas_aliases: Mapping[str, list[dict[str, Any]]],
    cmnd_aliases: Mapping[str, list[dict[str, Any]]],
) -> list[tuple[str, str, bool]]:
    entries: list[tuple[str, str, bool]] = []
    for item in binding:
        if not isinstance(item, dict):
            continue
        negated = bool(item.get("negated", False))
        if "useralias" in item:
            for p in _resolve_user_list([item], user_aliases):
                entries.append((p.kind, p.name, p.negated))
        elif "hostalias" in item:
            for h_name, h_neg in _resolve_host_list([item], host_aliases):
                entries.append(("hostname", h_name, h_neg))
        elif "runasalias" in item:
            for r_kind, r_val, r_neg in _resolve_runas_users([item], runas_aliases):
                entries.append((f"runas_{r_kind}", r_val, r_neg))
        elif "cmndalias" in item:
            for cmd in _resolve_commands([item], cmnd_aliases):
                entries.append(("command", cmd.command, cmd.negated))
        elif "username" in item:
            entries.append(("username", str(item["username"]), negated))
        elif "usergroup" in item:
            entries.append(("usergroup", str(item["usergroup"]), negated))
        elif "hostname" in item:
            entries.append(("hostname", str(item["hostname"]), negated))
        elif "runasuser" in item:
            entries.append(("runas_username", str(item["runasuser"]), negated))
        elif "command" in item:
            entries.append(("command", str(item["command"]), negated))
    return entries


def _format_binding_display(entries: list[tuple[str, str, bool]]) -> str:
    parts: list[str] = []
    for kind, val, neg in entries:
        prefix = "!" if neg else ""
        if kind == "usergroup":
            parts.append(f"{prefix}%{val}")
        elif kind == "hostname":
            parts.append(f"@{prefix}{val}")
        else:
            parts.append(f"{prefix}{val}")
    return ", ".join(parts) or "bound"


def _apply_list_option(current: list[str], opt: dict[str, Any], key: str) -> list[str]:
    raw_values = opt.get(key)
    values: list[str]
    if isinstance(raw_values, list):
        values = [str(v).strip() for v in raw_values if str(v).strip()]
    elif isinstance(raw_values, str):
        values = [tok for tok in raw_values.split() if tok]
    else:
        return current

    operation = str(opt.get("operation", "list_assign")).lower()
    if operation == "list_add":
        updated = list(current)
        for v in values:
            if v not in updated:
                updated.append(v)
        return updated
    if operation == "list_remove":
        remove_set = set(values)
        return [v for v in current if v not in remove_set]
    return list(dict.fromkeys(values))


def _evaluate_defaults(
    defaults_list: list[dict[str, Any]],
    user_aliases: Mapping[str, list[dict[str, Any]]],
    host_aliases: Mapping[str, list[dict[str, Any]]],
    runas_aliases: Mapping[str, list[dict[str, Any]]],
    cmnd_aliases: Mapping[str, list[dict[str, Any]]],
) -> tuple[bool | None, list[str], bool | None, list[_BindingState]]:
    global_env_reset: bool | None = None
    global_env_keep: list[str] = []
    global_authenticate: bool | None = None
    bound_states: dict[tuple[tuple[str, str, bool], ...], _BindingState] = {}

    for entry in defaults_list:
        if not isinstance(entry, dict):
            continue
        options = entry.get("Options")
        if not isinstance(options, list):
            continue
        raw_binding = entry.get("Binding")

        state: _BindingState | None = None
        if isinstance(raw_binding, list) and len(raw_binding) > 0:
            resolved_entries = _resolve_binding_entries(
                raw_binding, user_aliases, host_aliases, runas_aliases, cmnd_aliases
            )
            key = tuple(resolved_entries)
            if key not in bound_states:
                bound_states[key] = _BindingState(
                    key=key,
                    entries=resolved_entries,
                    display=_format_binding_display(resolved_entries),
                )
            state = bound_states[key]

        for opt in options:
            if not isinstance(opt, dict):
                continue
            if "env_reset" in opt and isinstance(opt["env_reset"], bool):
                if state is None:
                    global_env_reset = opt["env_reset"]
                else:
                    state.env_reset = opt["env_reset"]
            if "env_keep" in opt:
                if state is None:
                    global_env_keep = _apply_list_option(global_env_keep, opt, "env_keep")
                else:
                    state.env_keep = _apply_list_option(state.env_keep, opt, "env_keep")
            if "authenticate" in opt and isinstance(opt["authenticate"], bool):
                if state is None:
                    global_authenticate = opt["authenticate"]
                else:
                    state.authenticate = opt["authenticate"]

    return global_env_reset, global_env_keep, global_authenticate, list(bound_states.values())


def _binding_applies_to_spec(
    ctx: SystemContext,
    binding: _BindingState,
    principal: Principal,
    hosts: list[tuple[str, bool]],
    command: str,
) -> bool:
    for kind, val, negated in binding.entries:
        if negated:
            continue
        if kind == "username":
            if principal.name == "ALL":
                return True
            if principal.kind == "username" and principal.name == val:
                return True
            if principal.kind == "usergroup":
                # On Linux, user `deploy` commonly holds primary group `%deploy`,
                # so `Defaults:deploy !authenticate` applies when that user invokes `%deploy`.
                if principal.name == val:
                    return True
                groups = ctx.get_user_groups(val)
                if groups and principal.name in groups:
                    return True
        elif kind == "usergroup":
            if principal.name == "ALL":
                return True
            if principal.kind == "usergroup" and principal.name == val:
                return True
            if principal.kind == "username":
                if principal.name == val:
                    return True
                groups = ctx.get_user_groups(principal.name)
                if groups and val in groups:
                    return True
        elif kind == "hostname":
            if val == "ALL":
                return True
            if any((not h_neg) and h_name in {"ALL", val} for h_name, h_neg in hosts):
                return True
        elif kind == "command" and (val == "ALL" or val == command):
            return True
    return False


def _extract_rule_principals_from_text(content: str) -> set[str]:
    principals: set[str] = set()
    for line in _logical_sudoers_lines(content):
        if _DEFAULTS_LINE_RE.match(line) or _ALIAS_LINE_RE.match(line):
            continue
        match = _RULE_LINE_RE.match(line)
        if not match:
            continue
        raw_principal = match.group("principal").strip()
        for tok in raw_principal.split(","):
            cleaned = tok.strip()
            if cleaned:
                principals.add(cleaned)
    return principals


def _logical_sudoers_lines(content: str) -> list[str]:
    lines: list[str] = []
    buffer = ""
    for raw in content.splitlines():
        stripped = raw.strip()
        if not buffer and (not stripped or stripped.startswith("#") or stripped.startswith("@")):
            continue
        if raw.rstrip().endswith("\\"):
            buffer += raw.rstrip()[:-1].strip() + " "
            continue
        combined = (buffer + stripped).strip()
        buffer = ""
        if combined and not combined.startswith("#") and not combined.startswith("@"):
            lines.append(combined)
    if buffer.strip() and not buffer.strip().startswith("#"):
        lines.append(buffer.strip())
    return lines


def _is_uid0_principal(ctx: SystemContext, principal: Principal) -> bool:
    """Return True for root, #0, or any non-group user principal resolving to UID 0."""
    if principal.kind in {"usergroup", "netgroup"}:
        return False
    if principal.kind == "userid":
        return principal.name in {"#0", "0"}
    if principal.kind == "username":
        if principal.name in {"root", "#0"}:
            return True
        return ctx.get_user_uid(principal.name) == 0
    return False


def _is_uid0_principal_token(ctx: SystemContext, token: str) -> bool:
    """Return True when a raw sudoers/group user token denotes a UID 0 user (never a group)."""
    cleaned = token.strip()
    if not cleaned or cleaned.startswith(("%", "+", "!")) or cleaned.upper() == "ALL":
        return False
    if cleaned in {"root", "#0"}:
        return True
    return ctx.get_user_uid(cleaned) == 0


def _collect_docker_group_members(ctx: SystemContext) -> tuple[list[str], list[str]]:
    """Return (non_uid0_members, ignored_uid0_members) for the docker group."""
    res = ctx.run_command(["getent", "group", "docker"])
    if res.not_found or res.returncode != 0:
        return [], []
    members: list[str] = []
    ignored_uid0: list[str] = []
    for raw_line in res.stdout.splitlines():
        parts = raw_line.strip().split(":")
        if len(parts) < 4 or parts[0] != "docker":
            continue
        for member in parts[3].split(","):
            cleaned = member.strip()
            if not cleaned:
                continue
            if _is_uid0_principal_token(ctx, cleaned):
                if cleaned not in ignored_uid0:
                    ignored_uid0.append(cleaned)
            elif cleaned not in members:
                members.append(cleaned)
    return members, ignored_uid0


def _iter_path_and_parents(path: str) -> list[str]:
    cleaned = path.strip()
    if not cleaned.startswith("/"):
        return []
    normalized = posixpath.normpath(cleaned)
    chain: list[str] = []
    current = normalized
    while True:
        chain.append(current)
        if current == "/":
            break
        parent = posixpath.dirname(current)
        if parent == current:
            break
        current = parent
    return chain


def _describe_unsafe_target_stat(st: FileStat) -> list[str]:
    reasons: list[str] = []
    if st.uid != 0:
        reasons.append("owned by non-root")
    if (st.mode & 0o002) != 0:
        reasons.append("writable by others")
    if (st.mode & 0o020) != 0:
        reasons.append("writable by group")
    return reasons


def _can_stat_fixed_script(ctx: SystemContext, script_path: str) -> bool:
    cleaned = script_path.strip()
    if not cleaned.startswith("/"):
        return False
    return ctx.stat(posixpath.normpath(cleaned)) is not None


def _check_writable_sudo_target(
    ctx: SystemContext,
    target_path: str,
    *,
    principal: str,
    command: str,
    nopasswd: bool,
    nopasswd_sources: list[str],
    via_interpreter: str | None = None,
    source_file: str | None = None,
) -> list[dict[str, Any]]:
    cleaned = target_path.strip()
    if not cleaned or cleaned.upper() == "ALL" or PurePosixPath(cleaned).name == "sudoedit":
        return []
    chain = _iter_path_and_parents(cleaned)
    if not chain:
        return []

    norm_target = chain[0]
    severity: Severity = "critical" if nopasswd else "high"
    pw_suffix = " with NOPASSWD" if nopasswd else ""
    issues: list[dict[str, Any]] = []

    for checked_path in chain:
        st = ctx.stat(checked_path)
        if st is None:
            continue
        reasons = _describe_unsafe_target_stat(st)
        if not reasons:
            continue
        mode_str = f"{st.mode:04o}"
        if checked_path == norm_target:
            target_ref = "it" if via_interpreter is None else f"it via {via_interpreter}"
        else:
            target_ref = (
                norm_target if via_interpreter is None else f"{norm_target} via {via_interpreter}"
            )
        detail = (
            f"{checked_path} (owner uid {st.uid}, mode {mode_str}) is {', '.join(reasons)}; "
            f"{principal} runs {target_ref} as root{pw_suffix}"
        )
        payload: dict[str, Any] = {
            "kind": "writable_sudo_target",
            "severity": severity,
            "principal": principal,
            "command": command,
            "target_path": norm_target,
            "path": checked_path,
            "uid": st.uid,
            "mode": mode_str,
            "reasons": reasons,
            "nopasswd": nopasswd,
            "nopasswd_sources": list(nopasswd_sources),
            "detail": detail,
        }
        if via_interpreter is not None:
            payload["via_interpreter"] = via_interpreter
        if source_file is not None:
            payload["source_file"] = source_file
        issues.append(payload)

    return issues


def _check_sudoers_file_permissions(ctx: SystemContext) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    targets: list[tuple[str, bool]] = [
        (SUDOERS_PATH, False),
        (SUDOERS_D_DIR, True),
    ]
    for name in ctx.list_dir(SUDOERS_D_DIR):
        if _is_ignored_sudoers_d_name(name):
            continue
        full = f"{SUDOERS_D_DIR}/{name}"
        targets.append((full, ctx.is_dir(full)))

    for path, is_dir in targets:
        st = ctx.stat(path)
        if st is None:
            continue
        bad_owner = st.uid != 0
        bad_mode = (st.mode & _GROUP_WORLD_WRITE_MASK) != 0
        if bad_owner or bad_mode:
            reasons: list[str] = []
            if bad_owner:
                reasons.append(f"owner uid={st.uid} (expected 0/root)")
            if bad_mode:
                reasons.append(f"group/world writable mode=0o{st.mode:04o}")
            issues.append(
                {
                    "kind": "sudoers_file_permissions",
                    "severity": "high",
                    "path": path,
                    "is_dir": is_dir,
                    "uid": st.uid,
                    "mode": f"0o{st.mode:04o}",
                    "reasons": reasons,
                    "detail": f"{path}: {'; '.join(reasons)}",
                }
            )
    return issues


def _inspect_cloud_init_attribution(
    ctx: SystemContext,
) -> tuple[set[str], set[str], bool]:
    """Return (cloud_init_principals, other_file_principals, other_files_unverifiable)."""
    ci_text, _ = ctx.read_file_with_error(CLOUD_INIT_SUDOERS_PATH)
    if not ci_text:
        return set(), set(), False
    cloud_init_principals = _extract_rule_principals_from_text(ci_text)
    if not cloud_init_principals:
        return set(), set(), False

    other_principals: set[str] = set()
    unverifiable = False

    sudoers_text, sudoers_err = ctx.read_file_with_error(SUDOERS_PATH)
    if sudoers_text is not None:
        other_principals.update(_extract_rule_principals_from_text(sudoers_text))
    elif sudoers_err in {"permission_denied", "not_found"}:
        unverifiable = True

    for name in ctx.list_dir(SUDOERS_D_DIR):
        if _is_ignored_sudoers_d_name(name):
            continue
        full = f"{SUDOERS_D_DIR}/{name}"
        if full == CLOUD_INIT_SUDOERS_PATH:
            continue
        text, err = ctx.read_file_with_error(full)
        if text is not None:
            other_principals.update(_extract_rule_principals_from_text(text))
        elif err == "permission_denied":
            unverifiable = True

    return cloud_init_principals, other_principals, unverifiable


def _fallback_runas_allows_root(runas_spec: str | None) -> bool:
    if runas_spec is None:
        return True
    cleaned = runas_spec.strip()
    if not cleaned:
        return True
    user_part, sep, _ = cleaned.partition(":")
    user_part = user_part.strip()
    if sep and not user_part:
        return False
    tokens = [tok.strip() for tok in user_part.split(",") if tok.strip()]
    return any(tok in {"root", "ALL", "#0"} for tok in tokens)


def _fallback_scan_sudoers(
    ctx: SystemContext,
    gtfobins: list[GtfobinsEntry],
) -> tuple[list[dict[str, Any]], list[str], list[str], bool, list[str]]:
    """Limited line scan when cvtsudoers is missing (NOPASSWD ALL, GTFOBins, !env_reset)."""
    issues: list[dict[str, Any]] = []
    skipped_files: list[str] = []
    permission_notes: list[str] = []
    permission_degraded = False
    ignored_uid0: list[str] = []

    scan_paths: list[str] = [SUDOERS_PATH]
    for name in ctx.list_dir(SUDOERS_D_DIR):
        if _is_ignored_sudoers_d_name(name):
            skipped_files.append(f"{SUDOERS_D_DIR}/{name}")
            continue
        scan_paths.append(f"{SUDOERS_D_DIR}/{name}")

    readable_any = False
    for path in scan_paths:
        content, err = ctx.read_file_with_error(path)
        if content is None:
            if err == "permission_denied":
                if path == SUDOERS_PATH:
                    permission_degraded = True
                else:
                    permission_notes.append(
                        t("rules.sudoers_audit.permission_note_partial_file_unreadable", path=path)
                    )
            continue

        readable_any = True
        for line in _logical_sudoers_lines(content):
            defaults_match = _DEFAULTS_LINE_RE.match(line)
            if defaults_match:
                rest = defaults_match.group("rest")
                tokens = [tok.strip(",") for tok in rest.split()]
                if "!env_reset" in tokens:
                    issues.append(
                        {
                            "kind": "env_reset_disabled",
                            "severity": "high",
                            "scope": path,
                            "source_file": path,
                            "detail": f"Defaults !env_reset in {path}",
                        }
                    )
                continue

            if _ALIAS_LINE_RE.match(line):
                continue

            rule_match = _RULE_LINE_RE.match(line)
            if not rule_match:
                continue

            raw_principal = rule_match.group("principal").strip()
            principal_tokens = [tok.strip() for tok in raw_principal.split(",") if tok.strip()]
            active_principals: list[str] = []
            for ptok in principal_tokens:
                if _is_uid0_principal_token(ctx, ptok):
                    if ptok not in ignored_uid0:
                        ignored_uid0.append(ptok)
                else:
                    active_principals.append(ptok)
            if not active_principals:
                continue
            principal = ",".join(active_principals)
            rhs = rule_match.group("rhs").strip()

            runas_spec: str | None = None
            runas_match = _RUNAS_PREFIX_RE.match(rhs)
            if runas_match:
                runas_spec = runas_match.group("runas")
                rhs = runas_match.group("rest").strip()

            runs_as_root = _fallback_runas_allows_root(runas_spec)
            nopasswd = False
            for raw_item in rhs.split(","):
                item = raw_item.strip()
                while True:
                    tag_match = _TAG_PREFIX_RE.match(item)
                    if not tag_match:
                        break
                    tag = tag_match.group("tag")
                    if tag == "NOPASSWD":
                        nopasswd = True
                    elif tag == "PASSWD":
                        nopasswd = False
                    item = tag_match.group("rest").strip()

                if not item or item.startswith("!"):
                    continue

                binary, args = _split_command_and_args(item)
                if binary.upper() == "ALL" and not args:
                    if nopasswd and runs_as_root:
                        issues.append(
                            {
                                "kind": "nopasswd_all",
                                "severity": "high",
                                "principal": principal,
                                "command": "ALL",
                                "nopasswd": True,
                                "nopasswd_sources": ["cmnd_spec"],
                                "source_file": path,
                                "detail": f"{principal} has NOPASSWD: ALL in {path}",
                            }
                        )
                    continue

                if not runs_as_root:
                    continue

                issues.extend(
                    _check_writable_sudo_target(
                        ctx,
                        binary,
                        principal=principal,
                        command=item,
                        nopasswd=nopasswd,
                        nopasswd_sources=["cmnd_spec"] if nopasswd else [],
                        source_file=path,
                    )
                )

                gtfo, fixed_script = evaluate_gtfobins_command(binary, args, gtfobins)
                if gtfo is not None:
                    sev: Severity = "critical" if nopasswd else "high"
                    base = PurePosixPath(binary).name
                    script_note = (
                        t(
                            "rules.sudoers_audit.interpreter_script_note",
                            script=fixed_script,
                            binary=base,
                            principal=principal,
                        )
                        if fixed_script and not _can_stat_fixed_script(ctx, fixed_script)
                        else None
                    )
                    detail = (
                        f"{principal} can run {base} ({gtfo.reason}) "
                        f"as root{' with NOPASSWD' if nopasswd else ''} in {path}"
                    )
                    if script_note:
                        detail = f"{detail}; {script_note}"
                    issue_payload: dict[str, Any] = {
                        "kind": "gtfobins_sudo",
                        "severity": sev,
                        "principal": principal,
                        "binary": base,
                        "command": item,
                        "reason": gtfo.reason,
                        "mode": gtfo.mode,
                        "nopasswd": nopasswd,
                        "nopasswd_sources": ["cmnd_spec"] if nopasswd else [],
                        "source_file": path,
                        "detail": detail,
                    }
                    if fixed_script:
                        issue_payload["fixed_script"] = fixed_script
                        if script_note:
                            issue_payload["script_note"] = script_note
                    issues.append(issue_payload)
                    if fixed_script:
                        issues.extend(
                            _check_writable_sudo_target(
                                ctx,
                                fixed_script,
                                principal=principal,
                                command=item,
                                nopasswd=nopasswd,
                                nopasswd_sources=["cmnd_spec"] if nopasswd else [],
                                via_interpreter=base,
                                source_file=path,
                            )
                        )

    if readable_any:
        permission_notes.insert(0, t("rules.sudoers_audit.permission_note_partial_fallback"))
    elif not ctx.host.is_root:
        permission_degraded = True

    return issues, skipped_files, permission_notes, permission_degraded, ignored_uid0


def _analyze_cvtsudoers_json(
    ctx: SystemContext,
    data: dict[str, Any],
    gtfobins: list[GtfobinsEntry],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Analyze parsed cvtsudoers JSON into (issues, nopasswd_defaults_bindings, ignored_uid0)."""
    raw_user_aliases = data.get("User_Aliases")
    user_aliases: dict[str, list[dict[str, Any]]] = (
        raw_user_aliases if isinstance(raw_user_aliases, dict) else {}
    )
    raw_host_aliases = data.get("Host_Aliases")
    host_aliases: dict[str, list[dict[str, Any]]] = (
        raw_host_aliases if isinstance(raw_host_aliases, dict) else {}
    )
    raw_runas_aliases = data.get("Runas_Aliases")
    runas_aliases: dict[str, list[dict[str, Any]]] = (
        raw_runas_aliases if isinstance(raw_runas_aliases, dict) else {}
    )
    raw_cmnd_aliases = data.get("Command_Aliases")
    cmnd_aliases: dict[str, list[dict[str, Any]]] = (
        raw_cmnd_aliases if isinstance(raw_cmnd_aliases, dict) else {}
    )
    raw_defaults = data.get("Defaults")
    defaults_list: list[dict[str, Any]] = raw_defaults if isinstance(raw_defaults, list) else []
    raw_user_specs = data.get("User_Specs")
    user_specs: list[dict[str, Any]] = raw_user_specs if isinstance(raw_user_specs, list) else []

    issues: list[dict[str, Any]] = []

    global_env_reset, global_env_keep, global_authenticate, bound_states = _evaluate_defaults(
        defaults_list, user_aliases, host_aliases, runas_aliases, cmnd_aliases
    )

    if global_env_reset is False:
        issues.append(
            {
                "kind": "env_reset_disabled",
                "severity": "high",
                "scope": "global",
                "detail": "Defaults !env_reset disables environment sanitization globally",
            }
        )

    risky_global_keep = [var for var in global_env_keep if var in RISKY_ENV_KEEP_VARS]
    if risky_global_keep:
        issues.append(
            {
                "kind": "risky_env_keep",
                "severity": "high",
                "scope": "global",
                "variables": risky_global_keep,
                "detail": (
                    f"Defaults env_keep retains risky variable(s): {', '.join(risky_global_keep)}"
                ),
            }
        )

    active_nopasswd_bindings: list[_BindingState] = []
    nopasswd_binding_meta: list[dict[str, Any]] = []
    for bstate in bound_states:
        if bstate.env_reset is False:
            issues.append(
                {
                    "kind": "env_reset_disabled",
                    "severity": "high",
                    "scope": bstate.display,
                    "detail": (
                        f"Defaults:{bstate.display} !env_reset disables environment sanitization"
                    ),
                }
            )
        risky_bound_keep = [var for var in bstate.env_keep if var in RISKY_ENV_KEEP_VARS]
        if risky_bound_keep:
            issues.append(
                {
                    "kind": "risky_env_keep",
                    "severity": "high",
                    "scope": bstate.display,
                    "variables": risky_bound_keep,
                    "detail": (
                        f"Defaults:{bstate.display} env_keep retains risky variable(s): "
                        f"{', '.join(risky_bound_keep)}"
                    ),
                }
            )
        if bstate.authenticate is False:
            active_nopasswd_bindings.append(bstate)
            nopasswd_binding_meta.append(
                {
                    "binding": bstate.display,
                    "entries": [
                        {"kind": k, "value": v, "negated": neg} for k, v, neg in bstate.entries
                    ],
                }
            )

    principals_with_all: set[str] = set()
    negated_commands: list[tuple[str, str]] = []
    ignored_uid0: list[str] = []

    for spec in user_specs:
        if not isinstance(spec, dict):
            continue
        raw_users = spec.get("User_List")
        raw_hosts = spec.get("Host_List")
        raw_cmnd_specs = spec.get("Cmnd_Specs")
        if not isinstance(raw_users, list) or not isinstance(raw_cmnd_specs, list):
            continue

        principals = _resolve_user_list(raw_users, user_aliases)
        hosts = (
            _resolve_host_list(raw_hosts, host_aliases)
            if isinstance(raw_hosts, list)
            else [("ALL", False)]
        )

        for cmnd_spec in raw_cmnd_specs:
            if not isinstance(cmnd_spec, dict):
                continue
            raw_commands = cmnd_spec.get("Commands")
            if not isinstance(raw_commands, list):
                continue

            options = cmnd_spec.get("Options")
            opt_list = options if isinstance(options, list) else []
            spec_auth_false = any(
                isinstance(opt, dict) and opt.get("authenticate") is False for opt in opt_list
            )
            spec_auth_true = any(
                isinstance(opt, dict) and opt.get("authenticate") is True for opt in opt_list
            )

            runs_as_root = _cmnd_spec_runs_as_root(cmnd_spec, runas_aliases)
            resolved_commands = _resolve_commands(raw_commands, cmnd_aliases)

            for principal in principals:
                if principal.negated:
                    continue
                if _is_uid0_principal(ctx, principal):
                    if principal.display not in ignored_uid0:
                        ignored_uid0.append(principal.display)
                    continue

                for rcmd in resolved_commands:
                    if rcmd.negated:
                        negated_commands.append((principal.display, rcmd.command))
                        continue

                    nopasswd_sources: list[str] = []
                    if spec_auth_false:
                        nopasswd_sources.append("cmnd_spec")
                    if not spec_auth_true:
                        if global_authenticate is False:
                            nopasswd_sources.append("defaults_global")
                        for bstate in active_nopasswd_bindings:
                            if (
                                _binding_applies_to_spec(
                                    ctx, bstate, principal, hosts, rcmd.command
                                )
                                and "defaults_binding" not in nopasswd_sources
                            ):
                                nopasswd_sources.append("defaults_binding")
                    nopasswd = bool(nopasswd_sources)

                    binary, args = _split_command_and_args(rcmd.command)

                    if binary.upper() == "ALL" and not args:
                        if runs_as_root:
                            principals_with_all.add(principal.display)
                            if nopasswd:
                                issues.append(
                                    {
                                        "kind": "nopasswd_all",
                                        "severity": "high",
                                        "principal": principal.display,
                                        "command": "ALL",
                                        "nopasswd": True,
                                        "nopasswd_sources": nopasswd_sources,
                                        "detail": (
                                            f"{principal.display} has NOPASSWD: ALL "
                                            f"(via {', '.join(nopasswd_sources)})"
                                        ),
                                    }
                                )
                        continue

                    if runs_as_root:
                        issues.extend(
                            _check_writable_sudo_target(
                                ctx,
                                binary,
                                principal=principal.display,
                                command=rcmd.command,
                                nopasswd=nopasswd,
                                nopasswd_sources=nopasswd_sources,
                            )
                        )
                        gtfo, fixed_script = evaluate_gtfobins_command(binary, args, gtfobins)
                        if gtfo is not None:
                            sev: Severity = "critical" if nopasswd else "high"
                            base = PurePosixPath(binary).name
                            via_note = f" (via alias {rcmd.via_alias})" if rcmd.via_alias else ""
                            pw_note = (
                                f" with NOPASSWD ({', '.join(nopasswd_sources)})"
                                if nopasswd
                                else ""
                            )
                            script_note = (
                                t(
                                    "rules.sudoers_audit.interpreter_script_note",
                                    script=fixed_script,
                                    binary=base,
                                    principal=principal.display,
                                )
                                if fixed_script and not _can_stat_fixed_script(ctx, fixed_script)
                                else None
                            )
                            detail = (
                                f"{principal.display} can run {base} ({gtfo.reason}) "
                                f"as root{pw_note}{via_note}"
                            )
                            if script_note:
                                detail = f"{detail}; {script_note}"
                            gtfo_issue: dict[str, Any] = {
                                "kind": "gtfobins_sudo",
                                "severity": sev,
                                "principal": principal.display,
                                "binary": base,
                                "command": rcmd.command,
                                "reason": gtfo.reason,
                                "mode": gtfo.mode,
                                "nopasswd": nopasswd,
                                "nopasswd_sources": nopasswd_sources,
                                "via_alias": rcmd.via_alias,
                                "detail": detail,
                            }
                            if fixed_script:
                                gtfo_issue["fixed_script"] = fixed_script
                                if script_note:
                                    gtfo_issue["script_note"] = script_note
                            issues.append(gtfo_issue)
                            if fixed_script:
                                issues.extend(
                                    _check_writable_sudo_target(
                                        ctx,
                                        fixed_script,
                                        principal=principal.display,
                                        command=rcmd.command,
                                        nopasswd=nopasswd,
                                        nopasswd_sources=nopasswd_sources,
                                        via_interpreter=base,
                                    )
                                )

                    if _has_argument_wildcard(args):
                        issues.append(
                            {
                                "kind": "argument_wildcard",
                                "severity": "medium",
                                "principal": principal.display,
                                "command": rcmd.command,
                                "arguments": args,
                                "detail": (
                                    f"{principal.display} command `{rcmd.command}` "
                                    "contains argument wildcard(s)"
                                ),
                            }
                        )

    seen_negations: set[tuple[str, str]] = set()
    for principal_display, cmd in negated_commands:
        if (principal_display, cmd) in seen_negations:
            continue
        if principal_display in principals_with_all or "ALL" in principals_with_all:
            seen_negations.add((principal_display, cmd))
            issues.append(
                {
                    "kind": "ineffective_negation",
                    "severity": "info",
                    "principal": principal_display,
                    "command": cmd,
                    "detail": (
                        f"Negated command `!{cmd}` for {principal_display} is ineffective "
                        "because ALL is also granted to the same principal"
                    ),
                }
            )

    return issues, nopasswd_binding_meta, ignored_uid0


def _collect_sudoers_related_paths(
    ctx: SystemContext,
    issues: list[dict[str, Any]],
    *,
    permission_degraded: bool,
    parse_source: str,
) -> list[str]:
    """Return only sudoers files that hold an issue (excluding comment-only or clean files)."""
    paths: set[str] = set()
    if permission_degraded:
        paths.add(SUDOERS_PATH)

    candidate_files: list[str] = [SUDOERS_PATH]
    for name in ctx.list_dir(SUDOERS_D_DIR):
        if _is_ignored_sudoers_d_name(name):
            continue
        full = f"{SUDOERS_D_DIR}/{name}"
        if not ctx.is_dir(full) and full not in candidate_files:
            candidate_files.append(full)

    file_lines: dict[str, list[str]] = {}
    file_principals: dict[str, set[str]] = {}
    file_defaults_lines: dict[str, list[str]] = {}
    principal_to_aliases: dict[str, set[str]] = {}

    for path in candidate_files:
        text, _ = ctx.read_file_with_error(path)
        if text is None:
            continue
        lines = _logical_sudoers_lines(text)
        if not lines:
            continue
        file_lines[path] = lines
        principals_in_file: set[str] = set()
        defaults_in_file: list[str] = []
        for line in lines:
            if _DEFAULTS_LINE_RE.match(line):
                defaults_in_file.append(line)
                bind_m = _DEFAULTS_BINDING_RE.match(line)
                if bind_m:
                    for tok in bind_m.group(1).split(","):
                        cleaned = tok.strip()
                        if cleaned:
                            principals_in_file.add(cleaned)
                continue
            ua_m = _USER_ALIAS_RE.match(line)
            if ua_m:
                alias_name = ua_m.group(1).strip()
                for member in ua_m.group(2).split(","):
                    cleaned = member.strip()
                    if cleaned:
                        principal_to_aliases.setdefault(cleaned, set()).add(alias_name)
                continue
            if _ALIAS_LINE_RE.match(line):
                continue
            rule_m = _RULE_LINE_RE.match(line)
            if rule_m:
                for tok in rule_m.group("principal").split(","):
                    cleaned = tok.strip()
                    if cleaned:
                        principals_in_file.add(cleaned)
        file_principals[path] = principals_in_file
        file_defaults_lines[path] = defaults_in_file

    def _files_for_principal(principal: str) -> set[str]:
        targets = {principal} | principal_to_aliases.get(principal, set())
        return {path for path, pset in file_principals.items() if pset & targets}

    def _files_for_defaults(predicate: Callable[[str], bool]) -> set[str]:
        return {
            path
            for path, dlines in file_defaults_lines.items()
            if any(predicate(line) for line in dlines)
        }

    has_unattributed_sudoers_issue = False
    for issue in issues:
        kind = str(issue.get("kind", ""))
        if kind == "docker_group_members":
            continue
        if kind == "syntax_error":
            err_file = issue.get("file")
            if isinstance(err_file, str) and err_file.startswith("/"):
                paths.add(err_file)
            continue
        if kind == "sudoers_file_permissions":
            if not issue.get("is_dir"):
                perm_path = issue.get("path")
                if isinstance(perm_path, str) and perm_path.startswith("/"):
                    paths.add(perm_path)
            continue

        matched_issue: set[str] = set()
        src_file = issue.get("source_file")
        if isinstance(src_file, str) and src_file.startswith("/"):
            matched_issue.add(src_file)

        if not matched_issue or issue.get("attribution_uncertain"):
            if kind == "env_reset_disabled":
                matched_issue.update(_files_for_defaults(lambda ln: "!env_reset" in ln))
            elif kind == "risky_env_keep":
                risky_vars = [str(v) for v in issue.get("variables", [])]
                matched_issue.update(
                    _files_for_defaults(
                        lambda ln, rv=risky_vars: (
                            "env_keep" in ln and (not rv or any(v in ln for v in rv))
                        )
                    )
                )
            else:
                principal = issue.get("principal")
                if isinstance(principal, str) and principal:
                    matched_issue.update(_files_for_principal(principal))
                    cmd_raw = issue.get("command")
                    if not matched_issue and isinstance(cmd_raw, str):
                        cmd_bin, _ = _split_command_and_args(cmd_raw)
                        if cmd_bin and cmd_bin.upper() != "ALL":
                            for path, lines in file_lines.items():
                                if any(cmd_bin in ln for ln in lines):
                                    matched_issue.add(path)

        if matched_issue:
            paths.update(matched_issue)
        else:
            has_unattributed_sudoers_issue = True

    if has_unattributed_sudoers_issue and parse_source == "cvtsudoers":
        paths.add(SUDOERS_PATH)

    return sorted(paths)


class SudoersAuditRule(BaseRule):
    """Audit /etc/sudoers, /etc/sudoers.d/*, and docker group membership (read-only in v0.1)."""

    rule_id: ClassVar[str] = "system.sudoers_audit"
    layer: ClassVar[Layer] = "system"
    severity: ClassVar[Severity] = "high"
    mitre_attack: ClassVar[list[str]] = ["T1548.003"]
    requires_deadman_switch: ClassVar[bool] = False
    blast_radius: ClassVar[BlastRadius] = BlastRadius(
        restarts_services=[],
        disrupts_active_sessions=False,
        risk_level="medium",
        notes_key="rules.sudoers_audit.blast_radius",
    )

    def __init__(self) -> None:
        self._last_ignored_uid0: list[str] = []

    def scan_notes(self) -> list[str]:
        if not self._last_ignored_uid0:
            return []
        return [
            t(
                "rules.sudoers_audit.ignored_uid0_note",
                principals=", ".join(self._last_ignored_uid0),
            )
        ]

    def detect(self, ctx: SystemContext) -> Finding | None:
        self._last_ignored_uid0 = []
        gtfobins = load_gtfobins_sudo(ctx)
        issues: list[dict[str, Any]] = []
        permission_notes: list[str] = []
        skipped_files: list[str] = []
        nopasswd_defaults_bindings: list[dict[str, Any]] = []
        ignored_uid0: list[str] = []
        parse_source = "cvtsudoers"
        partial_results = False
        permission_degraded = False
        syntax_error_found = False

        cvt_res = ctx.run_command(["cvtsudoers", "-f", "json", SUDOERS_PATH])

        if not cvt_res.not_found and cvt_res.returncode == 0:
            try:
                parsed_json = json.loads(cvt_res.stdout)
            except json.JSONDecodeError:
                parsed_json = None

            if isinstance(parsed_json, dict):
                json_issues, nopasswd_defaults_bindings, json_ignored = _analyze_cvtsudoers_json(
                    ctx, parsed_json, gtfobins
                )
                issues.extend(json_issues)
                ignored_uid0.extend(json_ignored)
            else:
                parse_source = "fallback_scan"
                partial_results = True
                fb_issues, skipped_files, fb_notes, fb_perm, fb_ignored = _fallback_scan_sudoers(
                    ctx, gtfobins
                )
                issues.extend(fb_issues)
                permission_notes.extend(fb_notes)
                ignored_uid0.extend(fb_ignored)
                permission_degraded = permission_degraded or fb_perm
        elif (
            not cvt_res.not_found
            and cvt_res.returncode == 1
            and "syntax error" in cvt_res.stderr.lower()
        ):
            syntax_error_found = True
            extracted = _extract_syntax_error_location(cvt_res.stderr)
            location, err_file, err_line = extracted or (f"{SUDOERS_PATH}:1", SUDOERS_PATH, 1)
            issues.append(
                {
                    "kind": "syntax_error",
                    "severity": "high",
                    "location": location,
                    "file": err_file,
                    "line": err_line,
                    "raw_error": cvt_res.stderr.strip(),
                    "detail": f"sudoers syntax error at {location}",
                }
            )
        elif not cvt_res.not_found and (
            cvt_res.permission_denied or _is_permission_error_output(cvt_res.stderr)
        ):
            parse_source = "unprivileged"
            permission_degraded = True
            permission_notes.append(t("rules.sudoers_audit.permission_note_unreadable"))
        else:
            parse_source = "fallback_scan"
            fb_issues, skipped_files, fb_notes, fb_perm, fb_ignored = _fallback_scan_sudoers(
                ctx, gtfobins
            )
            issues.extend(fb_issues)
            permission_notes.extend(fb_notes)
            ignored_uid0.extend(fb_ignored)
            if fb_perm:
                permission_degraded = True
                permission_notes.append(t("rules.sudoers_audit.permission_note_unreadable"))
            else:
                partial_results = True

        # Independent checks that do not parse broken sudoers files:
        # 1. Ownership and group/world write permissions on sudoers files and /etc/sudoers.d.
        issues.extend(_check_sudoers_file_permissions(ctx))

        # 2. docker group members (root-equivalent, same weight as NOPASSWD: ALL).
        docker_members, docker_ignored_uid0 = _collect_docker_group_members(ctx)
        ignored_uid0.extend(docker_ignored_uid0)
        deduped_ignored_uid0 = list(dict.fromkeys(ignored_uid0))
        self._last_ignored_uid0 = deduped_ignored_uid0
        if docker_members:
            issues.append(
                {
                    "kind": "docker_group_members",
                    "severity": "high",
                    "members": docker_members,
                    "detail": (
                        f"docker group members ({', '.join(docker_members)}) have "
                        "root-equivalent privileges (same weight as NOPASSWD: ALL)"
                    ),
                }
            )

        # 3. Cloud-init origin attribution (/etc/sudoers.d/90-cloud-init-users).
        cloud_init_notes: list[str] = []
        if not syntax_error_found and not permission_degraded:
            ci_principals, other_principals, other_unverifiable = _inspect_cloud_init_attribution(
                ctx
            )
            noted_principals: set[str] = set()
            for issue in issues:
                principal = issue.get("principal")
                if not isinstance(principal, str):
                    continue
                if issue.get("source_file") == CLOUD_INIT_SUDOERS_PATH:
                    note = t(
                        "rules.sudoers_audit.cloud_init_note_attributed",
                        principal=principal,
                    )
                    issue["cloud_init_origin"] = True
                    issue["attribution_uncertain"] = False
                    issue["cloud_init_note"] = note
                    if principal not in noted_principals:
                        noted_principals.add(principal)
                        cloud_init_notes.append(note)
                elif parse_source == "cvtsudoers" and principal in ci_principals:
                    uncertain = (principal in other_principals) or other_unverifiable
                    note = t(
                        (
                            "rules.sudoers_audit.cloud_init_note_uncertain"
                            if uncertain
                            else "rules.sudoers_audit.cloud_init_note_attributed"
                        ),
                        principal=principal,
                    )
                    issue["cloud_init_origin"] = True
                    issue["attribution_uncertain"] = uncertain
                    issue["source_file"] = CLOUD_INIT_SUDOERS_PATH
                    issue["cloud_init_note"] = note
                    if principal not in noted_principals:
                        noted_principals.add(principal)
                        cloud_init_notes.append(note)

        if not issues and not permission_degraded:
            return None

        overall_severity: Severity = "info"
        for issue in issues:
            overall_severity = _max_severity(overall_severity, issue["severity"])

        evidence: list[EvidenceItem] = [
            EvidenceItem(label="parse_source", value=parse_source, source="sudoers_audit")
        ]
        if permission_degraded:
            evidence.append(
                EvidenceItem(
                    label="sudoers_unreadable",
                    value=t("rules.sudoers_audit.permission_note_unreadable"),
                    source=SUDOERS_PATH,
                )
            )
        for idx, issue in enumerate(issues):
            kind = str(issue["kind"])
            label = (
                f"{kind}_{idx + 1}"
                if kind in {"gtfobins_sudo", "argument_wildcard", "writable_sudo_target"}
                else kind
            )
            source = (
                "getent group docker"
                if kind == "docker_group_members"
                else (
                    "stat"
                    if kind in {"sudoers_file_permissions", "writable_sudo_target"}
                    else str(issue.get("source_file") or parse_source)
                )
            )
            evidence.append(
                EvidenceItem(
                    label=label,
                    value=str(issue["detail"]),
                    source=source,
                )
            )
        for ci_note in cloud_init_notes:
            evidence.append(
                EvidenceItem(
                    label="cloud_init_origin",
                    value=ci_note,
                    source=CLOUD_INIT_SUDOERS_PATH,
                )
            )
        if nopasswd_defaults_bindings:
            evidence.append(
                EvidenceItem(
                    label="nopasswd_defaults_bindings",
                    value=[b["binding"] for b in nopasswd_defaults_bindings],
                    source="cvtsudoers",
                )
            )
        if deduped_ignored_uid0:
            evidence.append(
                EvidenceItem(
                    label="ignored_uid0",
                    value=t(
                        "rules.sudoers_audit.ignored_uid0_note",
                        principals=", ".join(deduped_ignored_uid0),
                    ),
                    source="sudoers_audit",
                )
            )

        if permission_degraded and not issues:
            summary = t("rules.sudoers_audit.summary_unprivileged")
        else:
            details = "; ".join(str(issue["detail"]) for issue in issues)
            summary = t(
                "rules.sudoers_audit.summary_issues",
                issue_count=len(issues),
                details=details,
            )
            if permission_degraded:
                summary = f"{summary}; {t('rules.sudoers_audit.summary_unprivileged')}"

        related_paths = _collect_sudoers_related_paths(
            ctx,
            issues,
            permission_degraded=permission_degraded,
            parse_source=parse_source,
        )

        return Finding(
            rule_id=self.rule_id,
            layer=self.layer,
            severity=overall_severity,
            title=t("rules.sudoers_audit.title"),
            summary=summary,
            mitre_attack=list(self.mitre_attack),
            evidence=evidence,
            related_paths=related_paths,
            metadata={
                "parse_source": parse_source,
                "partial_results": partial_results,
                "permission_degraded": permission_degraded,
                "issues": issues,
                "nopasswd_defaults_bindings": nopasswd_defaults_bindings,
                "docker_group_members": docker_members,
                "ignored_uid0": deduped_ignored_uid0,
                "cloud_init_notes": cloud_init_notes,
                "skipped_sudoers_d_files": skipped_files,
            },
            blast_radius=self.blast_radius,
            requires_deadman_switch=self.requires_deadman_switch,
            permission_notes=list(dict.fromkeys(permission_notes)),
        )

    def explain(self, finding: Finding, lang: str = "en") -> Explanation:
        issues: list[dict[str, Any]] = finding.metadata.get("issues", [])
        parse_source: str = str(finding.metadata.get("parse_source", "cvtsudoers"))
        partial_results: bool = bool(finding.metadata.get("partial_results", False))
        permission_degraded: bool = bool(finding.metadata.get("permission_degraded", False))
        cloud_init_notes: list[str] = finding.metadata.get("cloud_init_notes", [])

        extra_parts: list[str] = []
        if partial_results:
            extra_parts.append(t("rules.sudoers_audit.evidence_partial_note", lang=lang))
        if cloud_init_notes:
            extra_parts.append(
                t(
                    "rules.sudoers_audit.evidence_cloud_init_note",
                    lang=lang,
                    notes=" ".join(cloud_init_notes),
                )
            )
        extra = (" " + " ".join(extra_parts)) if extra_parts else ""

        if permission_degraded and not issues:
            evidence_summary = t(
                "rules.sudoers_audit.evidence_summary_unprivileged",
                lang=lang,
                source=parse_source,
                extra=extra,
            )
        else:
            issue_text = "; ".join(str(item["detail"]) for item in issues) or "none"
            evidence_summary = t(
                "rules.sudoers_audit.evidence_summary",
                lang=lang,
                issue_count=len(issues),
                source=parse_source,
                issues=issue_text,
                extra=extra,
            )

        return Explanation(
            rule_id=self.rule_id,
            lang=lang,
            title=t("rules.sudoers_audit.title", lang=lang),
            risk=t("rules.sudoers_audit.risk", lang=lang),
            evidence_summary=evidence_summary,
            remediation_overview=t("rules.sudoers_audit.remediation_overview", lang=lang),
            blast_radius_notes=t(self.blast_radius.notes_key, lang=lang),
            mitre_attack=list(self.mitre_attack),
        )

    def preview(
        self,
        ctx: SystemContext,
        finding: Finding,
        *,
        safety: SafetyManager | None = None,
        watchdog_timeout: int | None = None,
        allow_no_watchdog: bool = False,
    ) -> DiffPreview:
        del safety, watchdog_timeout, allow_no_watchdog
        issues: list[dict[str, Any]] = finding.metadata.get("issues", [])
        permission_degraded: bool = bool(finding.metadata.get("permission_degraded", False))
        warnings: list[str] = []
        validate_targets: list[str] = []

        def _add_validate_target(path: str) -> None:
            if path not in validate_targets:
                validate_targets.append(path)

        for issue in issues:
            kind = str(issue.get("kind", ""))
            source_file = issue.get("source_file")
            if isinstance(source_file, str) and source_file.startswith("/"):
                _add_validate_target(source_file)

            if kind == "syntax_error":
                err_file = str(issue.get("file", SUDOERS_PATH))
                _add_validate_target(err_file)
                warnings.append(
                    t(
                        "rules.sudoers_audit.guidance_syntax_error",
                        location=issue.get("location", f"{SUDOERS_PATH}:1"),
                        path=err_file,
                    )
                )
            elif kind == "nopasswd_all":
                _add_validate_target(SUDOERS_PATH)
                warnings.append(
                    t(
                        "rules.sudoers_audit.guidance_nopasswd_all",
                        principal=issue.get("principal", "user"),
                    )
                )
            elif kind == "gtfobins_sudo":
                _add_validate_target(SUDOERS_PATH)
                binary = str(issue.get("binary", ""))
                if binary in _EDITOR_BINARIES:
                    warnings.append(
                        t(
                            "rules.sudoers_audit.guidance_gtfobins_editor",
                            binary=binary,
                            principal=issue.get("principal", "user"),
                            reason=issue.get("reason", "shell_escape"),
                        )
                    )
                else:
                    warnings.append(
                        t(
                            "rules.sudoers_audit.guidance_gtfobins_generic",
                            binary=binary,
                            principal=issue.get("principal", "user"),
                            reason=issue.get("reason", "shell_escape"),
                            command=issue.get("command", binary),
                        )
                    )
                if issue.get("script_note"):
                    warnings.append(str(issue["script_note"]))
            elif kind == "argument_wildcard":
                _add_validate_target(SUDOERS_PATH)
                warnings.append(
                    t(
                        "rules.sudoers_audit.guidance_argument_wildcard",
                        principal=issue.get("principal", "user"),
                        command=issue.get("command", ""),
                    )
                )
            elif kind == "ineffective_negation":
                _add_validate_target(SUDOERS_PATH)
                warnings.append(
                    t(
                        "rules.sudoers_audit.guidance_ineffective_negation",
                        principal=issue.get("principal", "user"),
                        command=issue.get("command", ""),
                    )
                )
            elif kind == "env_reset_disabled":
                _add_validate_target(SUDOERS_PATH)
                warnings.append(
                    t(
                        "rules.sudoers_audit.guidance_env_reset",
                        scope=issue.get("scope", "global"),
                    )
                )
            elif kind == "risky_env_keep":
                _add_validate_target(SUDOERS_PATH)
                vars_list = issue.get("variables", [])
                warnings.append(
                    t(
                        "rules.sudoers_audit.guidance_env_keep",
                        variables=", ".join(str(v) for v in vars_list),
                        scope=issue.get("scope", "global"),
                    )
                )
            elif kind == "sudoers_file_permissions":
                key = (
                    "rules.sudoers_audit.guidance_file_permissions_dir"
                    if issue.get("is_dir")
                    else "rules.sudoers_audit.guidance_file_permissions_file"
                )
                warnings.append(
                    t(
                        key,
                        path=issue.get("path", SUDOERS_PATH),
                        uid=issue.get("uid", "unknown"),
                        mode=issue.get("mode", "unknown"),
                    )
                )
            elif kind == "writable_sudo_target":
                warnings.append(
                    t(
                        "rules.sudoers_audit.guidance_writable_sudo_target",
                        path=issue.get("path", ""),
                        uid=issue.get("uid", "unknown"),
                        mode=issue.get("mode", "unknown"),
                    )
                )
            elif kind == "docker_group_members":
                members = issue.get("members", [])
                warnings.append(
                    t(
                        "rules.sudoers_audit.guidance_docker_members",
                        members=", ".join(str(m) for m in members),
                    )
                )

        if permission_degraded:
            warnings.append(
                t(
                    "rules.sudoers_audit.guidance_unprivileged",
                    command=format_wargline_command("scan", ctx=ctx),
                )
            )

        if not validate_targets:
            validate_targets.append(SUDOERS_PATH)

        commands: list[str] = [f"visudo -cf {path}" for path in validate_targets]
        warnings.append(t("rules.sudoers_audit.guidance_validate_visudo", path=validate_targets[0]))

        return DiffPreview(
            rule_id=self.rule_id,
            file_diffs=[],
            file_operations=[],
            command_argvs=[],
            commands=commands,
            warnings=list(dict.fromkeys(warnings)),
            blocked=True,
            block_reason=t("rules.sudoers_audit.block_reason_manual"),
        )

    def apply(
        self,
        ctx: SystemContext,
        finding: Finding,
        safety: SafetyManager,
        *,
        allow_no_watchdog: bool = False,
    ) -> ApplyResult:
        del ctx, finding, safety, allow_no_watchdog
        return ApplyResult(
            rule_id=self.rule_id,
            success=False,
            error=t("rules.sudoers_audit.apply_refused_manual"),
        )

    def rollback(self, snapshot_id: str, safety: SafetyManager) -> RollbackResult:
        del safety
        return RollbackResult(
            snapshot_id=snapshot_id,
            success=False,
            error=t("rules.sudoers_audit.rollback_refused_manual"),
        )

    def export_plan(self, lang: str = "en") -> ExportPlan:
        return ExportPlan(
            rule_id=self.rule_id,
            title=t("rules.sudoers_audit.title", lang=lang),
            layer=self.layer,
            mitre_attack=list(self.mitre_attack),
            apply_capable=False,
            manual_guidance=[
                t("rules.sudoers_audit.remediation_overview", lang=lang),
                t("rules.sudoers_audit.guidance_validate_visudo", lang=lang, path="/etc/sudoers"),
            ],
        )

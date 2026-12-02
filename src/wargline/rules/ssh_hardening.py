import contextlib
import difflib
import fnmatch
import posixpath
import re
import shlex
from base64 import b64decode
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import PurePosixPath
from typing import Any, ClassVar

from pydantic import BaseModel, Field

from wargline.core.context import SystemContext
from wargline.core.models import (
    ApplyResult,
    AuthorizedKeyStatus,
    BlastRadius,
    CommandResult,
    DiffPreview,
    EvidenceItem,
    ExecutionPlan,
    Explanation,
    ExportCheck,
    ExportFile,
    ExportPlan,
    ExportServiceReload,
    FileAction,
    FileDiff,
    FileOperation,
    FileStat,
    Finding,
    Layer,
    RollbackResult,
    SafetyManager,
    Severity,
)
from wargline.core.safety import (
    DEFAULT_WATCHDOG_TIMEOUT,
    LocalSafetyManager,
    build_deadman_arm_argv,
    build_deadman_verify_argv,
    build_execution_plan,
    watchdog_timer_unit,
)
from wargline.i18n import t
from wargline.rules.base import BaseRule

SSHD_CONFIG_PATH = "/etc/ssh/sshd_config"
SSHD_DROPIN_DIR = "/etc/ssh/sshd_config.d"
SSHD_DROPIN_PATH = "/etc/ssh/sshd_config.d/00-wargline.conf"
MAX_AUTH_TRIES_LIMIT = 3
AUTH_LOG_TAIL_BYTES = 4 * 1024 * 1024
_SSHD_BINARY_CANDIDATES: tuple[str, ...] = (
    "sshd",
    "/usr/sbin/sshd",
    "/usr/local/sbin/sshd",
)

# OpenSSH built-in defaults used only when `sshd -T` cannot run.
_OPENSSH_DEFAULTS: dict[str, str] = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "kbdinteractiveauthentication": "yes",
    "maxauthtries": "6",
    "x11forwarding": "no",
    "pubkeyauthentication": "yes",
    "strictmodes": "yes",
    "authorizedkeysfile": ".ssh/authorized_keys .ssh/authorized_keys2",
    "authorizedkeyscommand": "none",
    "authenticationmethods": "any",
}

_AUDITED_DIRECTIVES: dict[str, tuple[str, str]] = {
    "permitrootlogin": ("PermitRootLogin", "no"),
    "passwordauthentication": ("PasswordAuthentication", "no"),
    "kbdinteractiveauthentication": ("KbdInteractiveAuthentication", "no"),
    "maxauthtries": ("MaxAuthTries", str(MAX_AUTH_TRIES_LIMIT)),
    "x11forwarding": ("X11Forwarding", "no"),
}

# Preserve original case for paths, commands, and POSIX user/group names.
_PRESERVE_CASE_DIRECTIVES: frozenset[str] = frozenset(
    {
        "authorizedkeysfile",
        "authorizedkeyscommand",
        "allowusers",
        "denyusers",
        "allowgroups",
        "denygroups",
    }
)

# `sshd -T` emits one line per pattern for access lists; combine repeated entries.
_MULTIVALUE_DIRECTIVES: frozenset[str] = frozenset(
    {
        "allowusers",
        "denyusers",
        "allowgroups",
        "denygroups",
    }
)

_OPENSSH_KEY_TYPES: frozenset[str] = frozenset(
    {
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    }
)

_SSHD_PID_RE = re.compile(r"\bsshd(?:-session)?\[(?P<pid>\d+)\]")
_RSYSLOG_REPEAT_RE = re.compile(r"message repeated (?P<count>\d+) times:\s*\[(?P<inner>.*)\]")

_FAILED_LOGIN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"Failed (?:password|keyboard-interactive(?:/pam)?) for "
        r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?"
    ),
    re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?"),
    re.compile(
        r"maximum authentication attempts exceeded for "
        r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?"
    ),
    re.compile(
        r"Connection closed by (?:authenticating|invalid) user "
        r"(?P<user>\S+) (?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?"
    ),
    re.compile(
        r"Disconnected from (?:invalid|authenticating) user "
        r"(?P<user>\S+) (?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?"
    ),
)

_ISO_TS_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)
_SYSLOG_TS_RE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+")


class AuthTelemetry(BaseModel):
    """24-hour failed SSH login summary parsed from journalctl or auth logs."""

    available: bool
    source: str
    failed_connections: int = 0
    failed_auth_events: int = 0
    failed_attempts: int = 0
    unique_ips: int = 0
    top_users: list[str] = Field(default_factory=list)
    reason: str | None = None


class SSHPreflightResult(BaseModel):
    """Pre-flight safety check before disabling password or root SSH logins."""

    can_disable_password_auth: bool
    can_disable_root_login: bool
    pubkey_auth_enabled: bool
    running_over_ssh: bool
    checked_users: list[str] = Field(default_factory=list)
    verified_users: list[str] = Field(default_factory=list)
    key_statuses: list[AuthorizedKeyStatus] = Field(default_factory=list)
    block_reason_key: str | None = None
    block_reason_detail: str | None = None
    notes: list[str] = Field(default_factory=list)


def parse_sshd_test_output(output: str) -> dict[str, str]:
    """Parse `sshd -T` stdout into a lowercase directive -> value mapping."""
    config: dict[str, str] = {}
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        key = parts[0].lower()
        raw_val = parts[1].strip()
        value = raw_val if key in _PRESERVE_CASE_DIRECTIVES else raw_val.lower()

        if key in _MULTIVALUE_DIRECTIVES:
            if config.get(key):
                config[key] = f"{config[key]} {value}"
            else:
                config[key] = value
        elif key not in config:
            # OpenSSH is first-match-wins; keep the first emitted scalar directive.
            config[key] = value
    return config


def resolve_sshd_effective_config(
    ctx: SystemContext,
) -> tuple[str | None, dict[str, str] | None, str, list[str]]:
    """Locate sshd (PATH, /usr/sbin, /usr/local/sbin) and read effective settings."""
    notes: list[str] = []
    found_binary: str | None = None
    last_result: CommandResult | None = None

    for candidate in _SSHD_BINARY_CANDIDATES:
        res = ctx.run_command([candidate, "-T"])
        if res.not_found:
            continue
        found_binary = candidate
        last_result = res
        break

    if found_binary is not None and last_result is not None:
        if last_result.returncode == 0 and last_result.stdout.strip():
            return (
                found_binary,
                parse_sshd_test_output(last_result.stdout),
                f"{found_binary} -T",
                notes,
            )
        if ctx.file_exists(SSHD_CONFIG_PATH):
            notes.append(
                f"{found_binary} -T could not run cleanly; evaluated static "
                f"{SSHD_CONFIG_PATH} with OpenSSH defaults."
            )
            return found_binary, parse_static_sshd_config(ctx), SSHD_CONFIG_PATH, notes
        return None, None, "", notes

    if ctx.file_exists(SSHD_CONFIG_PATH):
        notes.append(
            "sshd binary not found in PATH, /usr/sbin/sshd, or /usr/local/sbin/sshd; "
            f"evaluated static {SSHD_CONFIG_PATH} with OpenSSH defaults."
        )
        return None, parse_static_sshd_config(ctx), SSHD_CONFIG_PATH, notes

    return None, None, "", notes


def parse_static_sshd_config(
    ctx: SystemContext, config_path: str = SSHD_CONFIG_PATH
) -> dict[str, str]:
    """Fallback parser for sshd_config and Include drop-ins respecting first-match-wins."""
    parsed: dict[str, str] = {}
    visited: set[str] = set()
    _parse_sshd_file(ctx, config_path, parsed, visited)

    effective = dict(_OPENSSH_DEFAULTS)
    effective.update(parsed)
    return effective


def _parse_sshd_file(
    ctx: SystemContext,
    path: str,
    parsed: dict[str, str],
    visited: set[str],
) -> None:
    if path in visited:
        return
    visited.add(path)

    content = ctx.read_file(path)
    if content is None:
        return

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        key = parts[0].lower()
        raw_val = parts[1].strip()

        # Directives inside a Match block are conditional and do not override global defaults.
        if key == "match":
            break

        if key == "include":
            for pattern in raw_val.split():
                for inc_path in _expand_sshd_include(ctx, pattern):
                    _parse_sshd_file(ctx, inc_path, parsed, visited)
            continue

        value = raw_val if key in _PRESERVE_CASE_DIRECTIVES else raw_val.lower()
        if key in _MULTIVALUE_DIRECTIVES:
            if parsed.get(key):
                parsed[key] = f"{parsed[key]} {value}"
            else:
                parsed[key] = value
        elif key not in parsed:
            parsed[key] = value


def _expand_sshd_include(ctx: SystemContext, pattern: str) -> list[str]:
    clean = pattern.strip('"').strip("'")
    if not clean.startswith("/"):
        clean = f"/etc/ssh/{clean}"

    posix = PurePosixPath(clean)
    parent = str(posix.parent)
    name_pattern = posix.name

    if "*" in name_pattern or "?" in name_pattern or "[" in name_pattern:
        entries = ctx.list_dir(parent)
        return [
            f"{parent.rstrip('/')}/{name}"
            for name in sorted(entries)
            if fnmatch.fnmatch(name, name_pattern)
        ]

    return [clean] if ctx.file_exists(clean) else []


def check_sshd_include_precedence(ctx: SystemContext) -> tuple[bool, list[str]]:
    """Verify /etc/ssh/sshd_config includes sshd_config.d/*.conf before audited directives."""
    content = ctx.read_file(SSHD_CONFIG_PATH)
    if content is None:
        return False, [
            f"Could not read {SSHD_CONFIG_PATH} to verify Include precedence. "
            f"Ensure `Include {SSHD_DROPIN_DIR}/*.conf` is placed at the top of "
            f"{SSHD_CONFIG_PATH} before any audited directives."
        ]

    warnings: list[str] = []
    seen_before_include: list[str] = []
    found_dropin_include = False
    audited_keys = set(_AUDITED_DIRECTIVES) | {"challengeresponseauthentication"}

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        key = parts[0].lower()
        val = parts[1].strip()

        if key == "match":
            break

        if key == "include" and "sshd_config.d" in val:
            found_dropin_include = True
            break

        if key in audited_keys:
            seen_before_include.append(parts[0])

    if not found_dropin_include:
        warnings.append(
            f"{SSHD_CONFIG_PATH} does not include {SSHD_DROPIN_DIR}/*.conf. "
            f"Add `Include {SSHD_DROPIN_DIR}/*.conf` at the top of {SSHD_CONFIG_PATH} "
            f"so {SSHD_DROPIN_PATH} is loaded."
        )
    elif seen_before_include:
        directives = ", ".join(dict.fromkeys(seen_before_include))
        warnings.append(
            f"{SSHD_CONFIG_PATH} sets {directives} before `Include {SSHD_DROPIN_DIR}/*.conf`. "
            "OpenSSH uses first-match-wins, so those lines override 00-wargline.conf; "
            f"move `Include {SSHD_DROPIN_DIR}/*.conf` above them or remove the conflicting lines."
        )

    return (found_dropin_include and not seen_before_include), warnings


def parse_failed_ssh_log_lines(
    text: str,
    *,
    source: str,
    now: datetime | None = None,
    window_hours: int = 24,
    filter_by_window: bool = False,
    local_tz: tzinfo | None = None,
) -> AuthTelemetry:
    """Count deduplicated failed SSH connections and raw auth events from log lines."""
    ref_now = now or datetime.now(UTC)
    ref_utc = ref_now.astimezone(UTC) if ref_now.tzinfo else ref_now.replace(tzinfo=UTC)
    cutoff = ref_utc - timedelta(hours=window_hours)
    tz = local_tz or datetime.now().astimezone().tzinfo or UTC

    connections: set[tuple[str, str, str]] = set()
    failed_auth_events = 0
    unique_ips: set[str] = set()
    user_counts: Counter[str] = Counter()
    unkeyed_seq = 0

    for line in text.splitlines():
        if filter_by_window:
            ts = _extract_log_timestamp(line, ref_utc, tz)
            if ts is not None and ts < cutoff:
                continue

        pid_match = _SSHD_PID_RE.search(line)
        pid = pid_match.group("pid") if pid_match else None

        repeat_match = _RSYSLOG_REPEAT_RE.search(line)
        if repeat_match:
            repeat_count = max(1, int(repeat_match.group("count")))
            target_text = repeat_match.group("inner")
        else:
            repeat_count = 1
            target_text = line

        for pattern in _FAILED_LOGIN_PATTERNS:
            match = pattern.search(target_text)
            if not match:
                continue

            ip = match.group("ip")
            user = match.group("user")
            port = match.groupdict().get("port")

            failed_auth_events += repeat_count
            unique_ips.add(ip)
            user_counts[user] += repeat_count

            if pid is not None and port is not None:
                connections.add((pid, ip, port))
            else:
                unkeyed_seq += 1
                connections.add((f"unkeyed-{unkeyed_seq}", ip, port or ""))
            break

    top_users = [user for user, _ in user_counts.most_common(5)]
    failed_connections = len(connections)
    return AuthTelemetry(
        available=True,
        source=source,
        failed_connections=failed_connections,
        failed_auth_events=failed_auth_events,
        failed_attempts=failed_connections,
        unique_ips=len(unique_ips),
        top_users=top_users,
    )


def _extract_log_timestamp(line: str, ref_utc: datetime, local_tz: tzinfo) -> datetime | None:
    iso_match = _ISO_TS_RE.match(line)
    if iso_match:
        raw = iso_match.group("ts").replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(raw)
            return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=local_tz).astimezone(UTC)
        except ValueError:
            return None

    syslog_match = _SYSLOG_TS_RE.match(line)
    if syslog_match:
        raw = syslog_match.group("ts")
        ref_local = ref_utc.astimezone(local_tz)
        try:
            parsed_local = datetime.strptime(
                f"{ref_local.year} {raw}", "%Y %b %d %H:%M:%S"
            ).replace(tzinfo=local_tz)
            # Handle Dec -> Jan year rollover for syslog timestamps without a year.
            if parsed_local > ref_local + timedelta(days=1):
                parsed_local = parsed_local.replace(year=ref_local.year - 1)
            return parsed_local.astimezone(UTC)
        except ValueError:
            return None

    return None


def _earliest_log_timestamp(text: str, ref_utc: datetime, local_tz: tzinfo) -> datetime | None:
    for line in text.splitlines():
        ts = _extract_log_timestamp(line, ref_utc, local_tz)
        if ts is not None:
            return ts
    return None


def collect_ssh_auth_telemetry(
    ctx: SystemContext,
    *,
    now: datetime | None = None,
    local_tz: tzinfo | None = None,
    max_log_bytes: int = AUTH_LOG_TAIL_BYTES,
) -> tuple[AuthTelemetry, list[str]]:
    """Collect 24h failed SSH login counts from journalctl or tail-read auth logs."""
    permission_notes: list[str] = []
    ref_now = now or datetime.now(UTC)
    ref_utc = ref_now.astimezone(UTC) if ref_now.tzinfo else ref_now.replace(tzinfo=UTC)
    tz = local_tz or datetime.now().astimezone().tzinfo or UTC
    cutoff = ref_utc - timedelta(hours=24)

    journal_res = ctx.run_command(
        ["journalctl", "-u", "ssh", "-u", "sshd", "--since", "24 hours ago", "--no-pager"]
    )
    if journal_res.returncode == 0 and not journal_res.not_found:
        if journal_res.stdout.strip():
            return (
                parse_failed_ssh_log_lines(
                    journal_res.stdout,
                    source="journalctl",
                    now=ref_utc,
                    filter_by_window=False,
                    local_tz=tz,
                ),
                permission_notes,
            )
    elif journal_res.permission_denied:
        permission_notes.append(
            "journalctl denied read access to sshd logs; run with sudo for full 24h auth telemetry."
        )

    for log_path in ("/var/log/auth.log", "/var/log/secure"):
        content, err = ctx.read_tail_with_error(log_path, max_bytes=max_log_bytes)
        if content is not None:
            combined = content
            source = log_path
            earliest = _earliest_log_timestamp(content, ref_utc, tz)
            if earliest is None or earliest > cutoff:
                rotated_path = f"{log_path}.1"
                rotated, _ = ctx.read_tail_with_error(rotated_path, max_bytes=max_log_bytes)
                if rotated:
                    combined = f"{rotated}\n{content}"
                    source = f"{log_path} (+ .1)"
            return (
                parse_failed_ssh_log_lines(
                    combined,
                    source=source,
                    now=ref_utc,
                    filter_by_window=True,
                    local_tz=tz,
                ),
                permission_notes,
            )
        if err == "permission_denied":
            permission_notes.append(
                f"Cannot read {log_path} without elevated privileges; "
                "run with sudo for auth telemetry."
            )

    if journal_res.returncode == 0 and not journal_res.not_found:
        return (
            AuthTelemetry(
                available=True,
                source="journalctl",
                failed_connections=0,
                failed_auth_events=0,
                failed_attempts=0,
                unique_ips=0,
            ),
            permission_notes,
        )

    reason = "insufficient permissions" if permission_notes else "no readable SSH log source found"
    return (
        AuthTelemetry(available=False, source="none", reason=reason),
        permission_notes,
    )


def count_valid_authorized_keys(content: str) -> int:
    """Count syntactically valid OpenSSH public key entries in an authorized_keys file."""
    count = 0
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if _is_valid_authorized_key_line(line):
            count += 1
    return count


def _is_valid_authorized_key_line(line: str) -> bool:
    tokens = _split_authorized_key_tokens(line)
    for idx, token in enumerate(tokens):
        if token in _OPENSSH_KEY_TYPES and idx + 1 < len(tokens):
            blob = tokens[idx + 1]
            if len(blob) < 16:
                return False
            try:
                decoded = b64decode(blob, validate=True)
            except Exception:
                return False
            return len(decoded) >= 12
    return False


def _split_authorized_key_tokens(line: str) -> list[str]:
    """Split an authorized_keys line while keeping quoted option values intact."""
    tokens: list[str] = []
    buf: list[str] = []
    in_quotes = False
    escaped = False

    for ch in line:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_quotes:
            escaped = True
            buf.append(ch)
            continue
        if ch == '"':
            in_quotes = not in_quotes
            buf.append(ch)
            continue
        if ch.isspace() and not in_quotes:
            if buf:
                tokens.append("".join(buf))
                buf.clear()
            continue
        buf.append(ch)

    if buf:
        tokens.append("".join(buf))
    return tokens


def expand_authorized_keys_paths(
    authorized_keys_file: str,
    *,
    user: str,
    home: str,
) -> list[str]:
    """Expand OpenSSH AuthorizedKeysFile tokens (%h, %u, %%) into normalized POSIX paths."""
    paths: list[str] = []
    seen: set[str] = set()
    clean_home = home.rstrip("/") or "/"

    for token in authorized_keys_file.split():
        if token.lower() == "none":
            continue
        expanded = _expand_ssh_tokens(token, user=user, home=clean_home)
        if not expanded.startswith("/"):
            expanded = f"{clean_home}/{expanded}"
        normalized = posixpath.normpath(expanded)
        if normalized not in seen:
            seen.add(normalized)
            paths.append(normalized)
    return paths


def _expand_ssh_tokens(template: str, *, user: str, home: str) -> str:
    out: list[str] = []
    idx = 0
    length = len(template)
    while idx < length:
        ch = template[idx]
        if ch == "%" and idx + 1 < length:
            nxt = template[idx + 1]
            if nxt == "%":
                out.append("%")
                idx += 2
                continue
            if nxt == "h":
                out.append(home)
                idx += 2
                continue
            if nxt == "u":
                out.append(user)
                idx += 2
                continue
        out.append(ch)
        idx += 1
    return "".join(out)


def _extract_client_addr(ssh_connection: str | None) -> str:
    if ssh_connection:
        parts = ssh_connection.split()
        if parts:
            return parts[0]
    return "127.0.0.1"


def resolve_user_effective_config(
    ctx: SystemContext,
    user: str,
    global_config: dict[str, str],
    sshd_bin: str | None,
) -> tuple[dict[str, str], str | None]:
    """Evaluate `sshd -T -C user=...,host=...,addr=...` so Match blocks apply."""
    if not sshd_bin:
        return global_config, None
    addr = _extract_client_addr(ctx.host.ssh_connection)
    # Match Host evaluates the connecting client; with UseDNS no, OpenSSH uses the client address.
    spec = f"user={user},host={addr},addr={addr}"
    res = ctx.run_command([sshd_bin, "-T", "-C", spec])
    if res.returncode == 0 and res.stdout.strip():
        return parse_sshd_test_output(res.stdout), None
    note = (
        f"{sshd_bin} -T -C {spec} failed; Match blocks were not evaluated for user {user} "
        "(used global config)."
    )
    return global_config, note


def _matches_user_pattern(pattern: str, user: str, addr: str, host: str) -> bool:
    if "@" in pattern:
        user_pat, host_pat = pattern.split("@", 1)
        return fnmatch.fnmatchcase(user, user_pat) and (
            fnmatch.fnmatchcase(addr, host_pat) or fnmatch.fnmatchcase(host, host_pat)
        )
    return fnmatch.fnmatchcase(user, pattern)


def _matches_pattern_list(patterns: list[str], matcher: Callable[[str], bool]) -> bool:
    matched = False
    for raw in patterns:
        if raw.startswith("!"):
            if matcher(raw[1:]):
                return False
        elif matcher(raw):
            matched = True
    return matched


def _group_matches_patterns(group: str, patterns: list[str]) -> bool:
    return _matches_pattern_list(patterns, lambda pat: fnmatch.fnmatchcase(group, pat))


def _check_user_access_allowed(
    ctx: SystemContext,
    user: str,
    user_config: dict[str, str],
) -> tuple[bool, str | None]:
    addr = _extract_client_addr(ctx.host.ssh_connection)
    host = addr

    deny_users = user_config.get("denyusers", "").split()
    if deny_users and _matches_pattern_list(
        deny_users, lambda pat: _matches_user_pattern(pat, user, addr, host)
    ):
        return False, f"DenyUsers matches {user}"

    allow_users = user_config.get("allowusers", "").split()
    if allow_users and not _matches_pattern_list(
        allow_users, lambda pat: _matches_user_pattern(pat, user, addr, host)
    ):
        return False, f"AllowUsers does not permit {user}"

    deny_groups = user_config.get("denygroups", "").split()
    allow_groups = user_config.get("allowgroups", "").split()
    if deny_groups or allow_groups:
        groups = ctx.get_user_groups(user)
        if groups is None:
            return False, f"AllowGroups/DenyGroups set but groups for {user} could not be resolved"

        if deny_groups and any(_group_matches_patterns(grp, deny_groups) for grp in groups):
            return False, f"DenyGroups matches a group of {user}"

        if allow_groups and not any(_group_matches_patterns(grp, allow_groups) for grp in groups):
            return False, f"AllowGroups does not permit {user}"

    return True, None


def _auth_methods_allow_publickey_only(user_config: dict[str, str]) -> tuple[bool, str]:
    raw = user_config.get("authenticationmethods", "any").strip().lower()
    if not raw or raw == "any":
        return True, raw or "any"

    for alternative in raw.split():
        steps = [step.strip() for step in alternative.split(",") if step.strip()]
        if steps and all(step == "publickey" or step.startswith("publickey:") for step in steps):
            return True, raw
    return False, raw


def check_ssh_key_preflight(
    ctx: SystemContext,
    effective_config: dict[str, str],
    *,
    sshd_bin: str | None = None,
) -> SSHPreflightResult:
    """Verify active SSH key auth prerequisites to prevent remote lockout."""
    running_over_ssh = bool(ctx.host.ssh_connection) or ctx.host.session.kind == "ssh"

    candidate_users: list[str] = []
    if ctx.host.sudo_user:
        candidate_users.append(ctx.host.sudo_user)
    elif ctx.host.effective_user:
        candidate_users.append(ctx.host.effective_user)

    key_statuses: list[AuthorizedKeyStatus] = []
    verified_users: list[str] = []
    verified_non_root_users: list[str] = []

    pubkey_enabled_any = effective_config.get("pubkeyauthentication", "yes") == "yes"
    block_reason_key: str | None = None
    block_reason_detail: str | None = None
    notes: list[str] = []

    for user in candidate_users:
        user_cfg, match_note = resolve_user_effective_config(ctx, user, effective_config, sshd_bin)
        if match_note:
            notes.append(match_note)
        user_pubkey = user_cfg.get("pubkeyauthentication", "yes") == "yes"
        if not user_pubkey:
            pubkey_enabled_any = False
            block_reason_key = "rules.ssh_hardening.block_reason_pubkey_disabled"
            block_reason_detail = f"PubkeyAuthentication is disabled for {user}."
            continue

        allowed, access_err = _check_user_access_allowed(ctx, user, user_cfg)
        if not allowed:
            block_reason_key = "rules.ssh_hardening.block_reason_user_denied"
            block_reason_detail = access_err
            continue

        pk_only_ok, methods = _auth_methods_allow_publickey_only(user_cfg)
        if not pk_only_ok:
            block_reason_key = "rules.ssh_hardening.block_reason_auth_methods"
            block_reason_detail = methods
            continue

        ak_cmd = user_cfg.get("authorizedkeyscommand", "none").strip()
        if ak_cmd and ak_cmd.lower() != "none":
            block_reason_key = "rules.ssh_hardening.block_reason_authorized_keys_command"
            block_reason_detail = ak_cmd
            continue

        user_statuses = _inspect_user_authorized_keys(ctx, user, user_cfg)
        key_statuses.extend(user_statuses)
        if any(st.exists and st.valid_key_count > 0 and st.permissions_ok for st in user_statuses):
            verified_users.append(user)
            if user != "root":
                verified_non_root_users.append(user)

    can_disable_password = bool(verified_users) and block_reason_key is None
    # Disabling PermitRootLogin while connected directly as root without a verified
    # non-root sudo user risks locking out remote management.
    direct_root_session = ctx.host.effective_user == "root" and not ctx.host.sudo_user
    can_disable_root = (
        bool(verified_non_root_users) if direct_root_session else can_disable_password
    )

    if block_reason_key is None:
        if not can_disable_password:
            block_reason_key = "rules.ssh_hardening.block_reason_no_keys"
            users_label = ", ".join(candidate_users) or "unknown"
            block_reason_detail = (
                f"No valid authorized_keys with safe permissions for: {users_label}"
            )
        elif not can_disable_root:
            block_reason_key = "rules.ssh_hardening.block_reason_no_keys"
            block_reason_detail = (
                "Running directly as root without a verified non-root SUDO_USER key; "
                "disabling PermitRootLogin could lock out remote access."
            )

    return SSHPreflightResult(
        can_disable_password_auth=can_disable_password,
        can_disable_root_login=can_disable_root,
        pubkey_auth_enabled=pubkey_enabled_any,
        running_over_ssh=running_over_ssh,
        checked_users=candidate_users,
        verified_users=verified_users,
        key_statuses=key_statuses,
        block_reason_key=block_reason_key,
        block_reason_detail=block_reason_detail,
        notes=notes,
    )


def _inspect_user_authorized_keys(
    ctx: SystemContext,
    user: str,
    user_config: dict[str, str],
) -> list[AuthorizedKeyStatus]:
    home = ctx.get_user_home(user)
    if not home:
        return [
            AuthorizedKeyStatus(
                user=user,
                path="",
                exists=False,
                error=f"could not resolve home directory for user {user}",
            )
        ]

    ak_spec = user_config.get("authorizedkeysfile", _OPENSSH_DEFAULTS["authorizedkeysfile"])
    candidate_paths = expand_authorized_keys_paths(ak_spec, user=user, home=home)
    if not candidate_paths:
        return [
            AuthorizedKeyStatus(
                user=user,
                path="",
                exists=False,
                error="AuthorizedKeysFile is set to none",
            )
        ]

    strict_modes = user_config.get("strictmodes", "yes") != "no"
    user_uid = ctx.get_user_uid(user)
    statuses: list[AuthorizedKeyStatus] = []

    for auth_keys_path in candidate_paths:
        content, err = ctx.read_file_with_error(auth_keys_path)
        if content is None:
            statuses.append(
                AuthorizedKeyStatus(
                    user=user,
                    path=auth_keys_path,
                    exists=False,
                    error=err or "not_found",
                )
            )
            continue

        valid_count = count_valid_authorized_keys(content)
        perm_ok, file_st, parent_st, home_st, perm_err = _check_strict_modes(
            ctx,
            key_path=auth_keys_path,
            home=home,
            user_uid=user_uid,
            strict_modes=strict_modes,
        )
        final_err = perm_err
        if final_err is None and valid_count == 0:
            final_err = "no valid OpenSSH public keys found"

        statuses.append(
            AuthorizedKeyStatus(
                user=user,
                path=auth_keys_path,
                exists=True,
                valid_key_count=valid_count,
                permissions_ok=perm_ok,
                owner_uid=file_st.uid if file_st is not None else None,
                mode_octal=oct(file_st.mode) if file_st is not None else None,
                ssh_dir_mode_octal=oct(parent_st.mode) if parent_st is not None else None,
                home_dir_mode_octal=oct(home_st.mode) if home_st is not None else None,
                error=final_err,
            )
        )

    return statuses


def _check_strict_modes(
    ctx: SystemContext,
    *,
    key_path: str,
    home: str,
    user_uid: int | None,
    strict_modes: bool,
) -> tuple[bool, FileStat | None, FileStat | None, FileStat | None, str | None]:
    clean_home = posixpath.normpath(home)
    parent_dir = posixpath.dirname(key_path)
    ssh_dir = posixpath.normpath(f"{clean_home}/.ssh")

    file_st = ctx.stat(key_path)
    parent_st = ctx.stat(parent_dir)
    home_st = ctx.stat(clean_home)

    # Check the authorized_keys file, its parent directory (e.g. ~/.ssh),
    # ~/.ssh itself when nested under it, and the user's home directory.
    checks: list[tuple[str, FileStat | None]] = [
        (key_path, file_st),
        (parent_dir, parent_st),
    ]
    if key_path.startswith(f"{ssh_dir}/") and parent_dir != ssh_dir:
        checks.append((ssh_dir, ctx.stat(ssh_dir)))
    if clean_home not in {key_path, parent_dir}:
        checks.append((clean_home, home_st))

    allowed_uids = {0} if user_uid is None else {0, user_uid}

    for path, st in checks:
        # Unreadable stat (None) must fail closed rather than assuming safe permissions.
        if st is None:
            return False, file_st, parent_st, home_st, f"could not stat {path}"
        if strict_modes:
            if (st.mode & 0o022) != 0:
                return (
                    False,
                    file_st,
                    parent_st,
                    home_st,
                    f"unsafe permissions on {path}: {oct(st.mode)}",
                )
            if st.uid not in allowed_uids:
                return (
                    False,
                    file_st,
                    parent_st,
                    home_st,
                    f"unsafe owner on {path}: uid {st.uid}",
                )

    return True, file_st, parent_st, home_st, None


def _detect_ssh_service(ctx: SystemContext) -> str:
    if ctx.host.os_id in {"debian", "ubuntu"} and (
        ctx.file_exists("/lib/systemd/system/ssh.service")
        or ctx.file_exists("/usr/lib/systemd/system/ssh.service")
    ):
        return "ssh"
    return "sshd"


class SSHHardeningRule(BaseRule):
    """Audits and hardens OpenSSH daemon configuration with key pre-flight checks."""

    rule_id: ClassVar[str] = "ssh.hardening"
    layer: ClassVar[Layer] = "access"
    severity: ClassVar[Severity] = "high"
    mitre_attack: ClassVar[list[str]] = ["T1110", "T1021.004"]
    requires_deadman_switch: ClassVar[bool] = True
    blast_radius: ClassVar[BlastRadius] = BlastRadius(
        restarts_services=["sshd"],
        disrupts_active_sessions=False,
        risk_level="high",
        notes_key="rules.ssh_hardening.blast_radius",
    )

    def __init__(
        self,
        *,
        clock: Callable[[], datetime] | None = None,
        local_tz: tzinfo | None = None,
    ) -> None:
        self._clock = clock or (lambda: datetime.now(UTC))
        self._local_tz = local_tz

    def detect(self, ctx: SystemContext) -> Finding | None:
        sshd_bin, effective, config_source, permission_notes = resolve_sshd_effective_config(ctx)
        if effective is None:
            return None

        non_compliant = self._evaluate_directives(effective)
        if not non_compliant:
            return None

        telemetry, telemetry_notes = collect_ssh_auth_telemetry(
            ctx, now=self._clock(), local_tz=self._local_tz
        )
        permission_notes.extend(telemetry_notes)

        preflight = check_ssh_key_preflight(ctx, effective, sshd_bin=sshd_bin)
        permission_notes.extend(preflight.notes)
        include_ok, include_warnings = check_sshd_include_precedence(ctx)
        service_name = _detect_ssh_service(ctx)

        severity = self._compute_severity(non_compliant, telemetry)
        evidence: list[EvidenceItem] = [
            EvidenceItem(
                label=item["directive"],
                value=f"{item['current']} (recommended: {item['expected']})",
                source=config_source,
            )
            for item in non_compliant
        ]

        if telemetry.available:
            evidence.append(
                EvidenceItem(
                    label="failed_ssh_connections_24h",
                    value=telemetry.failed_connections,
                    source=telemetry.source,
                )
            )
            evidence.append(
                EvidenceItem(
                    label="failed_ssh_auth_events_24h",
                    value=telemetry.failed_auth_events,
                    source=telemetry.source,
                )
            )
            evidence.append(
                EvidenceItem(
                    label="unique_source_ips_24h",
                    value=telemetry.unique_ips,
                    source=telemetry.source,
                )
            )
        evidence.append(
            EvidenceItem(
                label="ssh_key_preflight_ok",
                value=preflight.can_disable_password_auth and preflight.can_disable_root_login,
                source="authorized_keys",
            )
        )

        settings_summary = ", ".join(
            f"{item['directive']}={item['current']}" for item in non_compliant
        )
        summary = f"Non-compliant sshd settings: {settings_summary}"
        if telemetry.available and telemetry.failed_connections > 0:
            summary += (
                f" ({telemetry.failed_connections} failed connections / "
                f"{telemetry.failed_auth_events} auth events from "
                f"{telemetry.unique_ips} unique IPs in last 24h)"
            )

        related_paths: list[str] = [SSHD_CONFIG_PATH]
        for name in ctx.list_dir(SSHD_DROPIN_DIR):
            if name.endswith(".conf"):
                dropin_path = f"{SSHD_DROPIN_DIR}/{name}"
                if dropin_path not in related_paths:
                    related_paths.append(dropin_path)

        return Finding(
            rule_id=self.rule_id,
            layer=self.layer,
            severity=severity,
            title=t("rules.ssh_hardening.title"),
            summary=summary,
            mitre_attack=list(self.mitre_attack),
            evidence=evidence,
            related_paths=related_paths,
            metadata={
                "config_source": config_source,
                "sshd_binary": sshd_bin,
                "service_name": service_name,
                "effective_config": effective,
                "non_compliant": non_compliant,
                "telemetry": telemetry.model_dump(mode="json"),
                "preflight": preflight.model_dump(mode="json"),
                "include_precedence_ok": include_ok,
                "include_warnings": include_warnings,
            },
            blast_radius=BlastRadius(
                restarts_services=[service_name],
                disrupts_active_sessions=False,
                risk_level="high",
                notes_key=self.blast_radius.notes_key,
            ),
            requires_deadman_switch=self.requires_deadman_switch,
            permission_notes=permission_notes,
        )

    def explain(self, finding: Finding, lang: str = "en") -> Explanation:
        non_compliant: list[dict[str, str]] = finding.metadata.get("non_compliant", [])
        settings_str = ", ".join(
            f"{item['directive']}={item['current']} -> {item['expected']}" for item in non_compliant
        )

        telemetry_raw: dict[str, Any] = finding.metadata.get("telemetry", {})
        if telemetry_raw.get("available"):
            telemetry_summary = t(
                "rules.ssh_hardening.telemetry_available",
                lang=lang,
                failed_connections=telemetry_raw.get("failed_connections", 0),
                failed_auth_events=telemetry_raw.get("failed_auth_events", 0),
                unique_ips=telemetry_raw.get("unique_ips", 0),
                source=telemetry_raw.get("source", "unknown"),
            )
        else:
            telemetry_summary = t(
                "rules.ssh_hardening.telemetry_unavailable",
                lang=lang,
                reason=telemetry_raw.get("reason", "unknown"),
            )

        preflight_raw: dict[str, Any] = finding.metadata.get("preflight", {})
        verified = preflight_raw.get("verified_users", [])
        if preflight_raw.get("can_disable_password_auth") and preflight_raw.get(
            "can_disable_root_login"
        ):
            preflight_summary = t(
                "rules.ssh_hardening.preflight_ok",
                lang=lang,
                users=", ".join(verified),
            )
        else:
            preflight_summary = t(
                "rules.ssh_hardening.preflight_blocked",
                lang=lang,
                reason=preflight_raw.get("block_reason_detail", "key auth not verified"),
            )

        return Explanation(
            rule_id=self.rule_id,
            lang=lang,
            title=t("rules.ssh_hardening.title", lang=lang),
            risk=t("rules.ssh_hardening.risk", lang=lang),
            evidence_summary=t(
                "rules.ssh_hardening.evidence_summary",
                lang=lang,
                issue_count=len(non_compliant),
                settings=settings_str or "none",
                telemetry_summary=telemetry_summary,
                preflight_summary=preflight_summary,
            ),
            remediation_overview=t("rules.ssh_hardening.remediation_overview", lang=lang),
            blast_radius_notes=t(self.blast_radius.notes_key, lang=lang),
            mitre_attack=list(self.mitre_attack),
        )

    def _build_plan(
        self,
        ctx: SystemContext,
        finding: Finding,
        *,
        safety: SafetyManager | None = None,
        watchdog_timeout: int | None = None,
        include_watchdog: bool = True,
    ) -> ExecutionPlan:
        service_name: str = finding.metadata.get("service_name") or _detect_ssh_service(ctx)
        sshd_bin: str = finding.metadata.get("sshd_binary") or "sshd"
        existing_content = ctx.read_file(SSHD_DROPIN_PATH)
        action: FileAction = "modify" if existing_content is not None else "create"
        file_ops = [FileOperation(path=SSHD_DROPIN_PATH, action=action, mode=0o644)]
        validation_argvs = [[sshd_bin, "-t"], [sshd_bin, "-T"]]
        use_watchdog = self.requires_deadman_switch and include_watchdog

        if isinstance(safety, LocalSafetyManager):
            return safety.plan_apply(
                self.rule_id,
                file_operations=file_ops,
                validation_argvs=validation_argvs,
                requires_deadman_switch=use_watchdog,
                timeout_seconds=watchdog_timeout,
                service_name=service_name,
            )

        effective_timeout = (
            DEFAULT_WATCHDOG_TIMEOUT if watchdog_timeout is None else watchdog_timeout
        )
        return build_execution_plan(
            self.rule_id,
            file_operations=file_ops,
            validation_argvs=validation_argvs,
            requires_deadman_switch=use_watchdog,
            timeout_seconds=effective_timeout,
            service_name=service_name,
        )

    def preview(
        self,
        ctx: SystemContext,
        finding: Finding,
        *,
        safety: SafetyManager | None = None,
        watchdog_timeout: int | None = None,
        include_watchdog: bool = True,
        allow_no_watchdog: bool = False,
    ) -> DiffPreview:
        effective = finding.metadata.get("effective_config", {})
        non_compliant: list[dict[str, str]] = finding.metadata.get("non_compliant", [])

        preflight = check_ssh_key_preflight(
            ctx, effective, sshd_bin=finding.metadata.get("sshd_binary")
        )
        include_ok, include_warnings = check_sshd_include_precedence(ctx)

        disabling_password = any(
            item["key"] in {"passwordauthentication", "kbdinteractiveauthentication"}
            for item in non_compliant
        )
        disabling_root = any(item["key"] == "permitrootlogin" for item in non_compliant)

        block_reasons: list[str] = []
        if (disabling_password and not preflight.can_disable_password_auth) or (
            disabling_root and not preflight.can_disable_root_login
        ):
            block_reasons.append(self._format_block_reason(preflight))

        if not include_ok:
            detail = " ".join(include_warnings)
            block_reasons.append(
                t("rules.ssh_hardening.block_reason_include_precedence", detail=detail)
            )

        blocked = bool(block_reasons)
        block_reason: str | None = "; ".join(block_reasons) if blocked else None

        desired_content = self._render_dropin_content()
        existing_content = ctx.read_file(SSHD_DROPIN_PATH)
        action: FileAction = "modify" if existing_content is not None else "create"

        no_watchdog = allow_no_watchdog or not include_watchdog
        unified_diff = "".join(
            difflib.unified_diff(
                (existing_content or "").splitlines(keepends=True),
                desired_content.splitlines(keepends=True),
                fromfile=f"a{SSHD_DROPIN_PATH}" if existing_content is not None else "/dev/null",
                tofile=f"b{SSHD_DROPIN_PATH}",
            )
        )

        # Always include the dead-man's switch arm step so preview matches apply();
        # when --no-watchdog is set, mark the arm attempt as continue-if-unavailable.
        plan = self._build_plan(
            ctx,
            finding,
            safety=safety,
            watchdog_timeout=watchdog_timeout,
            include_watchdog=True,
        )
        commands = [
            f"{shlex.join(argv)}  # continue if unavailable"
            if no_watchdog and argv == plan.watchdog_arm_argv
            else shlex.join(argv)
            for argv in plan.command_argvs
        ]
        warnings = list(include_warnings)
        if any(item["key"] == "maxauthtries" for item in non_compliant):
            warnings.append(t("rules.ssh_hardening.warn_max_auth_tries_lowered"))
        if no_watchdog:
            warnings.append(t("rules.ssh_hardening.warn_no_watchdog_continue"))
        if ctx.host.init_system != "systemd":
            warnings.append(
                "systemd is not active; automatic dead-man's switch rollback requires systemd."
            )

        return DiffPreview(
            rule_id=self.rule_id,
            file_diffs=[
                FileDiff(
                    path=SSHD_DROPIN_PATH,
                    unified_diff=unified_diff,
                    action=action,
                )
            ],
            file_operations=plan.file_operations,
            command_argvs=plan.command_argvs,
            commands=commands,
            warnings=warnings,
            blocked=blocked,
            block_reason=block_reason,
        )

    def apply(
        self,
        ctx: SystemContext,
        finding: Finding,
        safety: SafetyManager,
        *,
        allow_no_watchdog: bool = False,
        watchdog_timeout: int | None = None,
    ) -> ApplyResult:
        lock_cm = (
            safety.apply_lock()
            if isinstance(safety, LocalSafetyManager)
            else contextlib.nullcontext()
        )

        # Acquire global lock and verify no active armed snapshots exist before
        # pre-flight checks so an armed snapshot reports the lock/armed error first.
        with lock_cm:
            preview = self.preview(
                ctx,
                finding,
                safety=safety,
                watchdog_timeout=watchdog_timeout,
                allow_no_watchdog=allow_no_watchdog,
            )
            if preview.blocked:
                return ApplyResult(
                    rule_id=self.rule_id,
                    success=False,
                    error=preview.block_reason or "Pre-flight verification failed.",
                )

            service_name: str = finding.metadata.get("service_name") or _detect_ssh_service(ctx)
            effective_timeout = (
                watchdog_timeout
                if watchdog_timeout is not None
                else (
                    safety.watchdog_timeout
                    if isinstance(safety, LocalSafetyManager)
                    else DEFAULT_WATCHDOG_TIMEOUT
                )
            )
            plan = self._build_plan(
                ctx,
                finding,
                safety=safety,
                watchdog_timeout=effective_timeout,
                include_watchdog=True,
            )
            dropin_op = plan.file_operations[0]
            syntax_argv, effective_argv = plan.validation_argvs[0], plan.validation_argvs[1]
            sshd_bin = syntax_argv[0]

            if isinstance(safety, LocalSafetyManager):
                snapshot_id = safety.create_snapshot(
                    self.rule_id,
                    [op.path for op in plan.file_operations],
                    service_name=service_name,
                    watchdog_timeout=effective_timeout,
                )
            else:
                snapshot_id = safety.create_snapshot(
                    self.rule_id,
                    [op.path for op in plan.file_operations],
                    service_name=service_name,
                )
            executed: list[str] = []
            watchdog_unit: str | None = None
            arm_attempted = False

            try:
                # Arm the dead-man's switch before writing any files so systemd still
                # restores on SIGKILL or power loss.
                arm_attempted = True
                watchdog_unit = safety.arm_deadman_switch(
                    snapshot_id, timeout_seconds=effective_timeout
                )
                if watchdog_unit is not None:
                    python_exec = (
                        safety.python_executable if isinstance(safety, LocalSafetyManager) else None
                    )
                    executed.append(
                        shlex.join(
                            build_deadman_arm_argv(
                                snapshot_id,
                                timeout_seconds=effective_timeout,
                                python_executable=python_exec,
                            )
                        )
                    )
                    executed.append(shlex.join(build_deadman_verify_argv(snapshot_id)))

                if self.requires_deadman_switch and watchdog_unit is None and not allow_no_watchdog:
                    safety.restore_snapshot(snapshot_id)
                    return ApplyResult(
                        rule_id=self.rule_id,
                        success=False,
                        snapshot_id=snapshot_id,
                        executed_commands=executed,
                        error=(
                            "Dead-man's switch could not be armed; restored snapshot without "
                            f"reloading {service_name}. Pass allow_no_watchdog/--no-watchdog to "
                            "proceed without an automatic rollback timer."
                        ),
                    )

                safety.write_dropin(
                    dropin_op.path, self._render_dropin_content(), mode=dropin_op.mode
                )

                syntax_res = safety.validate_command(syntax_argv)
                executed.append(shlex.join(syntax_argv))
                if syntax_res.returncode != 0:
                    if watchdog_unit:
                        safety.disarm_deadman_switch(watchdog_unit)
                    safety.restore_snapshot(snapshot_id)
                    detail = syntax_res.stderr.strip()
                    error_msg = f"{sshd_bin} -t validation failed; restored snapshot: {detail}"
                    if "missing privilege separation directory" in detail.lower():
                        error_msg += (
                            " Hint: sshd has likely not run since boot (socket activation); "
                            f"run `systemctl start {service_name}` to create the directory "
                            "and retry."
                        )
                    return ApplyResult(
                        rule_id=self.rule_id,
                        success=False,
                        snapshot_id=snapshot_id,
                        executed_commands=executed,
                        error=error_msg,
                    )

                effective_res = safety.validate_command(effective_argv)
                executed.append(shlex.join(effective_argv))
                if effective_res.returncode != 0:
                    if watchdog_unit:
                        safety.disarm_deadman_switch(watchdog_unit)
                    safety.restore_snapshot(snapshot_id)
                    detail = effective_res.stderr.strip()
                    return ApplyResult(
                        rule_id=self.rule_id,
                        success=False,
                        snapshot_id=snapshot_id,
                        executed_commands=executed,
                        error=f"{sshd_bin} -T verification failed; restored snapshot: {detail}",
                    )

                mismatches = self._verify_effective_dropin(
                    parse_sshd_test_output(effective_res.stdout)
                )
                if mismatches:
                    if watchdog_unit:
                        safety.disarm_deadman_switch(watchdog_unit)
                    safety.restore_snapshot(snapshot_id)
                    return ApplyResult(
                        rule_id=self.rule_id,
                        success=False,
                        snapshot_id=snapshot_id,
                        executed_commands=executed,
                        error=(
                            "Drop-in directives are not effective in sshd -T output; "
                            f"restored snapshot. Mismatched directives: {', '.join(mismatches)}"
                        ),
                    )

                reload_res = safety.reload_service(service_name)
                reload_cmd = plan.reload_argv or [
                    "systemctl",
                    "try-reload-or-restart",
                    service_name,
                ]
                executed.append(shlex.join(reload_cmd))
                if reload_res.returncode != 0:
                    if watchdog_unit:
                        safety.disarm_deadman_switch(watchdog_unit)
                    safety.restore_snapshot(snapshot_id)
                    detail = reload_res.stderr.strip()
                    return ApplyResult(
                        rule_id=self.rule_id,
                        success=False,
                        snapshot_id=snapshot_id,
                        executed_commands=executed,
                        error=f"Failed to reload {service_name}; restored snapshot: {detail}",
                    )

                return ApplyResult(
                    rule_id=self.rule_id,
                    success=True,
                    snapshot_id=snapshot_id,
                    changed_files=[dropin_op.path],
                    executed_commands=executed,
                    watchdog_unit=watchdog_unit,
                    message=f"Applied {dropin_op.path} and reloaded {service_name}.",
                )
            except BaseException:
                with contextlib.suppress(Exception):
                    safety.restore_snapshot(snapshot_id)
                disarm_target = watchdog_unit or (
                    watchdog_timer_unit(snapshot_id)
                    if arm_attempted and isinstance(safety, LocalSafetyManager)
                    else None
                )
                if disarm_target:
                    with contextlib.suppress(Exception):
                        safety.disarm_deadman_switch(disarm_target)
                mark_failed = getattr(safety, "mark_snapshot_failed", None)
                if callable(mark_failed):
                    with contextlib.suppress(Exception):
                        mark_failed(snapshot_id)
                raise

    def rollback(self, snapshot_id: str, safety: SafetyManager) -> RollbackResult:
        lock_cm = (
            safety.operation_lock()
            if isinstance(safety, LocalSafetyManager)
            else contextlib.nullcontext()
        )
        with lock_cm:
            stored_service: str | None = None
            if isinstance(safety, LocalSafetyManager):
                stored_service = safety.load_snapshot(snapshot_id).service_name
            else:
                services_map = getattr(safety, "snapshot_services", None)
                if isinstance(services_map, dict):
                    raw_svc = services_map.get(snapshot_id)
                    if isinstance(raw_svc, str) and raw_svc:
                        stored_service = raw_svc

            restored = safety.restore_snapshot(snapshot_id)

            if stored_service:
                reload_res = safety.reload_service(stored_service)
                if reload_res.returncode != 0:
                    return RollbackResult(
                        snapshot_id=snapshot_id,
                        success=False,
                        restored_files=restored,
                        error=reload_res.stderr.strip()
                        or f"Failed to reload service '{stored_service}'.",
                    )
                reloaded = [stored_service]
            else:
                reload_res = safety.reload_service("sshd")
                reloaded = ["sshd"] if reload_res.returncode == 0 else []
                if reload_res.returncode != 0:
                    fallback_res = safety.reload_service("ssh")
                    if fallback_res.returncode == 0:
                        reloaded = ["ssh"]
                    else:
                        return RollbackResult(
                            snapshot_id=snapshot_id,
                            success=False,
                            restored_files=restored,
                            error=fallback_res.stderr.strip() or reload_res.stderr.strip(),
                        )

            return RollbackResult(
                snapshot_id=snapshot_id,
                success=True,
                restored_files=restored,
                reloaded_services=reloaded,
                message=f"Restored snapshot {snapshot_id} and reloaded {reloaded[0]}.",
            )

    def _evaluate_directives(self, effective: dict[str, str]) -> list[dict[str, str]]:
        issues: list[dict[str, str]] = []

        root_val = effective.get("permitrootlogin", _OPENSSH_DEFAULTS["permitrootlogin"])
        if root_val != "no":
            issues.append(
                {
                    "key": "permitrootlogin",
                    "directive": "PermitRootLogin",
                    "current": root_val,
                    "expected": "no",
                }
            )

        pwd_val = effective.get(
            "passwordauthentication", _OPENSSH_DEFAULTS["passwordauthentication"]
        )
        if pwd_val != "no":
            issues.append(
                {
                    "key": "passwordauthentication",
                    "directive": "PasswordAuthentication",
                    "current": pwd_val,
                    "expected": "no",
                }
            )

        # OpenSSH 8.7+ renamed ChallengeResponseAuthentication to KbdInteractiveAuthentication.
        kbd_val = effective.get(
            "kbdinteractiveauthentication",
            effective.get(
                "challengeresponseauthentication",
                _OPENSSH_DEFAULTS["kbdinteractiveauthentication"],
            ),
        )
        if kbd_val != "no":
            issues.append(
                {
                    "key": "kbdinteractiveauthentication",
                    "directive": "KbdInteractiveAuthentication",
                    "current": kbd_val,
                    "expected": "no",
                }
            )

        max_tries_raw = effective.get("maxauthtries", _OPENSSH_DEFAULTS["maxauthtries"])
        try:
            max_tries_int = int(max_tries_raw)
        except ValueError:
            max_tries_int = MAX_AUTH_TRIES_LIMIT + 1
        if max_tries_int > MAX_AUTH_TRIES_LIMIT:
            issues.append(
                {
                    "key": "maxauthtries",
                    "directive": "MaxAuthTries",
                    "current": max_tries_raw,
                    "expected": f"<= {MAX_AUTH_TRIES_LIMIT}",
                }
            )

        x11_val = effective.get("x11forwarding", _OPENSSH_DEFAULTS["x11forwarding"])
        if x11_val != "no":
            issues.append(
                {
                    "key": "x11forwarding",
                    "directive": "X11Forwarding",
                    "current": x11_val,
                    "expected": "no",
                }
            )

        return issues

    def _verify_effective_dropin(self, effective: dict[str, str]) -> list[str]:
        mismatches: list[str] = []

        root_val = effective.get("permitrootlogin", "<missing>")
        if root_val != "no":
            mismatches.append(f"PermitRootLogin={root_val} (expected no)")

        pwd_val = effective.get("passwordauthentication", "<missing>")
        if pwd_val != "no":
            mismatches.append(f"PasswordAuthentication={pwd_val} (expected no)")

        kbd_val = effective.get(
            "kbdinteractiveauthentication",
            effective.get("challengeresponseauthentication", "<missing>"),
        )
        if kbd_val != "no":
            mismatches.append(f"KbdInteractiveAuthentication={kbd_val} (expected no)")

        max_tries_raw = effective.get("maxauthtries", "<missing>")
        try:
            max_tries_ok = int(max_tries_raw) <= MAX_AUTH_TRIES_LIMIT
        except ValueError:
            max_tries_ok = False
        if not max_tries_ok:
            mismatches.append(f"MaxAuthTries={max_tries_raw} (expected <= {MAX_AUTH_TRIES_LIMIT})")

        x11_val = effective.get("x11forwarding", "<missing>")
        if x11_val != "no":
            mismatches.append(f"X11Forwarding={x11_val} (expected no)")

        return mismatches

    def _compute_severity(
        self,
        non_compliant: list[dict[str, str]],
        telemetry: AuthTelemetry,
    ) -> Severity:
        by_key = {item["key"]: item["current"] for item in non_compliant}
        root_yes = by_key.get("permitrootlogin") == "yes"
        pwd_yes = by_key.get("passwordauthentication") == "yes"
        kbd_yes = by_key.get("kbdinteractiveauthentication") == "yes"

        if root_yes and (pwd_yes or (telemetry.available and telemetry.failed_connections > 0)):
            return "critical"
        if root_yes or pwd_yes or kbd_yes:
            return "high"
        return "medium"

    @staticmethod
    def _render_dropin_content() -> str:
        # 00-wargline.conf runs before distribution drop-ins (e.g. 50-cloud-init.conf)
        # because OpenSSH applies first-match-wins precedence.
        return (
            "# Managed by wargline (ssh.hardening)\n"
            "PermitRootLogin no\n"
            "PasswordAuthentication no\n"
            "KbdInteractiveAuthentication no\n"
            f"MaxAuthTries {MAX_AUTH_TRIES_LIMIT}\n"
            "X11Forwarding no\n"
        )

    @staticmethod
    def _format_block_reason(preflight: SSHPreflightResult) -> str:
        users = ", ".join(preflight.checked_users) or "current user"
        key = preflight.block_reason_key
        if key == "rules.ssh_hardening.block_reason_pubkey_disabled":
            return t(key, users=users)
        if key == "rules.ssh_hardening.block_reason_authorized_keys_command":
            return t(key, command=preflight.block_reason_detail or "unknown")
        if key == "rules.ssh_hardening.block_reason_user_denied":
            return t(key, users=users, detail=preflight.block_reason_detail or "denied")
        if key == "rules.ssh_hardening.block_reason_auth_methods":
            return t(key, methods=preflight.block_reason_detail or "unknown")
        if preflight.block_reason_detail and "directly as root" in preflight.block_reason_detail:
            return preflight.block_reason_detail
        return t("rules.ssh_hardening.block_reason_no_keys", users=users)

    def export_plan(self, lang: str = "en") -> ExportPlan:
        return ExportPlan(
            rule_id=self.rule_id,
            title=t("rules.ssh_hardening.title", lang=lang),
            layer=self.layer,
            mitre_attack=list(self.mitre_attack),
            apply_capable=True,
            requires_deadman_switch=self.requires_deadman_switch,
            files=[
                ExportFile(
                    path=SSHD_DROPIN_PATH,
                    content=self._render_dropin_content(),
                    mode=0o644,
                )
            ],
            settings={directive: expected for directive, expected in _AUDITED_DIRECTIVES.values()},
            validation_commands=[["sshd", "-t"]],
            services_to_reload=[ExportServiceReload(names=["ssh", "sshd"])],
            target_checks=[
                ExportCheck(
                    kind="ssh_authorized_keys",
                    description=(
                        "Verify at least one valid OpenSSH public key line exists in "
                        "authorized_keys for SUDO_USER (else root)."
                    ),
                )
            ],
        )

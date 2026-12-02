import ipaddress
import re
from collections.abc import Iterable
from typing import Any

from wargline.core.context import SystemContext
from wargline.core.models import (
    DiffPreview,
    EvidenceItem,
    Explanation,
    FileDiff,
    FileOperation,
    Finding,
    HostInfo,
    ScanReport,
    SessionInfo,
    SnapshotFileEntry,
    SnapshotManifest,
)

_MAC_RE = re.compile(r"(?<![0-9A-Fa-f:-])((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})(?![0-9A-Fa-f:-])")
_IPV4_RE = re.compile(r"(?<![0-9.])((?:\d{1,3}\.){3}\d{1,3})(?!\d|\.\d)")
# Match IPv6 literals (at least two colons, optional embedded IPv4 and zone ID) without
# swallowing surrounding identifier characters or trailing sentence punctuation.
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9_:.])"
    r"((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:\.\d{1,3}){0,3}(?:%[A-Za-z0-9_.-]+)?)"
    r"(?![A-Za-z0-9_])"
)
_HOME_PATH_RE = re.compile(r"(?<![A-Za-z0-9_.-])/home/([A-Za-z0-9._-]+)")
_FQDN_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)"
    r"(?![A-Za-z0-9_/-]|\.[A-Za-z0-9])"
)
_VERSION_PREFIX_RE = re.compile(r"(?<![A-Za-z0-9_])version[\s:=]+$", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(r"^(?:host|ip|user|mac|port)-\d+$")

_RESERVED_HOSTS: frozenset[str] = frozenset(
    {
        "",
        "unknown",
        "localhost",
        "localhost.localdomain",
        "openssh.com",
    }
)

_RESERVED_USERS: frozenset[str] = frozenset(
    {
        "",
        "root",
        "ALL",
        "all",
        "unknown",
        "none",
        "default",
        "any",
        "docker",
        "sudo",
        "wheel",
        "ssh",
        "sshd",
        "systemd",
    }
)

_KNOWN_FILE_EXTENSIONS: frozenset[str] = frozenset(
    {
        "conf",
        "yaml",
        "yml",
        "json",
        "py",
        "sh",
        "txt",
        "md",
        "html",
        "htm",
        "xml",
        "log",
        "service",
        "timer",
        "socket",
        "d",
        "sock",
        "cfg",
        "ini",
        "toml",
        "pid",
        "lock",
        "bak",
        "tmp",
        "target",
        "mount",
        "path",
        "slice",
        "scope",
        "rules",
        "list",
        "pem",
        "crt",
        "tgz",
        "gz",
    }
)

_NON_FQDN_PREFIXES: tuple[str, ...] = (
    "net.ipv4.",
    "net.ipv6.",
    "net.core.",
    "net.netfilter.",
    "wargline.",
    "rules.",
    "ansible.builtin.",
    "ansible_date_time.",
)

_RULE_ID_PREFIXES: tuple[str, ...] = (
    "ssh.",
    "firewall.",
    "services.",
    "system.",
)


class ReportRedactor:
    """Replaces host-identifying tokens with stable placeholders within a single report."""

    def __init__(
        self,
        *,
        hostnames: Iterable[str] = (),
        usernames: Iterable[str] = (),
        rule_ids: Iterable[str] = (),
    ) -> None:
        self._maps: dict[str, dict[str, str]] = {
            "host": {},
            "ip": {},
            "mac": {},
            "user": {},
            "port": {},
        }
        self._counters: dict[str, int] = {
            "host": 0,
            "ip": 0,
            "mac": 0,
            "user": 0,
            "port": 0,
        }
        self._rule_ids: frozenset[str] = frozenset(rid.strip().lower() for rid in rule_ids if rid)
        self._host_aliases: dict[str, str] = {}
        self._known_host_tokens: list[str] = []
        self._known_user_tokens: list[str] = []

        self._register_hostnames(hostnames)
        self._register_usernames(usernames)

        self._known_host_re: re.Pattern[str] | None = self._compile_token_pattern(
            self._known_host_tokens, case_insensitive=True
        )
        self._known_user_re: re.Pattern[str] | None = self._compile_token_pattern(
            self._known_user_tokens, case_insensitive=False
        )

    def _placeholder(self, category: str, canonical_value: str) -> str:
        table = self._maps[category]
        existing = table.get(canonical_value)
        if existing is not None:
            return existing
        self._counters[category] += 1
        token = f"{category}-{self._counters[category]}"
        table[canonical_value] = token
        return token

    def _register_hostnames(self, hostnames: Iterable[str]) -> None:
        tokens: set[str] = set()
        for raw in sorted(set(hostnames)):
            cleaned = raw.strip().rstrip(".")
            lower = cleaned.lower()
            if not lower or lower in _RESERVED_HOSTS or _PLACEHOLDER_RE.match(lower):
                continue
            tokens.add(lower)
            self._host_aliases[lower] = lower
            if "." in lower:
                short = lower.split(".", 1)[0]
                if (
                    len(short) >= 2
                    and short not in _RESERVED_HOSTS
                    and short not in _RESERVED_USERS
                ):
                    tokens.add(short)
                    # Map the bare hostname of an FQDN to the same host placeholder.
                    self._host_aliases.setdefault(short, lower)
        self._known_host_tokens = sorted(tokens, key=lambda s: (-len(s), s))

    def _register_usernames(self, usernames: Iterable[str]) -> None:
        tokens: set[str] = set()
        for raw in usernames:
            cleaned = _normalize_principal_name(raw)
            if (
                not cleaned
                or cleaned in _RESERVED_USERS
                or _PLACEHOLDER_RE.match(cleaned)
                or cleaned.startswith("#")
            ):
                continue
            tokens.add(cleaned)
        self._known_user_tokens = sorted(tokens, key=lambda s: (-len(s), s))

    @staticmethod
    def _compile_token_pattern(
        tokens: list[str],
        *,
        case_insensitive: bool,
    ) -> re.Pattern[str] | None:
        if not tokens:
            return None
        # Whole-token rule for host/user/group names:
        # - `/home/<name>` is always redacted to `/home/user-N` in an earlier pass.
        # - Elsewhere, `<name>` is replaced only when not adjacent to identifier or
        #   path-separator characters (`[A-Za-z0-9_/-]`) and not immediately followed
        #   by `.<alnum>` (a dotted filename or identifier). This preserves system paths
        #   such as `/etc/sudoers.d/ops` and `/etc/sudoers.d/10-ops` while still
        #   redacting `ops`, `%ops`, `user=ops`, `(ops)`, `ops.`, and `ops@192.0.2.10`.
        escaped = "|".join(re.escape(tok) for tok in tokens)
        flags = re.IGNORECASE if case_insensitive else 0
        return re.compile(
            rf"(?<![A-Za-z0-9_/-])({escaped})(?![A-Za-z0-9_/-]|\.[A-Za-z0-9])",
            flags,
        )

    def redact_string(self, text: str) -> str:
        """Redact sensitive values inside a single string while keeping meaning intact."""
        if not text:
            return text

        out = _MAC_RE.sub(self._replace_mac, text)
        out = _IPV6_RE.sub(self._replace_ipv6, out)
        out = _IPV4_RE.sub(self._replace_ipv4, out)
        out = _FQDN_RE.sub(self._replace_fqdn, out)
        if self._known_host_re is not None:
            out = self._known_host_re.sub(self._replace_known_host, out)
        out = _HOME_PATH_RE.sub(self._replace_home_path, out)
        if self._known_user_re is not None:
            out = self._known_user_re.sub(self._replace_known_user, out)
        return out

    def redact_ssh_connection(self, conn: str) -> str:
        """Redact IPs, client source port, and any non-22 server port in SSH_CONNECTION."""
        parts = conn.split()
        if len(parts) == 4 and parts[1].isdigit():
            client_ip = self.redact_string(parts[0])
            client_port = self._placeholder("port", parts[1])
            server_ip = self.redact_string(parts[2])
            server_port = (
                self._placeholder("port", parts[3])
                if parts[3].isdigit() and parts[3] != "22"
                else parts[3]
            )
            return f"{client_ip} {client_port} {server_ip} {server_port}"
        return self.redact_string(conn)

    def _replace_mac(self, match: re.Match[str]) -> str:
        raw = match.group(1)
        return self._placeholder("mac", raw.lower())

    def _replace_ipv4(self, match: re.Match[str]) -> str:
        raw = match.group(1)
        start = match.start(1)
        text = match.string
        # Do not treat dotted version numbers (`v1.2.3.4`, `version 2.40.1.2`) as IPv4.
        if (
            start > 0
            and text[start - 1] in {"v", "V"}
            and (start == 1 or not (text[start - 2].isalnum() or text[start - 2] == "_"))
        ):
            return raw
        if _VERSION_PREFIX_RE.search(text[:start]):
            return raw
        try:
            addr = ipaddress.IPv4Address(raw)
        except ValueError:
            return raw
        if addr.is_loopback or addr.is_unspecified:
            return raw
        return self._placeholder("ip", str(addr))

    def _replace_ipv6(self, match: re.Match[str]) -> str:
        raw = match.group(1)
        addr_part = raw.split("%", 1)[0]
        try:
            addr = ipaddress.IPv6Address(addr_part)
        except ValueError:
            return raw
        if addr.is_loopback or addr.is_unspecified:
            return raw
        return self._placeholder("ip", str(addr))

    def _replace_fqdn(self, match: re.Match[str]) -> str:
        raw = match.group(1)
        lower = raw.lower()
        if lower in _RESERVED_HOSTS or lower in self._rule_ids:
            return raw
        if any(lower.startswith(prefix) for prefix in _NON_FQDN_PREFIXES):
            return raw
        if lower.count(".") == 1 and any(lower.startswith(prefix) for prefix in _RULE_ID_PREFIXES):
            return raw
        if lower in self._host_aliases:
            canonical = self._host_aliases[lower]
            return self._placeholder("host", canonical)
        last_label = lower.rsplit(".", 1)[-1]
        if not last_label.isalpha() or last_label in _KNOWN_FILE_EXTENSIONS:
            return raw
        return self._placeholder("host", lower)

    def _replace_known_host(self, match: re.Match[str]) -> str:
        raw = match.group(1)
        lower = raw.lower()
        canonical = self._host_aliases.get(lower, lower)
        return self._placeholder("host", canonical)

    def _replace_home_path(self, match: re.Match[str]) -> str:
        user = match.group(1)
        if user in _RESERVED_USERS or _PLACEHOLDER_RE.match(user):
            return match.group(0)
        return f"/home/{self._placeholder('user', user)}"

    def _replace_known_user(self, match: re.Match[str]) -> str:
        user = match.group(1)
        if user in _RESERVED_USERS or _PLACEHOLDER_RE.match(user):
            return user
        return self._placeholder("user", user)

    def redact_any(self, value: Any) -> Any:
        """Recursively redact nested strings in dict keys, dict values, lists, and tuples."""
        if isinstance(value, str):
            return self.redact_string(value)
        if isinstance(value, list):
            return [self.redact_any(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self.redact_any(item) for item in value)
        if isinstance(value, dict):
            return {
                (self.redact_string(k) if isinstance(k, str) else k): self.redact_any(v)
                for k, v in value.items()
            }
        return value


def _normalize_principal_name(raw: str) -> str:
    cleaned = raw.strip()
    while cleaned and cleaned[0] in {"!", "%", "+"}:
        cleaned = cleaned[1:]
    return cleaned.strip()


def _harvest_home_users_from_value(value: Any, out: set[str]) -> None:
    if isinstance(value, str):
        for match in _HOME_PATH_RE.finditer(value):
            out.add(match.group(1))
    elif isinstance(value, list | tuple):
        for item in value:
            _harvest_home_users_from_value(item, out)
    elif isinstance(value, dict):
        for k, v in value.items():
            _harvest_home_users_from_value(k, out)
            _harvest_home_users_from_value(v, out)


def _collect_usernames_and_groups(
    report: ScanReport,
    ctx: SystemContext | None = None,
) -> set[str]:
    names: set[str] = set()
    if report.host.effective_user:
        names.add(report.host.effective_user)
    if report.host.sudo_user:
        names.add(report.host.sudo_user)

    if ctx is not None:
        if ctx.host.effective_user:
            names.add(ctx.host.effective_user)
        if ctx.host.sudo_user:
            names.add(ctx.host.sudo_user)
        for entry in ctx.list_dir("/home"):
            if entry:
                names.add(entry)

    _harvest_home_users_from_value(report.model_dump(mode="python"), names)

    for finding in report.findings:
        meta = finding.metadata
        if not isinstance(meta, dict):
            continue

        raw_issues = meta.get("issues")
        if isinstance(raw_issues, list):
            for issue in raw_issues:
                if not isinstance(issue, dict):
                    continue
                principal = issue.get("principal")
                if isinstance(principal, str):
                    names.add(principal)
                members = issue.get("members")
                if isinstance(members, list):
                    for member in members:
                        if isinstance(member, str):
                            names.add(member)

        docker_members = meta.get("docker_group_members")
        if isinstance(docker_members, list):
            for member in docker_members:
                if isinstance(member, str):
                    names.add(member)

        bindings = meta.get("nopasswd_defaults_bindings")
        if isinstance(bindings, list):
            for binding in bindings:
                if not isinstance(binding, dict):
                    continue
                entries = binding.get("entries")
                if isinstance(entries, list):
                    for entry in entries:
                        if (
                            isinstance(entry, dict)
                            and entry.get("kind") in {"username", "usergroup"}
                            and isinstance(entry.get("value"), str)
                        ):
                            names.add(entry["value"])

        preflight = meta.get("preflight")
        if isinstance(preflight, dict):
            for key in ("checked_users", "verified_users"):
                users = preflight.get(key)
                if isinstance(users, list):
                    for user in users:
                        if isinstance(user, str):
                            names.add(user)
            statuses = preflight.get("key_statuses")
            if isinstance(statuses, list):
                for status in statuses:
                    if isinstance(status, dict) and isinstance(status.get("user"), str):
                        names.add(status["user"])

        telemetry = meta.get("telemetry")
        if isinstance(telemetry, dict):
            top_users = telemetry.get("top_users")
            if isinstance(top_users, list):
                for user in top_users:
                    if isinstance(user, str):
                        names.add(user)

    return names


def _redact_host(host: HostInfo, redactor: ReportRedactor) -> HostInfo:
    redacted_session = SessionInfo(
        kind=host.session.kind,
        ssh_connection=(
            redactor.redact_ssh_connection(host.session.ssh_connection)
            if host.session.ssh_connection is not None
            else None
        ),
        sshd_pid=host.session.sshd_pid,
        audit_session_id=host.session.audit_session_id,
    )
    redacted_ssh_conn = (
        redactor.redact_ssh_connection(host.ssh_connection)
        if host.ssh_connection is not None
        else None
    )
    return HostInfo(
        hostname=redactor.redact_string(host.hostname),
        os_id=host.os_id,
        os_version=host.os_version,
        os_pretty_name=redactor.redact_string(host.os_pretty_name),
        kernel=redactor.redact_string(host.kernel),
        init_system=host.init_system,
        is_root=host.is_root,
        effective_user=redactor.redact_string(host.effective_user),
        sudo_user=redactor.redact_string(host.sudo_user) if host.sudo_user is not None else None,
        ssh_connection=redacted_ssh_conn,
        session=redacted_session,
        ssh_auth_sock_present=host.ssh_auth_sock_present,
        is_container=host.is_container,
        container_reason=(
            redactor.redact_string(host.container_reason)
            if host.container_reason is not None
            else None
        ),
    )


def _redact_evidence(item: EvidenceItem, redactor: ReportRedactor) -> EvidenceItem:
    redacted_val: str | int | float | bool | list[str]
    if isinstance(item.value, str):
        redacted_val = redactor.redact_string(item.value)
    elif isinstance(item.value, list):
        redacted_val = [redactor.redact_string(v) for v in item.value]
    else:
        redacted_val = item.value
    return EvidenceItem(
        label=redactor.redact_string(item.label),
        value=redacted_val,
        source=redactor.redact_string(item.source),
    )


def _redact_explanation(explanation: Explanation, redactor: ReportRedactor) -> Explanation:
    return Explanation(
        rule_id=explanation.rule_id,
        lang=explanation.lang,
        title=redactor.redact_string(explanation.title),
        risk=redactor.redact_string(explanation.risk),
        evidence_summary=redactor.redact_string(explanation.evidence_summary),
        remediation_overview=redactor.redact_string(explanation.remediation_overview),
        blast_radius_notes=redactor.redact_string(explanation.blast_radius_notes),
        mitre_attack=list(explanation.mitre_attack),
    )


def _redact_finding(finding: Finding, redactor: ReportRedactor) -> Finding:
    redacted_metadata = redactor.redact_any(finding.metadata)
    return Finding(
        rule_id=finding.rule_id,
        layer=finding.layer,
        severity=finding.severity,
        title=redactor.redact_string(finding.title),
        summary=redactor.redact_string(finding.summary),
        mitre_attack=list(finding.mitre_attack),
        evidence=[_redact_evidence(ev, redactor) for ev in finding.evidence],
        related_paths=[redactor.redact_string(p) for p in finding.related_paths],
        metadata=redacted_metadata if isinstance(redacted_metadata, dict) else {},
        blast_radius=finding.blast_radius,
        requires_deadman_switch=finding.requires_deadman_switch,
        permission_notes=[redactor.redact_string(note) for note in finding.permission_notes],
        explanation=(
            _redact_explanation(finding.explanation, redactor)
            if finding.explanation is not None
            else None
        ),
    )


def redact_scan_report(
    report: ScanReport,
    *,
    ctx: SystemContext | None = None,
) -> ScanReport:
    """Return a copy of ``report`` with host-identifying tokens replaced by stable placeholders."""
    hostnames: list[str] = [report.host.hostname]
    if ctx is not None and ctx.host.hostname not in hostnames:
        hostnames.append(ctx.host.hostname)

    usernames = _collect_usernames_and_groups(report, ctx=ctx)
    rule_ids = {
        *report.rules_evaluated,
        *(f.rule_id for f in report.findings),
        *report.errors.keys(),
    }
    redactor = ReportRedactor(hostnames=hostnames, usernames=usernames, rule_ids=rule_ids)

    return ScanReport(
        schema_version=report.schema_version,
        version=report.version,
        lang=report.lang,
        scanned_at=report.scanned_at,
        host=_redact_host(report.host, redactor),
        rules_evaluated=list(report.rules_evaluated),
        summary=dict(report.summary),
        findings=[_redact_finding(f, redactor) for f in report.findings],
        warnings=[redactor.redact_string(w) for w in report.warnings],
        errors={rule_id: redactor.redact_string(msg) for rule_id, msg in report.errors.items()},
    )


DEFAULT_PRESERVED_KEYS: frozenset[str] = frozenset(
    {
        "preview_hash",
        "request_id",
        "snapshot_id",
        "rule_id",
        "sha256",
        "watchdog_unit",
        "created_at",
        "expires_at",
        "updated_at",
        "scanned_at",
        "state",
        "format",
        "approve_command",
        "reject_command",
        "confirm_command",
    }
)


def build_redactor(
    *,
    ctx: SystemContext | None = None,
    hostnames: Iterable[str] = (),
    usernames: Iterable[str] = (),
    rule_ids: Iterable[str] = (),
    harvest_from: Any = None,
) -> ReportRedactor:
    """Create a ReportRedactor seeded from SystemContext and optional extra tokens."""
    collected_hosts: list[str] = list(hostnames)
    collected_users: set[str] = set(usernames)
    if ctx is not None:
        if ctx.host.hostname and ctx.host.hostname not in collected_hosts:
            collected_hosts.append(ctx.host.hostname)
        if ctx.host.effective_user:
            collected_users.add(ctx.host.effective_user)
        if ctx.host.sudo_user:
            collected_users.add(ctx.host.sudo_user)
        for entry in ctx.list_dir("/home"):
            if entry:
                collected_users.add(entry)
    if harvest_from is not None:
        _harvest_home_users_from_value(harvest_from, collected_users)
    return ReportRedactor(
        hostnames=collected_hosts,
        usernames=collected_users,
        rule_ids=rule_ids,
    )


def redact_explanation(
    explanation: Explanation,
    *,
    ctx: SystemContext | None = None,
    rule_ids: Iterable[str] = (),
) -> Explanation:
    """Return a copy of ``explanation`` with host-identifying tokens redacted."""
    redactor = build_redactor(
        ctx=ctx,
        rule_ids={explanation.rule_id, *rule_ids},
        harvest_from=explanation.model_dump(mode="python"),
    )
    return _redact_explanation(explanation, redactor)


def redact_diff_preview(
    preview: DiffPreview,
    *,
    ctx: SystemContext | None = None,
    rule_ids: Iterable[str] = (),
) -> DiffPreview:
    """Return a copy of ``preview`` with strings redacted while keeping preview_hash intact."""
    redactor = build_redactor(
        ctx=ctx,
        rule_ids={preview.rule_id, *rule_ids},
        harvest_from=preview.model_dump(mode="python"),
    )
    return DiffPreview(
        rule_id=preview.rule_id,
        file_diffs=[
            FileDiff(
                path=redactor.redact_string(diff.path),
                unified_diff=redactor.redact_string(diff.unified_diff),
                action=diff.action,
            )
            for diff in preview.file_diffs
        ],
        file_operations=[
            FileOperation(
                path=redactor.redact_string(op.path),
                action=op.action,
                mode=op.mode,
            )
            for op in preview.file_operations
        ],
        command_argvs=[
            [redactor.redact_string(arg) for arg in argv] for argv in preview.command_argvs
        ],
        commands=[redactor.redact_string(cmd) for cmd in preview.commands],
        warnings=[redactor.redact_string(w) for w in preview.warnings],
        blocked=preview.blocked,
        block_reason=(
            redactor.redact_string(preview.block_reason)
            if preview.block_reason is not None
            else None
        ),
        preview_hash=preview.preview_hash,
    )


def redact_snapshot_manifest(
    manifest: SnapshotManifest,
    *,
    ctx: SystemContext | None = None,
    rule_ids: Iterable[str] = (),
) -> SnapshotManifest:
    """Return a copy of ``manifest`` with session and path identifiers redacted."""
    redactor = build_redactor(
        ctx=ctx,
        rule_ids={manifest.rule_id, *rule_ids},
        harvest_from=manifest.model_dump(mode="python"),
    )
    redacted_session = SessionInfo(
        kind=manifest.session.kind,
        ssh_connection=(
            redactor.redact_ssh_connection(manifest.session.ssh_connection)
            if manifest.session.ssh_connection is not None
            else None
        ),
        sshd_pid=manifest.session.sshd_pid,
        audit_session_id=manifest.session.audit_session_id,
    )
    redacted_ssh = (
        redactor.redact_ssh_connection(manifest.ssh_connection)
        if manifest.ssh_connection is not None
        else None
    )
    return SnapshotManifest(
        snapshot_id=manifest.snapshot_id,
        rule_id=manifest.rule_id,
        created_at=manifest.created_at,
        ssh_connection=redacted_ssh,
        session=redacted_session,
        service_name=manifest.service_name,
        watchdog_unit=manifest.watchdog_unit,
        watchdog_timeout=manifest.watchdog_timeout,
        state=manifest.state,
        files=[
            SnapshotFileEntry(
                path=redactor.redact_string(entry.path),
                existed=entry.existed,
                mode=entry.mode,
                uid=entry.uid,
                gid=entry.gid,
                sha256=entry.sha256,
                backup_file=entry.backup_file,
            )
            for entry in manifest.files
        ],
        runtime_values={
            key: redactor.redact_string(val) for key, val in manifest.runtime_values.items()
        },
    )


def _redact_structured(
    value: Any,
    redactor: ReportRedactor,
    preserved_keys: frozenset[str],
) -> Any:
    if isinstance(value, str):
        return redactor.redact_string(value)
    if isinstance(value, list):
        return [_redact_structured(item, redactor, preserved_keys) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_structured(item, redactor, preserved_keys) for item in value)
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and key in preserved_keys:
                out[key] = item
            elif isinstance(key, str) and key == "ssh_connection" and isinstance(item, str):
                out[key] = redactor.redact_ssh_connection(item)
            else:
                new_key = redactor.redact_string(key) if isinstance(key, str) else key
                out[new_key] = _redact_structured(item, redactor, preserved_keys)
        return out
    return value


def redact_value(
    value: Any,
    *,
    ctx: SystemContext | None = None,
    rule_ids: Iterable[str] = (),
    preserved_keys: frozenset[str] = DEFAULT_PRESERVED_KEYS,
) -> Any:
    """Recursively redact a JSON-compatible payload while preserving opaque protocol IDs."""
    redactor = build_redactor(ctx=ctx, rule_ids=rule_ids, harvest_from=value)
    return _redact_structured(value, redactor, preserved_keys)

import hashlib
import json
import shlex
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, model_validator

Layer = Literal["access", "network", "services", "system"]
Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITY_ORDER: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")
LAYER_ORDER: tuple[Layer, ...] = ("access", "network", "services", "system")
SCAN_REPORT_SCHEMA_VERSION = "1"
RiskLevel = Literal["low", "medium", "high"]
InitSystem = Literal["systemd", "openrc", "sysvinit", "unknown"]
FileAction = Literal["create", "modify", "delete"]
SnapshotState = Literal["armed", "confirmed", "rolled_back", "failed"]
RequestState = Literal[
    "pending",
    "expired",
    "rejected",
    "applied",
    "confirmed",
    "rolled_back",
    "failed",
]
SessionKind = Literal["ssh", "console", "unresolved"]
ExportFormat = Literal["bash", "ansible"]
ExportCheckKind = Literal[
    "ssh_authorized_keys",
    "sysctl_not_container",
    "sysctl_runtime_keys",
    "apt_package_installed",
    "apt_periodic_enabled",
]


class SessionInfo(BaseModel):
    """Resolved operator session identity across sudo env_reset boundaries."""

    model_config = ConfigDict(frozen=True)

    kind: SessionKind = "console"
    ssh_connection: str | None = None
    sshd_pid: int | None = None
    audit_session_id: int | None = None


class BlastRadius(BaseModel):
    """Operational impact of applying a rule remediation."""

    model_config = ConfigDict(frozen=True)

    restarts_services: list[str] = Field(default_factory=list)
    disrupts_active_sessions: bool = False
    risk_level: RiskLevel = "low"
    notes_key: str


class EvidenceItem(BaseModel):
    """Concrete local telemetry or configuration fact backing a finding."""

    model_config = ConfigDict(frozen=True)

    label: str
    value: str | int | float | bool | list[str]
    source: str = ""


class Explanation(BaseModel):
    """Localized explanation of risk, local evidence, and remediation impact."""

    rule_id: str
    lang: str
    title: str
    risk: str
    evidence_summary: str
    remediation_overview: str
    blast_radius_notes: str
    mitre_attack: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    """Read-only security finding emitted by a rule."""

    rule_id: str
    layer: Layer
    severity: Severity
    title: str
    summary: str
    mitre_attack: list[str] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    related_paths: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    blast_radius: BlastRadius
    requires_deadman_switch: bool = False
    permission_notes: list[str] = Field(default_factory=list)
    explanation: Explanation | None = None


class ApplyOptions(BaseModel):
    """Typed options controlling preview and apply watchdog behavior."""

    watchdog_timeout: int | None = None
    allow_no_watchdog: bool = False
    expected_preview_hash: str | None = None


class ExportFile(BaseModel):
    """Host-independent managed file emitted by an apply-capable rule export."""

    model_config = ConfigDict(frozen=True)

    path: str
    content: str = ""
    mode: int = 0o644
    dynamic_sysctl_keys: bool = False


class ExportSysctlEntry(BaseModel):
    """Single sysctl key/value managed by an exported rule."""

    model_config = ConfigDict(frozen=True)

    key: str
    value: str
    compliant_values: list[str] = Field(default_factory=list)


class ExportServiceReload(BaseModel):
    """Target service to reload after applying a rule, with fallback unit names."""

    model_config = ConfigDict(frozen=True)

    names: list[str] = Field(default_factory=list)


class ExportCheck(BaseModel):
    """Target-side pre-flight check required before applying an exported rule."""

    model_config = ConfigDict(frozen=True)

    kind: ExportCheckKind
    description: str
    params: dict[str, str] = Field(default_factory=dict)


class ExportPlan(BaseModel):
    """Host-independent export specification returned by BaseRule.export_plan()."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    title: str
    layer: Layer
    mitre_attack: list[str] = Field(default_factory=list)
    apply_capable: bool
    requires_deadman_switch: bool = False
    files: list[ExportFile] = Field(default_factory=list)
    settings: dict[str, str] = Field(default_factory=dict)
    sysctl_entries: list[ExportSysctlEntry] = Field(default_factory=list)
    validation_commands: list[list[str]] = Field(default_factory=list)
    services_to_reload: list[ExportServiceReload] = Field(default_factory=list)
    target_checks: list[ExportCheck] = Field(default_factory=list)
    manual_guidance: list[str] = Field(default_factory=list)


class FileDiff(BaseModel):
    """Exact unified diff for a single target path."""

    model_config = ConfigDict(frozen=True)

    path: str
    unified_diff: str
    action: FileAction


class FileOperation(BaseModel):
    """Planned filesystem write or removal operation."""

    model_config = ConfigDict(frozen=True)

    path: str
    action: FileAction
    mode: int


class ExecutionPlan(BaseModel):
    """Shared plan of file operations and exact command argvs for preview and apply."""

    rule_id: str
    file_operations: list[FileOperation] = Field(default_factory=list)
    validation_argvs: list[list[str]] = Field(default_factory=list)
    watchdog_arm_argv: list[str] | None = None
    watchdog_verify_argv: list[str] | None = None
    reload_argv: list[str] | None = None
    post_watchdog_argvs: list[list[str]] = Field(default_factory=list)
    command_argvs: list[list[str]] = Field(default_factory=list)


class DiffPreview(BaseModel):
    """Dry-run preview of exact file changes and commands before apply."""

    rule_id: str
    file_diffs: list[FileDiff] = Field(default_factory=list)
    file_operations: list[FileOperation] = Field(default_factory=list)
    command_argvs: list[list[str]] = Field(default_factory=list)
    commands: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    blocked: bool = False
    block_reason: str | None = None
    preview_hash: str = ""

    @staticmethod
    def compute_hash(
        rule_id: str,
        file_diffs: Sequence[FileDiff],
        commands: Sequence[str],
        file_operations: Sequence[FileOperation] = (),
        command_argvs: Sequence[Sequence[str]] = (),
    ) -> str:
        payload = {
            "rule_id": rule_id,
            "file_diffs": [diff.model_dump(mode="json") for diff in file_diffs],
            "file_operations": [op.model_dump(mode="json") for op in file_operations],
            "commands": list(commands),
            "command_argvs": [list(argv) for argv in command_argvs],
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    @model_validator(mode="after")
    def _populate_preview_hash(self) -> "DiffPreview":
        if not self.commands and self.command_argvs:
            self.commands = [shlex.join(argv) for argv in self.command_argvs]
        if not self.preview_hash:
            self.preview_hash = self.compute_hash(
                self.rule_id,
                self.file_diffs,
                self.commands,
                self.file_operations,
                self.command_argvs,
            )
        return self


class SnapshotFileEntry(BaseModel):
    """Per-path metadata and backup reference stored inside a snapshot manifest."""

    model_config = ConfigDict(frozen=True)

    path: str
    existed: bool
    mode: int | None = None
    uid: int | None = None
    gid: int | None = None
    sha256: str | None = None
    backup_file: str | None = None


class SnapshotManifest(BaseModel):
    """Persistent state of an apply snapshot stored under /var/lib/wargline/snapshots/."""

    snapshot_id: str
    rule_id: str
    created_at: datetime
    ssh_connection: str | None = None
    session: SessionInfo = Field(default_factory=SessionInfo)
    service_name: str | None = None
    watchdog_unit: str | None = None
    watchdog_timeout: int = 60
    state: SnapshotState = "armed"
    files: list[SnapshotFileEntry] = Field(default_factory=list)
    runtime_values: dict[str, str] = Field(default_factory=dict)


class PreviewSummary(BaseModel):
    """Redacted summary of a DiffPreview stored alongside a pending apply request."""

    model_config = ConfigDict(frozen=True)

    changed_paths: list[str] = Field(default_factory=list)
    commands: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class ApplyRequest(BaseModel):
    """Persistent human-approval request stored under /run/wargline/requests/."""

    request_id: str
    rule_id: str
    preview_hash: str
    preview_summary: PreviewSummary
    created_at: datetime
    expires_at: datetime
    state: RequestState = "pending"
    snapshot_id: str | None = None
    watchdog_unit: str | None = None
    watchdog_timeout: int | None = None
    error: str | None = None
    updated_at: datetime | None = None


class ConfirmResult(BaseModel):
    """Outcome of confirming an armed snapshot and disarming its rollback timer."""

    snapshot_id: str
    success: bool
    watchdog_unit: str | None = None
    rolled_back: bool = False
    message: str = ""
    error: str | None = None


class ApplyResult(BaseModel):
    """Outcome of applying a rule remediation."""

    rule_id: str
    success: bool
    snapshot_id: str | None = None
    changed_files: list[str] = Field(default_factory=list)
    executed_commands: list[str] = Field(default_factory=list)
    watchdog_unit: str | None = None
    message: str = ""
    error: str | None = None


class RollbackResult(BaseModel):
    """Outcome of restoring a snapshot."""

    snapshot_id: str
    success: bool
    restored_files: list[str] = Field(default_factory=list)
    reloaded_services: list[str] = Field(default_factory=list)
    message: str = ""
    error: str | None = None


class CommandResult(BaseModel):
    """Result of invoking an external command via CommandRunner."""

    model_config = ConfigDict(frozen=True)

    argv: list[str]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    not_found: bool = False
    permission_denied: bool = False


class FileStat(BaseModel):
    """POSIX permission bits, owner UID, and symlink flag for a file or directory."""

    model_config = ConfigDict(frozen=True)

    mode: int
    uid: int
    is_symlink: bool = False


class AuthorizedKeyStatus(BaseModel):
    """Inspection result for a user's OpenSSH authorized_keys file."""

    user: str
    path: str
    exists: bool
    valid_key_count: int = 0
    permissions_ok: bool = False
    owner_uid: int | None = None
    mode_octal: str | None = None
    ssh_dir_mode_octal: str | None = None
    home_dir_mode_octal: str | None = None
    error: str | None = None


class HostInfo(BaseModel):
    """Read-only host metadata collected before rule execution."""

    hostname: str = "unknown"
    os_id: str = "unknown"
    os_version: str = ""
    os_pretty_name: str = ""
    kernel: str = ""
    init_system: InitSystem = "unknown"
    is_root: bool = False
    effective_user: str = ""
    sudo_user: str | None = None
    ssh_connection: str | None = None
    session: SessionInfo = Field(default_factory=SessionInfo)
    ssh_auth_sock_present: bool = False
    is_container: bool = False
    container_reason: str | None = None

    @model_validator(mode="after")
    def _sync_session_fields(self) -> "HostInfo":
        if self.ssh_connection and self.session.ssh_connection is None:
            self.session = self.session.model_copy(
                update={"kind": "ssh", "ssh_connection": self.ssh_connection}
            )
        elif self.session.ssh_connection and not self.ssh_connection:
            self.ssh_connection = self.session.ssh_connection
        return self


class ScanReport(BaseModel):
    """Top-level structured report produced by a scan."""

    schema_version: str = SCAN_REPORT_SCHEMA_VERSION
    version: str
    lang: str = "en"
    scanned_at: datetime
    host: HostInfo
    rules_evaluated: list[str] = Field(default_factory=list)
    summary: dict[Severity, int] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    errors: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _populate_summary(self) -> "ScanReport":
        if not self.summary:
            counts: dict[Severity, int] = dict.fromkeys(SEVERITY_ORDER, 0)
            for finding in self.findings:
                counts[finding.severity] += 1
            self.summary = counts
        else:
            self.summary = {sev: int(self.summary.get(sev, 0)) for sev in SEVERITY_ORDER}
        return self


@runtime_checkable
class SafetyManager(Protocol):
    """Contract for snapshot, drop-in write, validation, and rollback timer operations."""

    def create_snapshot(
        self,
        rule_id: str,
        paths: Sequence[str],
        *,
        service_name: str | None = None,
        runtime_values: Mapping[str, str] | None = None,
    ) -> str: ...

    def write_dropin(self, path: str, content: str, mode: int = 0o644) -> None: ...

    def validate_command(self, argv: Sequence[str]) -> CommandResult: ...

    def arm_deadman_switch(self, snapshot_id: str, timeout_seconds: int = 60) -> str | None: ...

    def disarm_deadman_switch(self, unit_name: str) -> bool: ...

    def reload_service(self, service_name: str) -> CommandResult: ...

    def restore_snapshot(self, snapshot_id: str) -> list[str]: ...

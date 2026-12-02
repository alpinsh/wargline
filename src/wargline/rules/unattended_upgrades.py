import contextlib
import difflib
import re
import shlex
from collections.abc import Callable
from typing import ClassVar, Literal

from wargline.core.context import SystemContext
from wargline.core.models import (
    ApplyResult,
    BlastRadius,
    DiffPreview,
    EvidenceItem,
    ExecutionPlan,
    Explanation,
    ExportCheck,
    ExportFile,
    ExportPlan,
    FileAction,
    FileDiff,
    FileOperation,
    Finding,
    Layer,
    RollbackResult,
    SafetyManager,
    Severity,
)
from wargline.core.safety import LocalSafetyManager, build_execution_plan
from wargline.i18n import t
from wargline.rules.base import BaseRule

DistroFamily = Literal["debian", "rhel", "other"]

APT_AUTO_UPGRADES_PATH = "/etc/apt/apt.conf.d/20auto-upgrades"
APT_CONF_DIR = "/etc/apt/apt.conf.d"
APT_MAIN_CONF_PATH = "/etc/apt/apt.conf"
APT_TIMER_UNIT = "apt-daily-upgrade.timer"
APT_PACKAGE_NAME = "unattended-upgrades"

APT_AUTO_UPGRADES_CONTENT = (
    'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'
)

DNF_AUTOMATIC_CONF_PATH = "/etc/dnf/automatic.conf"
DNF_INSTALL_TIMER_UNIT = "dnf-automatic-install.timer"
DNF_MAIN_TIMER_UNIT = "dnf-automatic.timer"

_DEBIAN_IDS: frozenset[str] = frozenset(
    {"debian", "ubuntu", "linuxmint", "pop", "raspbian", "kali"}
)
_RHEL_IDS: frozenset[str] = frozenset(
    {"rhel", "fedora", "rocky", "almalinux", "centos", "ol", "centos-stream"}
)
_ENABLED_TIMER_STATES: frozenset[str] = frozenset({"enabled", "enabled-runtime", "static"})

_APT_DUMP_LINE_RE = re.compile(r'^\s*(?P<key>[A-Za-z0-9_.:+-]+)\s+"(?P<val>[^"]*)"\s*;\s*$')
_APT_IGNORED_FILENAME_RE = re.compile(
    r"(?:^\.|~$|\.(?:bak|disabled|save|rpmnew|rpmsave|dpkg-[a-z]+|ucf-[a-z]+)$)"
)
_APT_TOKEN_RE = re.compile(r'"(?:\\.|[^"\\])*"|[{}]|[;]|[^\s{};"]+')


def detect_distro_family(ctx: SystemContext) -> DistroFamily:
    """Classify the target OS into Debian/Ubuntu, RHEL/Fedora, or other."""
    os_id = ctx.host.os_id.lower()
    if os_id in _DEBIAN_IDS:
        return "debian"
    if os_id in _RHEL_IDS:
        return "rhel"

    os_release = ctx.read_file("/etc/os-release")
    if os_release:
        for raw_line in os_release.splitlines():
            line = raw_line.strip()
            if line.startswith("ID_LIKE="):
                likes = set(line.split("=", 1)[1].strip().strip('"').strip("'").lower().split())
                if likes & {"debian", "ubuntu"}:
                    return "debian"
                if likes & {"rhel", "fedora"}:
                    return "rhel"

    if os_id == "unknown":
        if ctx.is_dir(APT_CONF_DIR):
            return "debian"
        if ctx.file_exists(DNF_AUTOMATIC_CONF_PATH):
            return "rhel"

    return "other"


def parse_apt_config_dump(output: str) -> dict[str, str]:
    """Parse `apt-config dump` lines into a lowercase key -> value mapping."""
    parsed: dict[str, str] = {}
    for raw_line in output.splitlines():
        match = _APT_DUMP_LINE_RE.match(raw_line)
        if not match:
            continue
        parsed[match.group("key").lower()] = match.group("val")
    return parsed


def _strip_apt_comments(content: str) -> str:
    """Remove //, #, and /* ... */ comments from APT config text outside double quotes."""
    out: list[str] = []
    idx = 0
    length = len(content)
    in_quotes = False

    while idx < length:
        ch = content[idx]
        if in_quotes:
            out.append(ch)
            if ch == "\\" and idx + 1 < length:
                out.append(content[idx + 1])
                idx += 2
                continue
            if ch == '"':
                in_quotes = False
            idx += 1
            continue

        if ch == '"':
            in_quotes = True
            out.append(ch)
            idx += 1
            continue

        if ch == "#" or (ch == "/" and idx + 1 < length and content[idx + 1] == "/"):
            while idx < length and content[idx] != "\n":
                idx += 1
            continue

        if ch == "/" and idx + 1 < length and content[idx + 1] == "*":
            end = content.find("*/", idx + 2)
            idx = length if end == -1 else end + 2
            continue

        out.append(ch)
        idx += 1

    return "".join(out)


def parse_apt_conf_file(content: str) -> dict[str, str]:
    """Parse flat and block-scoped key/value assignments from an apt.conf.d file."""
    cleaned = _strip_apt_comments(content)
    tokens = _APT_TOKEN_RE.findall(cleaned)
    parsed: dict[str, str] = {}
    scope_stack: list[str] = []
    stmt: list[str] = []

    def _unquote(tok: str) -> str:
        if len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"':
            return tok[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        return tok

    def _record_statement(parts: list[str]) -> None:
        if len(parts) < 2:
            return
        raw_key = _unquote(parts[0]).strip(":")
        raw_val = _unquote(parts[1])
        if not raw_key:
            return
        prefix = "::".join(scope_stack)
        full_key = f"{prefix}::{raw_key}" if prefix else raw_key
        parsed[full_key.lower()] = raw_val

    for tok in tokens:
        if tok == "{":
            scope_name = _unquote(stmt[0]).strip(":") if stmt else ""
            scope_stack.append(scope_name)
            stmt.clear()
        elif tok == "}":
            if stmt:
                _record_statement(stmt)
                stmt.clear()
            if scope_stack:
                scope_stack.pop()
        elif tok == ";":
            if stmt:
                _record_statement(stmt)
                stmt.clear()
        else:
            stmt.append(tok)

    if stmt:
        _record_statement(stmt)

    return parsed


def find_apt_key_sources(ctx: SystemContext, key: str) -> list[tuple[str, str]]:
    """Scan /etc/apt/apt.conf.d/* and /etc/apt/apt.conf in APT load order for a key."""
    target = key.lower()
    matches: list[tuple[str, str]] = []

    candidate_paths: list[str] = []
    for name in ctx.list_dir(APT_CONF_DIR):
        if _APT_IGNORED_FILENAME_RE.search(name):
            continue
        candidate_paths.append(f"{APT_CONF_DIR}/{name}")
    if ctx.file_exists(APT_MAIN_CONF_PATH):
        candidate_paths.append(APT_MAIN_CONF_PATH)

    for path in candidate_paths:
        content = ctx.read_file(path)
        if content is None:
            continue
        parsed = parse_apt_conf_file(content)
        if target in parsed:
            matches.append((path, parsed[target]))

    return matches


def is_apt_unattended_enabled(value: str | None) -> bool:
    """Return True when APT::Periodic::Unattended-Upgrade is set to a non-zero schedule."""
    if value is None:
        return False
    normalized = value.strip().lower()
    if normalized in {"", "0", "false", "no", "off"}:
        return False
    if normalized == "always":
        return True
    try:
        return int(normalized) > 0
    except ValueError:
        return False


def is_apt_periodic_disabled(value: str | None) -> bool:
    """Return True when APT::Periodic::Enable explicitly disables periodic APT jobs."""
    if value is None:
        return False
    return value.strip().lower() in {"0", "false", "no", "off"}


def _find_last_override_file(
    sources: list[tuple[str, str]],
    predicate: Callable[[str], bool],
    *,
    exclude_path: str | None = None,
) -> str | None:
    chosen: str | None = None
    for path, val in sources:
        if exclude_path and path == exclude_path:
            continue
        if predicate(val):
            chosen = path
    return chosen


def parse_dnf_automatic_apply_updates(content: str) -> str | None:
    """Read apply_updates from the [commands] section of /etc/dnf/automatic.conf."""
    in_commands = False
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_commands = line[1:-1].strip().lower() == "commands"
            continue
        if not in_commands or "=" not in line:
            continue
        key, _, val = line.partition("=")
        if key.strip().lower() == "apply_updates":
            # Strip inline comments if present.
            cleaned = val.split("#", 1)[0].split(";", 1)[0].strip().lower()
            return cleaned
    return None


def _is_dnf_apply_updates_enabled(value: str | None) -> bool:
    if value is None:
        return False
    return value.strip().lower() in {"yes", "true", "1", "on"}


class UnattendedUpgradesRule(BaseRule):
    """Audits automatic security updates (Debian/Ubuntu unattended-upgrades, RHEL dnf-automatic)."""

    rule_id: ClassVar[str] = "system.unattended_upgrades"
    layer: ClassVar[Layer] = "system"
    severity: ClassVar[Severity] = "medium"
    mitre_attack: ClassVar[list[str]] = ["T1190"]
    requires_deadman_switch: ClassVar[bool] = False
    blast_radius: ClassVar[BlastRadius] = BlastRadius(
        restarts_services=[],
        disrupts_active_sessions=False,
        risk_level="low",
        notes_key="rules.unattended_upgrades.blast_radius",
    )

    def detect(self, ctx: SystemContext) -> Finding | None:
        family = detect_distro_family(ctx)
        if family == "debian":
            return self._detect_debian(ctx)
        if family == "rhel":
            return self._detect_rhel(ctx)
        return None

    def _detect_debian(self, ctx: SystemContext) -> Finding | None:
        pkg_res = ctx.run_command(
            ["dpkg-query", "-W", "-f=${Status}", APT_PACKAGE_NAME],
        )
        cfg_res = ctx.run_command(["apt-config", "dump", "APT::Periodic"])
        timer_res = ctx.run_command(["systemctl", "is-enabled", APT_TIMER_UNIT])

        if pkg_res.not_found and cfg_res.not_found:
            return None

        permission_notes: list[str] = []
        package_installed = (
            not pkg_res.not_found
            and pkg_res.returncode == 0
            and pkg_res.stdout.strip() == "install ok installed"
        )
        package_status = (
            pkg_res.stdout.strip()
            if (not pkg_res.not_found and pkg_res.returncode == 0)
            else "not installed"
        )

        apt_cfg: dict[str, str] = {}
        if not cfg_res.not_found and cfg_res.returncode == 0:
            apt_cfg = parse_apt_config_dump(cfg_res.stdout)
        else:
            permission_notes.append(
                "Could not query effective APT::Periodic settings via `apt-config dump`."
            )

        unattended_val = apt_cfg.get("apt::periodic::unattended-upgrade")
        enable_val = apt_cfg.get("apt::periodic::enable")

        unattended_ok = is_apt_unattended_enabled(unattended_val)
        periodic_disabled = is_apt_periodic_disabled(enable_val)

        timer_state = (
            timer_res.stdout.strip() or f"exit {timer_res.returncode}"
            if not timer_res.not_found
            else "unavailable"
        )
        timer_ok = (
            not timer_res.not_found
            and timer_res.returncode == 0
            and timer_state in _ENABLED_TIMER_STATES
        )

        enable_sources = find_apt_key_sources(ctx, "APT::Periodic::Enable")
        upgrade_sources = find_apt_key_sources(ctx, "APT::Periodic::Unattended-Upgrade")
        enable_override_file = (
            _find_last_override_file(enable_sources, is_apt_periodic_disabled)
            if periodic_disabled
            else None
        )
        upgrade_override_file = (
            _find_last_override_file(upgrade_sources, lambda v: not is_apt_unattended_enabled(v))
            if not unattended_ok
            else None
        )

        failing_conditions: list[str] = []
        evidence: list[EvidenceItem] = []

        if not package_installed:
            failing_conditions.append(f"package {APT_PACKAGE_NAME} is not installed")
            evidence.append(
                EvidenceItem(
                    label="package_status",
                    value=package_status,
                    source="dpkg-query",
                )
            )

        if periodic_disabled:
            override_note = (
                f" (overridden by {enable_override_file})" if enable_override_file else ""
            )
            failing_conditions.append(f'APT::Periodic::Enable is "{enable_val}"{override_note}')
            evidence.append(
                EvidenceItem(
                    label="APT::Periodic::Enable",
                    value=f'"{enable_val}"{override_note}',
                    source=enable_override_file or "apt-config dump APT::Periodic",
                )
            )

        if not unattended_ok:
            shown = f'"{unattended_val}"' if unattended_val is not None else "unset"
            override_note = f" (set in {upgrade_override_file})" if upgrade_override_file else ""
            failing_conditions.append(
                f"APT::Periodic::Unattended-Upgrade is {shown}{override_note}"
            )
            evidence.append(
                EvidenceItem(
                    label="APT::Periodic::Unattended-Upgrade",
                    value=f"{shown}{override_note}",
                    source=upgrade_override_file or "apt-config dump APT::Periodic",
                )
            )

        if not timer_ok:
            failing_conditions.append(f"{APT_TIMER_UNIT} is {timer_state}")
            evidence.append(
                EvidenceItem(
                    label=APT_TIMER_UNIT,
                    value=timer_state,
                    source="systemctl is-enabled",
                )
            )

        if not failing_conditions:
            return None

        override_files = [
            path for path in (enable_override_file, upgrade_override_file) if path is not None
        ]
        related_paths: list[str] = []
        if ctx.file_exists(APT_AUTO_UPGRADES_PATH):
            related_paths.append(APT_AUTO_UPGRADES_PATH)
        for src_path, _ in (*enable_sources, *upgrade_sources):
            if src_path not in related_paths:
                related_paths.append(src_path)
        for ov_path in override_files:
            if ov_path not in related_paths:
                related_paths.append(ov_path)
        related_paths.sort()
        summary = "Automatic security updates are not active: " + "; ".join(failing_conditions)

        return Finding(
            rule_id=self.rule_id,
            layer=self.layer,
            severity=self.severity,
            title=t("rules.unattended_upgrades.title"),
            summary=summary,
            mitre_attack=list(self.mitre_attack),
            evidence=evidence,
            related_paths=related_paths,
            metadata={
                "distro_family": "debian",
                "package_installed": package_installed,
                "package_status": package_status,
                "unattended_upgrade_value": unattended_val,
                "periodic_enable_value": enable_val,
                "periodic_master_disabled": periodic_disabled,
                "timer_unit": APT_TIMER_UNIT,
                "timer_state": timer_state,
                "timer_enabled": timer_ok,
                "enable_override_file": enable_override_file,
                "upgrade_override_file": upgrade_override_file,
                "override_files": override_files,
                "failing_conditions": failing_conditions,
            },
            blast_radius=self.blast_radius,
            requires_deadman_switch=self.requires_deadman_switch,
            permission_notes=permission_notes,
        )

    def _detect_rhel(self, ctx: SystemContext) -> Finding | None:
        install_timer_res = ctx.run_command(["systemctl", "is-enabled", DNF_INSTALL_TIMER_UNIT])
        main_timer_res = ctx.run_command(["systemctl", "is-enabled", DNF_MAIN_TIMER_UNIT])
        conf_content, conf_err = ctx.read_file_with_error(DNF_AUTOMATIC_CONF_PATH)

        if (
            install_timer_res.not_found
            and main_timer_res.not_found
            and conf_content is None
            and not ctx.is_dir("/etc/dnf")
        ):
            return None

        permission_notes: list[str] = []
        if conf_err == "permission_denied":
            permission_notes.append(
                f"Cannot read {DNF_AUTOMATIC_CONF_PATH} without elevated privileges; run with sudo."
            )

        install_state = (
            install_timer_res.stdout.strip() or f"exit {install_timer_res.returncode}"
            if not install_timer_res.not_found
            else "unavailable"
        )
        main_state = (
            main_timer_res.stdout.strip() or f"exit {main_timer_res.returncode}"
            if not main_timer_res.not_found
            else "unavailable"
        )
        install_enabled = (
            not install_timer_res.not_found
            and install_timer_res.returncode == 0
            and install_state in _ENABLED_TIMER_STATES
        )
        main_enabled = (
            not main_timer_res.not_found
            and main_timer_res.returncode == 0
            and main_state in _ENABLED_TIMER_STATES
        )
        timer_ok = install_enabled or main_enabled

        apply_updates_val = (
            parse_dnf_automatic_apply_updates(conf_content) if conf_content is not None else None
        )
        apply_updates_ok = _is_dnf_apply_updates_enabled(apply_updates_val)

        failing_conditions: list[str] = []
        evidence: list[EvidenceItem] = []

        if conf_content is None:
            failing_conditions.append(f"{DNF_AUTOMATIC_CONF_PATH} not found")
            evidence.append(
                EvidenceItem(
                    label="dnf_automatic_conf",
                    value=conf_err or "not_found",
                    source=DNF_AUTOMATIC_CONF_PATH,
                )
            )
        elif not apply_updates_ok:
            shown = apply_updates_val if apply_updates_val is not None else "unset"
            failing_conditions.append(f"apply_updates is {shown} in {DNF_AUTOMATIC_CONF_PATH}")
            evidence.append(
                EvidenceItem(
                    label="apply_updates",
                    value=shown,
                    source=DNF_AUTOMATIC_CONF_PATH,
                )
            )

        if not timer_ok:
            failing_conditions.append(
                f"neither {DNF_INSTALL_TIMER_UNIT} ({install_state}) "
                f"nor {DNF_MAIN_TIMER_UNIT} ({main_state}) is enabled"
            )
            evidence.append(
                EvidenceItem(
                    label=DNF_INSTALL_TIMER_UNIT,
                    value=install_state,
                    source="systemctl is-enabled",
                )
            )
            evidence.append(
                EvidenceItem(
                    label=DNF_MAIN_TIMER_UNIT,
                    value=main_state,
                    source="systemctl is-enabled",
                )
            )

        if not failing_conditions:
            return None

        related_paths = [DNF_AUTOMATIC_CONF_PATH] if conf_content is not None else []
        summary = "Automatic dnf security updates are not active: " + "; ".join(failing_conditions)

        return Finding(
            rule_id=self.rule_id,
            layer=self.layer,
            severity=self.severity,
            title=t("rules.unattended_upgrades.title"),
            summary=summary,
            mitre_attack=list(self.mitre_attack),
            evidence=evidence,
            related_paths=related_paths,
            metadata={
                "distro_family": "rhel",
                "config_present": conf_content is not None,
                "apply_updates": apply_updates_val,
                "dnf_install_timer_state": install_state,
                "dnf_main_timer_state": main_state,
                "timer_enabled": timer_ok,
                "failing_conditions": failing_conditions,
            },
            blast_radius=self.blast_radius,
            requires_deadman_switch=self.requires_deadman_switch,
            permission_notes=permission_notes,
        )

    def explain(self, finding: Finding, lang: str = "en") -> Explanation:
        failing: list[str] = finding.metadata.get("failing_conditions", [])
        family: str = finding.metadata.get("distro_family", "debian")
        remediation_key = (
            "rules.unattended_upgrades.remediation_overview_rhel"
            if family == "rhel"
            else "rules.unattended_upgrades.remediation_overview"
        )
        return Explanation(
            rule_id=self.rule_id,
            lang=lang,
            title=t("rules.unattended_upgrades.title", lang=lang),
            risk=t("rules.unattended_upgrades.risk", lang=lang),
            evidence_summary=t(
                "rules.unattended_upgrades.evidence_summary",
                lang=lang,
                issue_count=len(failing),
                conditions="; ".join(failing) or "none",
            ),
            remediation_overview=t(remediation_key, lang=lang),
            blast_radius_notes=t(self.blast_radius.notes_key, lang=lang),
            mitre_attack=list(self.mitre_attack),
        )

    def _build_plan(
        self,
        ctx: SystemContext,
        *,
        safety: SafetyManager | None = None,
    ) -> ExecutionPlan:
        existing_content = ctx.read_file(APT_AUTO_UPGRADES_PATH)
        action: FileAction = "modify" if existing_content is not None else "create"
        file_ops = [FileOperation(path=APT_AUTO_UPGRADES_PATH, action=action, mode=0o644)]
        validation_argvs = [["apt-config", "dump", "APT::Periodic"]]

        if isinstance(safety, LocalSafetyManager):
            return safety.plan_apply(
                self.rule_id,
                file_operations=file_ops,
                validation_argvs=validation_argvs,
                requires_deadman_switch=False,
                service_name=None,
            )

        return build_execution_plan(
            self.rule_id,
            file_operations=file_ops,
            validation_argvs=validation_argvs,
            requires_deadman_switch=False,
            service_name=None,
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
        del watchdog_timeout, allow_no_watchdog
        family: str = finding.metadata.get("distro_family") or detect_distro_family(ctx)
        if family != "debian":
            guidance = t("rules.unattended_upgrades.block_reason_rhel_guidance")
            return DiffPreview(
                rule_id=self.rule_id,
                file_diffs=[],
                file_operations=[],
                command_argvs=[],
                warnings=[guidance],
                blocked=True,
                block_reason=guidance,
            )

        package_installed = bool(finding.metadata.get("package_installed", False))
        timer_enabled = bool(finding.metadata.get("timer_enabled", False))
        timer_state = str(finding.metadata.get("timer_state", "disabled"))

        block_reasons: list[str] = []
        warnings: list[str] = []

        if not package_installed:
            msg = t("rules.unattended_upgrades.block_reason_package_missing")
            block_reasons.append(msg)
            warnings.append(msg)

        if not timer_enabled:
            msg = t(
                "rules.unattended_upgrades.block_reason_timer_disabled",
                timer=APT_TIMER_UNIT,
                state=timer_state,
            )
            block_reasons.append(msg)
            warnings.append(msg)

        if block_reasons:
            return DiffPreview(
                rule_id=self.rule_id,
                file_diffs=[],
                file_operations=[],
                command_argvs=[],
                warnings=warnings,
                blocked=True,
                block_reason="; ".join(block_reasons),
            )

        override_files: list[str] = finding.metadata.get("override_files", [])
        if override_files:
            warnings.append(
                t(
                    "rules.unattended_upgrades.warn_override_present",
                    files=", ".join(override_files),
                )
            )

        existing_content = ctx.read_file(APT_AUTO_UPGRADES_PATH)
        action: FileAction = "modify" if existing_content is not None else "create"
        unified_diff = "".join(
            difflib.unified_diff(
                (existing_content or "").splitlines(keepends=True),
                APT_AUTO_UPGRADES_CONTENT.splitlines(keepends=True),
                fromfile=(
                    f"a{APT_AUTO_UPGRADES_PATH}" if existing_content is not None else "/dev/null"
                ),
                tofile=f"b{APT_AUTO_UPGRADES_PATH}",
            )
        )
        plan = self._build_plan(ctx, safety=safety)

        return DiffPreview(
            rule_id=self.rule_id,
            file_diffs=[
                FileDiff(
                    path=APT_AUTO_UPGRADES_PATH,
                    unified_diff=unified_diff,
                    action=action,
                )
            ],
            file_operations=plan.file_operations,
            command_argvs=plan.command_argvs,
            warnings=warnings,
            blocked=False,
            block_reason=None,
        )

    def apply(
        self,
        ctx: SystemContext,
        finding: Finding,
        safety: SafetyManager,
        *,
        allow_no_watchdog: bool = False,
    ) -> ApplyResult:
        del allow_no_watchdog
        lock_cm = (
            safety.apply_lock()
            if isinstance(safety, LocalSafetyManager)
            else contextlib.nullcontext()
        )

        # Acquire global lock and verify no active armed snapshots exist before pre-flight checks.
        with lock_cm:
            family: str = finding.metadata.get("distro_family") or detect_distro_family(ctx)
            if family != "debian":
                return ApplyResult(
                    rule_id=self.rule_id,
                    success=False,
                    error=t("rules.unattended_upgrades.apply_refused_rhel_guidance"),
                )

            preview = self.preview(ctx, finding, safety=safety)
            if preview.blocked:
                return ApplyResult(
                    rule_id=self.rule_id,
                    success=False,
                    error=(
                        preview.block_reason or t("rules.unattended_upgrades.apply_blocked_default")
                    ),
                )

            plan = self._build_plan(ctx, safety=safety)
            dropin_op = plan.file_operations[0]
            verify_argv = plan.validation_argvs[0]

            snapshot_id = safety.create_snapshot(
                self.rule_id,
                [op.path for op in plan.file_operations],
                service_name=None,
            )
            executed: list[str] = []

            safety.write_dropin(dropin_op.path, APT_AUTO_UPGRADES_CONTENT, mode=dropin_op.mode)

            verify_res = safety.validate_command(verify_argv)
            executed.append(shlex.join(verify_argv))
            if verify_res.returncode != 0 or verify_res.not_found:
                safety.restore_snapshot(snapshot_id)
                detail = verify_res.stderr.strip() or f"exit code {verify_res.returncode}"
                return ApplyResult(
                    rule_id=self.rule_id,
                    success=False,
                    snapshot_id=snapshot_id,
                    executed_commands=executed,
                    error=t("rules.unattended_upgrades.error_verify_cmd_failed", detail=detail),
                )

            post_cfg = parse_apt_config_dump(verify_res.stdout)
            post_enable = post_cfg.get("apt::periodic::enable")
            post_unattended = post_cfg.get("apt::periodic::unattended-upgrade")

            override_issues: list[str] = []
            if is_apt_periodic_disabled(post_enable):
                sources = find_apt_key_sources(ctx, "APT::Periodic::Enable")
                override_file = _find_last_override_file(
                    sources,
                    is_apt_periodic_disabled,
                    exclude_path=APT_AUTO_UPGRADES_PATH,
                ) or _find_last_override_file(sources, is_apt_periodic_disabled)
                where = override_file or APT_CONF_DIR
                override_issues.append(f'APT::Periodic::Enable "{post_enable}" in {where}')

            if not is_apt_unattended_enabled(post_unattended):
                sources = find_apt_key_sources(ctx, "APT::Periodic::Unattended-Upgrade")
                override_file = _find_last_override_file(
                    sources,
                    lambda v: not is_apt_unattended_enabled(v),
                    exclude_path=APT_AUTO_UPGRADES_PATH,
                ) or _find_last_override_file(sources, lambda v: not is_apt_unattended_enabled(v))
                where = override_file or APT_CONF_DIR
                shown = f'"{post_unattended}"' if post_unattended is not None else "unset"
                override_issues.append(f"APT::Periodic::Unattended-Upgrade {shown} in {where}")

            if override_issues:
                safety.restore_snapshot(snapshot_id)
                return ApplyResult(
                    rule_id=self.rule_id,
                    success=False,
                    snapshot_id=snapshot_id,
                    executed_commands=executed,
                    error=t(
                        "rules.unattended_upgrades.error_override_persists",
                        overrides="; ".join(override_issues),
                    ),
                )

            if isinstance(safety, LocalSafetyManager):
                safety.mark_snapshot_confirmed(snapshot_id)

            return ApplyResult(
                rule_id=self.rule_id,
                success=True,
                snapshot_id=snapshot_id,
                changed_files=[dropin_op.path],
                executed_commands=executed,
                message=t("rules.unattended_upgrades.apply_success", path=dropin_op.path),
            )

    def rollback(self, snapshot_id: str, safety: SafetyManager) -> RollbackResult:
        lock_cm = (
            safety.operation_lock()
            if isinstance(safety, LocalSafetyManager)
            else contextlib.nullcontext()
        )
        with lock_cm:
            restored = safety.restore_snapshot(snapshot_id)
            return RollbackResult(
                snapshot_id=snapshot_id,
                success=True,
                restored_files=restored,
                reloaded_services=[],
                message=t("rules.unattended_upgrades.rollback_success", snapshot_id=snapshot_id),
            )

    def export_plan(self, lang: str = "en") -> ExportPlan:
        return ExportPlan(
            rule_id=self.rule_id,
            title=t("rules.unattended_upgrades.title", lang=lang),
            layer=self.layer,
            mitre_attack=list(self.mitre_attack),
            apply_capable=True,
            requires_deadman_switch=self.requires_deadman_switch,
            files=[
                ExportFile(
                    path=APT_AUTO_UPGRADES_PATH,
                    content=APT_AUTO_UPGRADES_CONTENT,
                    mode=0o644,
                )
            ],
            settings={
                "APT::Periodic::Update-Package-Lists": "1",
                "APT::Periodic::Unattended-Upgrade": "1",
            },
            validation_commands=[["apt-config", "dump", "APT::Periodic"]],
            services_to_reload=[],
            target_checks=[
                ExportCheck(
                    kind="apt_package_installed",
                    description=(
                        f"Verify Debian/Ubuntu package `{APT_PACKAGE_NAME}` is installed."
                    ),
                    params={"package": APT_PACKAGE_NAME},
                ),
                ExportCheck(
                    kind="apt_periodic_enabled",
                    description='Skip when `apt-config dump` shows `APT::Periodic::Enable "0"`.',
                ),
            ],
        )

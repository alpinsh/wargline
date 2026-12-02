import contextlib
import difflib
import shlex
from collections.abc import Collection, Mapping
from typing import Any, ClassVar, Literal, NamedTuple

from wargline.core.context import SystemContext
from wargline.core.models import (
    ApplyResult,
    BlastRadius,
    CommandResult,
    DiffPreview,
    EvidenceItem,
    ExecutionPlan,
    Explanation,
    ExportCheck,
    ExportFile,
    ExportPlan,
    ExportSysctlEntry,
    FileAction,
    FileDiff,
    FileOperation,
    Finding,
    Layer,
    RollbackResult,
    SafetyManager,
    Severity,
)
from wargline.core.safety import (
    DEFAULT_WATCHDOG_TIMEOUT,
    LocalSafetyManager,
    RuntimeRestoreError,
    build_deadman_arm_argv,
    build_deadman_verify_argv,
    build_execution_plan,
    watchdog_timer_unit,
)
from wargline.i18n import t
from wargline.rules.base import BaseRule

SYSCTL_DROPIN_PATH = "/etc/sysctl.d/99-wargline.conf"
SYSCTL_DROPIN_FILENAME = "99-wargline.conf"
UFW_CONF_PATH = "/etc/ufw/ufw.conf"
UFW_DEFAULT_PATH = "/etc/default/ufw"
DEFAULT_UFW_SYSCTL_PATH = "/etc/ufw/sysctl.conf"

# Precedence order for duplicate filenames across sysctl.d directories (/etc wins).
SYSCTL_DIRS: tuple[str, ...] = (
    "/etc/sysctl.d",
    "/run/sysctl.d",
    "/usr/local/lib/sysctl.d",
    "/usr/lib/sysctl.d",
)

_SYSCTL_BINARY_CANDIDATES: tuple[str, ...] = (
    "sysctl",
    "/usr/sbin/sysctl",
    "/sbin/sysctl",
)


class SysctlTarget(NamedTuple):
    """Expected compliance set and remediation value for one sysctl parameter."""

    key: str
    compliant_values: frozenset[str]
    apply_value: str
    expected_display: str


# Never manage net.ipv4.ip_forward or net.ipv6.conf.*.forwarding (Docker, Tailscale, routers).
MANAGED_SYSCTL_TARGETS: tuple[SysctlTarget, ...] = (
    SysctlTarget("net.ipv4.tcp_syncookies", frozenset({"1"}), "1", "1"),
    # rp_filter 1 (strict) and 2 (loose) are both compliant; apply writes 2 (loose)
    # so asymmetric routing, multi-homed hosts, and VPN exit nodes do not drop traffic.
    SysctlTarget("net.ipv4.conf.all.rp_filter", frozenset({"1", "2"}), "2", "1 or 2"),
    SysctlTarget("net.ipv4.conf.default.rp_filter", frozenset({"1", "2"}), "2", "1 or 2"),
    SysctlTarget("net.ipv4.conf.all.accept_redirects", frozenset({"0"}), "0", "0"),
    SysctlTarget("net.ipv4.conf.default.accept_redirects", frozenset({"0"}), "0", "0"),
    SysctlTarget("net.ipv4.conf.all.send_redirects", frozenset({"0"}), "0", "0"),
    SysctlTarget("net.ipv4.conf.default.send_redirects", frozenset({"0"}), "0", "0"),
    SysctlTarget("net.ipv4.conf.all.accept_source_route", frozenset({"0"}), "0", "0"),
    SysctlTarget("net.ipv4.conf.default.accept_source_route", frozenset({"0"}), "0", "0"),
    SysctlTarget("net.ipv4.conf.all.log_martians", frozenset({"1"}), "1", "1"),
    SysctlTarget("net.ipv4.conf.default.log_martians", frozenset({"1"}), "1", "1"),
    SysctlTarget("net.ipv6.conf.all.accept_redirects", frozenset({"0"}), "0", "0"),
    SysctlTarget("net.ipv6.conf.default.accept_redirects", frozenset({"0"}), "0", "0"),
    SysctlTarget("net.ipv6.conf.all.accept_source_route", frozenset({"0"}), "0", "0"),
    SysctlTarget("net.ipv6.conf.default.accept_source_route", frozenset({"0"}), "0", "0"),
)

MANAGED_SYSCTL_KEYS: frozenset[str] = frozenset(target.key for target in MANAGED_SYSCTL_TARGETS)


class PerInterfaceParamSpec(NamedTuple):
    """Per-interface sysctl compliance specification."""

    proto: Literal["ipv4", "ipv6"]
    param: str
    compliant_values: frozenset[str]
    apply_value: str
    expected_display: str


_IPV4_IFACE_SPECS: tuple[PerInterfaceParamSpec, ...] = (
    PerInterfaceParamSpec("ipv4", "rp_filter", frozenset({"1", "2"}), "2", "1 or 2"),
    PerInterfaceParamSpec("ipv4", "accept_redirects", frozenset({"0"}), "0", "0"),
    PerInterfaceParamSpec("ipv4", "send_redirects", frozenset({"0"}), "0", "0"),
    PerInterfaceParamSpec("ipv4", "accept_source_route", frozenset({"0"}), "0", "0"),
    PerInterfaceParamSpec("ipv4", "log_martians", frozenset({"1"}), "1", "1"),
)

_IPV6_IFACE_SPECS: tuple[PerInterfaceParamSpec, ...] = (
    PerInterfaceParamSpec("ipv6", "accept_redirects", frozenset({"0"}), "0", "0"),
    PerInterfaceParamSpec("ipv6", "accept_source_route", frozenset({"0"}), "0", "0"),
)

_SPECIAL_IFACES: frozenset[str] = frozenset({"all", "default", "lo"})

_IFACE_SPEC_BY_KEY: dict[tuple[str, str], PerInterfaceParamSpec] = {
    (spec.proto, spec.param): spec for spec in (*_IPV4_IFACE_SPECS, *_IPV6_IFACE_SPECS)
}


def _parse_per_interface_sysctl_key(key: str) -> tuple[str, str, str] | None:
    """Return (proto, iface, param) for a managed per-interface slash-form key."""
    if "/" not in key:
        return None
    parts = key.split("/")
    if (
        len(parts) == 5
        and parts[0] == "net"
        and parts[1] in {"ipv4", "ipv6"}
        and parts[2] == "conf"
        and parts[3]
        and parts[3] not in _SPECIAL_IFACES
        and (parts[1], parts[4]) in _IFACE_SPEC_BY_KEY
    ):
        return parts[1], parts[3], parts[4]
    return None


def _parse_int(value: str | None, default: int = 0) -> int | None:
    if value is None:
        return default
    try:
        return int(value.strip())
    except ValueError:
        return None


def compute_effective_iface_value(
    proto: str,
    param: str,
    all_val: str | None,
    iface_val: str,
    *,
    forwarding_val: str | None = None,
) -> str:
    """Compute the effective kernel value for a per-interface sysctl parameter."""
    cleaned_iface = iface_val.strip()
    if proto == "ipv6":
        # IPv6 accept_redirects and accept_source_route use the interface value alone.
        return cleaned_iface

    all_int = _parse_int(all_val, default=0)
    iface_int = _parse_int(cleaned_iface, default=0)
    if all_int is None or iface_int is None:
        return cleaned_iface

    if param in {"send_redirects", "log_martians"}:
        return "1" if (all_int != 0 or iface_int != 0) else "0"
    if param == "accept_source_route":
        return "1" if (all_int != 0 and iface_int != 0) else "0"
    if param == "accept_redirects":
        fwd_int = _parse_int(forwarding_val, default=0)
        if fwd_int is not None and fwd_int != 0:
            return "1" if (all_int != 0 and iface_int != 0) else "0"
        return "1" if (all_int != 0 or iface_int != 0) else "0"
    if param == "rp_filter":
        return str(max(all_int, iface_int))
    return cleaned_iface


def is_virtual_interface(ctx: SystemContext, iface: str) -> bool:
    """Return True when /sys/devices/virtual/net/<iface> exists."""
    return ctx.file_exists(f"/sys/devices/virtual/net/{iface}")


def _is_missing_sysctl_key(result: CommandResult) -> bool:
    if result.returncode == 0 or result.not_found:
        return False
    lower = result.stderr.lower()
    return "cannot stat" in lower or "no such file or directory" in lower or "unknown key" in lower


def _locate_sysctl_binary(ctx: SystemContext) -> tuple[str | None, CommandResult | None]:
    first_key = MANAGED_SYSCTL_TARGETS[0].key
    for candidate in _SYSCTL_BINARY_CANDIDATES:
        res = ctx.run_command([candidate, "-n", first_key])
        if res.not_found:
            continue
        return candidate, res
    return None, None


def _canonical_sysctl_key(raw_key: str) -> str:
    """Normalize sysctl keys: base/all/default in dot form, per-interface keys in slash form."""
    key = raw_key.strip()
    if not key:
        return ""
    if "/" in key:
        parts = key.split("/")
        if (
            len(parts) == 5
            and parts[0] == "net"
            and parts[1] in {"ipv4", "ipv6"}
            and parts[2] == "conf"
            and parts[3] not in {"all", "default"}
        ):
            return key
        return key.replace("/", ".")
    parts = key.split(".")
    if (
        len(parts) == 5
        and parts[0] == "net"
        and parts[1] in {"ipv4", "ipv6"}
        and parts[2] == "conf"
        and parts[3] not in {"all", "default"}
    ):
        return f"net/{parts[1]}/conf/{parts[3]}/{parts[4]}"
    return key


def parse_sysctl_conf_keys(content: str) -> dict[str, str]:
    """Parse sysctl key = value assignments from a sysctl.d file."""
    parsed: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("-"):
            line = line[1:].strip()
        if "=" not in line:
            continue
        raw_key, _, raw_val = line.partition("=")
        key = _canonical_sysctl_key(raw_key)
        val = raw_val.split("#", 1)[0].strip()
        if key:
            parsed[key] = val
    return parsed


def _parse_shell_kv(content: str) -> dict[str, str]:
    """Parse simple shell KEY=VALUE lines (quotes allowed; comments and blanks skipped)."""
    parsed: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        raw_key, _, raw_val = line.partition("=")
        key = raw_key.strip()
        if key.startswith("export "):
            key = key[len("export ") :].strip()
        val = raw_val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {'"', "'"}:
            val = val[1:-1]
        elif val and val[0] in {'"', "'"}:
            quote = val[0]
            end_idx = val.find(quote, 1)
            val = val[1:end_idx] if end_idx != -1 else val[1:]
        else:
            val = val.split("#", 1)[0].strip()
        if key:
            parsed[key] = val
    return parsed


def find_ufw_boot_overrides(
    ctx: SystemContext,
    *,
    present_values: Mapping[str, str] | None = None,
) -> tuple[str | None, list[dict[str, Any]]]:
    """Find managed sysctl keys overridden to non-compliant values by ufw at boot."""
    ufw_conf_text = ctx.read_file(UFW_CONF_PATH)
    if ufw_conf_text is None:
        return None, []
    ufw_conf = _parse_shell_kv(ufw_conf_text)
    if ufw_conf.get("ENABLED", "").strip().lower() != "yes":
        return None, []

    ufw_sysctl_path = DEFAULT_UFW_SYSCTL_PATH
    ufw_default_text = ctx.read_file(UFW_DEFAULT_PATH)
    if ufw_default_text is not None:
        ufw_default = _parse_shell_kv(ufw_default_text)
        configured_path = ufw_default.get("IPT_SYSCTL", "").strip()
        if configured_path:
            ufw_sysctl_path = configured_path

    sysctl_text = ctx.read_file(ufw_sysctl_path)
    if sysctl_text is None:
        return ufw_sysctl_path, []

    parsed = parse_sysctl_conf_keys(sysctl_text)
    overrides: list[dict[str, Any]] = []
    for target in MANAGED_SYSCTL_TARGETS:
        if target.key not in parsed:
            continue
        if present_values is not None and target.key not in present_values:
            continue
        ufw_val = parsed[target.key]
        if ufw_val in target.compliant_values:
            continue
        overrides.append(
            {
                "key": target.key,
                "ufw_value": ufw_val,
                "current": present_values[target.key] if present_values is not None else ufw_val,
                "expected": target.expected_display,
                "file": ufw_sysctl_path,
            }
        )
    return ufw_sysctl_path, overrides


def collect_effective_sysctl_files(ctx: SystemContext) -> list[tuple[str, str]]:
    """Collect *.conf files across sysctl.d dirs (/etc wins on identical names), sorted by name."""
    by_name: dict[str, str] = {}
    for directory in SYSCTL_DIRS:
        for name in ctx.list_dir(directory):
            if not name.endswith(".conf"):
                continue
            if name not in by_name:
                by_name[name] = f"{directory}/{name}"
    return sorted(by_name.items(), key=lambda item: item[0])


def find_later_sysctl_overrides(
    ctx: SystemContext,
    managed_keys: Collection[str] = MANAGED_SYSCTL_KEYS,
    *,
    dropin_filename: str = SYSCTL_DROPIN_FILENAME,
) -> list[dict[str, Any]]:
    """Find sysctl.d files sorting after 99-wargline.conf that set any managed key."""
    managed = {_canonical_sysctl_key(k) for k in managed_keys}
    conflicts: list[dict[str, Any]] = []
    for filename, full_path in collect_effective_sysctl_files(ctx):
        if filename <= dropin_filename:
            continue
        content = ctx.read_file(full_path)
        if content is None:
            continue
        parsed = parse_sysctl_conf_keys(content)
        overlapping = [key for key in parsed if key in managed]
        if overlapping:
            conflicts.append({"path": full_path, "keys": sorted(overlapping)})
    return conflicts


def inspect_per_interface_sysctls(
    ctx: SystemContext,
    present_values: dict[str, str],
) -> tuple[list[dict[str, Any]], list[str], dict[str, dict[str, Any]]]:
    """Inspect /proc/sys/net/ipv{4,6}/conf/<iface>/* (skipping all, default, lo).

    Returns (non_compliant_effective, evidence_only_overrides, iface_records).
    """
    non_compliant_effective: list[dict[str, Any]] = []
    evidence_only_overrides: list[str] = []
    iface_records: dict[str, dict[str, Any]] = {}

    for proto, base_dir, specs in (
        ("ipv4", "/proc/sys/net/ipv4/conf", _IPV4_IFACE_SPECS),
        ("ipv6", "/proc/sys/net/ipv6/conf", _IPV6_IFACE_SPECS),
    ):
        for iface in ctx.list_dir(base_dir):
            if iface in _SPECIAL_IFACES:
                continue
            forwarding_raw = (
                ctx.read_file(f"/proc/sys/net/ipv4/conf/{iface}/forwarding")
                if proto == "ipv4"
                else None
            )
            forwarding_val = forwarding_raw.strip() if forwarding_raw is not None else None
            virtual = is_virtual_interface(ctx, iface)

            for spec in specs:
                proc_path = f"{base_dir}/{iface}/{spec.param}"
                raw = ctx.read_file(proc_path)
                if raw is None:
                    continue
                iface_val = raw.strip()
                # Slash form keeps dotted interface names (e.g. VLAN eth0.100) intact in sysctl.
                sysctl_key = f"net/{proto}/conf/{iface}/{spec.param}"
                all_key = f"net.{proto}.conf.all.{spec.param}"
                all_val = present_values.get(all_key)
                effective = compute_effective_iface_value(
                    proto,
                    spec.param,
                    all_val,
                    iface_val,
                    forwarding_val=forwarding_val,
                )
                iface_records[sysctl_key] = {
                    "proto": proto,
                    "iface": iface,
                    "param": spec.param,
                    "value": iface_val,
                    "forwarding": forwarding_val,
                    "is_virtual": virtual,
                    "apply_value": spec.apply_value,
                    "compliant_values": sorted(spec.compliant_values),
                    "expected": spec.expected_display,
                    "source": proc_path,
                }
                if effective not in spec.compliant_values:
                    non_compliant_effective.append(
                        {
                            "key": sysctl_key,
                            "display": f"net.{proto}.{spec.param} on {iface}",
                            "param": spec.param,
                            "iface": iface,
                            "proto": proto,
                            "current": effective,
                            "iface_value": iface_val,
                            "expected": spec.expected_display,
                            "apply_value": spec.apply_value,
                            "is_virtual": virtual,
                            "source": proc_path,
                        }
                    )
                elif iface_val not in spec.compliant_values or (
                    all_val is not None and iface_val != all_val
                ):
                    evidence_only_overrides.append(
                        f"net.{proto}.conf.{iface}.{spec.param}={iface_val}"
                    )

    return non_compliant_effective, evidence_only_overrides, iface_records


def collect_per_interface_overrides(
    ctx: SystemContext,
    present_values: dict[str, str],
) -> list[str]:
    """Collect per-interface sysctl overrides that do not change the effective result."""
    _, overrides, _ = inspect_per_interface_sysctls(ctx, present_values)
    return overrides


def compute_desired_sysctl_values(present_values: dict[str, str]) -> dict[str, str]:
    """Build desired key -> value mapping for keys that exist at runtime on this host."""
    desired: dict[str, str] = {}
    for target in MANAGED_SYSCTL_TARGETS:
        if target.key not in present_values:
            continue
        current = present_values[target.key]
        # Keep compliant values (e.g. strict rp_filter=1) rather than weakening them.
        if current in target.compliant_values:
            desired[target.key] = current
        else:
            desired[target.key] = target.apply_value
    return desired


def compute_desired_sysctl_plan(
    present_values: dict[str, str],
    iface_records: dict[str, dict[str, Any]],
    *,
    existing_dropin: str | None = None,
    dropped_warnings: list[str] | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    """Return (dropin_values, runtime_only_values) covering all, default, and existing ifaces."""
    dropin_values = compute_desired_sysctl_values(present_values)
    runtime_only_values: dict[str, str] = {}

    if existing_dropin:
        for sysctl_key in parse_sysctl_conf_keys(existing_dropin):
            if _parse_per_interface_sysctl_key(sysctl_key) is None:
                continue
            rec = iface_records.get(sysctl_key)
            if rec is None:
                if dropped_warnings is not None:
                    dropped_warnings.append(
                        f"dropping {sysctl_key} from {SYSCTL_DROPIN_FILENAME}: "
                        "interface no longer exists"
                    )
                continue
            if rec.get("is_virtual"):
                if dropped_warnings is not None:
                    dropped_warnings.append(
                        f"dropping {sysctl_key} from {SYSCTL_DROPIN_FILENAME}: interface is virtual"
                    )
                continue
            current_val = str(rec["value"])
            compliant_set = set(rec.get("compliant_values", []))
            dropin_values[sysctl_key] = (
                current_val if current_val in compliant_set else str(rec["apply_value"])
            )

    for sysctl_key, rec in iface_records.items():
        proto = str(rec["proto"])
        param = str(rec["param"])
        all_key = f"net.{proto}.conf.all.{param}"
        desired_all = dropin_values.get(all_key, present_values.get(all_key))
        effective_after_all = compute_effective_iface_value(
            proto,
            param,
            desired_all,
            str(rec["value"]),
            forwarding_val=rec.get("forwarding"),
        )
        compliant_set = set(rec.get("compliant_values", []))
        if effective_after_all not in compliant_set:
            if rec.get("is_virtual"):
                runtime_only_values[sysctl_key] = str(rec["apply_value"])
            elif sysctl_key not in dropin_values:
                dropin_values[sysctl_key] = str(rec["apply_value"])

    return dropin_values, runtime_only_values


def render_sysctl_dropin(desired_values: dict[str, str]) -> str:
    """Render /etc/sysctl.d/99-wargline.conf containing only runtime-present keys."""
    lines = ["# Managed by wargline (system.sysctl_network)"]
    for key, value in desired_values.items():
        lines.append(f"{key} = {value}")
    return "\n".join(lines) + "\n"


class SysctlNetworkRule(BaseRule):
    """Audits and hardens kernel network sysctl parameters with dead-man's switch protection."""

    rule_id: ClassVar[str] = "system.sysctl_network"
    layer: ClassVar[Layer] = "system"
    severity: ClassVar[Severity] = "medium"
    mitre_attack: ClassVar[list[str]] = ["T1498", "T1557"]
    requires_deadman_switch: ClassVar[bool] = True
    blast_radius: ClassVar[BlastRadius] = BlastRadius(
        restarts_services=[],
        disrupts_active_sessions=False,
        risk_level="medium",
        notes_key="rules.sysctl_network.blast_radius",
    )

    def detect(self, ctx: SystemContext) -> Finding | None:
        sysctl_bin, first_res = _locate_sysctl_binary(ctx)
        if sysctl_bin is None:
            return None

        present_values: dict[str, str] = {}
        non_compliant: list[dict[str, Any]] = []
        skipped_keys: list[str] = []
        permission_notes: list[str] = []

        for idx, target in enumerate(MANAGED_SYSCTL_TARGETS):
            res = (
                first_res
                if idx == 0 and first_res is not None
                else ctx.run_command([sysctl_bin, "-n", target.key])
            )
            if res.returncode == 0 and not res.not_found:
                current = res.stdout.strip()
                present_values[target.key] = current
                if current not in target.compliant_values:
                    non_compliant.append(
                        {
                            "key": target.key,
                            "display": target.key,
                            "current": current,
                            "expected": target.expected_display,
                            "apply_value": target.apply_value,
                            "source": f"{sysctl_bin} -n",
                        }
                    )
            elif _is_missing_sysctl_key(res):
                skipped_keys.append(target.key)
                permission_notes.append(
                    f"Skipped missing sysctl key {target.key} (not present on this host)."
                )
            elif res.permission_denied:
                permission_notes.append(
                    f"Permission denied reading sysctl key {target.key}; run with sudo."
                )
            else:
                permission_notes.append(
                    f"Could not read sysctl key {target.key} (exit {res.returncode})."
                )

        iface_non_compliant, per_iface_overrides, iface_records = inspect_per_interface_sysctls(
            ctx, present_values
        )
        non_compliant.extend(iface_non_compliant)

        ufw_sysctl_path, ufw_boot_overrides = find_ufw_boot_overrides(
            ctx, present_values=present_values
        )

        if not non_compliant and not ufw_boot_overrides:
            return None

        existing_dropin = ctx.read_file(SYSCTL_DROPIN_PATH)
        dropin_values, _ = compute_desired_sysctl_plan(
            present_values,
            iface_records,
            existing_dropin=existing_dropin,
        )
        later_overrides = find_later_sysctl_overrides(
            ctx, managed_keys=set(MANAGED_SYSCTL_KEYS) | set(dropin_values)
        )
        is_container = ctx.is_container
        container_reason = ctx.container_reason

        ufw_by_key = {str(item["key"]): item for item in ufw_boot_overrides}
        non_compliant_keys = {str(item["key"]) for item in non_compliant}

        evidence: list[EvidenceItem] = []
        for item in non_compliant:
            val_text = f"{item['current']} (recommended: {item['expected']})"
            ufw_item = ufw_by_key.get(str(item["key"]))
            if ufw_item is not None:
                val_text = f"{val_text}; overridden at boot by {ufw_item['file']} (ufw)"
            evidence.append(
                EvidenceItem(
                    label=str(item.get("display", item["key"])),
                    value=val_text,
                    source=str(item.get("source", f"{sysctl_bin} -n")),
                )
            )
        for ufw_item in ufw_boot_overrides:
            if str(ufw_item["key"]) in non_compliant_keys:
                continue
            evidence.append(
                EvidenceItem(
                    label=str(ufw_item["key"]),
                    value=(
                        f"runtime {ufw_item['current']}, "
                        f"set to {ufw_item['ufw_value']} at boot by {ufw_item['file']} (ufw)"
                    ),
                    source=str(ufw_item["file"]),
                )
            )
        if per_iface_overrides:
            evidence.append(
                EvidenceItem(
                    label="per_interface_overrides",
                    value=per_iface_overrides,
                    source="/proc/sys/net/ipv4/conf",
                )
            )
        if skipped_keys:
            evidence.append(
                EvidenceItem(
                    label="skipped_missing_keys",
                    value=skipped_keys,
                    source=f"{sysctl_bin} -n",
                )
            )
        if is_container:
            evidence.append(
                EvidenceItem(
                    label="container_detected",
                    value=container_reason or "container",
                    source="system_context",
                )
            )
        if later_overrides:
            evidence.append(
                EvidenceItem(
                    label="precedence_conflicts",
                    value=[
                        f"{item['path']} ({', '.join(item['keys'])})" for item in later_overrides
                    ],
                    source="sysctl.d",
                )
            )

        params_summary = ", ".join(
            f"{item.get('display', item['key'])}={item['current']}" for item in non_compliant
        )
        boot_summary = ", ".join(
            f"{item['key']}={item['ufw_value']}" for item in ufw_boot_overrides
        )
        if non_compliant and ufw_boot_overrides and ufw_sysctl_path:
            summary = (
                f"Non-compliant runtime sysctl parameters: {params_summary}; "
                f"overridden at boot by {ufw_sysctl_path} (ufw): {boot_summary}"
            )
        elif non_compliant:
            summary = f"Non-compliant runtime sysctl parameters: {params_summary}"
        else:
            summary = (
                f"Sysctl parameters overridden at boot by {ufw_sysctl_path} (ufw): {boot_summary}"
            )

        related_paths: list[str] = [SYSCTL_DROPIN_PATH]
        candidate_files: list[str] = [
            full_path for _, full_path in collect_effective_sysctl_files(ctx)
        ]
        if ctx.file_exists("/etc/sysctl.conf") and "/etc/sysctl.conf" not in candidate_files:
            candidate_files.append("/etc/sysctl.conf")
        for full_path in candidate_files:
            content = ctx.read_file(full_path)
            if content is None:
                continue
            parsed = parse_sysctl_conf_keys(content)
            if any(key in non_compliant_keys for key in parsed) and full_path not in related_paths:
                related_paths.append(full_path)
        for item in later_overrides:
            conflict_path = str(item["path"])
            if conflict_path not in related_paths:
                related_paths.append(conflict_path)
        if ufw_boot_overrides and ufw_sysctl_path and ufw_sysctl_path not in related_paths:
            related_paths.append(ufw_sysctl_path)
        related_paths.sort()

        return Finding(
            rule_id=self.rule_id,
            layer=self.layer,
            severity=self.severity,
            title=t("rules.sysctl_network.title"),
            summary=summary,
            mitre_attack=list(self.mitre_attack),
            evidence=evidence,
            related_paths=related_paths,
            metadata={
                "sysctl_binary": sysctl_bin,
                "present_values": present_values,
                "iface_records": iface_records,
                "non_compliant": non_compliant,
                "skipped_keys": skipped_keys,
                "per_interface_overrides": per_iface_overrides,
                "later_overrides": later_overrides,
                "ufw_boot_overrides": ufw_boot_overrides,
                "is_container": is_container,
                "container_reason": container_reason,
            },
            blast_radius=self.blast_radius,
            requires_deadman_switch=self.requires_deadman_switch,
            permission_notes=permission_notes,
        )

    def explain(self, finding: Finding, lang: str = "en") -> Explanation:
        non_compliant: list[dict[str, Any]] = finding.metadata.get("non_compliant", [])
        params_str = ", ".join(
            f"{item.get('display', item['key'])}={item['current']} -> {item['expected']}"
            for item in non_compliant
        )
        skipped: list[str] = finding.metadata.get("skipped_keys", [])
        overrides: list[str] = finding.metadata.get("per_interface_overrides", [])
        ufw_boot_overrides: list[dict[str, Any]] = finding.metadata.get("ufw_boot_overrides", [])

        extra_parts: list[str] = []
        if skipped:
            extra_parts.append(
                t(
                    "rules.sysctl_network.evidence_skipped_note",
                    lang=lang,
                    count=len(skipped),
                    keys=", ".join(skipped),
                )
            )
        if overrides:
            extra_parts.append(
                t(
                    "rules.sysctl_network.evidence_iface_note",
                    lang=lang,
                    overrides=", ".join(overrides),
                )
            )
        if ufw_boot_overrides:
            ufw_file = str(ufw_boot_overrides[0]["file"])
            ufw_keys = ", ".join(
                f"{item['key']}={item['ufw_value']}" for item in ufw_boot_overrides
            )
            extra_parts.append(
                t(
                    "rules.sysctl_network.evidence_ufw_boot_note",
                    lang=lang,
                    file=ufw_file,
                    keys=ufw_keys,
                )
            )

        return Explanation(
            rule_id=self.rule_id,
            lang=lang,
            title=t("rules.sysctl_network.title", lang=lang),
            risk=t("rules.sysctl_network.risk", lang=lang),
            evidence_summary=t(
                "rules.sysctl_network.evidence_summary",
                lang=lang,
                issue_count=len(non_compliant),
                params=params_str or "none",
                extra=(" " + " ".join(extra_parts)) if extra_parts else "",
            ),
            remediation_overview=t("rules.sysctl_network.remediation_overview", lang=lang),
            blast_radius_notes=t(self.blast_radius.notes_key, lang=lang),
            mitre_attack=list(self.mitre_attack),
        )

    def _build_plan(
        self,
        ctx: SystemContext,
        finding: Finding,
        desired_values: dict[str, str],
        runtime_only_values: dict[str, str] | None = None,
        *,
        safety: SafetyManager | None = None,
        watchdog_timeout: int | None = None,
        include_watchdog: bool = True,
    ) -> ExecutionPlan:
        sysctl_bin: str = finding.metadata.get("sysctl_binary") or "sysctl"
        runtime_only = runtime_only_values or {}
        existing_content = ctx.read_file(SYSCTL_DROPIN_PATH)
        action: FileAction = "modify" if existing_content is not None else "create"
        file_ops = [FileOperation(path=SYSCTL_DROPIN_PATH, action=action, mode=0o644)]
        post_watchdog_argvs: list[list[str]] = [
            [sysctl_bin, "-p", SYSCTL_DROPIN_PATH],
            *([sysctl_bin, "-w", f"{key}={val}"] for key, val in runtime_only.items()),
            *([sysctl_bin, "-n", key] for key in desired_values),
            *([sysctl_bin, "-n", key] for key in runtime_only),
        ]
        use_watchdog = self.requires_deadman_switch and include_watchdog

        if isinstance(safety, LocalSafetyManager):
            return safety.plan_apply(
                self.rule_id,
                file_operations=file_ops,
                validation_argvs=(),
                requires_deadman_switch=use_watchdog,
                timeout_seconds=watchdog_timeout,
                service_name=None,
                post_watchdog_argvs=post_watchdog_argvs,
            )

        effective_timeout = (
            DEFAULT_WATCHDOG_TIMEOUT if watchdog_timeout is None else watchdog_timeout
        )
        return build_execution_plan(
            self.rule_id,
            file_operations=file_ops,
            validation_argvs=(),
            requires_deadman_switch=use_watchdog,
            timeout_seconds=effective_timeout,
            service_name=None,
            post_watchdog_argvs=post_watchdog_argvs,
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
        present_values: dict[str, str] = dict(finding.metadata.get("present_values", {}))
        iface_records: dict[str, dict[str, Any]] = dict(finding.metadata.get("iface_records", {}))
        existing_content = ctx.read_file(SYSCTL_DROPIN_PATH)
        dropped_warnings: list[str] = []
        desired_values, runtime_only_values = compute_desired_sysctl_plan(
            present_values,
            iface_records,
            existing_dropin=existing_content,
            dropped_warnings=dropped_warnings,
        )
        desired_content = render_sysctl_dropin(desired_values)
        action: FileAction = "modify" if existing_content is not None else "create"
        no_watchdog = allow_no_watchdog or not include_watchdog

        unified_diff = "".join(
            difflib.unified_diff(
                (existing_content or "").splitlines(keepends=True),
                desired_content.splitlines(keepends=True),
                fromfile=f"a{SYSCTL_DROPIN_PATH}" if existing_content is not None else "/dev/null",
                tofile=f"b{SYSCTL_DROPIN_PATH}",
            )
        )

        block_reasons: list[str] = []
        warnings: list[str] = list(dropped_warnings)

        if ctx.is_container:
            reason = ctx.container_reason or "container environment detected"
            block_reasons.append(t("rules.sysctl_network.block_reason_container", reason=reason))

        later_overrides = find_later_sysctl_overrides(
            ctx, managed_keys=set(MANAGED_SYSCTL_KEYS) | set(desired_values)
        )
        if later_overrides:
            details = ", ".join(
                f"{item['path']} ({', '.join(item['keys'])})" for item in later_overrides
            )
            block_reasons.append(t("rules.sysctl_network.block_reason_precedence", files=details))
            warnings.append(t("rules.sysctl_network.block_reason_precedence", files=details))

        ufw_sysctl_path, ufw_boot_overrides = find_ufw_boot_overrides(
            ctx, present_values=present_values
        )
        if ufw_boot_overrides and ufw_sysctl_path:
            warnings.append(
                t(
                    "rules.sysctl_network.warn_ufw_boot_override",
                    file=ufw_sysctl_path,
                    keys=", ".join(str(item["key"]) for item in ufw_boot_overrides),
                )
            )

        if no_watchdog:
            warnings.append(t("rules.sysctl_network.warn_no_watchdog_continue"))

        if ctx.host.init_system != "systemd":
            warnings.append(t("rules.sysctl_network.warn_no_systemd"))

        # Always include the dead-man's switch arm step so preview matches apply();
        # when --no-watchdog is set, mark the arm attempt as continue-if-unavailable.
        plan = self._build_plan(
            ctx,
            finding,
            desired_values,
            runtime_only_values,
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

        blocked = bool(block_reasons)
        block_reason = "; ".join(block_reasons) if blocked else None

        return DiffPreview(
            rule_id=self.rule_id,
            file_diffs=[
                FileDiff(
                    path=SYSCTL_DROPIN_PATH,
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

        # Acquire global lock and verify no active armed snapshots exist before pre-flight checks.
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
                    error=preview.block_reason or t("rules.sysctl_network.apply_blocked_default"),
                )

            present_values: dict[str, str] = dict(finding.metadata.get("present_values", {}))
            iface_records: dict[str, dict[str, Any]] = dict(
                finding.metadata.get("iface_records", {})
            )
            existing_content = ctx.read_file(SYSCTL_DROPIN_PATH)
            desired_values, runtime_only_values = compute_desired_sysctl_plan(
                present_values,
                iface_records,
                existing_dropin=existing_content,
            )
            dropin_content = render_sysctl_dropin(desired_values)

            all_expected: dict[str, str] = {**desired_values, **runtime_only_values}
            runtime_values: dict[str, str] = {}
            for key, desired in desired_values.items():
                orig = (
                    present_values[key]
                    if key in present_values
                    else str(iface_records[key]["value"])
                    if key in iface_records
                    else None
                )
                if orig is not None and orig != desired:
                    runtime_values[key] = orig
            for key, desired in runtime_only_values.items():
                orig = str(iface_records[key]["value"])
                if orig != desired:
                    runtime_values[key] = orig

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
                desired_values,
                runtime_only_values,
                safety=safety,
                watchdog_timeout=effective_timeout,
                include_watchdog=True,
            )
            dropin_op = plan.file_operations[0]
            load_argv = plan.post_watchdog_argvs[0]
            runtime_write_count = len(runtime_only_values)
            runtime_write_argvs = plan.post_watchdog_argvs[1 : 1 + runtime_write_count]
            verify_argvs = plan.post_watchdog_argvs[1 + runtime_write_count :]

            if isinstance(safety, LocalSafetyManager):
                snapshot_id = safety.create_snapshot(
                    self.rule_id,
                    [op.path for op in plan.file_operations],
                    service_name=None,
                    runtime_values=runtime_values,
                    watchdog_timeout=effective_timeout,
                )
            else:
                snapshot_id = safety.create_snapshot(
                    self.rule_id,
                    [op.path for op in plan.file_operations],
                    service_name=None,
                    runtime_values=runtime_values,
                )
            executed: list[str] = []
            watchdog_unit: str | None = None
            arm_attempted = False

            try:
                # Arm the dead-man's switch before writing drop-ins or mutating kernel
                # state so systemd still restores on SIGKILL or power loss.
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
                        error=t("rules.sysctl_network.error_watchdog_failed"),
                    )

                safety.write_dropin(dropin_op.path, dropin_content, mode=dropin_op.mode)

                load_res = safety.validate_command(load_argv)
                executed.append(shlex.join(load_argv))
                if load_res.returncode != 0 or load_res.not_found:
                    if watchdog_unit:
                        safety.disarm_deadman_switch(watchdog_unit)
                    safety.restore_snapshot(snapshot_id)
                    detail = load_res.stderr.strip() or f"exit code {load_res.returncode}"
                    return ApplyResult(
                        rule_id=self.rule_id,
                        success=False,
                        snapshot_id=snapshot_id,
                        executed_commands=executed,
                        error=t("rules.sysctl_network.error_load_failed", detail=detail),
                    )

                for write_argv in runtime_write_argvs:
                    write_res = safety.validate_command(write_argv)
                    executed.append(shlex.join(write_argv))
                    if write_res.returncode != 0 or write_res.not_found:
                        if watchdog_unit:
                            safety.disarm_deadman_switch(watchdog_unit)
                        safety.restore_snapshot(snapshot_id)
                        kv = write_argv[-1]
                        key_part, _, val_part = kv.partition("=")
                        detail = write_res.stderr.strip() or f"exit code {write_res.returncode}"
                        return ApplyResult(
                            rule_id=self.rule_id,
                            success=False,
                            snapshot_id=snapshot_id,
                            executed_commands=executed,
                            error=t(
                                "rules.sysctl_network.error_runtime_write_failed",
                                key=key_part,
                                value=val_part,
                                detail=detail,
                            ),
                        )

                mismatches: list[str] = []
                post_values: dict[str, str] = {}
                mismatched_keys: set[str] = set()
                for verify_argv in verify_argvs:
                    key = verify_argv[-1]
                    expected = all_expected[key]
                    verify_res = safety.validate_command(verify_argv)
                    executed.append(shlex.join(verify_argv))
                    if verify_res.returncode != 0 or verify_res.not_found:
                        detail = verify_res.stderr.strip() or f"exit code {verify_res.returncode}"
                        mismatches.append(f"{key} (read failed: {detail})")
                        mismatched_keys.add(key)
                        continue
                    actual = verify_res.stdout.strip()
                    post_values[key] = actual
                    if actual != expected:
                        mismatches.append(f"{key}={actual} (expected {expected})")
                        mismatched_keys.add(key)

                # Verify effective values across every existing non-lo interface.
                for sysctl_key, rec in iface_records.items():
                    if sysctl_key in mismatched_keys:
                        continue
                    proto = str(rec["proto"])
                    param = str(rec["param"])
                    iface = str(rec["iface"])
                    all_key = f"net.{proto}.conf.all.{param}"
                    post_all = post_values.get(all_key, present_values.get(all_key))
                    post_iface = post_values.get(sysctl_key, str(rec["value"]))
                    post_effective = compute_effective_iface_value(
                        proto,
                        param,
                        post_all,
                        post_iface,
                        forwarding_val=rec.get("forwarding"),
                    )
                    if post_effective not in set(rec.get("compliant_values", [])):
                        mismatches.append(
                            f"net.{proto}.{param} on {iface}={post_effective} "
                            f"(expected {rec['expected']})"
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
                        error=t(
                            "rules.sysctl_network.error_verify_failed",
                            mismatches=", ".join(mismatches),
                        ),
                    )

                return ApplyResult(
                    rule_id=self.rule_id,
                    success=True,
                    snapshot_id=snapshot_id,
                    changed_files=[dropin_op.path],
                    executed_commands=executed,
                    watchdog_unit=watchdog_unit,
                    message=t("rules.sysctl_network.apply_success", path=dropin_op.path),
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
            try:
                restored = safety.restore_snapshot(snapshot_id)
            except RuntimeRestoreError as exc:
                return RollbackResult(
                    snapshot_id=snapshot_id,
                    success=False,
                    error=str(exc),
                )
            return RollbackResult(
                snapshot_id=snapshot_id,
                success=True,
                restored_files=restored,
                reloaded_services=[],
                message=t("rules.sysctl_network.rollback_success", snapshot_id=snapshot_id),
            )

    def export_plan(self, lang: str = "en") -> ExportPlan:
        default_values = {target.key: target.apply_value for target in MANAGED_SYSCTL_TARGETS}
        return ExportPlan(
            rule_id=self.rule_id,
            title=t("rules.sysctl_network.title", lang=lang),
            layer=self.layer,
            mitre_attack=list(self.mitre_attack),
            apply_capable=True,
            requires_deadman_switch=self.requires_deadman_switch,
            files=[
                ExportFile(
                    path=SYSCTL_DROPIN_PATH,
                    content=render_sysctl_dropin(default_values),
                    mode=0o644,
                    dynamic_sysctl_keys=True,
                )
            ],
            settings=default_values,
            sysctl_entries=[
                ExportSysctlEntry(
                    key=target.key,
                    value=target.apply_value,
                    compliant_values=sorted(target.compliant_values),
                )
                for target in MANAGED_SYSCTL_TARGETS
            ],
            validation_commands=[["sysctl", "-p", SYSCTL_DROPIN_PATH]],
            services_to_reload=[],
            target_checks=[
                ExportCheck(
                    kind="sysctl_not_container",
                    description=(
                        "Refuse inside a container (/.dockerenv, /run/.containerenv, "
                        "systemd-detect-virt --container, or read-only /proc/sys)."
                    ),
                ),
                ExportCheck(
                    kind="sysctl_runtime_keys",
                    description=(
                        "Write only keys for which `sysctl -n <key>` succeeds on the target."
                    ),
                ),
            ],
        )

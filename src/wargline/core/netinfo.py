import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Literal
from weakref import WeakKeyDictionary

import yaml
from pydantic import BaseModel, ConfigDict, Field

from wargline.core.context import SystemContext

AddressFamily = Literal["ipv4", "ipv6"]
SocketProtocol = Literal["tcp", "udp"]
PortMatchProtocol = Literal["tcp", "udp", "any"]
UfwPolicy = Literal["deny", "reject", "allow", "unknown"]
UfwRoutedPolicy = Literal["deny", "reject", "allow", "disabled", "unknown"]
UfwRuleKind = Literal["port", "app_profile", "source_only"]
NftInputPolicy = Literal["drop", "accept", "unknown"]
DockerFirewallBackendKind = Literal["iptables", "nftables", "unknown"]
DockerPortSource = Literal["docker_cli", "iptables_nat_docker", "docker_proxy", "none"]

DOCKER_DAEMON_JSON_PATH = "/etc/docker/daemon.json"
USER_HIGH_RISK_PORTS_PATH = "/etc/wargline/high_risk_ports.yaml"

_SS_USER_RE = re.compile(r'\("([^"]+)",pid=(\d+)')
_UFW_INCOMING_RE = re.compile(r"\b(deny|reject|allow)\s*\(incoming\)", re.IGNORECASE)
_UFW_ROUTED_RE = re.compile(r"\b(deny|reject|allow|disabled)\s*\(routed\)", re.IGNORECASE)
_UFW_RULE_RE = re.compile(
    r"^(?P<to>.+?)\s+(?P<action>ALLOW|DENY|REJECT|LIMIT)(?:\s+(?P<dir>IN|OUT|FWD))?\s+(?P<from>.+)$",
    re.IGNORECASE,
)
_UFW_V6_RE = re.compile(r"\s*\(v6\)\s*", re.IGNORECASE)
_UFW_PROFILE_ANNOTATION_RE = re.compile(r"^(?P<ports>.+?)\s+\((?P<profile>[^()]+)\)$")
_UFW_PORT_TOKEN_RE = re.compile(r"^(?P<start>\d+)(?::(?P<end>\d+))?$")
_NFT_INPUT_HOOK_RE = re.compile(
    r"type\s+filter\s+hook\s+input\b(?P<rest>[^\n}]*)",
    re.IGNORECASE,
)
_NFT_POLICY_RE = re.compile(r"\bpolicy\s+(drop|accept)\b", re.IGNORECASE)
_NFT_FILTER_VERDICT_RE = re.compile(r"\b(?:drop|reject)\b", re.IGNORECASE)
_NFT_TABLE_RE = re.compile(r"^\s*table\s+\S+\s+\S+", re.MULTILINE)
_NFT_CHAIN_START_RE = re.compile(r"\bchain\s+\S+\s*\{", re.IGNORECASE)
_VPN_IFACE_RE = re.compile(r"^(?:tailscale\d*|wg.*|zt.*)$")
_IPTABLES_PROTO_RE = re.compile(r"(?:^|\s)-p\s+(tcp|udp)\b")
_IPTABLES_DPORT_RE = re.compile(r"--dport\s+(\d+)\b")
_IPTABLES_DEST_RE = re.compile(r"(?:^|\s)-d\s+(\S+)")
_IPTABLES_DNAT_RE = re.compile(r"--to-destination\s+(\[[^\]]+\]|[^:\s]+):(\d+)")


class ListeningSocket(BaseModel):
    """Normalized listening TCP/UDP socket from ss or /proc/net."""

    model_config = ConfigDict(frozen=True)

    protocol: SocketProtocol
    family: AddressFamily
    address: str
    port: int
    is_wildcard: bool
    is_loopback: bool
    interface: str | None = None
    process_name: str | None = None
    pid: int | None = None
    raw_address: str = ""


class ListeningSocketsResult(BaseModel):
    """Cached result of listening socket collection."""

    sockets: list[ListeningSocket] = Field(default_factory=list)
    source: str = "none"
    permission_notes: list[str] = Field(default_factory=list)


class UfwPortSpec(BaseModel):
    """Single port or port range with protocol parsed from UFW or `ufw app info`."""

    model_config = ConfigDict(frozen=True)

    start: int
    end: int
    protocol: PortMatchProtocol = "any"

    def matches(self, port: int, protocol: SocketProtocol) -> bool:
        return self.start <= port <= self.end and self.protocol in {"any", protocol}


class UfwRule(BaseModel):
    """Parsed UFW rule entry from `ufw status verbose`."""

    model_config = ConfigDict(frozen=True)

    to_spec: str
    kind: UfwRuleKind = "port"
    port: int | None = None
    port_end: int | None = None
    protocol: PortMatchProtocol = "any"
    profile_name: str | None = None
    resolved_ports: list[UfwPortSpec] = Field(default_factory=list)
    resolved: bool = True
    matches_all_ports: bool = False
    action: str
    direction: Literal["in", "out", "fwd"] = "in"
    from_spec: str = ""
    raw: str = ""

    def matches_port(self, port: int, protocol: SocketProtocol = "tcp") -> bool:
        if self.direction != "in" or self.action not in {"allow", "limit"}:
            return False
        if self.matches_all_ports:
            return True
        if not self.resolved:
            return False
        if self.resolved_ports:
            return any(spec.matches(port, protocol) for spec in self.resolved_ports)
        if self.protocol not in {"any", protocol} or self.port is None:
            return False
        end = self.port_end if self.port_end is not None else self.port
        return self.port <= port <= end


class UfwState(BaseModel):
    """Observed UFW status and incoming rules."""

    installed: bool = False
    active: bool | None = None
    default_incoming: UfwPolicy = "unknown"
    default_routed: UfwRoutedPolicy = "unknown"
    rules: list[UfwRule] = Field(default_factory=list)
    unresolved_rules: list[str] = Field(default_factory=list)
    permission_denied: bool = False

    def matching_allow_rules(self, port: int, protocol: SocketProtocol = "tcp") -> list[UfwRule]:
        """Return all incoming allow/limit rules covering port/protocol."""
        return [rule for rule in self.rules if rule.matches_port(port, protocol)]

    def allows_port(self, port: int, protocol: SocketProtocol = "tcp") -> bool:
        """Return True if an explicit incoming UFW allow/limit rule covers port/protocol."""
        return bool(self.matching_allow_rules(port, protocol))

    @property
    def has_unresolved_allow_rules(self) -> bool:
        return bool(self.unresolved_rules) or any(
            rule.direction == "in" and rule.action in {"allow", "limit"} and not rule.resolved
            for rule in self.rules
        )


class FirewalldState(BaseModel):
    """Observed firewalld runtime state and zones."""

    installed: bool = False
    active: bool | None = None
    active_zones: dict[str, list[str]] = Field(default_factory=dict)
    zones: list[str] = Field(default_factory=list)
    docker_zone_present: bool = False
    permission_denied: bool = False


class NftablesState(BaseModel):
    """Observed nftables ruleset raw facts and host-firewall classification."""

    installed: bool = False
    active: bool | None = None
    tables_present: bool = False
    has_input_hook: bool = False
    input_policy: NftInputPolicy = "unknown"
    input_has_filtering_verdicts: bool = False
    permission_denied: bool = False


class FirewallState(BaseModel):
    """Combined host firewall telemetry across ufw, firewalld, and nftables."""

    ufw: UfwState = Field(default_factory=UfwState)
    firewalld: FirewalldState = Field(default_factory=FirewalldState)
    nftables: NftablesState = Field(default_factory=NftablesState)
    active_firewalls: list[str] = Field(default_factory=list)
    permission_notes: list[str] = Field(default_factory=list)

    @property
    def has_active_host_firewall(self) -> bool:
        return bool(
            self.ufw.active is True or self.firewalld.active is True or self.nftables.active is True
        )

    def has_default_deny_without_allow(self, port: int, protocol: SocketProtocol) -> bool:
        """Return True only when evidence proves default-deny incoming with no allow rule."""
        if self.ufw.active is True:
            if self.ufw.allows_port(port, protocol) or self.ufw.has_unresolved_allow_rules:
                return False
            if self.ufw.default_incoming in {"deny", "reject"}:
                return True
        return bool(
            self.nftables.active is True
            and self.nftables.has_input_hook
            and self.nftables.input_policy == "drop"
            and not (
                self.ufw.active is True
                and (self.ufw.allows_port(port, protocol) or self.ufw.has_unresolved_allow_rules)
            )
        )


class VpnInterface(BaseModel):
    """Detected VPN network interface and assigned IP addresses."""

    model_config = ConfigDict(frozen=True)

    name: str
    ipv4_addresses: list[str] = Field(default_factory=list)
    ipv6_addresses: list[str] = Field(default_factory=list)
    is_up: bool = True

    @property
    def all_addresses(self) -> list[str]:
        return [*self.ipv4_addresses, *self.ipv6_addresses]

    @property
    def preferred_address(self) -> str | None:
        if self.ipv4_addresses:
            return self.ipv4_addresses[0]
        for addr in self.ipv6_addresses:
            try:
                if not ipaddress.IPv6Address(addr).is_link_local:
                    return addr
            except ValueError:
                continue
        return self.ipv6_addresses[0] if self.ipv6_addresses else None


class DockerFirewallBackend(BaseModel):
    """Docker firewall backend parsed from /etc/docker/daemon.json."""

    model_config = ConfigDict(frozen=True)

    backend: DockerFirewallBackendKind = "iptables"
    explicit: bool = False
    raw_value: str | None = None
    source: str = "default"
    notes: list[str] = Field(default_factory=list)


class DockerPublishedPort(BaseModel):
    """Container port published onto a host address."""

    model_config = ConfigDict(frozen=True)

    container_name: str
    image: str
    host_ip: str
    host_port: int
    container_port: int | None = None
    protocol: SocketProtocol = "tcp"
    is_wildcard: bool = False
    is_loopback: bool = False
    compose_config_files: list[str] = Field(default_factory=list)
    compose_service: str | None = None
    source: DockerPortSource = "docker_cli"


class DockerPublishedPortsResult(BaseModel):
    """Cached result of Docker published port discovery."""

    ports: list[DockerPublishedPort] = Field(default_factory=list)
    source: DockerPortSource = "none"
    docker_cli_available: bool = False
    notes: list[str] = Field(default_factory=list)
    permission_notes: list[str] = Field(default_factory=list)


class HighRiskPortEntry(BaseModel):
    """Entry from high_risk_ports.yaml."""

    model_config = ConfigDict(frozen=True)

    port: int
    protocol: PortMatchProtocol = "tcp"
    service: str
    risk_key: str

    def matches(self, port: int, protocol: SocketProtocol) -> bool:
        return self.port == port and self.protocol in {"any", protocol}


class _ScanNetCache:
    """Per-SystemContext cache for shared network telemetry collectors."""

    def __init__(self) -> None:
        self.listeners: ListeningSocketsResult | None = None
        self.firewall: FirewallState | None = None
        self.vpn_interfaces: list[VpnInterface] | None = None
        self.docker_backend: DockerFirewallBackend | None = None
        self.docker_ports: DockerPublishedPortsResult | None = None
        self.high_risk_ports: list[HighRiskPortEntry] | None = None


_CACHE: WeakKeyDictionary[SystemContext, _ScanNetCache] = WeakKeyDictionary()


def _get_cache(ctx: SystemContext) -> _ScanNetCache:
    entry = _CACHE.get(ctx)
    if entry is None:
        entry = _ScanNetCache()
        _CACHE[ctx] = entry
    return entry


def clear_netinfo_cache(ctx: SystemContext | None = None) -> None:
    """Clear cached network telemetry for one context or all contexts."""
    if ctx is None:
        _CACHE.clear()
    else:
        _CACHE.pop(ctx, None)


def _is_privilege_error(stderr: str, stdout: str = "") -> bool:
    combined = f"{stderr}\n{stdout}".lower()
    return (
        "permission denied" in combined
        or "operation not permitted" in combined
        or "need to be root" in combined
        or "must be root" in combined
        or "authorization failed" in combined
        or "not authorized" in combined
        or "insufficient permissions" in combined
    )


def _normalize_bind_address(
    raw_addr: str,
    *,
    peer_raw: str = "",
    netid: str = "",
) -> tuple[str, AddressFamily, bool, bool, str | None]:
    """Normalize ss/Docker bind addresses and classify wildcard/loopback status."""
    cleaned = raw_addr.strip()
    interface: str | None = None

    if cleaned.startswith("[") and "]" in cleaned:
        close_idx = cleaned.index("]")
        inside = cleaned[1:close_idx]
        trailing = cleaned[close_idx + 1 :]
        if "%" in inside:
            inside, interface = inside.split("%", 1)
        elif trailing.startswith("%"):
            interface = trailing[1:] or None
        addr_token = inside
        forced_ipv6 = True
    else:
        if "%" in cleaned:
            addr_token, interface = cleaned.split("%", 1)
        else:
            addr_token = cleaned
        forced_ipv6 = False

    if addr_token in {"", "0.0.0.0"}:
        is_wildcard = interface is None
        return "0.0.0.0", "ipv4", is_wildcard, False, interface

    if addr_token == "::":
        is_wildcard = interface is None
        return "::", "ipv6", is_wildcard, False, interface

    if addr_token == "*":
        peer_lower = peer_raw.strip().lower()
        if forced_ipv6 or netid.endswith("6") or peer_lower.startswith(("[::]", "::")):
            return "::", "ipv6", interface is None, False, interface
        return "0.0.0.0", "ipv4", interface is None, False, interface

    try:
        ip_obj = ipaddress.ip_address(addr_token)
    except ValueError:
        family: AddressFamily = "ipv6" if (forced_ipv6 or ":" in addr_token) else "ipv4"
        return addr_token, family, False, interface == "lo", interface

    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            mapped = ip_obj.ipv4_mapped
            return (
                str(mapped),
                "ipv4",
                mapped.is_unspecified and interface is None,
                mapped.is_loopback or interface == "lo",
                interface,
            )
        return (
            str(ip_obj),
            "ipv6",
            ip_obj.is_unspecified and interface is None,
            ip_obj.is_loopback or interface == "lo",
            interface,
        )

    return (
        str(ip_obj),
        "ipv4",
        ip_obj.is_unspecified and interface is None,
        ip_obj.is_loopback or interface == "lo",
        interface,
    )


def parse_ss_output(output: str) -> list[ListeningSocket]:
    """Parse `ss -H -tulpn` stdout into normalized ListeningSocket records."""
    sockets: list[ListeningSocket] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 5:
            continue

        netid = parts[0].lower()
        state = parts[1].upper()
        if netid.startswith("tcp"):
            protocol: SocketProtocol = "tcp"
            if state != "LISTEN":
                continue
        elif netid.startswith("udp"):
            protocol = "udp"
            if state not in {"UNCONN", "LISTEN"}:
                continue
        else:
            continue

        local_raw = parts[4]
        peer_raw = parts[5] if len(parts) > 5 else ""
        if ":" not in local_raw:
            continue
        addr_part, port_str = local_raw.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            continue
        if port <= 0 or port > 65535:
            continue

        address, family, is_wildcard, is_loopback, interface = _normalize_bind_address(
            addr_part, peer_raw=peer_raw, netid=netid
        )

        process_name: str | None = None
        pid: int | None = None
        if len(parts) > 6:
            proc_field = " ".join(parts[6:])
            match = _SS_USER_RE.search(proc_field)
            if match:
                process_name = match.group(1)
                pid = int(match.group(2))

        sockets.append(
            ListeningSocket(
                protocol=protocol,
                family=family,
                address=address,
                port=port,
                is_wildcard=is_wildcard,
                is_loopback=is_loopback,
                interface=interface,
                process_name=process_name,
                pid=pid,
                raw_address=addr_part,
            )
        )
    return sockets


def _decode_proc_ipv4(hex_ip: str) -> str | None:
    if len(hex_ip) != 8:
        return None
    try:
        raw = bytes.fromhex(hex_ip)[::-1]
        return str(ipaddress.IPv4Address(raw))
    except ValueError:
        return None


def _decode_proc_ipv6(hex_ip: str) -> str | None:
    if len(hex_ip) != 32:
        return None
    try:
        # /proc/net/{tcp6,udp6} formats IPv6 addresses as four little-endian 32-bit words.
        chunks = [bytes.fromhex(hex_ip[idx : idx + 8])[::-1] for idx in range(0, 32, 8)]
        return str(ipaddress.IPv6Address(b"".join(chunks)))
    except ValueError:
        return None


def parse_proc_net_table(
    content: str,
    *,
    protocol: SocketProtocol,
    family: AddressFamily,
) -> list[ListeningSocket]:
    """Parse /proc/net/{tcp,tcp6,udp,udp6} into normalized ListeningSocket records."""
    sockets: list[ListeningSocket] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.lower().startswith("sl"):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue

        local_field = parts[1]
        remote_field = parts[2]
        state_hex = parts[3].upper()

        if protocol == "tcp" and state_hex != "0A":
            continue
        if protocol == "udp":
            if state_hex not in {"07", "0A"}:
                continue
            if ":" in remote_field:
                _, rem_port_hex = remote_field.rsplit(":", 1)
                try:
                    if int(rem_port_hex, 16) != 0:
                        continue
                except ValueError:
                    continue

        if ":" not in local_field:
            continue
        ip_hex, port_hex = local_field.rsplit(":", 1)
        try:
            port = int(port_hex, 16)
        except ValueError:
            continue
        if port <= 0 or port > 65535:
            continue

        decoded = _decode_proc_ipv4(ip_hex) if family == "ipv4" else _decode_proc_ipv6(ip_hex)
        if decoded is None:
            continue

        address, norm_family, is_wildcard, is_loopback, interface = _normalize_bind_address(decoded)
        sockets.append(
            ListeningSocket(
                protocol=protocol,
                family=norm_family,
                address=address,
                port=port,
                is_wildcard=is_wildcard,
                is_loopback=is_loopback,
                interface=interface,
                process_name=None,
                pid=None,
                raw_address=decoded,
            )
        )
    return sockets


def collect_listening_sockets(ctx: SystemContext) -> ListeningSocketsResult:
    """Collect listening sockets via `ss -H -tulpn`, falling back to /proc/net/*."""
    cache = _get_cache(ctx)
    if cache.listeners is not None:
        return cache.listeners

    notes: list[str] = []
    ss_res = ctx.run_command(["ss", "-H", "-tulpn"])
    if ss_res.returncode == 0 and not ss_res.not_found:
        sockets = parse_ss_output(ss_res.stdout)
        if not ctx.host.is_root and any(sock.process_name is None for sock in sockets):
            notes.append(
                "ss -H -tulpn ran without root privileges; process names and PIDs are "
                "unavailable for sockets owned by other users."
            )
        result = ListeningSocketsResult(
            sockets=sockets, source="ss -H -tulpn", permission_notes=notes
        )
        cache.listeners = result
        return result

    if ss_res.permission_denied or _is_privilege_error(ss_res.stderr, ss_res.stdout):
        notes.append(
            "ss -H -tulpn failed due to insufficient permissions; falling back to /proc/net/*."
        )
    elif ss_res.not_found:
        notes.append(
            "ss binary not found; falling back to /proc/net/* (process names and PIDs unavailable)."
        )
    else:
        notes.append(
            "ss -H -tulpn exited with an error; falling back to /proc/net/* "
            "(process names and PIDs unavailable)."
        )

    proc_tables: tuple[tuple[str, SocketProtocol, AddressFamily], ...] = (
        ("/proc/net/tcp", "tcp", "ipv4"),
        ("/proc/net/tcp6", "tcp", "ipv6"),
        ("/proc/net/udp", "udp", "ipv4"),
        ("/proc/net/udp6", "udp", "ipv6"),
    )
    sockets = []
    read_any = False
    for path, proto, family in proc_tables:
        content, err = ctx.read_file_with_error(path)
        if content is not None:
            read_any = True
            sockets.extend(parse_proc_net_table(content, protocol=proto, family=family))
        elif err == "permission_denied":
            notes.append(f"Permission denied reading {path}.")

    source = "/proc/net/*" if read_any else "none"
    result = ListeningSocketsResult(sockets=sockets, source=source, permission_notes=notes)
    cache.listeners = result
    return result


def parse_ufw_status_verbose(output: str) -> UfwState:
    """Parse `ufw status verbose` output into UfwState."""
    active: bool | None = None
    default_incoming: UfwPolicy = "unknown"
    default_routed: UfwRoutedPolicy = "unknown"
    rules: list[UfwRule] = []
    in_rules = False

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        lower = line.lower()
        if lower.startswith("status:"):
            status_val = lower.split(":", 1)[1].strip()
            if status_val == "active":
                active = True
            elif status_val == "inactive":
                active = False
            continue
        if lower.startswith("default:"):
            inc_match = _UFW_INCOMING_RE.search(line)
            if inc_match:
                val = inc_match.group(1).lower()
                if val == "deny":
                    default_incoming = "deny"
                elif val == "reject":
                    default_incoming = "reject"
                elif val == "allow":
                    default_incoming = "allow"
            routed_match = _UFW_ROUTED_RE.search(line)
            if routed_match:
                rval = routed_match.group(1).lower()
                if rval == "deny":
                    default_routed = "deny"
                elif rval == "reject":
                    default_routed = "reject"
                elif rval == "allow":
                    default_routed = "allow"
                elif rval == "disabled":
                    default_routed = "disabled"
            continue
        if line.startswith("--"):
            in_rules = True
            continue
        if not in_rules:
            continue

        rule = _parse_ufw_rule_line(line)
        if rule is not None:
            rules.append(rule)

    return UfwState(
        installed=True,
        active=active,
        default_incoming=default_incoming,
        default_routed=default_routed,
        rules=rules,
    )


def _parse_ufw_port_specs(spec_text: str) -> list[UfwPortSpec]:
    """Parse UFW port lists, ranges, and pipe-separated protocol groups into UfwPortSpecs."""
    cleaned = spec_text.strip()
    if not cleaned:
        return []

    specs: list[UfwPortSpec] = []
    for group in cleaned.split("|"):
        group_clean = group.strip()
        if not group_clean:
            return []
        protocol: PortMatchProtocol = "any"
        ports_part = group_clean
        if "/" in group_clean:
            ports_part, proto_raw = group_clean.rsplit("/", 1)
            proto_lower = proto_raw.strip().lower()
            if proto_lower == "tcp":
                protocol = "tcp"
            elif proto_lower == "udp":
                protocol = "udp"
            else:
                return []

        items = [item.strip() for item in ports_part.split(",")]
        if not items or any(not item for item in items):
            return []
        for token in items:
            tmatch = _UFW_PORT_TOKEN_RE.match(token)
            if not tmatch:
                return []
            start_p = int(tmatch.group("start"))
            end_p = int(tmatch.group("end")) if tmatch.group("end") else start_p
            if not (1 <= start_p <= end_p <= 65535):
                return []
            specs.append(UfwPortSpec(start=start_p, end=end_p, protocol=protocol))
    return specs


def _make_numeric_ufw_rule(
    *,
    to_spec: str,
    specs: list[UfwPortSpec],
    profile_name: str | None,
    action: str,
    direction: Literal["in", "out", "fwd"],
    from_spec: str,
    raw: str,
) -> UfwRule:
    first = specs[0]
    single = len(specs) == 1
    return UfwRule(
        to_spec=to_spec,
        kind="port",
        port=first.start if single else None,
        port_end=first.end if (single and first.end != first.start) else None,
        protocol=first.protocol if single else "any",
        profile_name=profile_name,
        resolved_ports=specs,
        resolved=True,
        action=action,
        direction=direction,
        from_spec=from_spec,
        raw=raw,
    )


def _parse_ufw_rule_line(line: str) -> UfwRule | None:
    # Strip trailing inline comments like `# comment`.
    clean = line.split(" #", 1)[0].strip()
    match = _UFW_RULE_RE.match(clean)
    if not match:
        return None

    to_spec = match.group("to").strip()
    action = match.group("action").lower()
    raw_dir = (match.group("dir") or "IN").lower()
    direction: Literal["in", "out", "fwd"]
    if raw_dir == "out":
        direction = "out"
    elif raw_dir == "fwd":
        direction = "fwd"
    else:
        direction = "in"
    from_spec = match.group("from").strip()

    target_token = _UFW_V6_RE.sub(" ", to_spec).strip()
    if " on " in target_token:
        target_token = target_token.split(" on ", 1)[0].strip()
    target_token = target_token.strip()

    if target_token.lower() in {"anywhere", "any"}:
        return UfwRule(
            to_spec=to_spec,
            kind="source_only",
            matches_all_ports=True,
            resolved=True,
            action=action,
            direction=direction,
            from_spec=from_spec,
            raw=line,
        )

    # `ufw status verbose` expands profiles as `<ports>/<proto> (<Profile>)`.
    ann_match = _UFW_PROFILE_ANNOTATION_RE.match(target_token)
    if ann_match:
        ann_specs = _parse_ufw_port_specs(ann_match.group("ports"))
        if ann_specs:
            return _make_numeric_ufw_rule(
                to_spec=to_spec,
                specs=ann_specs,
                profile_name=ann_match.group("profile").strip(),
                action=action,
                direction=direction,
                from_spec=from_spec,
                raw=line,
            )

    direct_specs = _parse_ufw_port_specs(target_token)
    if direct_specs:
        return _make_numeric_ufw_rule(
            to_spec=to_spec,
            specs=direct_specs,
            profile_name=None,
            action=action,
            direction=direction,
            from_spec=from_spec,
            raw=line,
        )

    # Bare non-numeric target (e.g. non-verbose "OpenSSH", "Nginx Full") needs `ufw app info`.
    return UfwRule(
        to_spec=to_spec,
        kind="app_profile",
        profile_name=target_token or to_spec,
        resolved=False,
        action=action,
        direction=direction,
        from_spec=from_spec,
        raw=line,
    )


def parse_ufw_app_info(output: str) -> list[UfwPortSpec]:
    """Parse the Port: or Ports: section from `ufw app info <name>` output."""
    port_chunks: list[str] = []
    in_ports = False

    for raw_line in output.splitlines():
        stripped = raw_line.strip()
        if not in_ports:
            # ufw prints "Port:" (singular) for a single port and "Ports:" for multiple.
            if stripped.lower().startswith(("port:", "ports:")):
                in_ports = True
                inline = stripped.split(":", 1)[1].strip()
                if inline:
                    port_chunks.append(inline)
            continue

        if not stripped:
            break
        # Indented continuation lines belong to the Port(s) section; a new header ends it.
        if raw_line[0].isspace():
            port_chunks.append(stripped)
        else:
            break

    specs: list[UfwPortSpec] = []
    for chunk in port_chunks:
        specs.extend(_parse_ufw_port_specs(chunk))
    return specs


def _resolve_ufw_app_profiles(
    ctx: SystemContext,
    ufw_state: UfwState,
    notes: list[str],
) -> UfwState:
    """Resolve UFW application profile rules via `ufw app info <name>`."""
    if not ufw_state.rules:
        return ufw_state

    resolved_rules: list[UfwRule] = []
    unresolved_names: list[str] = []
    for rule in ufw_state.rules:
        if (
            rule.kind != "app_profile"
            or rule.direction != "in"
            or rule.action
            not in {
                "allow",
                "limit",
            }
        ):
            resolved_rules.append(rule)
            continue

        profile = rule.profile_name or rule.to_spec
        res = ctx.run_command(["ufw", "app", "info", profile])
        if res.returncode == 0 and not res.not_found:
            specs = parse_ufw_app_info(res.stdout)
            if specs:
                resolved_rules.append(
                    rule.model_copy(update={"resolved_ports": specs, "resolved": True})
                )
                continue

        resolved_rules.append(rule.model_copy(update={"resolved": False}))
        if profile not in unresolved_names:
            unresolved_names.append(profile)
            notes.append(
                f"Could not resolve UFW application profile '{profile}' via `ufw app info`; "
                "severity will not be downgraded."
            )

    return ufw_state.model_copy(
        update={"rules": resolved_rules, "unresolved_rules": unresolved_names}
    )


def parse_firewalld_active_zones(output: str) -> dict[str, list[str]]:
    """Parse `firewall-cmd --get-active-zones` into a zone -> bindings map."""
    zones: dict[str, list[str]] = {}
    current: str | None = None
    for raw_line in output.splitlines():
        if not raw_line.strip():
            continue
        if not raw_line[0].isspace():
            current = raw_line.strip()
            zones.setdefault(current, [])
        elif current is not None:
            stripped = raw_line.strip()
            if ":" in stripped:
                _, values = stripped.split(":", 1)
                zones[current].extend(values.split())
            else:
                zones[current].extend(stripped.split())
    return zones


def _extract_nft_chain_blocks(output: str) -> list[str]:
    """Extract individual `chain <name> { ... }` bodies from `nft list ruleset` output."""
    stripped = "\n".join(line.split("#", 1)[0] for line in output.splitlines())
    blocks: list[str] = []
    pos = 0
    length = len(stripped)
    while pos < length:
        match = _NFT_CHAIN_START_RE.search(stripped, pos)
        if not match:
            break
        start_brace = match.end() - 1
        depth = 0
        idx = start_brace
        while idx < length:
            ch = stripped[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    idx += 1
                    break
            idx += 1
        blocks.append(stripped[start_brace:idx])
        pos = idx
    return blocks


def parse_nft_ruleset(output: str) -> NftablesState:
    """Parse `nft list ruleset` output, distinguishing real input filtering from compat chains."""
    tables_present = bool(_NFT_TABLE_RE.search(output))
    has_input_hook = False
    input_policy: NftInputPolicy = "unknown"
    input_has_filtering_verdicts = False

    for block in _extract_nft_chain_blocks(output):
        hook_match = _NFT_INPUT_HOOK_RE.search(block)
        if not hook_match:
            continue
        has_input_hook = True
        pol_match = _NFT_POLICY_RE.search(hook_match.group("rest"))
        if pol_match:
            pol = pol_match.group(1).lower()
            if pol == "drop":
                input_policy = "drop"
            elif pol == "accept" and input_policy == "unknown":
                input_policy = "accept"

        # Inspect only statements inside the input hook chain outside the hook declaration itself.
        body_without_hook = block[: hook_match.start()] + block[hook_match.end() :]
        if _NFT_FILTER_VERDICT_RE.search(body_without_hook):
            input_has_filtering_verdicts = True

    # Count nftables as an active host firewall only when an input hook drops or rejects traffic.
    is_host_firewall = has_input_hook and (input_policy == "drop" or input_has_filtering_verdicts)
    return NftablesState(
        installed=True,
        active=is_host_firewall,
        tables_present=tables_present,
        has_input_hook=has_input_hook,
        input_policy=input_policy,
        input_has_filtering_verdicts=input_has_filtering_verdicts,
    )


def collect_firewall_state(ctx: SystemContext) -> FirewallState:
    """Collect host firewall state from ufw, firewalld, and nftables."""
    cache = _get_cache(ctx)
    if cache.firewall is not None:
        return cache.firewall

    notes: list[str] = []
    active_firewalls: list[str] = []

    # 1. UFW
    ufw_res = ctx.run_command(["ufw", "status", "verbose"])
    if ufw_res.not_found:
        ufw_state = UfwState(installed=False, active=False)
    elif ufw_res.permission_denied or _is_privilege_error(ufw_res.stderr, ufw_res.stdout):
        ufw_state = UfwState(installed=True, active=None, permission_denied=True)
        notes.append(
            "ufw status verbose requires root privileges; UFW state could not be verified."
        )
    elif ufw_res.returncode == 0:
        ufw_state = parse_ufw_status_verbose(ufw_res.stdout)
        if ufw_state.active is True:
            ufw_state = _resolve_ufw_app_profiles(ctx, ufw_state, notes)
    else:
        ufw_state = UfwState(installed=True, active=None)
        notes.append("ufw status verbose returned an error; UFW state could not be verified.")

    if ufw_state.active is True:
        active_firewalls.append("ufw")

    # 2. firewalld
    fwd_res = ctx.run_command(["firewall-cmd", "--state"])
    if fwd_res.not_found:
        fwd_state = FirewalldState(installed=False, active=False)
    elif fwd_res.permission_denied or _is_privilege_error(fwd_res.stderr, fwd_res.stdout):
        fwd_state = FirewalldState(installed=True, active=None, permission_denied=True)
        notes.append(
            "firewall-cmd --state failed due to insufficient permissions; "
            "firewalld state could not be verified."
        )
    elif fwd_res.returncode == 0 and fwd_res.stdout.strip().lower() == "running":
        active_zones_res = ctx.run_command(["firewall-cmd", "--get-active-zones"])
        active_zones = (
            parse_firewalld_active_zones(active_zones_res.stdout)
            if active_zones_res.returncode == 0 and not active_zones_res.not_found
            else {}
        )
        if active_zones_res.permission_denied or _is_privilege_error(
            active_zones_res.stderr, active_zones_res.stdout
        ):
            notes.append("firewall-cmd --get-active-zones denied access; active zones unavailable.")

        zones_res = ctx.run_command(["firewall-cmd", "--get-zones"])
        zones = (
            zones_res.stdout.split()
            if zones_res.returncode == 0 and not zones_res.not_found
            else list(active_zones.keys())
        )
        docker_zone_present = "docker" in active_zones or "docker" in zones
        fwd_state = FirewalldState(
            installed=True,
            active=True,
            active_zones=active_zones,
            zones=zones,
            docker_zone_present=docker_zone_present,
        )
        active_firewalls.append("firewalld")
    else:
        combined_fwd = f"{fwd_res.stdout} {fwd_res.stderr}".lower()
        if "not running" in combined_fwd or fwd_res.returncode == 252:
            fwd_state = FirewalldState(installed=True, active=False)
        else:
            fwd_state = FirewalldState(installed=True, active=None)

    # 3. nftables
    nft_res = ctx.run_command(["nft", "list", "ruleset"])
    if nft_res.not_found:
        nft_state = NftablesState(installed=False, active=False)
    elif nft_res.permission_denied or _is_privilege_error(nft_res.stderr, nft_res.stdout):
        nft_state = NftablesState(installed=True, active=None, permission_denied=True)
        notes.append(
            "nft list ruleset requires root privileges; nftables ruleset could not be inspected."
        )
    elif nft_res.returncode == 0:
        nft_state = parse_nft_ruleset(nft_res.stdout)
        if nft_state.active is True:
            active_firewalls.append("nftables")
    else:
        nft_state = NftablesState(installed=True, active=None)

    state = FirewallState(
        ufw=ufw_state,
        firewalld=fwd_state,
        nftables=nft_state,
        active_firewalls=active_firewalls,
        permission_notes=notes,
    )
    cache.firewall = state
    return state


def parse_ip_addr_json_vpn(output: str) -> list[VpnInterface]:
    """Parse `ip -j addr` JSON and return detected VPN interfaces (tailscale0, wg*, zt*)."""
    try:
        parsed = json.loads(output)
    except json.JSONDecodeError:
        return []
    if not isinstance(parsed, list):
        return []

    vpns: list[VpnInterface] = []
    for entry in parsed:
        if not isinstance(entry, dict):
            continue
        ifname = str(entry.get("ifname", "")).strip()
        if not ifname or not _VPN_IFACE_RE.match(ifname):
            continue

        raw_flags = entry.get("flags")
        flags: set[str] = (
            {str(f).upper() for f in raw_flags} if isinstance(raw_flags, list) else set()
        )
        operstate = str(entry.get("operstate", "")).upper()
        # WireGuard and Tailscale TUN links normally report operstate UNKNOWN while UP.
        is_up = ("UP" in flags) if flags else (operstate != "DOWN")

        ipv4: list[str] = []
        ipv6: list[str] = []
        addr_info = entry.get("addr_info")
        if isinstance(addr_info, list):
            for info in addr_info:
                if not isinstance(info, dict):
                    continue
                family = str(info.get("family", "")).lower()
                local = str(info.get("local", "")).strip()
                if not local:
                    continue
                if family == "inet" and local not in ipv4:
                    ipv4.append(local)
                elif family == "inet6" and local not in ipv6:
                    ipv6.append(local)

        vpns.append(
            VpnInterface(
                name=ifname,
                ipv4_addresses=ipv4,
                ipv6_addresses=ipv6,
                is_up=is_up,
            )
        )
    return vpns


def collect_vpn_interfaces(ctx: SystemContext) -> list[VpnInterface]:
    """Collect VPN interfaces (tailscale0, wg*, zt*) from `ip -j addr`."""
    cache = _get_cache(ctx)
    if cache.vpn_interfaces is not None:
        return cache.vpn_interfaces

    res = ctx.run_command(["ip", "-j", "addr"])
    vpns = parse_ip_addr_json_vpn(res.stdout) if res.returncode == 0 and not res.not_found else []
    cache.vpn_interfaces = vpns
    return vpns


def detect_docker_firewall_backend(ctx: SystemContext) -> DockerFirewallBackend:
    """Detect Docker's configured firewall backend from /etc/docker/daemon.json."""
    cache = _get_cache(ctx)
    if cache.docker_backend is not None:
        return cache.docker_backend

    content, err = ctx.read_file_with_error(DOCKER_DAEMON_JSON_PATH)
    if content is None:
        if err == "permission_denied":
            result = DockerFirewallBackend(
                backend="unknown",
                explicit=False,
                source=DOCKER_DAEMON_JSON_PATH,
                notes=[
                    f"Permission denied reading {DOCKER_DAEMON_JSON_PATH}; "
                    "Docker firewall backend could not be determined."
                ],
            )
        else:
            result = DockerFirewallBackend(
                backend="iptables",
                explicit=False,
                source=f"default ({DOCKER_DAEMON_JSON_PATH} absent)",
            )
        cache.docker_backend = result
        return result

    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        result = DockerFirewallBackend(
            backend="unknown",
            explicit=False,
            source=DOCKER_DAEMON_JSON_PATH,
            notes=[f"Could not parse {DOCKER_DAEMON_JSON_PATH} as valid JSON."],
        )
        cache.docker_backend = result
        return result

    if not isinstance(data, dict):
        result = DockerFirewallBackend(
            backend="unknown",
            explicit=False,
            source=DOCKER_DAEMON_JSON_PATH,
            notes=[f"Unexpected root JSON type in {DOCKER_DAEMON_JSON_PATH}."],
        )
        cache.docker_backend = result
        return result

    raw_backend = data.get("firewall-backend")
    if raw_backend is None:
        result = DockerFirewallBackend(
            backend="iptables",
            explicit=False,
            source=f"{DOCKER_DAEMON_JSON_PATH} (firewall-backend unset; default iptables)",
        )
    else:
        raw_str = str(raw_backend).strip()
        lower = raw_str.lower()
        if lower == "nftables":
            result = DockerFirewallBackend(
                backend="nftables",
                explicit=True,
                raw_value=raw_str,
                source=DOCKER_DAEMON_JSON_PATH,
            )
        elif lower in {"iptables", "iptables-nft", "iptables-legacy"}:
            result = DockerFirewallBackend(
                backend="iptables",
                explicit=True,
                raw_value=raw_str,
                source=DOCKER_DAEMON_JSON_PATH,
            )
        else:
            result = DockerFirewallBackend(
                backend="unknown",
                explicit=True,
                raw_value=raw_str,
                source=DOCKER_DAEMON_JSON_PATH,
                notes=[f"Unrecognized Docker firewall-backend value: {raw_str!r}."],
            )

    cache.docker_backend = result
    return result


def parse_docker_ps_json(output: str) -> list[dict[str, Any]]:
    """Parse newline-delimited JSON objects from `docker ps --format {{json .}}`."""
    containers: list[dict[str, Any]] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            containers.append(obj)
    return containers


def parse_docker_inspect_json(output: str) -> list[DockerPublishedPort]:
    """Parse `docker inspect` JSON array into normalized DockerPublishedPort records."""
    try:
        items = json.loads(output)
    except json.JSONDecodeError:
        return []
    if not isinstance(items, list):
        return []

    ports: list[DockerPublishedPort] = []
    for container in items:
        if not isinstance(container, dict):
            continue
        name = str(container.get("Name", "")).lstrip("/") or str(container.get("Id", ""))[:12]
        config = container.get("Config")
        config_dict = config if isinstance(config, dict) else {}
        image = str(config_dict.get("Image", "unknown"))

        raw_labels = config_dict.get("Labels")
        labels: dict[str, str] = (
            {str(k): str(v) for k, v in raw_labels.items()} if isinstance(raw_labels, dict) else {}
        )
        config_files_raw = labels.get("com.docker.compose.project.config_files", "")
        compose_files = [p.strip() for p in config_files_raw.split(",") if p.strip()]
        compose_service = labels.get("com.docker.compose.service") or None

        net_settings = container.get("NetworkSettings")
        port_map: Any = None
        if isinstance(net_settings, dict):
            port_map = net_settings.get("Ports")
        if not isinstance(port_map, dict):
            host_cfg = container.get("HostConfig")
            if isinstance(host_cfg, dict):
                port_map = host_cfg.get("PortBindings")
        if not isinstance(port_map, dict):
            continue

        for container_key, bindings in port_map.items():
            if not isinstance(bindings, list) or not bindings:
                continue
            container_port, protocol = _parse_docker_port_key(str(container_key))
            if container_port is None:
                continue

            for binding in bindings:
                if not isinstance(binding, dict):
                    continue
                raw_host_port = str(binding.get("HostPort", "")).strip()
                if not raw_host_port:
                    continue
                try:
                    host_port = int(raw_host_port)
                except ValueError:
                    continue
                if host_port <= 0 or host_port > 65535:
                    continue

                raw_host_ip = str(binding.get("HostIp", "")).strip()
                norm_ip, _, is_wildcard, is_loopback, _ = _normalize_bind_address(raw_host_ip)
                ports.append(
                    DockerPublishedPort(
                        container_name=name or "unknown",
                        image=image,
                        host_ip=norm_ip,
                        host_port=host_port,
                        container_port=container_port,
                        protocol=protocol,
                        is_wildcard=is_wildcard,
                        is_loopback=is_loopback,
                        compose_config_files=compose_files,
                        compose_service=compose_service,
                        source="docker_cli",
                    )
                )
    return ports


def _parse_docker_port_key(key: str) -> tuple[int | None, SocketProtocol]:
    if "/" in key:
        port_str, proto_str = key.split("/", 1)
        proto_clean = proto_str.strip().lower()
        protocol: SocketProtocol = "udp" if proto_clean == "udp" else "tcp"
    else:
        port_str = key
        protocol = "tcp"
    try:
        return int(port_str.strip()), protocol
    except ValueError:
        return None, protocol


def parse_iptables_nat_docker(output: str) -> list[DockerPublishedPort]:
    """Parse `iptables -t nat -S DOCKER` DNAT rules as fallback published-port evidence."""
    ports: list[DockerPublishedPort] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or "-j DNAT" not in line:
            continue
        proto_m = _IPTABLES_PROTO_RE.search(line)
        dport_m = _IPTABLES_DPORT_RE.search(line)
        dnat_m = _IPTABLES_DNAT_RE.search(line)
        if not dport_m or not dnat_m:
            continue

        protocol: SocketProtocol = "udp" if (proto_m and proto_m.group(1) == "udp") else "tcp"
        host_port = int(dport_m.group(1))
        container_port = int(dnat_m.group(2))

        dest_m = _IPTABLES_DEST_RE.search(line)
        raw_dest = dest_m.group(1).split("/", 1)[0] if dest_m else "0.0.0.0"
        norm_ip, _, is_wildcard, is_loopback, _ = _normalize_bind_address(raw_dest)

        ports.append(
            DockerPublishedPort(
                container_name="unknown (iptables NAT)",
                image="unknown",
                host_ip=norm_ip,
                host_port=host_port,
                container_port=container_port,
                protocol=protocol,
                is_wildcard=is_wildcard,
                is_loopback=is_loopback,
                source="iptables_nat_docker",
            )
        )
    return ports


def collect_docker_published_ports(ctx: SystemContext) -> DockerPublishedPortsResult:
    """Collect Docker published ports via docker ps/inspect with iptables and proxy fallbacks."""
    cache = _get_cache(ctx)
    if cache.docker_ports is not None:
        return cache.docker_ports

    notes: list[str] = []
    permission_notes: list[str] = []

    ps_res = ctx.run_command(["docker", "ps", "--format", "{{json .}}"])
    if ps_res.returncode == 0 and not ps_res.not_found:
        containers = parse_docker_ps_json(ps_res.stdout)
        ids = [str(c.get("ID") or c.get("Id") or "").strip() for c in containers]
        ids = [cid for cid in ids if cid]
        if not ids:
            result = DockerPublishedPortsResult(
                ports=[],
                source="docker_cli",
                docker_cli_available=True,
                notes=notes,
                permission_notes=permission_notes,
            )
            cache.docker_ports = result
            return result

        inspect_res = ctx.run_command(["docker", "inspect", *ids])
        if inspect_res.returncode == 0 and not inspect_res.not_found and inspect_res.stdout.strip():
            ports = parse_docker_inspect_json(inspect_res.stdout)
            result = DockerPublishedPortsResult(
                ports=ports,
                source="docker_cli",
                docker_cli_available=True,
                notes=notes,
                permission_notes=permission_notes,
            )
            cache.docker_ports = result
            return result

        notes.append(
            "docker ps succeeded but docker inspect failed; falling back to secondary sources."
        )
    else:
        if ps_res.permission_denied or _is_privilege_error(ps_res.stderr, ps_res.stdout):
            permission_notes.append(
                "Docker CLI could not access the Docker daemon socket (permission denied); "
                "run with sudo or as a docker group member for full container metadata."
            )
        elif not ps_res.not_found:
            notes.append(
                "Docker CLI returned an error; attempting fallback published-port detection."
            )

    # Fallback 1: iptables -t nat -S DOCKER (absent when Docker uses the nftables backend).
    ipt_res = ctx.run_command(["iptables", "-t", "nat", "-S", "DOCKER"])
    if ipt_res.returncode == 0 and not ipt_res.not_found:
        ipt_ports = parse_iptables_nat_docker(ipt_res.stdout)
        if ipt_ports:
            notes.append(
                "Docker CLI/socket unavailable; collected published ports from "
                "fallback source `iptables -t nat -S DOCKER`."
            )
            result = DockerPublishedPortsResult(
                ports=ipt_ports,
                source="iptables_nat_docker",
                docker_cli_available=False,
                notes=notes,
                permission_notes=permission_notes,
            )
            cache.docker_ports = result
            return result
    elif ipt_res.permission_denied or _is_privilege_error(ipt_res.stderr, ipt_res.stdout):
        permission_notes.append(
            "iptables -t nat -S DOCKER requires root privileges; fallback NAT rules unavailable."
        )

    # Fallback 2: docker-proxy listeners from shared netinfo sockets.
    listeners = collect_listening_sockets(ctx)
    proxy_ports: list[DockerPublishedPort] = []
    for sock in listeners.sockets:
        if sock.process_name == "docker-proxy":
            proxy_ports.append(
                DockerPublishedPort(
                    container_name="unknown (docker-proxy)",
                    image="unknown",
                    host_ip=sock.address,
                    host_port=sock.port,
                    container_port=None,
                    protocol=sock.protocol,
                    is_wildcard=sock.is_wildcard,
                    is_loopback=sock.is_loopback,
                    source="docker_proxy",
                )
            )
    if proxy_ports:
        notes.append(
            "Docker CLI/socket and iptables NAT chain unavailable; collected published ports "
            "from fallback source `docker-proxy` listeners."
        )
        result = DockerPublishedPortsResult(
            ports=proxy_ports,
            source="docker_proxy",
            docker_cli_available=False,
            notes=notes,
            permission_notes=permission_notes,
        )
        cache.docker_ports = result
        return result

    result = DockerPublishedPortsResult(
        ports=[],
        source="none",
        docker_cli_available=False,
        notes=notes,
        permission_notes=permission_notes,
    )
    cache.docker_ports = result
    return result


def _packaged_high_risk_ports_path() -> Path:
    return Path(__file__).resolve().parent.parent / "data" / "high_risk_ports.yaml"


def _parse_high_risk_ports_yaml(raw_text: str) -> list[HighRiskPortEntry]:
    data = yaml.safe_load(raw_text)
    if not isinstance(data, dict):
        return []
    raw_entries = data.get("ports")
    if not isinstance(raw_entries, list):
        return []

    entries: list[HighRiskPortEntry] = []
    for item in raw_entries:
        if not isinstance(item, dict):
            continue
        raw_port = item.get("port")
        service = str(item.get("service", "")).strip()
        risk_key = str(item.get("risk_key", "service")).strip()
        proto_raw = str(item.get("protocol", "tcp")).strip().lower()
        if not isinstance(raw_port, int) or raw_port <= 0 or raw_port > 65535 or not service:
            continue
        protocol: PortMatchProtocol
        if proto_raw == "udp":
            protocol = "udp"
        elif proto_raw == "any":
            protocol = "any"
        else:
            protocol = "tcp"
        entries.append(
            HighRiskPortEntry(
                port=raw_port,
                protocol=protocol,
                service=service,
                risk_key=risk_key,
            )
        )
    return entries


def load_high_risk_ports(
    ctx: SystemContext | None = None,
    *,
    user_override_path: str = USER_HIGH_RISK_PORTS_PATH,
) -> list[HighRiskPortEntry]:
    """Load packaged high_risk_ports.yaml and merge any user-supplied extensions."""
    if ctx is not None:
        cache = _get_cache(ctx)
        if cache.high_risk_ports is not None and user_override_path == USER_HIGH_RISK_PORTS_PATH:
            return cache.high_risk_ports

    packaged_path = _packaged_high_risk_ports_path()
    base_entries = (
        _parse_high_risk_ports_yaml(packaged_path.read_text(encoding="utf-8"))
        if packaged_path.is_file()
        else []
    )
    merged: dict[tuple[int, PortMatchProtocol], HighRiskPortEntry] = {
        (entry.port, entry.protocol): entry for entry in base_entries
    }

    if ctx is not None:
        extra_text = ctx.read_file(user_override_path)
        if extra_text:
            for entry in _parse_high_risk_ports_yaml(extra_text):
                merged[(entry.port, entry.protocol)] = entry

    entries = list(merged.values())
    if ctx is not None and user_override_path == USER_HIGH_RISK_PORTS_PATH:
        _get_cache(ctx).high_risk_ports = entries
    return entries


def match_high_risk_port(
    port: int,
    protocol: SocketProtocol,
    entries: list[HighRiskPortEntry],
) -> HighRiskPortEntry | None:
    """Return the matching HighRiskPortEntry for a port/protocol, or None."""
    for entry in entries:
        if entry.matches(port, protocol):
            return entry
    return None

import difflib
import re
import shlex
from dataclasses import dataclass
from typing import Any, ClassVar

from wargline.core.context import SystemContext
from wargline.core.models import (
    ApplyResult,
    BlastRadius,
    DiffPreview,
    EvidenceItem,
    Explanation,
    ExportPlan,
    FileDiff,
    Finding,
    Layer,
    RollbackResult,
    SafetyManager,
    Severity,
)
from wargline.core.netinfo import (
    DockerPublishedPort,
    VpnInterface,
    collect_docker_published_ports,
    collect_firewall_state,
    collect_vpn_interfaces,
    detect_docker_firewall_backend,
    load_high_risk_ports,
    match_high_risk_port,
)
from wargline.i18n import t
from wargline.rules.base import BaseRule


def _format_host_binding(host_ip: str, host_port: int) -> str:
    if ":" in host_ip and not host_ip.startswith("["):
        return f"[{host_ip}]:{host_port}"
    return f"{host_ip}:{host_port}"


def _format_binding_summary(port: DockerPublishedPort) -> str:
    host = _format_host_binding(port.host_ip, port.host_port)
    if port.container_port is not None:
        return f"{port.container_name} ({host}->{port.container_port}/{port.protocol})"
    return f"{port.container_name} ({host}/{port.protocol})"


def _suggest_compose_diff(
    path: str,
    content: str,
    ports: list[DockerPublishedPort],
) -> FileDiff | None:
    """Build a unified diff rewriting wildcard compose port entries to 127.0.0.1."""
    lines = content.splitlines(keepends=True)
    updated_lines = list(lines)

    short_patterns: list[tuple[re.Pattern[str], int, int | None]] = []
    for port in ports:
        if port.container_port is not None:
            pat = re.compile(
                rf'^(?P<indent>\s*-\s*)(?P<quote>["\']?)'
                rf"(?:0\.0\.0\.0:|\[::\]:|:::)?"
                rf"{port.host_port}:{port.container_port}"
                rf"(?P<proto>/(?:tcp|udp))?(?P=quote)(?P<tail>\s*(?:#.*)?\r?\n?)$"
            )
            short_patterns.append((pat, port.host_port, port.container_port))
        else:
            pat = re.compile(
                rf'^(?P<indent>\s*-\s*)(?P<quote>["\']?)'
                rf"(?:0\.0\.0\.0:|\[::\]:|:::)?"
                rf"{port.host_port}:(?P<cport>\d+)"
                rf"(?P<proto>/(?:tcp|udp))?(?P=quote)(?P<tail>\s*(?:#.*)?\r?\n?)$"
            )
            short_patterns.append((pat, port.host_port, None))

    long_host_ip_re = re.compile(
        r'^(?P<prefix>\s*host_ip\s*:\s*)(?P<quote>["\']?)(?:0\.0\.0\.0|::|\[::\])'
        r"(?P=quote)(?P<tail>\s*(?:#.*)?\r?\n?)$"
    )

    changed = False
    for idx, line in enumerate(updated_lines):
        replaced = False
        for pat, host_port, container_port in short_patterns:
            match = pat.match(line)
            if not match:
                continue
            indent = match.group("indent")
            proto = match.group("proto") or ""
            tail = match.group("tail") or ""
            cport = container_port if container_port is not None else int(match.group("cport"))
            updated_lines[idx] = f'{indent}"127.0.0.1:{host_port}:{cport}{proto}"{tail}'
            changed = True
            replaced = True
            break
        if replaced:
            continue

        long_match = long_host_ip_re.match(line)
        if long_match:
            prefix = long_match.group("prefix")
            tail = long_match.group("tail") or ""
            updated_lines[idx] = f'{prefix}"127.0.0.1"{tail}'
            changed = True

    if not changed:
        return None

    diff = "".join(
        difflib.unified_diff(
            lines,
            updated_lines,
            fromfile=f"a{path}",
            tofile=f"b{path}",
        )
    )
    if not diff:
        return None
    return FileDiff(path=path, unified_diff=diff, action="modify")


def _select_preferred_vpn(vpns: list[VpnInterface]) -> tuple[str, str] | None:
    for vpn in vpns:
        if vpn.is_up and vpn.preferred_address:
            return vpn.name, vpn.preferred_address
    for vpn in vpns:
        if vpn.preferred_address:
            return vpn.name, vpn.preferred_address
    return None


@dataclass(frozen=True)
class _DockerUserRule:
    raw: str
    target: str | None
    protocol: str | None
    protocol_negated: bool
    in_interface: str | None
    in_interface_negated: bool
    has_conntrack: bool
    ctstates: frozenset[str]
    ctstate_negated: bool
    ctorigdstports: tuple[tuple[int, int], ...]
    ctorigdstport_negated: bool
    dports: tuple[tuple[int, int], ...]
    dport_negated: bool
    has_unnegated_source: bool
    is_unconditional_return: bool
    is_unconditional_accept: bool


def _is_docker_bridge_interface(iface: str) -> bool:
    cleaned = iface.strip()
    return cleaned in {"docker0", "docker+"} or cleaned.startswith("br-")


def _parse_port_spec(raw: str) -> tuple[tuple[int, int], ...]:
    ranges: list[tuple[int, int]] = []
    for part in raw.split(","):
        cleaned = part.strip()
        if not cleaned:
            continue
        if ":" in cleaned:
            lo_s, hi_s = cleaned.split(":", 1)
            if lo_s.isdigit() and hi_s.isdigit():
                ranges.append((int(lo_s), int(hi_s)))
        elif cleaned.isdigit():
            val = int(cleaned)
            ranges.append((val, val))
    return tuple(ranges)


def _port_in_ranges(port: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(lo <= port <= hi for lo, hi in ranges)


def _parse_docker_user_rules(output: str) -> list[_DockerUserRule]:
    """Parse real `iptables -S DOCKER-USER` / `ip6tables -S DOCKER-USER` lines."""
    rules: list[_DockerUserRule] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or not line.startswith("-A DOCKER-USER"):
            continue
        try:
            tokens = shlex.split(line)
        except ValueError:
            tokens = line.split()
        if len(tokens) < 4 or tokens[0] != "-A" or tokens[1] != "DOCKER-USER":
            continue

        rest = tokens[2:]
        if rest in (["-j", "RETURN"], ["-j", "ACCEPT"]):
            tgt = rest[1]
            rules.append(
                _DockerUserRule(
                    raw=line,
                    target=tgt,
                    protocol=None,
                    protocol_negated=False,
                    in_interface=None,
                    in_interface_negated=False,
                    has_conntrack=False,
                    ctstates=frozenset(),
                    ctstate_negated=False,
                    ctorigdstports=(),
                    ctorigdstport_negated=False,
                    dports=(),
                    dport_negated=False,
                    has_unnegated_source=False,
                    is_unconditional_return=(tgt == "RETURN"),
                    is_unconditional_accept=(tgt == "ACCEPT"),
                )
            )
            break

        target: str | None = None
        protocol: str | None = None
        protocol_negated = False
        in_interface: str | None = None
        in_interface_negated = False
        has_conntrack = False
        ctstates: set[str] = set()
        ctstate_negated = False
        ctorigdstports: list[tuple[int, int]] = []
        ctorigdstport_negated = False
        dports: list[tuple[int, int]] = []
        dport_negated = False
        has_unnegated_source = False

        idx = 0
        neg_next = False
        while idx < len(rest):
            tok = rest[idx]
            if tok == "!":
                neg_next = True
                idx += 1
                continue
            neg = neg_next
            neg_next = False

            if tok in {"-j", "--jump"} and idx + 1 < len(rest):
                target = rest[idx + 1].upper()
                idx += 2
                continue
            if tok in {"-p", "--protocol"} and idx + 1 < len(rest):
                protocol = rest[idx + 1].lower()
                protocol_negated = neg
                idx += 2
                continue
            if tok in {"-i", "--in-interface"} and idx + 1 < len(rest):
                in_interface = rest[idx + 1]
                in_interface_negated = neg
                idx += 2
                continue
            if tok in {"-m", "--match"} and idx + 1 < len(rest):
                if rest[idx + 1].lower() == "conntrack":
                    has_conntrack = True
                idx += 2
                continue
            if tok in {"--ctstate", "--state"} and idx + 1 < len(rest):
                ctstates.update(
                    part.strip().upper() for part in rest[idx + 1].split(",") if part.strip()
                )
                ctstate_negated = neg
                idx += 2
                continue
            if tok == "--ctorigdstport" and idx + 1 < len(rest):
                ctorigdstports.extend(_parse_port_spec(rest[idx + 1]))
                ctorigdstport_negated = neg
                idx += 2
                continue
            if tok in {"--dport", "--destination-port", "--dports"} and idx + 1 < len(rest):
                dports.extend(_parse_port_spec(rest[idx + 1]))
                dport_negated = neg
                idx += 2
                continue
            if tok in {"-s", "--source"} and idx + 1 < len(rest):
                if not neg:
                    has_unnegated_source = True
                idx += 2
                continue
            idx += 1

        rules.append(
            _DockerUserRule(
                raw=line,
                target=target,
                protocol=protocol,
                protocol_negated=protocol_negated,
                in_interface=in_interface,
                in_interface_negated=in_interface_negated,
                has_conntrack=has_conntrack,
                ctstates=frozenset(ctstates),
                ctstate_negated=ctstate_negated,
                ctorigdstports=tuple(ctorigdstports),
                ctorigdstport_negated=ctorigdstport_negated,
                dports=tuple(dports),
                dport_negated=dport_negated,
                has_unnegated_source=has_unnegated_source,
                is_unconditional_return=False,
                is_unconditional_accept=False,
            )
        )
    return rules


def _evaluate_iptables_mitigation(
    rules: list[_DockerUserRule],
    port: int,
    protocol: str,
    *,
    container_port: int | None = None,
) -> tuple[bool, str | None, str | None, list[str]]:
    """Return (mitigated, matching_rule, mitigated_interface, partial_reasons)."""
    partial_reasons: list[str] = []
    for rule in rules:
        if rule.is_unconditional_return or rule.is_unconditional_accept:
            break

        # Rules matching only RELATED/ESTABLISHED without a port match do not decide NEW traffic.
        if (
            not rule.ctorigdstports
            and not rule.dports
            and rule.ctstates
            and not rule.ctstate_negated
            and rule.ctstates <= {"RELATED", "ESTABLISHED"}
        ):
            continue

        proto_matches = rule.protocol is None or (
            not rule.protocol_negated and rule.protocol == protocol
        )
        matches_ct_port = (
            rule.has_conntrack
            and not rule.ctorigdstport_negated
            and _port_in_ranges(port, rule.ctorigdstports)
        )
        matches_dport = not rule.dport_negated and (
            _port_in_ranges(port, rule.dports)
            or (container_port is not None and _port_in_ranges(container_port, rule.dports))
        )
        decides_new_conn = not rule.ctstates or rule.ctstate_negated or "NEW" in rule.ctstates
        scoped_to_docker_bridge = (
            rule.in_interface is not None
            and not rule.in_interface_negated
            and _is_docker_bridge_interface(rule.in_interface)
        )

        # Evaluate top-to-bottom: an earlier ACCEPT/RETURN deciding this port prevents any later
        # DROP/REJECT from seeing new connections.
        if (
            rule.target in {"ACCEPT", "RETURN"}
            and proto_matches
            and decides_new_conn
            and not rule.has_unnegated_source
            and not scoped_to_docker_bridge
            and (matches_ct_port or matches_dport)
        ):
            partial_reasons.append(
                f"DOCKER-USER rule `{rule.raw}` matches port {port}/{protocol} with target "
                f"{rule.target} before any DROP/REJECT rule; new connections are decided before "
                "later rules run."
            )
            return False, None, None, partial_reasons

        # Full mitigation: DROP/REJECT with -m conntrack --ctorigdstport <port>.
        if matches_ct_port:
            if not proto_matches:
                partial_reasons.append(
                    f"DOCKER-USER rule `{rule.raw}` matches protocol {rule.protocol}, "
                    f"not {protocol} (not mitigation for {port}/{protocol})."
                )
                continue
            if rule.target not in {"DROP", "REJECT"}:
                partial_reasons.append(
                    f"DOCKER-USER rule `{rule.raw}` uses target {rule.target or 'none'}, "
                    "not DROP or REJECT (not mitigation)."
                )
                continue
            if rule.has_unnegated_source:
                partial_reasons.append(
                    f"DOCKER-USER rule `{rule.raw}` only drops a specific source address "
                    "(not general inbound mitigation)."
                )
                continue
            if rule.in_interface is not None:
                if rule.in_interface_negated:
                    partial_reasons.append(
                        f"DOCKER-USER rule `{rule.raw}` uses negated `! -i {rule.in_interface}` "
                        "(not inbound interface mitigation)."
                    )
                    continue
                if _is_docker_bridge_interface(rule.in_interface):
                    partial_reasons.append(
                        f"DOCKER-USER rule `{rule.raw}` matches Docker bridge interface "
                        f"`-i {rule.in_interface}` rather than an external inbound interface "
                        "(not inbound mitigation)."
                    )
                    continue
                return True, rule.raw, rule.in_interface, []
            return True, rule.raw, None, []

        # Partial/ineffective rule: --dport matches post-DNAT destination port, not host port.
        if (
            not rule.dport_negated
            and _port_in_ranges(port, rule.dports)
            and rule.target in {"DROP", "REJECT"}
        ):
            partial_reasons.append(
                f"DOCKER-USER rule `{rule.raw}` uses --dport {port} without "
                "-m conntrack --ctorigdstport; packets reach DOCKER-USER after DNAT, "
                "so --dport matches the container port rather than the original host port."
            )

    return False, None, None, partial_reasons


_NFT_TABLE_BLOCK_RE = re.compile(
    r"table\s+(?P<family>ip6|ip|inet)\s+(?P<name>\S+)\s*\{",
    re.IGNORECASE,
)
_NFT_CHAIN_DECL_RE = re.compile(r"chain\s+(?P<name>\S+)\s*\{", re.IGNORECASE)
_NFT_FORWARD_HOOK_RE = re.compile(
    r"type\s+filter\s+hook\s+forward\s+priority\s+(?P<prio>[^;]+);",
    re.IGNORECASE,
)
_NFT_PRIO_BASES: dict[str, int] = {
    "raw": -300,
    "mangle": -150,
    "dstnat": -100,
    "filter": 0,
    "security": 50,
    "srcnat": 100,
}
_NFT_CT_ORIG_PORT_RE = re.compile(
    r"\bct\s+original\s+proto-dst\s+(?:\{\s*(?P<set>[0-9,\s-]+)\s*\}|(?P<single>\d+(?:-\d+)?))",
    re.IGNORECASE,
)
_NFT_DPORT_RE = re.compile(
    r"\b(?P<proto>tcp|udp)\s+dport\s+(?:\{\s*(?P<set>[0-9,\s-]+)\s*\}|(?P<single>\d+(?:-\d+)?))",
    re.IGNORECASE,
)
_NFT_VERDICT_RE = re.compile(r"\b(?:drop|reject)\b", re.IGNORECASE)


def _parse_nft_priority(expr: str) -> int | None:
    cleaned = expr.strip().lower()
    if not cleaned:
        return None
    m = re.match(r"^(?P<base>[a-z]+|-?\d+)(?:\s*(?P<sign>[+-])\s*(?P<offset>\d+))?$", cleaned)
    if not m:
        return None
    base_raw = m.group("base")
    if base_raw in _NFT_PRIO_BASES:
        base_val = _NFT_PRIO_BASES[base_raw]
    else:
        try:
            base_val = int(base_raw)
        except ValueError:
            return None
    if m.group("sign") and m.group("offset"):
        delta = int(m.group("offset"))
        return base_val + delta if m.group("sign") == "+" else base_val - delta
    return base_val


def _parse_nft_port_tokens(single: str | None, port_set: str | None) -> tuple[tuple[int, int], ...]:
    raw = single if single is not None else (port_set or "")
    ranges: list[tuple[int, int]] = []
    for part in raw.split(","):
        cleaned = part.strip()
        if not cleaned:
            continue
        if "-" in cleaned:
            lo_s, hi_s = cleaned.split("-", 1)
            if lo_s.strip().isdigit() and hi_s.strip().isdigit():
                ranges.append((int(lo_s.strip()), int(hi_s.strip())))
        elif cleaned.isdigit():
            val = int(cleaned)
            ranges.append((val, val))
    return tuple(ranges)


def _extract_braced_blocks(text: str, start_re: re.Pattern[str]) -> list[tuple[re.Match[str], str]]:
    results: list[tuple[re.Match[str], str]] = []
    pos = 0
    length = len(text)
    while pos < length:
        match = start_re.search(text, pos)
        if not match:
            break
        open_brace = match.end() - 1
        depth = 0
        idx = open_brace
        while idx < length:
            ch = text[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    idx += 1
                    break
            idx += 1
        results.append((match, text[open_brace + 1 : max(open_brace + 1, idx - 1)]))
        pos = idx
    return results


@dataclass(frozen=True)
class _NftForwardChain:
    family: str
    table_name: str
    chain_name: str
    priority: int
    is_docker_table: bool
    lines: tuple[str, ...]


def _parse_nft_forward_chains(output: str) -> list[_NftForwardChain]:
    stripped = "\n".join(line.split("#", 1)[0] for line in output.splitlines())
    chains: list[_NftForwardChain] = []
    for tmatch, tbody in _extract_braced_blocks(stripped, _NFT_TABLE_BLOCK_RE):
        family = tmatch.group("family").lower()
        table_name = tmatch.group("name")
        is_docker = "docker" in table_name.lower()
        for cmatch, cbody in _extract_braced_blocks(tbody, _NFT_CHAIN_DECL_RE):
            chain_name = cmatch.group("name")
            hook_m = _NFT_FORWARD_HOOK_RE.search(cbody)
            if not hook_m:
                continue
            prio = _parse_nft_priority(hook_m.group("prio"))
            if prio is None:
                continue
            body_lines = tuple(
                ln.strip()
                for ln in (cbody[: hook_m.start()] + "\n" + cbody[hook_m.end() :]).splitlines()
                if ln.strip()
            )
            chains.append(
                _NftForwardChain(
                    family=family,
                    table_name=table_name,
                    chain_name=chain_name,
                    priority=prio,
                    is_docker_table=is_docker,
                    lines=body_lines,
                )
            )
    return chains


def _evaluate_nftables_mitigation(
    chains: list[_NftForwardChain],
    port: int,
    protocol: str,
    is_ipv6: bool,
) -> tuple[bool, str | None, list[str]]:
    """Return (mitigated, matching_rule, partial_reasons) for nftables forward chains."""
    expected_families = {"inet", "ip6"} if is_ipv6 else {"inet", "ip"}
    docker_prios = [
        c.priority for c in chains if c.is_docker_table and c.family in expected_families
    ]
    docker_forward_prio = min(docker_prios) if docker_prios else 0

    partial_reasons: list[str] = []
    for chain in chains:
        if chain.is_docker_table or chain.family not in expected_families:
            continue
        runs_before_docker = chain.priority < docker_forward_prio
        for line in chain.lines:
            if not _NFT_VERDICT_RE.search(line):
                continue
            lower = line.lower()

            ct_match = _NFT_CT_ORIG_PORT_RE.search(line)
            if ct_match:
                ct_ports = _parse_nft_port_tokens(ct_match.group("single"), ct_match.group("set"))
                if _port_in_ranges(port, ct_ports):
                    has_tcp = "tcp" in lower
                    has_udp = "udp" in lower
                    proto_ok = (protocol == "tcp" and (has_tcp or not has_udp)) or (
                        protocol == "udp" and (has_udp or not has_tcp)
                    )
                    if not proto_ok:
                        partial_reasons.append(
                            f"nftables rule `{line}` in {chain.table_name}/{chain.chain_name} "
                            f"does not match protocol {protocol}."
                        )
                        continue
                    if not runs_before_docker:
                        partial_reasons.append(
                            f"nftables chain {chain.table_name}/{chain.chain_name} has priority "
                            f"{chain.priority} (not before Docker forward priority "
                            f"{docker_forward_prio}); Docker may accept traffic first."
                        )
                        continue
                    return (
                        True,
                        f"nft {chain.family} {chain.table_name}/{chain.chain_name}: {line}",
                        [],
                    )

            dport_match = _NFT_DPORT_RE.search(line)
            if dport_match:
                d_proto = dport_match.group("proto").lower()
                d_ports = _parse_nft_port_tokens(
                    dport_match.group("single"), dport_match.group("set")
                )
                if d_proto == protocol and _port_in_ranges(port, d_ports):
                    partial_reasons.append(
                        f"nftables rule `{line}` in {chain.table_name}/{chain.chain_name} uses "
                        f"`{d_proto} dport {port}` without `ct original proto-dst`; forward "
                        "chains run after DNAT, so `dport` matches the container port rather "
                        "than the original host port."
                    )

    return False, None, partial_reasons


class DockerBypassRule(BaseRule):
    """Detect Docker published ports bypassing active host firewalls (read-only in v0.1)."""

    rule_id: ClassVar[str] = "firewall.docker_bypass"
    layer: ClassVar[Layer] = "network"
    severity: ClassVar[Severity] = "high"
    mitre_attack: ClassVar[list[str]] = ["T1190", "T1562.004"]
    requires_deadman_switch: ClassVar[bool] = False
    blast_radius: ClassVar[BlastRadius] = BlastRadius(
        restarts_services=[],
        disrupts_active_sessions=False,
        risk_level="medium",
        notes_key="rules.firewall_docker_bypass.blast_radius",
    )

    def detect(self, ctx: SystemContext) -> Finding | None:
        firewall = collect_firewall_state(ctx)
        backend = detect_docker_firewall_backend(ctx)
        docker_ports = collect_docker_published_ports(ctx)
        vpns = collect_vpn_interfaces(ctx)
        high_risk_entries = load_high_risk_ports(ctx)

        wildcard_ports = [port for port in docker_ports.ports if port.is_wildcard]
        unverified_nftables = (
            not wildcard_ports
            and backend.backend == "nftables"
            and backend.explicit
            and not docker_ports.docker_cli_available
        )

        if not wildcard_ports and not unverified_nftables:
            return None

        base_exposure_label = (
            "firewall_bypassed" if firewall.has_active_host_firewall else "no_host_firewall"
        )

        # Collect mitigation rules for the active Docker firewall backend.
        v4_docker_user_rules: list[_DockerUserRule] = []
        v6_docker_user_rules: list[_DockerUserRule] = []
        nft_forward_chains: list[_NftForwardChain] = []
        if wildcard_ports:
            if backend.backend == "nftables":
                nft_res = ctx.run_command(["nft", "list", "ruleset"])
                if not nft_res.not_found and nft_res.returncode == 0:
                    nft_forward_chains = _parse_nft_forward_chains(nft_res.stdout)
            else:
                if any(":" not in p.host_ip for p in wildcard_ports):
                    v4_res = ctx.run_command(["iptables", "-S", "DOCKER-USER"])
                    if not v4_res.not_found and v4_res.returncode == 0:
                        v4_docker_user_rules = _parse_docker_user_rules(v4_res.stdout)
                if any(":" in p.host_ip for p in wildcard_ports):
                    v6_res = ctx.run_command(["ip6tables", "-S", "DOCKER-USER"])
                    if not v6_res.not_found and v6_res.returncode == 0:
                        v6_docker_user_rules = _parse_docker_user_rules(v6_res.stdout)

        permission_notes: list[str] = [
            *firewall.permission_notes,
            *backend.notes,
            *docker_ports.permission_notes,
            *docker_ports.notes,
        ]
        if backend.backend == "nftables":
            permission_notes.append(
                "Docker is configured with firewall-backend=nftables in /etc/docker/daemon.json; "
                "iptables chains are absent and empty iptables output does not indicate safety."
            )

        high_risk_matches: list[dict[str, Any]] = []
        exposed_payload: list[dict[str, Any]] = []
        mitigated_ports: list[DockerPublishedPort] = []
        unmitigated_ports: list[DockerPublishedPort] = []
        nft_raw: dict[str, Any] = {
            "installed": firewall.nftables.installed,
            "tables_present": firewall.nftables.tables_present,
            "has_input_hook": firewall.nftables.has_input_hook,
            "input_policy": firewall.nftables.input_policy,
            "input_has_filtering_verdicts": firewall.nftables.input_has_filtering_verdicts,
        }
        evidence: list[EvidenceItem] = [
            EvidenceItem(
                label="active_firewalls",
                value=list(firewall.active_firewalls),
                source="netinfo",
            ),
            EvidenceItem(
                label="docker_firewall_backend",
                value=backend.backend,
                source=backend.source,
            ),
            EvidenceItem(
                label="published_ports_source",
                value=docker_ports.source,
                source="netinfo",
            ),
        ]

        if firewall.nftables.installed:
            evidence.append(
                EvidenceItem(
                    label="nftables_raw_facts",
                    value=(
                        f"tables_present={firewall.nftables.tables_present}, "
                        f"input_hook={firewall.nftables.has_input_hook}, "
                        f"input_policy={firewall.nftables.input_policy}, "
                        f"filtering_verdicts={firewall.nftables.input_has_filtering_verdicts}"
                    ),
                    source="nft list ruleset",
                )
            )

        if firewall.firewalld.active is True:
            evidence.append(
                EvidenceItem(
                    label="firewalld_docker_zone",
                    value=firewall.firewalld.docker_zone_present,
                    source="firewall-cmd",
                )
            )

        for port in wildcard_ports:
            is_ipv6 = ":" in port.host_ip
            mitigated_interface: str | None = None
            if backend.backend == "nftables":
                mitigated, mitigation_rule, partial_reasons = _evaluate_nftables_mitigation(
                    nft_forward_chains, port.host_port, port.protocol, is_ipv6
                )
                mitigation_source = "nft list ruleset"
            else:
                rules_for_family = v6_docker_user_rules if is_ipv6 else v4_docker_user_rules
                (
                    mitigated,
                    mitigation_rule,
                    mitigated_interface,
                    partial_reasons,
                ) = _evaluate_iptables_mitigation(
                    rules_for_family,
                    port.host_port,
                    port.protocol,
                    container_port=port.container_port,
                )
                mitigation_source = (
                    "ip6tables -S DOCKER-USER" if is_ipv6 else "iptables -S DOCKER-USER"
                )

            port_label = "mitigated" if mitigated else base_exposure_label
            if mitigated:
                mitigated_ports.append(port)
            else:
                unmitigated_ports.append(port)

            hr = match_high_risk_port(port.host_port, port.protocol, high_risk_entries)
            host_binding = _format_host_binding(port.host_ip, port.host_port)
            container_port_str = (
                f"{port.container_port}/{port.protocol}"
                if port.container_port is not None
                else f"unknown/{port.protocol}"
            )
            item_dict: dict[str, Any] = {
                "container_name": port.container_name,
                "image": port.image,
                "host_ip": port.host_ip,
                "host_port": port.host_port,
                "host_binding": host_binding,
                "container_port": port.container_port,
                "protocol": port.protocol,
                "exposure_label": port_label,
                "mitigated": mitigated,
                "mitigated_interface": mitigated_interface,
                "mitigation_rule": mitigation_rule,
                "partial_rules": partial_reasons,
                "compose_config_files": list(port.compose_config_files),
                "compose_service": port.compose_service,
                "source": port.source,
                "common_service": hr.service if hr is not None else None,
            }
            exposed_payload.append(item_dict)

            if hr is not None and not mitigated:
                high_risk_matches.append(
                    {
                        "port": port.host_port,
                        "protocol": port.protocol,
                        "common_service": hr.service,
                        "risk_key": hr.risk_key,
                        "container_name": port.container_name,
                    }
                )

            exposure_display = (
                f"mitigated on {mitigated_interface}"
                if mitigated and mitigated_interface
                else port_label
            )
            evidence_detail = (
                f"container={port.container_name}, image={port.image}, "
                f"host={host_binding}, container_port={container_port_str}, "
                f"exposure={exposure_display}"
            )
            if mitigated and mitigation_rule:
                evidence_detail += f", mitigated_by={mitigation_rule}"
            elif hr is not None:
                evidence_detail += (
                    f", port {port.host_port} (commonly {hr.service}; "
                    "high risk if reachable from untrusted networks)"
                )
            evidence.append(
                EvidenceItem(
                    label=f"docker_published_{port.protocol}_{port.host_port}",
                    value=evidence_detail,
                    source=port.source,
                )
            )
            for reason in partial_reasons:
                evidence.append(
                    EvidenceItem(
                        label=f"partial_mitigation_{port.protocol}_{port.host_port}",
                        value=reason,
                        source=mitigation_source,
                    )
                )

        if unverified_nftables:
            exposure_label = base_exposure_label
            evidence.append(
                EvidenceItem(
                    label="nftables_verification",
                    value=(
                        "Docker CLI/socket unavailable with nftables backend; empty iptables "
                        "output cannot confirm published ports are absent."
                    ),
                    source="/etc/docker/daemon.json",
                )
            )
            severity: Severity = "medium"
            fw_display = ", ".join(firewall.active_firewalls) or "none"
            summary = (
                f"Docker nftables backend detected (active firewalls: [{fw_display}]), "
                "but Docker CLI/socket was unavailable; empty iptables output cannot "
                "confirm safety."
            )
        elif not unmitigated_ports:
            exposure_label = "mitigated"
            severity = "info"
            bindings_preview = ", ".join(_format_binding_summary(p) for p in wildcard_ports)
            summary = (
                f"{len(wildcard_ports)} Docker wildcard port binding(s) "
                f"[mitigated] blocked before Docker accepts traffic "
                f"(backend={backend.backend}): {bindings_preview}"
            )
        else:
            exposure_label = base_exposure_label
            severity = "critical" if high_risk_matches else "high"
            bindings_preview = ", ".join(_format_binding_summary(p) for p in unmitigated_ports)
            mit_suffix = f" ({len(mitigated_ports)} mitigated)" if mitigated_ports else ""
            if exposure_label == "firewall_bypassed":
                summary = (
                    f"{len(unmitigated_ports)} Docker wildcard port binding(s) "
                    f"[{exposure_label}] bypass active firewall(s) "
                    f"[{', '.join(firewall.active_firewalls)}] "
                    f"(backend={backend.backend}){mit_suffix}: {bindings_preview}"
                )
            else:
                summary = (
                    f"{len(unmitigated_ports)} Docker wildcard port binding(s) "
                    f"[{exposure_label}] directly exposed with no active host firewall "
                    f"(backend={backend.backend}){mit_suffix}: {bindings_preview}"
                )

        evidence.insert(
            1,
            EvidenceItem(
                label="exposure_label",
                value=exposure_label,
                source="netinfo",
            ),
        )

        vpn_payload = [
            {
                "name": vpn.name,
                "ipv4_addresses": list(vpn.ipv4_addresses),
                "ipv6_addresses": list(vpn.ipv6_addresses),
                "preferred_address": vpn.preferred_address,
                "is_up": vpn.is_up,
            }
            for vpn in vpns
        ]

        related_paths: list[str] = []
        if backend.explicit and ctx.file_exists("/etc/docker/daemon.json"):
            related_paths.append("/etc/docker/daemon.json")
        for port in wildcard_ports:
            for cfg_path in port.compose_config_files:
                if ctx.file_exists(cfg_path) and cfg_path not in related_paths:
                    related_paths.append(cfg_path)
        related_paths.sort()

        return Finding(
            rule_id=self.rule_id,
            layer=self.layer,
            severity=severity,
            title=t("rules.firewall_docker_bypass.title"),
            summary=summary,
            mitre_attack=list(self.mitre_attack),
            evidence=evidence,
            related_paths=related_paths,
            metadata={
                "exposed_ports": exposed_payload,
                "exposure_label": exposure_label,
                "high_risk_matches": high_risk_matches,
                "active_firewalls": list(firewall.active_firewalls),
                "nftables_raw": nft_raw,
                "firewall_backend": backend.backend,
                "firewall_backend_source": backend.source,
                "docker_source": docker_ports.source,
                "firewalld_docker_zone": firewall.firewalld.docker_zone_present,
                "vpn_interfaces": vpn_payload,
                "unverified_nftables_backend": unverified_nftables,
            },
            blast_radius=self.blast_radius,
            requires_deadman_switch=self.requires_deadman_switch,
            permission_notes=list(dict.fromkeys(permission_notes)),
        )

    def explain(self, finding: Finding, lang: str = "en") -> Explanation:
        exposed: list[dict[str, Any]] = finding.metadata.get("exposed_ports", [])
        firewalls: list[str] = finding.metadata.get("active_firewalls", [])
        exposure_label: str = str(finding.metadata.get("exposure_label", "no_host_firewall"))
        backend: str = str(finding.metadata.get("firewall_backend", "unknown"))
        source: str = str(finding.metadata.get("docker_source", "unknown"))

        if exposed:
            bindings = ", ".join(
                f"{item['container_name']} {item['host_binding']}->"
                f"{item.get('container_port') or '?'}/{item['protocol']}"
                for item in exposed
            )
        else:
            bindings = "unverified (Docker CLI unavailable with nftables backend)"

        return Explanation(
            rule_id=self.rule_id,
            lang=lang,
            title=t("rules.firewall_docker_bypass.title", lang=lang),
            risk=t("rules.firewall_docker_bypass.risk", lang=lang),
            evidence_summary=t(
                "rules.firewall_docker_bypass.evidence_summary",
                lang=lang,
                port_count=len(exposed),
                bindings=bindings,
                exposure_label=exposure_label,
                firewalls=", ".join(firewalls) or "none",
                backend=backend,
                source=source,
            ),
            remediation_overview=t("rules.firewall_docker_bypass.remediation_overview", lang=lang),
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
        exposed_raw: list[dict[str, Any]] = finding.metadata.get("exposed_ports", [])
        backend: str = str(finding.metadata.get("firewall_backend", "iptables"))
        vpns = collect_vpn_interfaces(ctx)
        preferred_vpn = _select_preferred_vpn(vpns)

        exposed_ports = [
            DockerPublishedPort(
                container_name=str(item.get("container_name", "unknown")),
                image=str(item.get("image", "unknown")),
                host_ip=str(item.get("host_ip", "0.0.0.0")),
                host_port=int(item["host_port"]),
                container_port=(
                    int(item["container_port"]) if item.get("container_port") is not None else None
                ),
                protocol="udp" if item.get("protocol") == "udp" else "tcp",
                is_wildcard=True,
                compose_config_files=list(item.get("compose_config_files", [])),
                compose_service=item.get("compose_service"),
                source=item.get("source", "docker_cli"),
            )
            for item in exposed_raw
            if "host_port" in item and item.get("exposure_label") != "mitigated"
        ]

        # (a) Suggested compose diffs when config_files label exists and file is readable.
        by_compose_file: dict[str, list[DockerPublishedPort]] = {}
        file_diffs: list[FileDiff] = []
        warnings: list[str] = []
        diffed_port_keys: set[tuple[str, int, str]] = set()

        for port in exposed_ports:
            for cfg_path in port.compose_config_files:
                by_compose_file.setdefault(cfg_path, []).append(port)

        for cfg_path, cfg_ports in by_compose_file.items():
            content = ctx.read_file(cfg_path)
            if content is None:
                continue
            suggested = _suggest_compose_diff(cfg_path, content, cfg_ports)
            if suggested is not None:
                file_diffs.append(suggested)
                for p in cfg_ports:
                    diffed_port_keys.add((p.container_name, p.host_port, p.protocol))

        seen_text_guidance: set[tuple[str, int, str]] = set()
        for port in exposed_ports:
            key = (port.container_name, port.host_port, port.protocol)
            if key in diffed_port_keys or key in seen_text_guidance:
                continue
            seen_text_guidance.add(key)
            cport_str = (
                str(port.container_port) if port.container_port is not None else "<container>"
            )
            vpn_clause = ""
            if preferred_vpn is not None:
                vpn_iface, vpn_ip = preferred_vpn
                vpn_clause = t(
                    "rules.firewall_docker_bypass.guidance_compose_vpn_clause",
                    vpn_iface=vpn_iface,
                    vpn_ip=vpn_ip,
                    host_port=port.host_port,
                    container_port=cport_str,
                )
            warnings.append(
                t(
                    "rules.firewall_docker_bypass.guidance_compose_text",
                    host_port=port.host_port,
                    container_port=cport_str,
                    vpn_clause=vpn_clause,
                    container=port.container_name,
                    image=port.image,
                )
            )

        # (b) iptables backend: DOCKER-USER rules matching ORIGINAL destination port via conntrack.
        # (c) nftables backend: point to a separate nftables table, never emit DOCKER-USER commands.
        commands: list[str] = []
        if backend == "nftables":
            warnings.append(t("rules.firewall_docker_bypass.guidance_nftables_note"))
        else:
            warnings.append(t("rules.firewall_docker_bypass.guidance_iptables_note"))
            seen_cmds: set[str] = set()
            for port in exposed_ports:
                binary = "ip6tables" if ":" in port.host_ip else "iptables"
                cmd = (
                    f"{binary} -I DOCKER-USER -i <ext_iface> -p {port.protocol} "
                    f"-m conntrack --ctorigdstport {port.host_port} --ctdir ORIGINAL -j DROP"
                )
                if cmd not in seen_cmds:
                    seen_cmds.add(cmd)
                    commands.append(cmd)

        return DiffPreview(
            rule_id=self.rule_id,
            file_diffs=file_diffs,
            file_operations=[],
            command_argvs=[],
            commands=commands,
            warnings=warnings,
            blocked=True,
            block_reason=t("rules.firewall_docker_bypass.block_reason_manual"),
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
            error=t("rules.firewall_docker_bypass.apply_refused_manual"),
        )

    def rollback(self, snapshot_id: str, safety: SafetyManager) -> RollbackResult:
        del safety
        return RollbackResult(
            snapshot_id=snapshot_id,
            success=False,
            error=t("rules.firewall_docker_bypass.rollback_refused_manual"),
        )

    def export_plan(self, lang: str = "en") -> ExportPlan:
        return ExportPlan(
            rule_id=self.rule_id,
            title=t("rules.firewall_docker_bypass.title", lang=lang),
            layer=self.layer,
            mitre_attack=list(self.mitre_attack),
            apply_capable=False,
            manual_guidance=[
                t("rules.firewall_docker_bypass.remediation_overview", lang=lang),
                t("rules.firewall_docker_bypass.guidance_iptables_note", lang=lang),
                t("rules.firewall_docker_bypass.guidance_nftables_note", lang=lang),
            ],
        )

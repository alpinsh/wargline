from typing import Any, ClassVar

from wargline.core.context import SystemContext
from wargline.core.models import (
    ApplyResult,
    BlastRadius,
    DiffPreview,
    EvidenceItem,
    Explanation,
    ExportPlan,
    Finding,
    Layer,
    RollbackResult,
    SafetyManager,
    Severity,
)
from wargline.core.netinfo import (
    SocketProtocol,
    VpnInterface,
    collect_docker_published_ports,
    collect_firewall_state,
    collect_listening_sockets,
    collect_vpn_interfaces,
    load_high_risk_ports,
    match_high_risk_port,
)
from wargline.i18n import t
from wargline.rules.base import BaseRule

DOCKER_SOCK_PATH = "/var/run/docker.sock"
DOCKER_PLAIN_API_PORT = 2375
_OTHER_RW_MASK = 0o006
_SEVERITY_RANK: dict[Severity, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _max_severity(current: Severity, candidate: Severity) -> Severity:
    return candidate if _SEVERITY_RANK[candidate] > _SEVERITY_RANK[current] else current


def _select_preferred_vpn(vpns: list[VpnInterface]) -> tuple[str, str] | None:
    for vpn in vpns:
        if vpn.is_up and vpn.preferred_address:
            return vpn.name, vpn.preferred_address
    for vpn in vpns:
        if vpn.preferred_address:
            return vpn.name, vpn.preferred_address
    return None


class ExposedServicesRule(BaseRule):
    """Detect high-risk network services exposed on non-local interfaces (read-only in v0.1)."""

    rule_id: ClassVar[str] = "services.exposed_ports"
    layer: ClassVar[Layer] = "services"
    severity: ClassVar[Severity] = "high"
    mitre_attack: ClassVar[list[str]] = ["T1046", "T1190"]
    requires_deadman_switch: ClassVar[bool] = False
    blast_radius: ClassVar[BlastRadius] = BlastRadius(
        restarts_services=[],
        disrupts_active_sessions=False,
        risk_level="medium",
        notes_key="rules.services_exposed_ports.blast_radius",
    )

    def detect(self, ctx: SystemContext) -> Finding | None:
        listeners = collect_listening_sockets(ctx)
        firewall = collect_firewall_state(ctx)
        vpns = collect_vpn_interfaces(ctx)
        docker_ports = collect_docker_published_ports(ctx)
        high_risk_entries = load_high_risk_ports(ctx)

        vpn_names: set[str] = {vpn.name for vpn in vpns}
        vpn_addresses: set[str] = {addr for vpn in vpns for addr in vpn.all_addresses}
        # Only wildcard Docker bindings belong to firewall.docker_bypass; loopback or
        # address-specific Docker bindings must not hide a separate listener on the same port.
        docker_wildcard_keys: set[tuple[str, int, SocketProtocol]] = {
            (p.host_ip, p.host_port, p.protocol) for p in docker_ports.ports if p.is_wildcard
        }

        exposed_services: list[dict[str, Any]] = []
        skipped_docker_ports: list[str] = []
        overall_severity: Severity = "medium"
        has_findings = False

        for sock in listeners.sockets:
            if sock.is_loopback:
                continue
            if sock.address in vpn_addresses or (
                sock.interface is not None and sock.interface in vpn_names
            ):
                continue
            # Docker-published wildcard sockets belong to firewall.docker_bypass.
            if (
                sock.process_name == "docker-proxy"
                or (sock.address, sock.port, sock.protocol) in docker_wildcard_keys
            ):
                port_tag = f"{sock.protocol}/{sock.port}"
                if port_tag not in skipped_docker_ports:
                    skipped_docker_ports.append(port_tag)
                continue

            entry = match_high_risk_port(sock.port, sock.protocol, high_risk_entries)
            if entry is None:
                continue

            has_findings = True
            ufw_sources: list[str] = []
            ufw_profiles: list[str] = []
            matching_ufw = (
                firewall.ufw.matching_allow_rules(sock.port, sock.protocol)
                if firewall.ufw.active is True
                else []
            )

            if sock.port == DOCKER_PLAIN_API_PORT:
                item_severity: Severity = "critical"
                fw_assessment = "unencrypted_docker_api"
            elif matching_ufw:
                item_severity = "high"
                source_rules = [r for r in matching_ufw if r.kind == "source_only"]
                profile_rules = [r for r in matching_ufw if r.kind == "app_profile"]
                if source_rules:
                    fw_assessment = "ufw_source_only_allow"
                    ufw_sources = list(dict.fromkeys(r.from_spec for r in source_rules))
                elif profile_rules:
                    fw_assessment = "ufw_app_profile_allow"
                    ufw_profiles = list(
                        dict.fromkeys(r.profile_name or r.to_spec for r in profile_rules)
                    )
                else:
                    fw_assessment = "ufw_explicit_allow"
            elif firewall.ufw.active is True and firewall.ufw.has_unresolved_allow_rules:
                item_severity = "high"
                fw_assessment = "ufw_unresolved_allow_rule"
            elif firewall.has_default_deny_without_allow(sock.port, sock.protocol):
                item_severity = "medium"
                fw_assessment = "firewall_default_deny_no_allow_rule"
            elif not firewall.has_active_host_firewall:
                item_severity = "high"
                fw_assessment = "no_active_host_firewall"
            else:
                # Never downgrade severity when firewall rules cannot be positively verified.
                item_severity = "high"
                fw_assessment = "firewall_protection_unverified"

            overall_severity = _max_severity(overall_severity, item_severity)
            exposed_services.append(
                {
                    "port": sock.port,
                    "protocol": sock.protocol,
                    "family": sock.family,
                    "address": sock.address,
                    "is_wildcard": sock.is_wildcard,
                    "process_name": sock.process_name,
                    "pid": sock.pid,
                    "common_service": entry.service,
                    "risk_key": entry.risk_key,
                    "severity": item_severity,
                    "firewall_assessment": fw_assessment,
                    "ufw_source_restrictions": ufw_sources,
                    "ufw_app_profiles": ufw_profiles,
                }
            )

        # Check world-accessible /var/run/docker.sock (other read or write bit).
        docker_sock_info: dict[str, Any] | None = None
        sock_stat = ctx.stat(DOCKER_SOCK_PATH)
        if sock_stat is not None and (sock_stat.mode & _OTHER_RW_MASK) != 0:
            has_findings = True
            overall_severity = "critical"
            docker_sock_info = {
                "path": DOCKER_SOCK_PATH,
                "mode": f"0o{sock_stat.mode:04o}",
                "uid": sock_stat.uid,
            }

        if not has_findings:
            return None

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
                label="listeners_source",
                value=listeners.source,
                source="netinfo",
            ),
        ]

        if firewall.ufw.active is True:
            evidence.append(
                EvidenceItem(
                    label="ufw_default_incoming",
                    value=firewall.ufw.default_incoming,
                    source="ufw status verbose",
                )
            )
            if firewall.ufw.unresolved_rules:
                evidence.append(
                    EvidenceItem(
                        label="ufw_unresolved_rules",
                        value=list(firewall.ufw.unresolved_rules),
                        source="ufw app info",
                    )
                )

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

        for svc in exposed_services:
            proc_str = (
                f"{svc['process_name']} (pid={svc['pid']})"
                if svc["process_name"] and svc["pid"] is not None
                else (svc["process_name"] or "unknown")
            )
            addr_disp = (
                f"[{svc['address']}]:{svc['port']}"
                if ":" in svc["address"]
                else f"{svc['address']}:{svc['port']}"
            )
            extra_fw = ""
            if svc["ufw_source_restrictions"]:
                extra_fw = f", source_restriction={', '.join(svc['ufw_source_restrictions'])}"
            elif svc["ufw_app_profiles"]:
                extra_fw = f", ufw_profile={', '.join(svc['ufw_app_profiles'])}"

            evidence.append(
                EvidenceItem(
                    label=f"exposed_{svc['protocol']}_{svc['port']}",
                    value=(
                        f"port {svc['port']} (commonly {svc['common_service']}) bound to "
                        f"{addr_disp} ({svc['protocol']}, process={proc_str}, "
                        f"severity={svc['severity']}, firewall={svc['firewall_assessment']}"
                        f"{extra_fw}); high risk if reachable from untrusted networks"
                    ),
                    source=listeners.source,
                )
            )

        if docker_sock_info is not None:
            evidence.append(
                EvidenceItem(
                    label="docker_sock_world_accessible",
                    value=(
                        f"{DOCKER_SOCK_PATH} mode={docker_sock_info['mode']} "
                        "(world-accessible read/write bit set)"
                    ),
                    source="stat",
                )
            )

        if skipped_docker_ports:
            evidence.append(
                EvidenceItem(
                    label="docker_published_ports_skipped",
                    value=(
                        f"{', '.join(skipped_docker_ports)} (handled by firewall.docker_bypass)"
                    ),
                    source="netinfo",
                )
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
        if vpn_payload:
            evidence.append(
                EvidenceItem(
                    label="vpn_interfaces",
                    value=[
                        f"{v['name']} ({v['preferred_address'] or 'no-addr'})" for v in vpn_payload
                    ],
                    source="ip -j addr",
                )
            )

        summary_parts: list[str] = []
        if exposed_services:
            svc_labels = list(
                dict.fromkeys(
                    f"port {svc['port']}/{svc['protocol']} (commonly {svc['common_service']})"
                    for svc in exposed_services
                )
            )
            summary_parts.append(
                f"{len(exposed_services)} exposed high-risk listener(s): {', '.join(svc_labels)}"
            )
        if docker_sock_info is not None:
            summary_parts.append(
                f"world-accessible {DOCKER_SOCK_PATH} (mode {docker_sock_info['mode']})"
            )

        permission_notes = list(
            dict.fromkeys([*listeners.permission_notes, *firewall.permission_notes])
        )

        return Finding(
            rule_id=self.rule_id,
            layer=self.layer,
            severity=overall_severity,
            title=t("rules.services_exposed_ports.title"),
            summary="; ".join(summary_parts),
            mitre_attack=list(self.mitre_attack),
            evidence=evidence,
            metadata={
                "exposed_services": exposed_services,
                "docker_sock": docker_sock_info,
                "skipped_docker_ports": skipped_docker_ports,
                "see_also": ["firewall.docker_bypass"] if skipped_docker_ports else [],
                "active_firewalls": list(firewall.active_firewalls),
                "nftables_raw": nft_raw,
                "ufw_unresolved_rules": list(firewall.ufw.unresolved_rules),
                "vpn_interfaces": vpn_payload,
            },
            blast_radius=self.blast_radius,
            requires_deadman_switch=self.requires_deadman_switch,
            permission_notes=permission_notes,
        )

    def explain(self, finding: Finding, lang: str = "en") -> Explanation:
        exposed: list[dict[str, Any]] = finding.metadata.get("exposed_services", [])
        docker_sock: dict[str, Any] | None = finding.metadata.get("docker_sock")
        firewalls: list[str] = finding.metadata.get("active_firewalls", [])
        skipped_docker: list[str] = finding.metadata.get("skipped_docker_ports", [])

        parts: list[str] = [
            f"port {svc['port']}/{svc['protocol']} (commonly {svc['common_service']}, "
            f"bound to {svc['address']})"
            for svc in exposed
        ]
        if docker_sock is not None:
            parts.append(f"{docker_sock['path']} (mode {docker_sock['mode']})")

        docker_ref = (
            t(
                "rules.services_exposed_ports.evidence_docker_ref",
                lang=lang,
                count=len(skipped_docker),
            )
            if skipped_docker
            else ""
        )

        return Explanation(
            rule_id=self.rule_id,
            lang=lang,
            title=t("rules.services_exposed_ports.title", lang=lang),
            risk=t("rules.services_exposed_ports.risk", lang=lang),
            evidence_summary=t(
                "rules.services_exposed_ports.evidence_summary",
                lang=lang,
                issue_count=len(parts),
                exposures=", ".join(parts) or "none",
                firewalls=", ".join(firewalls) or "none",
                docker_ref=docker_ref,
            ),
            remediation_overview=t("rules.services_exposed_ports.remediation_overview", lang=lang),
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
        exposed: list[dict[str, Any]] = finding.metadata.get("exposed_services", [])
        docker_sock: dict[str, Any] | None = finding.metadata.get("docker_sock")
        skipped_docker: list[str] = finding.metadata.get("skipped_docker_ports", [])

        vpns = collect_vpn_interfaces(ctx)
        preferred_vpn = _select_preferred_vpn(vpns)

        warnings: list[str] = []
        grouped_addrs: dict[tuple[int, str, str], list[str]] = {}
        for svc in exposed:
            key = (int(svc["port"]), str(svc["protocol"]), str(svc["common_service"]))
            addrs = grouped_addrs.setdefault(key, [])
            addr = str(svc["address"])
            if addr not in addrs:
                addrs.append(addr)

        for (port, proto, service), addrs in grouped_addrs.items():
            addr_list = ", ".join(addrs)
            if port == DOCKER_PLAIN_API_PORT:
                warnings.append(t("rules.services_exposed_ports.guidance_docker_2375"))
            if preferred_vpn is not None:
                vpn_iface, vpn_ip = preferred_vpn
                warnings.append(
                    t(
                        "rules.services_exposed_ports.guidance_bind_vpn",
                        service=service,
                        proto=proto,
                        port=port,
                        address=addr_list,
                        vpn_iface=vpn_iface,
                        vpn_ip=vpn_ip,
                    )
                )
            else:
                warnings.append(
                    t(
                        "rules.services_exposed_ports.guidance_bind_loopback",
                        service=service,
                        proto=proto,
                        port=port,
                        address=addr_list,
                    )
                )

        if docker_sock is not None:
            warnings.append(
                t(
                    "rules.services_exposed_ports.guidance_docker_sock",
                    mode=docker_sock.get("mode", "unknown"),
                )
            )

        if skipped_docker:
            warnings.append(
                t(
                    "rules.services_exposed_ports.guidance_docker_bypass_ref",
                    count=len(skipped_docker),
                    ports=", ".join(skipped_docker),
                )
            )

        return DiffPreview(
            rule_id=self.rule_id,
            file_diffs=[],
            file_operations=[],
            command_argvs=[],
            commands=[],
            warnings=warnings,
            blocked=True,
            block_reason=t("rules.services_exposed_ports.block_reason_manual"),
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
            error=t("rules.services_exposed_ports.apply_refused_manual"),
        )

    def rollback(self, snapshot_id: str, safety: SafetyManager) -> RollbackResult:
        del safety
        return RollbackResult(
            snapshot_id=snapshot_id,
            success=False,
            error=t("rules.services_exposed_ports.rollback_refused_manual"),
        )

    def export_plan(self, lang: str = "en") -> ExportPlan:
        return ExportPlan(
            rule_id=self.rule_id,
            title=t("rules.services_exposed_ports.title", lang=lang),
            layer=self.layer,
            mitre_attack=list(self.mitre_attack),
            apply_capable=False,
            manual_guidance=[
                t("rules.services_exposed_ports.remediation_overview", lang=lang),
                t("rules.services_exposed_ports.guidance_docker_2375", lang=lang),
            ],
        )

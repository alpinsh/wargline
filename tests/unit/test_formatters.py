import json
import re
from datetime import UTC, datetime

from wargline.core.models import (
    BlastRadius,
    EvidenceItem,
    Explanation,
    Finding,
    HostInfo,
    ScanReport,
    SessionInfo,
)
from wargline.core.registry import RuleRegistry
from wargline.formatters import format_json, format_sarif, format_text

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _sample_report() -> ScanReport:
    many_evidence = [
        EvidenceItem(label=f"item_{i}", value=f"val_{i}", source="test") for i in range(1, 11)
    ]
    f_access = Finding(
        rule_id="ssh.hardening",
        layer="access",
        severity="critical",
        title="OpenSSH daemon hardening",
        summary="PermitRootLogin=yes, PasswordAuthentication=yes",
        mitre_attack=["T1110", "T1021.004"],
        evidence=many_evidence,
        related_paths=["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/50-cloud-init.conf"],
        blast_radius=BlastRadius(
            restarts_services=["ssh"],
            risk_level="high",
            notes_key="rules.ssh_hardening.blast_radius",
        ),
        requires_deadman_switch=True,
        explanation=Explanation(
            rule_id="ssh.hardening",
            lang="en",
            title="OpenSSH daemon hardening",
            risk="Permissive SSH exposes login.",
            evidence_summary="2 issues",
            remediation_overview="Write 00-wargline.conf and reload ssh.",
            blast_radius_notes="Reloads sshd.",
            mitre_attack=["T1110", "T1021.004"],
        ),
    )
    f_services = Finding(
        rule_id="services.exposed_ports",
        layer="services",
        severity="high",
        title="High-risk services exposed on non-local interfaces",
        summary="1 exposed high-risk listener(s): port 6379/tcp (commonly Redis)",
        mitre_attack=["T1046", "T1190"],
        evidence=[EvidenceItem(label="exposed_tcp_6379", value="0.0.0.0:6379", source="ss")],
        related_paths=[],
        blast_radius=BlastRadius(notes_key="rules.services_exposed_ports.blast_radius"),
        explanation=Explanation(
            rule_id="services.exposed_ports",
            lang="en",
            title="High-risk services exposed on non-local interfaces",
            risk="Exposed Redis port.",
            evidence_summary="1 exposed port",
            remediation_overview="Bind Redis to 127.0.0.1.",
            blast_radius_notes="Read-only.",
            mitre_attack=["T1046", "T1190"],
        ),
    )
    f_network = Finding(
        rule_id="firewall.docker_bypass",
        layer="network",
        severity="critical",
        title="Docker wildcard published ports exposed",
        summary="1 Docker wildcard port binding(s) [firewall_bypassed]",
        mitre_attack=["T1190", "T1562.004"],
        evidence=[
            EvidenceItem(label="exposure_label", value="firewall_bypassed", source="netinfo")
        ],
        related_paths=[],
        blast_radius=BlastRadius(notes_key="rules.firewall_docker_bypass.blast_radius"),
        explanation=Explanation(
            rule_id="firewall.docker_bypass",
            lang="en",
            title="Docker wildcard published ports exposed",
            risk="Docker bypasses ufw.",
            evidence_summary="1 binding",
            remediation_overview="Bind container port to 127.0.0.1.",
            blast_radius_notes="Read-only.",
            mitre_attack=["T1190", "T1562.004"],
        ),
    )
    f_system = Finding(
        rule_id="system.sudoers_audit",
        layer="system",
        severity="info",
        title="Sudoers privilege escalation audit",
        summary="Sudoers audit incomplete",
        mitre_attack=["T1548.003"],
        evidence=[EvidenceItem(label="parse_source", value="unprivileged", source="sudoers_audit")],
        related_paths=["/etc/sudoers"],
        blast_radius=BlastRadius(notes_key="rules.sudoers_audit.blast_radius"),
        explanation=Explanation(
            rule_id="system.sudoers_audit",
            lang="en",
            title="Sudoers privilege escalation audit",
            risk="Broad sudoers risks privilege escalation.",
            evidence_summary="Unprivileged",
            remediation_overview="Run with sudo and edit via visudo.",
            blast_radius_notes="Read-only.",
            mitre_attack=["T1548.003"],
        ),
    )
    return ScanReport(
        schema_version="1",
        version="0.1.0",
        lang="en",
        scanned_at=datetime(2026, 11, 26, 12, 0, tzinfo=UTC),
        host=HostInfo(
            hostname="srv01",
            os_id="ubuntu",
            os_version="24.04",
            os_pretty_name="Ubuntu 24.04 LTS",
            kernel="6.8.0-generic",
            init_system="systemd",
            is_root=True,
            effective_user="root",
            session=SessionInfo(kind="ssh", ssh_connection="192.0.2.42 55100 198.51.100.10 22"),
        ),
        rules_evaluated=[
            "firewall.docker_bypass",
            "services.exposed_ports",
            "ssh.hardening",
            "system.sudoers_audit",
            "system.sysctl_network",
            "system.unattended_upgrades",
        ],
        findings=[f_access, f_network, f_services, f_system],
        warnings=["Sample warning line"],
        errors={"system.sysctl_network": "sysctl failed"},
    )


def test_text_formatter_groups_by_layer_caps_evidence_and_renders_summary() -> None:
    report = _sample_report()
    rendered = format_text(report, is_tty=False, env={})

    # Header fields.
    first_line = rendered.splitlines()[0]
    assert "srv01" in first_line
    assert "Ubuntu 24.04 LTS" in first_line
    assert "6.8.0-generic" in first_line
    assert "ssh" in first_line
    assert "root" in first_line

    # Layer ordering: access -> network -> services -> system.
    pos_access = rendered.index("== Layer: access ==")
    pos_network = rendered.index("== Layer: network ==")
    pos_services = rendered.index("== Layer: services ==")
    pos_system = rendered.index("== Layer: system ==")
    assert pos_access < pos_network < pos_services < pos_system

    # Severity tags, MITRE, remediation, evidence cap (+2 more for 10 items).
    assert "[CRIT]" in rendered
    assert "[HIGH]" in rendered
    assert "[INFO]" in rendered
    assert "item_8: val_8" in rendered
    assert "item_9: val_9" not in rendered
    assert "+2 more" in rendered
    assert "T1110, T1021.004" in rendered
    assert "Write 00-wargline.conf and reload ssh." in rendered
    assert "[firewall_bypassed]" in rendered

    # Warnings, errors, and final summary count line.
    assert "[WARN] Sample warning line" in rendered
    assert "[FAIL] system.sysctl_network: sysctl failed" in rendered
    assert "2 critical, 1 high, 0 medium, 0 low, 1 info" in rendered


def test_text_formatter_emits_no_ansi_with_no_color_or_non_tty_and_wraps_at_100() -> None:
    report = _sample_report()

    non_tty_out = format_text(report, is_tty=False, env={})
    assert not _ANSI_ESCAPE_RE.search(non_tty_out)

    no_color_tty_out = format_text(report, is_tty=True, env={"NO_COLOR": "1"})
    assert not _ANSI_ESCAPE_RE.search(no_color_tty_out)

    no_color_empty_out = format_text(report, is_tty=True, env={"NO_COLOR": ""})
    assert _ANSI_ESCAPE_RE.search(no_color_empty_out)

    # Wrapping defaults to 100 columns when terminal width is unknown.
    for line in non_tty_out.splitlines():
        assert len(line) <= 100


def test_json_formatter_matches_model_dump_json() -> None:
    report = _sample_report()
    rendered = format_json(report)
    assert rendered == report.model_dump_json(indent=2)
    parsed = json.loads(rendered)
    assert parsed["schema_version"] == "1"
    assert parsed["summary"] == {"critical": 2, "high": 1, "medium": 0, "low": 0, "info": 1}


def test_sarif_formatter_structure_locations_logical_locations_and_notifications() -> None:
    report = _sample_report()
    rules_map = {r.rule_id: r for r in RuleRegistry.discover().list_rules()}
    raw = format_sarif(report, rules=rules_map)
    doc = json.loads(raw)

    assert doc["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"]) == 1

    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "wargline"
    assert driver["version"] == "0.1.0"

    rules = driver["rules"]
    rule_ids = [r["id"] for r in rules]
    assert rule_ids == report.rules_evaluated
    for r in rules:
        assert isinstance(r["properties"]["security-severity"], str)
        assert r["shortDescription"]["text"]
        assert r["fullDescription"]["text"]

    by_rule_id = {r["id"]: r for r in rules}
    assert by_rule_id["ssh.hardening"]["properties"]["security-severity"] == "9.5"
    assert by_rule_id["ssh.hardening"]["properties"]["tags"] == ["access", "T1110", "T1021.004"]
    assert by_rule_id["services.exposed_ports"]["properties"]["security-severity"] == "8.0"
    assert by_rule_id["system.sudoers_audit"]["properties"]["security-severity"] == "0.0"

    # Invocations reflect rule errors.
    inv = run["invocations"][0]
    assert inv["executionSuccessful"] is False
    assert inv["toolExecutionNotifications"] == [
        {
            "descriptor": {"id": "system.sysctl_network"},
            "level": "error",
            "message": {"text": "sysctl failed"},
        }
    ]

    # Results check: ruleIndex matches rules position, locations vs logicalLocations.
    results = run["results"]
    assert len(results) == 4
    by_res = {res["ruleId"]: res for res in results}

    for res in results:
        idx = res["ruleIndex"]
        assert rules[idx]["id"] == res["ruleId"]

    ssh_res = by_res["ssh.hardening"]
    assert ssh_res["level"] == "error"
    assert "logicalLocations" not in ssh_res
    assert ssh_res["locations"] == [
        {"physicalLocation": {"artifactLocation": {"uri": "file:///etc/ssh/sshd_config"}}},
        {
            "physicalLocation": {
                "artifactLocation": {"uri": "file:///etc/ssh/sshd_config.d/50-cloud-init.conf"}
            }
        },
    ]

    exposed_res = by_res["services.exposed_ports"]
    assert exposed_res["level"] == "error"
    assert "locations" not in exposed_res
    assert exposed_res["logicalLocations"] == [{"name": "srv01", "kind": "module"}]

    sudo_res = by_res["system.sudoers_audit"]
    assert sudo_res["level"] == "note"
    assert sudo_res["locations"] == [
        {"physicalLocation": {"artifactLocation": {"uri": "file:///etc/sudoers"}}}
    ]

    # When report has no errors, executionSuccessful is True.
    clean_errors_report = report.model_copy(update={"errors": {}})
    clean_doc = json.loads(format_sarif(clean_errors_report, rules=rules_map))
    assert clean_doc["runs"][0]["invocations"][0]["executionSuccessful"] is True
    assert clean_doc["runs"][0]["invocations"][0]["toolExecutionNotifications"] == []

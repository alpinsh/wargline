import io
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from wargline.core.models import (
    BlastRadius,
    DiffPreview,
    EvidenceItem,
    Explanation,
    FileDiff,
    Finding,
    HostInfo,
    ScanReport,
    SessionInfo,
)
from wargline.core.registry import RuleRegistry
from wargline.formatters import (
    format_high_risk_notice,
    format_json,
    format_preview_json,
    format_preview_text,
    format_sarif,
    format_text,
    render_status_line,
    status_line,
)
from wargline.i18n import clear_locale_cache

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


class _FakeTtyBuffer(io.StringIO):
    def __init__(self, *, tty: bool) -> None:
        super().__init__()
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def test_status_line_levels_color_forced_and_no_color() -> None:
    expected_ansi = {
        "ok": ("\x1b[32m", "[OK]"),
        "warn": ("\x1b[33m", "[WARN]"),
        "fail": ("\x1b[31m", "[FAIL]"),
    }

    for level, (ansi_prefix, tag) in expected_ansi.items():
        buf_color = _FakeTtyBuffer(tty=False)
        out_color = status_line(
            level,  # type: ignore[arg-type]
            "status.raw",
            lang="en",
            color=True,
            env={},
            stream=buf_color,
            message="status check",
        )
        assert out_color == buf_color.getvalue()
        assert ansi_prefix in out_color
        assert tag in out_color
        assert "status check" in out_color

        buf_no_color = _FakeTtyBuffer(tty=True)
        out_no_color = status_line(
            level,  # type: ignore[arg-type]
            "status.raw",
            lang="en",
            color=True,
            env={"NO_COLOR": "1"},
            stream=buf_no_color,
            message="status check",
        )
        assert "\x1b[" not in out_no_color
        assert tag in out_no_color
        assert "status check" in out_no_color

    # info level has no tag and uses default color (no ANSI escapes).
    info_buf = _FakeTtyBuffer(tty=True)
    info_out = status_line(
        "info",
        "cli.rollback.no_snapshots",
        lang="en",
        color=True,
        env={},
        stream=info_buf,
    )
    assert "\x1b[" not in info_out
    assert "[OK]" not in info_out
    assert "[WARN]" not in info_out
    assert "[FAIL]" not in info_out
    assert "No snapshots found." in info_out


def test_status_line_decides_color_independently_per_stream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tty_stdout = _FakeTtyBuffer(tty=True)
    pipe_stderr = _FakeTtyBuffer(tty=False)
    monkeypatch.setattr(sys, "stdout", tty_stdout)
    monkeypatch.setattr(sys, "stderr", pipe_stderr)
    monkeypatch.delenv("NO_COLOR", raising=False)

    status_line("ok", "cli.fix.already_compliant", lang="en", rule_id="ssh.hardening")
    status_line("warn", "cli.fix.no_watchdog_warning", lang="en")
    status_line("fail", "cli.confirm.failed", lang="en")

    stdout_text = tty_stdout.getvalue()
    stderr_text = pipe_stderr.getvalue()
    assert "\x1b[32m" in stdout_text
    assert "\x1b[33m" in stdout_text
    assert "[OK]" in stdout_text
    assert "[WARN]" in stdout_text
    assert "[FAIL]" in stderr_text
    assert "\x1b[" not in stderr_text


def test_format_preview_text_colors_localization_and_high_risk_notice(tmp_path: Path) -> None:
    clear_locale_cache()
    preview_ready = DiffPreview(
        rule_id="ssh.hardening",
        blocked=False,
        file_diffs=[
            FileDiff(
                path="/etc/ssh/sshd_config.d/00-wargline.conf",
                action="create",
                unified_diff=(
                    "--- /dev/null\n"
                    "+++ /etc/ssh/sshd_config.d/00-wargline.conf\n"
                    "+PermitRootLogin no"
                ),
            )
        ],
        commands=["sshd -t", "systemctl try-reload-or-restart ssh"],
        warnings=["Lowering MaxAuthTries to 3"],
        preview_hash="a" * 64,
    )
    high_blast = BlastRadius(
        restarts_services=["sshd"],
        disrupts_active_sessions=True,
        risk_level="high",
        notes_key="rules.ssh_hardening.blast_radius",
    )
    colored = format_preview_text(
        preview_ready,
        blast_radius=high_blast,
        requires_deadman_switch=True,
        watchdog_timeout=60,
        color=True,
        env={},
    )
    # READY header green, risk red, services yellow, disrupts_sessions red, watchdog yellow.
    assert "\x1b[1;32m" in colored
    assert "\x1b[31mhigh\x1b[0m" in colored
    assert "\x1b[33msshd\x1b[0m" in colored
    assert "\x1b[31myes\x1b[0m" in colored
    assert "\x1b[33mWatchdog: systemd rollback timer (60s)\x1b[0m" in colored

    # Low risk, no services, no session disruption, no watchdog -> low green, none/no plain.
    low_blast = BlastRadius(
        restarts_services=[],
        disrupts_active_sessions=False,
        risk_level="low",
        notes_key="rules.unattended_upgrades.blast_radius",
    )
    colored_low = format_preview_text(
        preview_ready,
        blast_radius=low_blast,
        requires_deadman_switch=False,
        color=True,
        env={},
    )
    assert "\x1b[32mlow\x1b[0m" in colored_low
    assert "Restarts services: none" in colored_low
    assert "Disrupts active sessions: no" in colored_low
    assert "Watchdog: not required" in colored_low

    # Medium risk -> yellow; critical risk -> red; blocked header -> bold red.
    med_blast = BlastRadius(risk_level="medium", notes_key="stub")
    crit_blast = BlastRadius.model_construct(
        restarts_services=[],
        disrupts_active_sessions=False,
        risk_level="critical",
        notes_key="stub",
    )
    blocked_preview = preview_ready.model_copy(
        update={"blocked": True, "block_reason": "No authorized_keys found."}
    )
    colored_med = format_preview_text(blocked_preview, blast_radius=med_blast, color=True, env={})
    assert "\x1b[1;31m" in colored_med
    assert "\x1b[33mmedium\x1b[0m" in colored_med
    assert "\x1b[31m[FAIL]\x1b[0m" in colored_med
    colored_crit = format_preview_text(preview_ready, blast_radius=crit_blast, color=True, env={})
    assert "\x1b[31mcritical\x1b[0m" in colored_crit

    # NO_COLOR removes all ANSI codes from preview and renders ASCII box for high-risk notice.
    plain = format_preview_text(
        preview_ready,
        blast_radius=high_blast,
        requires_deadman_switch=True,
        watchdog_timeout=60,
        color=True,
        env={"NO_COLOR": "1"},
    )
    assert "\x1b[" not in plain
    notice_colored = format_high_risk_notice(color=True, env={})
    assert "\x1b[31m" in notice_colored
    assert "SSH session" in notice_colored
    notice_plain = format_high_risk_notice(color=False, env={})
    assert "\x1b[" not in notice_plain
    assert "+-" in notice_plain
    assert "|" in notice_plain

    # Localized preview using a temporary catalog.
    (tmp_path / "en.yaml").write_text(
        (Path(__file__).resolve().parents[2] / "locales" / "en.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (tmp_path / "tr.yaml").write_text(
        "meta:\n  lang: tr\n"
        "preview:\n"
        "  header: 'Önizleme: {rule_id} [{status}]'\n"
        "  status_ready: 'HAZIR'\n"
        "  blast_radius_header: 'Etki alan\u0131:'\n"
        "  risk_level_label: 'Risk düzeyi:'\n"
        "  risk_high: 'yüksek'\n"
        "  restarts_services_label: 'Yeniden başlat\u0131lan servisler:'\n"
        "  disrupts_sessions_label: 'Aktif oturumlar\u0131 keser:'\n"
        "  value_yes: 'evet'\n"
        "  watchdog_required_timeout: >-\n"
        "    Gözcü: systemd geri alma zamanlay\u0131c\u0131s\u0131 ({timeout}s)\n",
        encoding="utf-8",
    )
    tr_out = format_preview_text(
        preview_ready,
        blast_radius=high_blast,
        requires_deadman_switch=True,
        watchdog_timeout=60,
        lang="tr",
        locales_dir=tmp_path,
        color=False,
        env={},
    )
    assert "Önizleme: ssh.hardening [HAZIR]" in tr_out
    assert "Etki alan\u0131:" in tr_out
    assert "Risk düzeyi: yüksek" in tr_out
    assert "Aktif oturumlar\u0131 keser: evet" in tr_out


def test_turkish_long_text_at_width_80_never_splits_status_tags(tmp_path: Path) -> None:
    clear_locale_cache()
    long_tr = (
        "Çok uzun bir Türkçe yap\u0131land\u0131rma bildirimi: ş ğ \u0131 İ ç ö ü Ş Ğ Ç Ö Ü "
        "karakterleriyle sunucu güvenlik sertleştirme işlemi doğruland\u0131 ve geri alma "
        "zamanlay\u0131c\u0131s\u0131 etkinleştirildi."
    )
    (tmp_path / "en.yaml").write_text(
        (Path(__file__).resolve().parents[2] / "locales" / "en.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (tmp_path / "tr.yaml").write_text(
        "meta:\n  lang: tr\n"
        "status:\n"
        "  raw: '{message}'\n"
        f"  no_findings: '{long_tr}'\n"
        "preview:\n"
        "  header: 'Önizleme: {rule_id} [{status}]'\n"
        "  status_blocked: 'ENGELLENDİ'\n"
        "  block_reason: 'Engel nedeni: {reason}'\n"
        "  warnings_header: 'Uyar\u0131lar:'\n"
        "  errors_header: 'Hatalar:'\n"
        "  hash_label: 'Önizleme özeti: {preview_hash}'\n",
        encoding="utf-8",
    )

    known_tags = ("[OK]", "[WARN]", "[FAIL]", "[CRIT]", "[HIGH]", "[MED]", "[LOW]", "[INFO]")

    for use_color in (True, False):
        for level, tag in (("ok", "[OK]"), ("warn", "[WARN]"), ("fail", "[FAIL]")):
            rendered = render_status_line(
                level,  # type: ignore[arg-type]
                "status.raw",
                lang="tr",
                locales_dir=tmp_path,
                color=use_color,
                width=80,
                env={},
                message=long_tr,
            )
            plain_lines = [_ANSI_ESCAPE_RE.sub("", line) for line in rendered.splitlines()]
            assert plain_lines[0].startswith(f"{tag} ")
            assert all(len(line) <= 80 for line in plain_lines)
            joined = " ".join(plain_lines)
            for ch in ("ş", "ğ", "\u0131", "İ", "ç", "ö", "ü"):
                assert ch in joined

        preview = DiffPreview(
            rule_id="ssh.hardening",
            blocked=True,
            block_reason=long_tr,
            warnings=[long_tr],
            preview_hash="b" * 64,
        )
        preview_out = format_preview_text(
            preview,
            lang="tr",
            locales_dir=tmp_path,
            color=use_color,
            width=80,
            env={},
        )
        for raw_line in preview_out.splitlines():
            clean_line = _ANSI_ESCAPE_RE.sub("", raw_line)
            assert len(clean_line) <= 80
            stripped = clean_line.lstrip()
            if stripped.startswith("["):
                assert any(stripped.startswith(t) for t in known_tags), (
                    f"Split or malformed tag on line: {clean_line!r}"
                )

        report = _sample_report().model_copy(
            update={
                "lang": "tr",
                "findings": [],
                "warnings": [long_tr],
                "errors": {"ssh.hardening": long_tr},
            }
        )
        text_out = format_text(
            report,
            color=use_color,
            width=80,
            env={},
            locales_dir=tmp_path,
        )
        for raw_line in text_out.splitlines():
            clean_line = _ANSI_ESCAPE_RE.sub("", raw_line)
            assert len(clean_line) <= 80
            stripped = clean_line.lstrip()
            if stripped.startswith("["):
                assert any(stripped.startswith(t) for t in known_tags), (
                    f"Split or malformed tag on line: {clean_line!r}"
                )


def test_json_preview_json_and_sarif_contain_no_ansi_when_color_forced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setenv("CLICOLOR_FORCE", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)

    report = _sample_report()
    rules_map = {r.rule_id: r for r in RuleRegistry.discover().list_rules()}
    preview = DiffPreview(rule_id="ssh.hardening", blocked=False, preview_hash="c" * 64)

    assert "\x1b[" not in format_json(report)
    assert "\x1b[" not in format_preview_json(preview)
    assert "\x1b[" not in format_sarif(report, rules=rules_map)

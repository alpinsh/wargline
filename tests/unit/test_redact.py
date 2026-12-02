from datetime import UTC, datetime

from conftest import FakeFileSystem, make_test_context
from wargline.core.models import (
    BlastRadius,
    EvidenceItem,
    Explanation,
    Finding,
    HostInfo,
    ScanReport,
    SessionInfo,
)
from wargline.core.redact import ReportRedactor, redact_scan_report
from wargline.formatters import format_json, format_sarif, format_text


def _build_sensitive_report() -> ScanReport:
    finding = Finding(
        rule_id="ssh.hardening",
        layer="access",
        severity="high",
        title="Audit on srv01.example.com for deploy",
        summary=(
            "Failed logins from 192.0.2.10:22 and [2001:db8::5]:22 targeting deploy and root "
            "on srv01.example.com (mac 00:00:5e:00:53:01); loopback 127.0.0.1:22, 0.0.0.0:22, "
            "[::1]:22 remain local"
        ),
        mitre_attack=["T1110", "T1021.004"],
        evidence=[
            EvidenceItem(
                label="peer_192.0.2.10",
                value="client 192.0.2.10 -> 2001:db8::5 mac=00:00:5e:00:53:01 user=deploy",
                source="/home/deploy/.ssh/authorized_keys",
            ),
            EvidenceItem(
                label="local_binds",
                value=["127.0.0.1:22", "0.0.0.0:22", "::1", "root", "deploy"],
                source="srv01.example.com",
            ),
        ],
        related_paths=["/etc/ssh/sshd_config", "/home/deploy/.ssh/authorized_keys"],
        metadata={
            "host_ref": "srv01.example.com",
            "short_host": "srv01",
            "ipv4_key": {"192.0.2.10": "seen from 192.0.2.10"},
            "ipv6_val": "2001:db8::5",
            "mac_val": "00:00:5e:00:53:01",
            "deploy": {"home": "/home/deploy", "group": "%deploy", "keep_root": "root"},
            "keep_addrs": ["127.0.0.1", "0.0.0.0", "::1", ":22"],
            "preflight": {
                "checked_users": ["deploy"],
                "verified_users": ["deploy"],
                "key_statuses": [{"user": "deploy", "path": "/home/deploy/.ssh/authorized_keys"}],
            },
        },
        blast_radius=BlastRadius(
            restarts_services=["ssh"],
            risk_level="high",
            notes_key="rules.ssh_hardening.blast_radius",
        ),
        permission_notes=[
            "Could not read /home/deploy/.ssh/authorized_keys on srv01.example.com from 192.0.2.10"
        ],
        explanation=Explanation(
            rule_id="ssh.hardening",
            lang="en",
            title="OpenSSH hardening on srv01.example.com",
            risk="Exposes srv01.example.com to 192.0.2.10 and 2001:db8::5.",
            evidence_summary=(
                "Verified key for deploy at /home/deploy/.ssh/authorized_keys (root ok)."
            ),
            remediation_overview="Keep 127.0.0.1:22 and ::1 listening for root and deploy.",
            blast_radius_notes="NIC 00:00:5e:00:53:01 unaffected.",
            mitre_attack=["T1110", "T1021.004"],
        ),
    )

    return ScanReport(
        schema_version="1",
        version="0.1.0",
        lang="en",
        scanned_at=datetime(2026, 11, 26, 12, 0, tzinfo=UTC),
        host=HostInfo(
            hostname="srv01.example.com",
            os_id="ubuntu",
            os_version="24.04",
            os_pretty_name="Ubuntu 24.04 LTS",
            kernel="6.8.0-generic",
            init_system="systemd",
            is_root=True,
            effective_user="root",
            sudo_user="deploy",
            ssh_connection="192.0.2.10 55100 198.51.100.20 22",
            session=SessionInfo(
                kind="ssh",
                ssh_connection="192.0.2.10 55100 198.51.100.20 22",
                sshd_pid=200,
                audit_session_id=42,
            ),
        ),
        rules_evaluated=["ssh.hardening"],
        findings=[finding],
        warnings=[
            "Stale snapshot for deploy on srv01.example.com "
            "(192.0.2.10 / 2001:db8::5 / 00:00:5e:00:53:01)"
        ],
        errors={
            "system.sudoers_audit": (
                "Error reading /home/deploy on srv01.example.com "
                "from 192.0.2.10 (00:00:5e:00:53:01)"
            )
        },
    )


def test_redaction_removes_all_sensitive_values_across_all_formatters_and_preserves_meaning() -> (
    None
):
    report = _build_sensitive_report()
    fs = FakeFileSystem(dirs={"/home/deploy"})
    ctx = make_test_context(fs=fs, sudo_user="deploy")
    redacted = redact_scan_report(report, ctx=ctx)

    # Stable placeholders: repeated values map identically within the report.
    assert redacted.host.hostname == "host-1"
    assert redacted.host.sudo_user == "user-1"
    assert redacted.host.effective_user == "root"
    assert redacted.host.ssh_connection is not None
    assert "ip-1" in redacted.host.ssh_connection
    assert " 22" in redacted.host.ssh_connection
    assert redacted.findings[0].related_paths == [
        "/etc/ssh/sshd_config",
        "/home/user-1/.ssh/authorized_keys",
    ]
    # Nested metadata dict keys and values are both redacted.
    meta = redacted.findings[0].metadata
    assert "deploy" not in meta
    assert "user-1" in meta
    assert "192.0.2.10" not in meta["ipv4_key"]

    sensitive_tokens = [
        "192.0.2.10",
        "198.51.100.20",
        "2001:db8::5",
        "srv01.example.com",
        "srv01",
        "00:00:5e:00:53:01",
        "deploy",
    ]
    surviving_tokens = [
        "127.0.0.1",
        "0.0.0.0",
        "::1",
        ":22",
        "root",
    ]

    outputs = {
        "text": format_text(redacted, is_tty=False, env={}),
        "json": format_json(redacted),
        "sarif": format_sarif(redacted),
    }

    for fmt_name, output in outputs.items():
        for secret in sensitive_tokens:
            assert secret not in output, f"Leaked {secret!r} in {fmt_name} output"
        for preserved in surviving_tokens:
            assert preserved in output, f"Expected {preserved!r} to survive in {fmt_name} output"


def test_redaction_whole_token_rule_preserves_system_paths_and_redacts_home_and_principals() -> (
    None
):
    redactor = ReportRedactor(hostnames=["srv01"], usernames=["ops"])

    # System file named after user `ops` must stay intact.
    assert redactor.redact_string("/etc/sudoers.d/ops") == "/etc/sudoers.d/ops"
    assert redactor.redact_string("/etc/sudoers.d/10-ops") == "/etc/sudoers.d/10-ops"
    assert redactor.redact_string("devops") == "devops"

    # Home path and standalone/principal mentions of `ops` share the same stable placeholder.
    sample = (
        "ops and %ops (user=ops) read /home/ops/.ssh/authorized_keys "
        "from /etc/sudoers.d/ops on srv01"
    )
    redacted = redactor.redact_string(sample)
    assert redacted == (
        "user-1 and %user-1 (user=user-1) read /home/user-1/.ssh/authorized_keys "
        "from /etc/sudoers.d/ops on host-1"
    )


def test_redaction_arbitrary_tld_hosts_and_preserved_non_host_dotted_tokens() -> None:
    redactor = ReportRedactor()

    assert redactor.redact_string("backup.mycorp.xyz") == "host-1"
    assert redactor.redact_string("db.example.co.uk") == "host-2"
    assert redactor.redact_string("ns1.foo.dev") == "host-3"
    # Repeated host maps to the same placeholder.
    assert redactor.redact_string("backup.mycorp.xyz.") == "host-1."

    # Non-host dotted tokens must stay unchanged.
    preserved = [
        "net.ipv4.conf.all.rp_filter",
        "/etc/sudoers.d/ops",
        "00-wargline.conf",
        "ssh.hardening",
        "wargline.core.engine",
        "config.yaml",
        "compose.yml",
        "daemon.json",
        "script.py",
        "backup.sh",
        "notes.txt",
        "README.md",
        "index.html",
        "page.htm",
        "settings.ini",
        "pyproject.toml",
        "app.cfg",
        "feed.xml",
        "auth.log",
        "ssh.service",
        "apt-daily-upgrade.timer",
        "ssh.socket",
        "sudoers.d",
    ]
    for token in preserved:
        assert redactor.redact_string(token) == token


def test_redaction_ssh_connection_redacts_client_source_port_only() -> None:
    report = _build_sensitive_report()
    report = report.model_copy(
        update={
            "host": report.host.model_copy(
                update={
                    "ssh_connection": "198.51.100.77 52144 192.0.2.10 22",
                    "session": SessionInfo(
                        kind="ssh",
                        ssh_connection="198.51.100.77 52144 192.0.2.10 22",
                        sshd_pid=200,
                        audit_session_id=42,
                    ),
                }
            )
        }
    )
    redacted = redact_scan_report(report)
    assert redacted.host.ssh_connection == "ip-1 port-1 ip-2 22"
    assert redacted.host.session.ssh_connection == "ip-1 port-1 ip-2 22"
    assert "52144" not in format_json(redacted)
    # Other ports remain unchanged.
    assert ":22" in redacted.findings[0].summary


def test_redaction_preserves_version_strings_while_redacting_real_ips() -> None:
    redactor = ReportRedactor()
    sample = (
        "OpenSSH version 2.40.1.2 and client v1.2.3.4 connected from 192.0.2.10 to 198.51.100.77"
    )
    assert redactor.redact_string(sample) == (
        "OpenSSH version 2.40.1.2 and client v1.2.3.4 connected from ip-1 to ip-2"
    )


def test_redaction_ssh_connection_redacts_non_22_server_port_and_keeps_22_and_other_ports() -> None:
    report = _build_sensitive_report()
    report_non22 = report.model_copy(
        update={
            "host": report.host.model_copy(
                update={
                    "ssh_connection": "198.51.100.77 52144 192.0.2.10 2222",
                    "session": SessionInfo(
                        kind="ssh",
                        ssh_connection="198.51.100.77 52144 192.0.2.10 2222",
                        sshd_pid=200,
                        audit_session_id=42,
                    ),
                }
            ),
            "warnings": ["Docker listener exposed on 0.0.0.0:8080 and 127.0.0.1:5432"],
        }
    )
    redacted = redact_scan_report(report_non22)
    assert redacted.host.ssh_connection == "ip-1 port-1 ip-2 port-2"
    assert redacted.host.session.ssh_connection == "ip-1 port-1 ip-2 port-2"
    dumped = format_json(redacted)
    assert "52144" not in dumped
    assert "2222" not in dumped
    # Other ports in the report remain unchanged.
    assert "0.0.0.0:8080" in dumped
    assert "127.0.0.1:5432" in dumped
    assert ":22" in dumped

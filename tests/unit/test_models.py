from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from wargline.core.models import (
    BlastRadius,
    DiffPreview,
    EvidenceItem,
    FileDiff,
    FileOperation,
    Finding,
    HostInfo,
    ScanReport,
)


def test_diff_preview_computes_deterministic_sha256_hash() -> None:
    diff = FileDiff(
        path="/etc/ssh/sshd_config.d/00-wargline.conf",
        unified_diff=(
            "--- /dev/null\n+++ b/etc/ssh/sshd_config.d/00-wargline.conf\n+PermitRootLogin no\n"
        ),
        action="create",
    )
    op = FileOperation(
        path="/etc/ssh/sshd_config.d/00-wargline.conf",
        action="create",
        mode=0o644,
    )
    op_mode_changed = FileOperation(
        path="/etc/ssh/sshd_config.d/00-wargline.conf",
        action="create",
        mode=0o600,
    )
    first = DiffPreview(
        rule_id="ssh.hardening",
        file_diffs=[diff],
        file_operations=[op],
        command_argvs=[["sshd", "-t"]],
    )
    second = DiffPreview(
        rule_id="ssh.hardening",
        file_diffs=[diff],
        file_operations=[op],
        command_argvs=[["sshd", "-t"]],
    )
    changed_cmd = DiffPreview(
        rule_id="ssh.hardening",
        file_diffs=[diff],
        file_operations=[op],
        command_argvs=[["sshd", "-T"]],
    )
    changed_mode = DiffPreview(
        rule_id="ssh.hardening",
        file_diffs=[diff],
        file_operations=[op_mode_changed],
        command_argvs=[["sshd", "-t"]],
    )
    changed_rule = DiffPreview(
        rule_id="ssh.other",
        file_diffs=[diff],
        file_operations=[op],
        command_argvs=[["sshd", "-t"]],
    )

    assert len(first.preview_hash) == 64
    assert first.preview_hash == second.preview_hash
    assert first.preview_hash != changed_cmd.preview_hash
    assert first.preview_hash != changed_mode.preview_hash
    assert first.preview_hash != changed_rule.preview_hash


def test_scan_report_json_roundtrip() -> None:
    finding = Finding(
        rule_id="ssh.hardening",
        layer="access",
        severity="high",
        title="OpenSSH daemon hardening",
        summary="PermitRootLogin=yes",
        mitre_attack=["T1110", "T1021.004"],
        evidence=[EvidenceItem(label="PermitRootLogin", value="yes", source="sshd -T")],
        blast_radius=BlastRadius(
            restarts_services=["sshd"],
            disrupts_active_sessions=False,
            risk_level="high",
            notes_key="rules.ssh_hardening.blast_radius",
        ),
        requires_deadman_switch=True,
    )
    report = ScanReport(
        version="0.1.0",
        scanned_at=datetime(2026, 11, 25, 12, 0, tzinfo=UTC),
        host=HostInfo(hostname="srv01", os_id="ubuntu", init_system="systemd"),
        rules_evaluated=["ssh.hardening"],
        findings=[finding],
    )

    raw_json = report.model_dump_json()
    restored = ScanReport.model_validate_json(raw_json)
    assert restored == report
    assert restored.host.hostname == "srv01"
    assert restored.findings[0].mitre_attack == ["T1110", "T1021.004"]


def test_finding_rejects_invalid_layer_or_severity() -> None:
    blast = BlastRadius(notes_key="rules.test.blast")
    with pytest.raises(ValidationError):
        Finding(
            rule_id="test.rule",
            layer="invalid",  # type: ignore[arg-type]
            severity="high",
            title="Test",
            summary="Test",
            blast_radius=blast,
        )
    with pytest.raises(ValidationError):
        Finding(
            rule_id="test.rule",
            layer="access",
            severity="urgent",  # type: ignore[arg-type]
            title="Test",
            summary="Test",
            blast_radius=blast,
        )

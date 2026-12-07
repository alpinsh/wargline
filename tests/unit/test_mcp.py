import asyncio
import builtins
import io
import json
import os
import stat
import sys
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from mcp import Client
from typer.testing import CliRunner

from conftest import FakeCommandRunner, FakeFileSystem, make_test_context, read_fixture
from wargline import cli
from wargline.core.commands import format_wargline_command
from wargline.core.context import SystemContext
from wargline.core.exporter import export_plans
from wargline.core.models import (
    SCAN_REPORT_SCHEMA_VERSION,
    ApplyOptions,
    BlastRadius,
    CommandResult,
    DiffPreview,
    EvidenceItem,
    Explanation,
    ExportFormat,
    FileDiff,
    FileOperation,
    Finding,
    HostInfo,
    Layer,
    ScanReport,
    SessionInfo,
    SnapshotFileEntry,
    SnapshotManifest,
)
from wargline.core.redact import redact_scan_report
from wargline.core.registry import RuleRegistry
from wargline.core.requests import (
    AUDIT_LOG_PATH,
    MCP_SERVER_ENV_VAR,
    REQUESTS_DIR,
    AuditLogger,
    McpPidFile,
    RequestStore,
)
from wargline.core.safety import LocalWritableFileSystem
from wargline.mcp.server import (
    MAX_RESULT_BYTES,
    READ_ONLY_TOOLS,
    WRITE_TOOLS,
    WarglineMcpServer,
    create_mcp_server,
    run_mcp_stdio_server,
)

ASYNC_TIMEOUT = 10.0
cli_runner = CliRunner()


class FakeClock:
    def __init__(self, start: datetime | None = None) -> None:
        self.current = start or datetime(2026, 11, 28, 12, 0, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.current

    def advance(self, *, seconds: int = 0, minutes: int = 0) -> None:
        self.current = self.current + timedelta(seconds=seconds, minutes=minutes)


class FakeMcpEngine:
    """Deterministic Engine double for in-process MCP server tests."""

    def __init__(
        self,
        *,
        ctx: SystemContext | None = None,
        registry: RuleRegistry | None = None,
        previews: dict[str, DiffPreview | None] | None = None,
        explanations: dict[str, Explanation | None] | None = None,
        snapshots: list[SnapshotManifest] | None = None,
        active_armed: list[SnapshotManifest] | None = None,
        export_override: str | None = None,
        extra_scan_padding: str = "",
    ) -> None:
        self.ctx = ctx or self._default_ctx()
        self.registry = registry or RuleRegistry.discover()
        self.previews: dict[str, DiffPreview | None] = (
            dict(previews) if previews is not None else self._default_previews()
        )
        self.explanations: dict[str, Explanation | None] = (
            dict(explanations) if explanations is not None else self._default_explanations()
        )
        self.snapshots: list[SnapshotManifest] = (
            list(snapshots) if snapshots is not None else self._default_snapshots()
        )
        self.active_armed: list[SnapshotManifest] = list(active_armed or [])
        self.export_override = export_override
        self.extra_scan_padding = extra_scan_padding
        self.apply_capable_overrides: dict[str, bool] = {}

    @staticmethod
    def _default_ctx() -> SystemContext:
        host = HostInfo(
            hostname="srv01.example.com",
            os_id="ubuntu",
            os_version="24.04",
            os_pretty_name="Ubuntu 24.04 LTS",
            kernel="6.8.0-generic",
            init_system="systemd",
            is_root=True,
            effective_user="root",
            sudo_user="ops",
            ssh_connection="192.0.2.42 55100 198.51.100.10 22",
            session=SessionInfo(
                kind="ssh",
                ssh_connection="192.0.2.42 55100 198.51.100.10 22",
                sshd_pid=2000,
                audit_session_id=42,
            ),
        )
        fs = FakeFileSystem(
            files={"/opt/wargline/bin/wargline": "#!/opt/wargline/bin/python3.12\n"},
            dirs={"/home/ops", "/usr/local/bin", "/opt/wargline/bin"},
            modes={"/opt/wargline/bin/wargline": 0o755},
            symlinks={"/usr/local/bin/wargline": "/opt/wargline/bin/wargline"},
            user_homes={"ops": "/home/ops"},
        )
        runner = FakeCommandRunner(
            responses={
                ("cvtsudoers", "-f", "json", "/etc/sudoers"): CommandResult(
                    argv=["cvtsudoers", "-f", "json", "/etc/sudoers"],
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "Defaults": [
                                {
                                    "Options": [
                                        {
                                            "secure_path": (
                                                "/usr/local/sbin:/usr/local/bin:"
                                                "/usr/sbin:/usr/bin:/sbin:/bin"
                                            )
                                        }
                                    ]
                                }
                            ]
                        }
                    ),
                )
            }
        )
        return SystemContext(host=host, runner=runner, fs=fs)

    def format_command(self, *args: str) -> str:
        return format_wargline_command(*args, ctx=self.ctx, argv0="/usr/local/bin/wargline")

    @staticmethod
    def _default_previews() -> dict[str, DiffPreview | None]:
        ssh_preview = DiffPreview(
            rule_id="ssh.hardening",
            file_diffs=[
                FileDiff(
                    path="/etc/ssh/sshd_config.d/00-wargline.conf",
                    unified_diff=(
                        "--- /dev/null\n"
                        "+++ /etc/ssh/sshd_config.d/00-wargline.conf\n"
                        "@@ -0,0 +1,2 @@\n"
                        "+PermitRootLogin no\n"
                        "+PasswordAuthentication no\n"
                    ),
                    action="create",
                )
            ],
            file_operations=[
                FileOperation(
                    path="/etc/ssh/sshd_config.d/00-wargline.conf",
                    action="create",
                    mode=0o644,
                )
            ],
            command_argvs=[
                ["sshd", "-t"],
                ["systemctl", "try-reload-or-restart", "ssh"],
            ],
            warnings=["Active SSH session from 192.0.2.42 for /home/ops on srv01.example.com."],
        )
        blocked_preview = DiffPreview(
            rule_id="system.sysctl_network",
            blocked=True,
            block_reason="Container host srv01.example.com has read-only /proc/sys.",
        )
        readonly_preview = DiffPreview(
            rule_id="firewall.docker_bypass",
            blocked=True,
            block_reason="Manual remediation required for Docker published ports.",
        )
        return {
            "ssh.hardening": ssh_preview,
            "system.sysctl_network": blocked_preview,
            "firewall.docker_bypass": readonly_preview,
            "system.unattended_upgrades": None,
        }

    @staticmethod
    def _default_explanations() -> dict[str, Explanation | None]:
        return {
            "ssh.hardening": Explanation(
                rule_id="ssh.hardening",
                lang="en",
                title="OpenSSH daemon hardening",
                risk="Password logins on srv01.example.com expose port 22 to brute force.",
                evidence_summary=(
                    "Failed attempts from 192.0.2.42 targeting user ops "
                    "(MAC aa:bb:cc:dd:ee:ff) on 198.51.100.10."
                ),
                remediation_overview="Write /etc/ssh/sshd_config.d/00-wargline.conf.",
                blast_radius_notes="Reloads ssh service with dead-man rollback timer.",
                mitre_attack=["T1110", "T1021.004"],
            ),
            "system.unattended_upgrades": None,
        }

    @staticmethod
    def _default_snapshots() -> list[SnapshotManifest]:
        return [
            SnapshotManifest(
                snapshot_id="20261128T110000Z-aaaa1111",
                rule_id="ssh.hardening",
                created_at=datetime(2026, 11, 28, 11, 0, 0, tzinfo=UTC),
                ssh_connection="192.0.2.42 55100 198.51.100.10 22",
                session=SessionInfo(
                    kind="ssh",
                    ssh_connection="192.0.2.42 55100 198.51.100.10 22",
                ),
                service_name="ssh",
                watchdog_unit="wargline-rollback-20261128T110000Z-aaaa1111.timer",
                state="confirmed",
                files=[
                    SnapshotFileEntry(
                        path="/home/ops/.ssh/authorized_keys",
                        existed=True,
                    )
                ],
            )
        ]

    def scan(
        self,
        layers: Sequence[Layer] | None = None,
        rule_ids: Sequence[str] | None = None,
        lang: str = "en",
        *,
        redact: bool = False,
    ) -> ScanReport:
        rules = self.registry.list_rules(layers=layers, rule_ids=rule_ids)
        evaluated = [r.rule_id for r in rules]
        findings: list[Finding] = []
        if "ssh.hardening" in evaluated:
            findings.append(
                Finding(
                    rule_id="ssh.hardening",
                    layer="access",
                    severity="critical",
                    title="OpenSSH allows root password login",
                    summary=(
                        "Host srv01.example.com (198.51.100.10) saw failed logins from "
                        "192.0.2.42 for user ops." + self.extra_scan_padding
                    ),
                    mitre_attack=["T1110", "T1021.004"],
                    evidence=[
                        EvidenceItem(
                            label="source_ip",
                            value="192.0.2.42",
                            source="/var/log/auth.log",
                        ),
                        EvidenceItem(
                            label="authorized_keys",
                            value="/home/ops/.ssh/authorized_keys",
                            source="fs",
                        ),
                    ],
                    related_paths=["/etc/ssh/sshd_config"],
                    blast_radius=BlastRadius(
                        restarts_services=["ssh"],
                        disrupts_active_sessions=False,
                        risk_level="high",
                        notes_key="rules.ssh.hardening.blast_radius",
                    ),
                    requires_deadman_switch=True,
                    explanation=self.explanations.get("ssh.hardening"),
                )
            )
        report = ScanReport(
            schema_version=SCAN_REPORT_SCHEMA_VERSION,
            version="0.1.0",
            lang=lang,
            scanned_at=datetime(2026, 11, 28, 12, 0, 0, tzinfo=UTC),
            host=self.ctx.host,
            rules_evaluated=evaluated,
            findings=findings,
        )
        if redact:
            return redact_scan_report(report, ctx=self.ctx)
        return report

    def explain_rule(self, rule_id: str, lang: str = "en") -> Explanation | None:
        del lang
        return self.explanations.get(rule_id)

    def preview(
        self,
        rule_id: str,
        options: ApplyOptions | None = None,
    ) -> DiffPreview | None:
        del options
        return self.previews.get(rule_id)

    def export(
        self,
        format: ExportFormat,
        rule_ids: Sequence[str] | None = None,
    ) -> str:
        if self.export_override is not None:
            return self.export_override
        rules = self.registry.list_rules(rule_ids=rule_ids)
        plans = [p for r in rules if (p := r.export_plan("en")) is not None]
        return export_plans(plans, format=format, generated_date="2026-11-28", version="0.1.0")

    def list_snapshots(self) -> list[SnapshotManifest]:
        return list(self.snapshots)

    def list_active_armed_snapshots(self) -> list[SnapshotManifest]:
        return list(self.active_armed)

    def get_snapshot(self, snapshot_id: str) -> SnapshotManifest | None:
        for item in self.snapshots:
            if item.snapshot_id == snapshot_id:
                return item
        return None

    def is_apply_capable(self, rule_id: str) -> bool:
        if rule_id in self.apply_capable_overrides:
            return self.apply_capable_overrides[rule_id]
        rule = self.registry.get(rule_id)
        plan = rule.export_plan("en")
        return plan.apply_capable if plan is not None else True


def _text_of(result: Any) -> str:
    assert result.content
    return str(result.content[0].text)


def _make_server(
    tmp_path: Path,
    *,
    engine: FakeMcpEngine | None = None,
    allow_write: bool = False,
    redact: bool = True,
    clock: FakeClock | None = None,
    max_result_bytes: int = MAX_RESULT_BYTES,
) -> tuple[WarglineMcpServer, FakeMcpEngine, RequestStore, FakeClock, Path]:
    clk = clock or FakeClock()
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    store = RequestStore(fs=wfs, clock=clk)
    audit_root = tmp_path / "audit_root"
    audit = AuditLogger(root=audit_root, clock=clk, enforce_ownership=False)
    eng = engine or FakeMcpEngine()
    srv = create_mcp_server(
        eng,
        allow_write=allow_write,
        redact=redact,
        request_store=store,
        audit_logger=audit,
        max_result_bytes=max_result_bytes,
    )
    audit_file = audit_root / AUDIT_LOG_PATH.lstrip("/")
    return srv, eng, store, clk, audit_file


def test_mcp_tool_list_read_only_vs_allow_write(tmp_path: Path) -> None:
    ro_srv, _, _, _, _ = _make_server(tmp_path / "ro", allow_write=False)
    rw_srv, _, _, _, _ = _make_server(tmp_path / "rw", allow_write=True)

    async def _run() -> None:
        async with Client(ro_srv.server, mode="legacy", read_timeout_seconds=ASYNC_TIMEOUT) as c:
            ro_tools = await asyncio.wait_for(c.list_tools(), timeout=ASYNC_TIMEOUT)
            ro_names = [t.name for t in ro_tools.tools]
            assert ro_names == list(READ_ONLY_TOOLS)
            assert "request_apply" not in ro_names
            assert "get_request_status" not in ro_names

            denied = await asyncio.wait_for(
                c.call_tool("request_apply", {"rule_id": "ssh.hardening", "preview_hash": "abc"}),
                timeout=ASYNC_TIMEOUT,
            )
            assert denied.is_error is True
            assert "Unknown or unavailable tool" in _text_of(denied)

        async with Client(rw_srv.server, mode="legacy", read_timeout_seconds=ASYNC_TIMEOUT) as c:
            rw_tools = await asyncio.wait_for(c.list_tools(), timeout=ASYNC_TIMEOUT)
            rw_names = [t.name for t in rw_tools.tools]
            assert rw_names == [*READ_ONLY_TOOLS, *WRITE_TOOLS]
            for forbidden in ("apply", "apply_fix", "confirm", "rollback"):
                assert forbidden not in rw_names

    asyncio.run(asyncio.wait_for(_run(), timeout=ASYNC_TIMEOUT))


def test_mcp_redaction_default_on_and_off_with_no_redact(tmp_path: Path) -> None:
    redacted_srv, eng, _, _, audit_file = _make_server(tmp_path / "red", redact=True)
    raw_srv, _, _, _, _ = _make_server(tmp_path / "raw", engine=eng, redact=False)
    expected_preview = eng.preview("ssh.hardening")
    assert expected_preview is not None

    sensitive_tokens = (
        "srv01.example.com",
        "192.0.2.42",
        "198.51.100.10",
        "aa:bb:cc:dd:ee:ff",
        "/home/ops",
    )

    async def _run() -> None:
        async with Client(
            redacted_srv.server, mode="legacy", read_timeout_seconds=ASYNC_TIMEOUT
        ) as c:
            scan_res = await asyncio.wait_for(c.call_tool("scan_system", {}), timeout=ASYNC_TIMEOUT)
            assert scan_res.is_error is False
            scan_text = _text_of(scan_res)
            for tok in sensitive_tokens:
                assert tok not in scan_text
            assert "host-1" in scan_text

            exp_res = await asyncio.wait_for(
                c.call_tool("explain_rule", {"rule_id": "ssh.hardening"}),
                timeout=ASYNC_TIMEOUT,
            )
            assert exp_res.is_error is False
            exp_text = _text_of(exp_res)
            for tok in sensitive_tokens:
                assert tok not in exp_text

            prev_res = await asyncio.wait_for(
                c.call_tool("preview_fix", {"rule_id": "ssh.hardening"}),
                timeout=ASYNC_TIMEOUT,
            )
            assert prev_res.is_error is False
            prev_text = _text_of(prev_res)
            for tok in sensitive_tokens:
                assert tok not in prev_text
            prev_data = json.loads(prev_text)
            assert prev_data["preview_hash"] == expected_preview.preview_hash

            snap_res = await asyncio.wait_for(
                c.call_tool("list_snapshots", {}), timeout=ASYNC_TIMEOUT
            )
            assert snap_res.is_error is False
            snap_text = _text_of(snap_res)
            for tok in sensitive_tokens:
                assert tok not in snap_text
            assert "20261128T110000Z-aaaa1111" in snap_text

            exp_bash = await asyncio.wait_for(
                c.call_tool("export_remediation", {"format": "bash"}),
                timeout=ASYNC_TIMEOUT,
            )
            assert exp_bash.is_error is False
            bash_data = json.loads(_text_of(exp_bash))
            assert "sk-ssh-ed25519@openssh\\.com" in bash_data["content"]

            exp_ans = await asyncio.wait_for(
                c.call_tool("export_remediation", {"format": "ansible"}),
                timeout=ASYNC_TIMEOUT,
            )
            assert exp_ans.is_error is False
            ans_data = json.loads(_text_of(exp_ans))
            assert "ansible.builtin.shell" in ans_data["content"]
            assert "ansible_date_time.iso8601_basic_short" in ans_data["content"]

        async with Client(raw_srv.server, mode="legacy", read_timeout_seconds=ASYNC_TIMEOUT) as c:
            raw_scan = await asyncio.wait_for(c.call_tool("scan_system", {}), timeout=ASYNC_TIMEOUT)
            assert raw_scan.is_error is False
            raw_text = _text_of(raw_scan)
            assert "srv01.example.com" in raw_text
            assert "192.0.2.42" in raw_text
            assert "/home/ops" in raw_text

    asyncio.run(asyncio.wait_for(_run(), timeout=ASYNC_TIMEOUT))

    # Verify audit log recorded every tool call without logging tool result payloads.
    lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 6
    entries = [json.loads(line) for line in lines]
    assert [e["tool"] for e in entries] == [
        "scan_system",
        "explain_rule",
        "preview_fix",
        "list_snapshots",
        "export_remediation",
        "export_remediation",
    ]
    assert all(e["status"] == "ok" for e in entries)
    audit_raw = audit_file.read_text(encoding="utf-8")
    assert "PermitRootLogin" not in audit_raw
    assert "OpenSSH allows root password login" not in audit_raw
    if sys.platform != "win32":
        assert stat.S_IMODE(audit_file.stat().st_mode) == 0o600


def test_mcp_input_validation_and_size_cap(tmp_path: Path) -> None:
    srv, _, _, _, _ = _make_server(tmp_path / "val", allow_write=True)

    async def _run_validation() -> None:
        async with Client(srv.server, mode="legacy", read_timeout_seconds=ASYNC_TIMEOUT) as c:
            bad_rule = await asyncio.wait_for(
                c.call_tool("explain_rule", {"rule_id": "nonexistent.rule"}),
                timeout=ASYNC_TIMEOUT,
            )
            assert bad_rule.is_error is True
            assert "Unknown rule ID" in _text_of(bad_rule)

            bad_layer = await asyncio.wait_for(
                c.call_tool("scan_system", {"layers": ["invalid_layer"]}),
                timeout=ASYNC_TIMEOUT,
            )
            assert bad_layer.is_error is True
            assert "Invalid layer" in _text_of(bad_layer)

            bad_fmt = await asyncio.wait_for(
                c.call_tool("export_remediation", {"format": "terraform"}),
                timeout=ASYNC_TIMEOUT,
            )
            assert bad_fmt.is_error is True
            assert "Invalid export format" in _text_of(bad_fmt)

            extra_arg = await asyncio.wait_for(
                c.call_tool("preview_fix", {"rule_id": "ssh.hardening", "path": "/etc/passwd"}),
                timeout=ASYNC_TIMEOUT,
            )
            assert extra_arg.is_error is True

            bad_req_id = await asyncio.wait_for(
                c.call_tool("get_request_status", {"request_id": "../escape"}),
                timeout=ASYNC_TIMEOUT,
            )
            assert bad_req_id.is_error is True

    asyncio.run(asyncio.wait_for(_run_validation(), timeout=ASYNC_TIMEOUT))

    # Oversized result (> 1 MiB) returns a clear error, never truncated JSON.
    big_engine = FakeMcpEngine(extra_scan_padding="A" * (MAX_RESULT_BYTES + 1024))
    big_srv, _, _, _, _ = _make_server(tmp_path / "big", engine=big_engine, redact=False)

    async def _run_size_cap() -> None:
        async with Client(big_srv.server, mode="legacy", read_timeout_seconds=ASYNC_TIMEOUT) as c:
            res = await asyncio.wait_for(c.call_tool("scan_system", {}), timeout=ASYNC_TIMEOUT)
            assert res.is_error is True
            msg = _text_of(res)
            assert "exceeds" in msg
            assert str(MAX_RESULT_BYTES) in msg
            assert not msg.startswith("{")

    asyncio.run(asyncio.wait_for(_run_size_cap(), timeout=ASYNC_TIMEOUT))


def test_mcp_request_lifecycle_and_refusals(tmp_path: Path) -> None:
    srv, eng, store, clk, _ = _make_server(tmp_path, allow_write=True)
    ssh_preview = eng.preview("ssh.hardening")
    assert ssh_preview is not None

    async def _run() -> None:
        async with Client(srv.server, mode="legacy", read_timeout_seconds=ASYNC_TIMEOUT) as c:
            # Refusals: hash mismatch, blocked preview, read-only rule, active armed snapshot.
            bad_hash = await asyncio.wait_for(
                c.call_tool(
                    "request_apply",
                    {"rule_id": "ssh.hardening", "preview_hash": "0" * 64},
                ),
                timeout=ASYNC_TIMEOUT,
            )
            assert bad_hash.is_error is True
            assert "Preview hash mismatch" in _text_of(bad_hash)

            blocked = await asyncio.wait_for(
                c.call_tool(
                    "request_apply",
                    {"rule_id": "system.sysctl_network", "preview_hash": "anything"},
                ),
                timeout=ASYNC_TIMEOUT,
            )
            assert blocked.is_error is True
            assert "blocked" in _text_of(blocked).lower()

            readonly = await asyncio.wait_for(
                c.call_tool(
                    "request_apply",
                    {"rule_id": "firewall.docker_bypass", "preview_hash": "anything"},
                ),
                timeout=ASYNC_TIMEOUT,
            )
            assert readonly.is_error is True
            assert "read-only" in _text_of(readonly).lower()

            eng.active_armed.append(
                SnapshotManifest(
                    snapshot_id="20261128T115900Z-armed001",
                    rule_id="ssh.hardening",
                    created_at=clk(),
                    state="armed",
                )
            )
            armed_refusal = await asyncio.wait_for(
                c.call_tool(
                    "request_apply",
                    {"rule_id": "ssh.hardening", "preview_hash": ssh_preview.preview_hash},
                ),
                timeout=ASYNC_TIMEOUT,
            )
            assert armed_refusal.is_error is True
            assert "remain armed" in _text_of(armed_refusal)
            eng.active_armed.clear()

            # 1. Create pending request.
            req1_res = await asyncio.wait_for(
                c.call_tool(
                    "request_apply",
                    {"rule_id": "ssh.hardening", "preview_hash": ssh_preview.preview_hash},
                ),
                timeout=ASYNC_TIMEOUT,
            )
            assert req1_res.is_error is False
            req1 = json.loads(_text_of(req1_res))
            req1_id = req1["request_id"]
            assert req1["state"] == "pending"
            assert req1["approve_command"] == f"sudo wargline approve {req1_id}"
            # Stored preview summary must be redacted.
            stored_req1 = store.load_request(req1_id, auto_expire=False)
            assert "192.0.2.42" not in json.dumps(stored_req1.preview_summary.model_dump())
            assert "srv01.example.com" not in json.dumps(stored_req1.preview_summary.model_dump())

            # Verify directory/file modes recorded by LocalWritableFileSystem.
            wfs = store.fs
            assert isinstance(wfs, LocalWritableFileSystem)
            assert wfs.recorded_modes[REQUESTS_DIR] == 0o700
            assert wfs.recorded_modes[f"{REQUESTS_DIR}/{req1_id}.json"] == 0o600

            # 2. Second request for same rule replaces req1 -> req1 becomes expired.
            clk.advance(seconds=30)
            req2_res = await asyncio.wait_for(
                c.call_tool(
                    "request_apply",
                    {"rule_id": "ssh.hardening", "preview_hash": ssh_preview.preview_hash},
                ),
                timeout=ASYNC_TIMEOUT,
            )
            assert req2_res.is_error is False
            req2_id = json.loads(_text_of(req2_res))["request_id"]
            assert req2_id != req1_id

            st1 = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool("get_request_status", {"request_id": req1_id}),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )
            assert st1["state"] == "expired"

            # 3. Advance clock past 10 minutes -> req2 expires automatically.
            clk.advance(minutes=11)
            st2 = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool("get_request_status", {"request_id": req2_id}),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )
            assert st2["state"] == "expired"

            # 4. Rejected request.
            req3_id = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool(
                            "request_apply",
                            {"rule_id": "ssh.hardening", "preview_hash": ssh_preview.preview_hash},
                        ),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )["request_id"]
            store.mark_rejected(req3_id)
            st3 = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool("get_request_status", {"request_id": req3_id}),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )
            assert st3["state"] == "rejected"

            # 5. Applied -> confirmed derived from snapshot manifest.
            req4_id = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool(
                            "request_apply",
                            {"rule_id": "ssh.hardening", "preview_hash": ssh_preview.preview_hash},
                        ),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )["request_id"]
            snap_armed = SnapshotManifest(
                snapshot_id="20261128T121200Z-live0001",
                rule_id="ssh.hardening",
                created_at=clk(),
                watchdog_unit="wargline-rollback-20261128T121200Z-live0001.timer",
                state="armed",
            )
            eng.snapshots.append(snap_armed)
            store.mark_applied(
                req4_id,
                snapshot_id=snap_armed.snapshot_id,
                watchdog_unit=snap_armed.watchdog_unit,
            )
            st4_applied = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool("get_request_status", {"request_id": req4_id}),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )
            assert st4_applied["state"] == "applied"
            assert st4_applied["snapshot_id"] == snap_armed.snapshot_id
            assert (
                st4_applied["confirm_command"] == f"sudo wargline confirm {snap_armed.snapshot_id}"
            )

            # Snapshot confirmed -> status derives confirmed.
            eng.snapshots[-1] = snap_armed.model_copy(update={"state": "confirmed"})
            st4_confirmed = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool("get_request_status", {"request_id": req4_id}),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )
            assert st4_confirmed["state"] == "confirmed"

            # 6. Applied -> rolled_back derived from snapshot manifest.
            req5_id = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool(
                            "request_apply",
                            {"rule_id": "ssh.hardening", "preview_hash": ssh_preview.preview_hash},
                        ),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )["request_id"]
            snap_rb = SnapshotManifest(
                snapshot_id="20261128T121300Z-rb000001",
                rule_id="ssh.hardening",
                created_at=clk(),
                watchdog_unit="wargline-rollback-20261128T121300Z-rb000001.timer",
                state="rolled_back",
            )
            eng.snapshots.append(snap_rb)
            store.mark_applied(
                req5_id,
                snapshot_id=snap_rb.snapshot_id,
                watchdog_unit=snap_rb.watchdog_unit,
            )
            st5_rb = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool("get_request_status", {"request_id": req5_id}),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )
            assert st5_rb["state"] == "rolled_back"

            # 7. Failed request carries error message.
            req6_id = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool(
                            "request_apply",
                            {"rule_id": "ssh.hardening", "preview_hash": ssh_preview.preview_hash},
                        ),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )["request_id"]
            store.mark_failed(req6_id, "sshd -t failed")
            st6_failed = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool("get_request_status", {"request_id": req6_id}),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )
            assert st6_failed["state"] == "failed"
            assert st6_failed["error"] == "sshd -t failed"

    asyncio.run(asyncio.wait_for(_run(), timeout=ASYNC_TIMEOUT))


def test_audit_logger_unwritable_warns_once_and_continues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    err_buf = io.StringIO()
    logger = AuditLogger(root=tmp_path, stderr=err_buf, enforce_ownership=False)

    def _deny_open(*args: Any, **kwargs: Any) -> int:
        del args, kwargs
        raise PermissionError("read-only filesystem")

    monkeypatch.setattr(os, "open", _deny_open)

    assert logger.log(tool="scan_system", arguments={}, status="ok") is False
    assert logger.log(tool="list_snapshots", arguments={}, status="ok") is False
    warnings = [line for line in err_buf.getvalue().splitlines() if "[WARN]" in line]
    assert len(warnings) == 1


def test_mcp_startup_env_pid_file_and_no_redact_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(MCP_SERVER_ENV_VAR, raising=False)
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    pid_file = McpPidFile(pid=4242, fs=wfs)
    err_buf = io.StringIO()
    seen_inside: dict[str, Any] = {}

    def _fake_anyio_run(func: Any, server: Any) -> None:
        del func, server
        seen_inside["env"] = os.environ.get(MCP_SERVER_ENV_VAR)
        seen_inside["pid_exists"] = wfs.exists(pid_file.path)
        seen_inside["pid_content"] = wfs.read_bytes(pid_file.path).decode("ascii").strip()

    monkeypatch.setattr("wargline.mcp.server.anyio.run", _fake_anyio_run)

    run_mcp_stdio_server(
        FakeMcpEngine(),
        allow_write=False,
        redact=False,
        pid_file=pid_file,
        stderr=err_buf,
    )

    assert seen_inside["env"] == "1"
    assert seen_inside["pid_exists"] is True
    assert seen_inside["pid_content"] == "4242"
    # PID file must be removed when the server exits.
    assert wfs.exists(pid_file.path) is False
    assert "--no-redact" in err_buf.getvalue()
    assert "[WARN]" in err_buf.getvalue()


def test_cli_mcp_allow_write_requires_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    res = cli_runner.invoke(cli.app, ["mcp", "--allow-write"])
    assert res.exit_code == 1
    assert "requires root" in res.output


def test_cli_without_mcp_installed_exits_2_and_core_commands_still_work(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_import = builtins.__import__

    def _block_mcp(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "mcp" or name.startswith("mcp.") or name.startswith("wargline.mcp"):
            raise ImportError("No module named 'mcp'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _block_mcp)

    mcp_res = cli_runner.invoke(cli.app, ["mcp"])
    assert mcp_res.exit_code == 2
    assert "pip install 'wargline[mcp]'" in mcp_res.output

    # Core commands (`scan`, `fix --rule --dry-run`, `export`) still work without `mcp`.
    fake_runner = FakeCommandRunner(
        responses={
            ("sshd", "-T"): CommandResult(
                argv=["sshd", "-T"],
                returncode=0,
                stdout=read_fixture("sshd_T_insecure.txt"),
            )
        }
    )
    fake_fs = FakeFileSystem(
        files={
            "/etc/ssh/sshd_config": read_fixture("sshd_config_default.txt"),
            "/home/ops/.ssh/authorized_keys": read_fixture("authorized_keys_valid.txt"),
        },
        dirs={"/run/systemd/system", "/etc/ssh/sshd_config.d", "/home/ops"},
        modes={
            "/home/ops": 0o750,
            "/home/ops/.ssh": 0o700,
            "/home/ops/.ssh/authorized_keys": 0o600,
        },
        user_homes={"ops": "/home/ops"},
    )
    fake_ctx = make_test_context(runner=fake_runner, fs=fake_fs)
    monkeypatch.setattr(cli, "_build_default_context", lambda: fake_ctx)
    monkeypatch.setattr(cli, "_is_root", lambda: True)

    scan_res = cli_runner.invoke(cli.app, ["scan", "--format", "json", "--rule", "ssh.hardening"])
    assert scan_res.exit_code == 0, scan_res.output

    fix_res = cli_runner.invoke(cli.app, ["fix", "--rule", "ssh.hardening", "--dry-run"])
    assert fix_res.exit_code == 0, fix_res.output

    export_res = cli_runner.invoke(cli.app, ["export", "--format", "bash"])
    assert export_res.exit_code == 0, export_res.output


def test_mcp_create_and_run_redact_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(MCP_SERVER_ENV_VAR, raising=False)
    clk = FakeClock()
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    store = RequestStore(fs=wfs, clock=clk)
    audit = AuditLogger(root=tmp_path / "audit", clock=clk, enforce_ownership=False)
    eng = FakeMcpEngine()

    # Call create_mcp_server without passing `redact` to prove the default is True.
    default_srv = create_mcp_server(eng, request_store=store, audit_logger=audit)
    assert default_srv.redact is True

    async def _assert_redacted(srv: WarglineMcpServer) -> None:
        async with Client(srv.server, mode="legacy", read_timeout_seconds=ASYNC_TIMEOUT) as c:
            res = await asyncio.wait_for(c.call_tool("scan_system", {}), timeout=ASYNC_TIMEOUT)
            assert res.is_error is False
            text = _text_of(res)
            for tok in ("srv01.example.com", "192.0.2.42", "198.51.100.10", "/home/ops"):
                assert tok not in text
            assert "host-1" in text

    asyncio.run(asyncio.wait_for(_assert_redacted(default_srv), timeout=ASYNC_TIMEOUT))

    # Call run_mcp_stdio_server without passing `redact` to prove its default is True too.
    captured: dict[str, Any] = {}
    err_buf = io.StringIO()
    pid_file = McpPidFile(pid=4343, fs=wfs)

    def _capture_run(func: Any, server: WarglineMcpServer) -> None:
        del func
        captured["server"] = server

    monkeypatch.setattr("wargline.mcp.server.anyio.run", _capture_run)
    run_mcp_stdio_server(
        eng,
        request_store=store,
        audit_logger=audit,
        pid_file=pid_file,
        stderr=err_buf,
    )
    run_srv = captured["server"]
    assert isinstance(run_srv, WarglineMcpServer)
    assert run_srv.redact is True
    assert err_buf.getvalue() == ""
    asyncio.run(asyncio.wait_for(_assert_redacted(run_srv), timeout=ASYNC_TIMEOUT))


def test_mcp_get_request_status_unresolved_session_uses_console_confirm(tmp_path: Path) -> None:
    srv, eng, store, clk, _ = _make_server(tmp_path, allow_write=True)
    ssh_preview = eng.preview("ssh.hardening")
    assert ssh_preview is not None

    async def _run() -> None:
        async with Client(srv.server, mode="legacy", read_timeout_seconds=ASYNC_TIMEOUT) as c:
            # Unresolved session manifest -> confirm_command includes --console and explanation.
            req_unres_id = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool(
                            "request_apply",
                            {"rule_id": "ssh.hardening", "preview_hash": ssh_preview.preview_hash},
                        ),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )["request_id"]
            snap_unres = SnapshotManifest(
                snapshot_id="20261128T122000Z-unres001",
                rule_id="ssh.hardening",
                created_at=clk(),
                session=SessionInfo(kind="unresolved"),
                watchdog_unit="wargline-rollback-20261128T122000Z-unres001.timer",
                state="armed",
            )
            eng.snapshots.append(snap_unres)
            store.mark_applied(
                req_unres_id,
                snapshot_id=snap_unres.snapshot_id,
                watchdog_unit=snap_unres.watchdog_unit,
            )
            st_unres = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool("get_request_status", {"request_id": req_unres_id}),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )
            assert st_unres["state"] == "applied"
            assert st_unres["session_kind"] == "unresolved"
            assert (
                st_unres["confirm_command"]
                == f"sudo wargline confirm {snap_unres.snapshot_id} --console"
            )
            assert "--console" in st_unres["next_step"]
            assert "\n" not in st_unres["next_step"]
            assert "could not be resolved" in st_unres["next_step"].lower()

            # Resolved SSH session manifest -> standard confirm_command without --console.
            req_ssh_id = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool(
                            "request_apply",
                            {"rule_id": "ssh.hardening", "preview_hash": ssh_preview.preview_hash},
                        ),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )["request_id"]
            snap_ssh = SnapshotManifest(
                snapshot_id="20261128T122100Z-ssh00001",
                rule_id="ssh.hardening",
                created_at=clk(),
                session=SessionInfo(
                    kind="ssh",
                    ssh_connection="192.0.2.42 55100 198.51.100.10 22",
                ),
                watchdog_unit="wargline-rollback-20261128T122100Z-ssh00001.timer",
                state="armed",
            )
            eng.snapshots.append(snap_ssh)
            store.mark_applied(
                req_ssh_id,
                snapshot_id=snap_ssh.snapshot_id,
                watchdog_unit=snap_ssh.watchdog_unit,
            )
            st_ssh = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool("get_request_status", {"request_id": req_ssh_id}),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )
            assert st_ssh["state"] == "applied"
            assert st_ssh["session_kind"] == "ssh"
            assert st_ssh["confirm_command"] == f"sudo wargline confirm {snap_ssh.snapshot_id}"
            assert "--console" not in st_ssh["next_step"]

    asyncio.run(asyncio.wait_for(_run(), timeout=ASYNC_TIMEOUT))


def test_integrations_skill_md_requirements() -> None:
    skill_path = Path(__file__).resolve().parent.parent.parent / "integrations" / "SKILL.md"
    assert skill_path.is_file()
    text = skill_path.read_text(encoding="utf-8")
    assert text.isascii()
    assert (
        "wargline cannot enforce human approval against an agent that also has a root shell "
        "on the host; give agents wargline instead of a shell"
    ) in text
    for required in (
        "scan_system",
        "explain_rule",
        "preview_fix",
        "export_remediation",
        "list_snapshots",
        "request_apply",
        "get_request_status",
        "sudo wargline approve <request-id>",
        "sudo wargline confirm <snapshot-id>",
        "sudo wargline mcp --allow-write",
    ):
        assert required in text


def test_mcp_fresh_state_per_call_scan_and_preview_hash(tmp_path: Path) -> None:
    from wargline.core.engine import Engine

    live: dict[str, str] = {
        "net.ipv4.tcp_syncookies": "1",
        "net.ipv4.conf.all.rp_filter": "0",
        "net.ipv4.conf.default.rp_filter": "2",
        "net.ipv4.conf.all.accept_redirects": "0",
        "net.ipv4.conf.default.accept_redirects": "0",
        "net.ipv4.conf.all.send_redirects": "0",
        "net.ipv4.conf.default.send_redirects": "0",
        "net.ipv4.conf.all.accept_source_route": "0",
        "net.ipv4.conf.default.accept_source_route": "0",
        "net.ipv4.conf.all.log_martians": "0",
        "net.ipv4.conf.default.log_martians": "1",
        "net.ipv6.conf.all.accept_redirects": "0",
        "net.ipv6.conf.default.accept_redirects": "0",
        "net.ipv6.conf.all.accept_source_route": "0",
        "net.ipv6.conf.default.accept_source_route": "0",
    }

    def handler(cmd: Sequence[str]) -> CommandResult:
        argv = list(cmd)
        if argv == ["systemd-detect-virt", "--container"]:
            return CommandResult(argv=argv, returncode=1, stdout="none\n")
        if argv[:2] == ["sysctl", "-n"] and len(argv) == 3:
            val = live.get(argv[2])
            if val is not None:
                return CommandResult(argv=argv, returncode=0, stdout=f"{val}\n")
        return CommandResult(argv=argv, returncode=127, not_found=True)

    ctx = make_test_context(runner=FakeCommandRunner(handler=handler), fs=FakeFileSystem())
    real_engine = Engine(ctx=ctx, registry=RuleRegistry.discover())
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    srv = create_mcp_server(
        real_engine,
        allow_write=False,
        redact=False,
        request_store=RequestStore(fs=wfs),
        audit_logger=AuditLogger(root=tmp_path / "audit", enforce_ownership=False),
    )

    async def _run() -> None:
        async with Client(srv.server, mode="legacy", read_timeout_seconds=ASYNC_TIMEOUT) as c:
            scan_a = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool("scan_system", {"rules": ["system.sysctl_network"]}),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )
            assert len(scan_a["findings"]) == 1
            assert "net.ipv4.conf.all.rp_filter=0" in scan_a["findings"][0]["summary"]

            prev_a = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool("preview_fix", {"rule_id": "system.sysctl_network"}),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )
            hash_a = prev_a["preview_hash"]

            # Change host state: strict rp_filter=1 (keeps 1 in drop-in, changing preview_hash)
            # while log_martians stays 0.
            live["net.ipv4.conf.all.rp_filter"] = "1"
            scan_b = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool("scan_system", {"rules": ["system.sysctl_network"]}),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )
            assert len(scan_b["findings"]) == 1
            assert "net.ipv4.conf.all.rp_filter=0" not in scan_b["findings"][0]["summary"]
            assert "net.ipv4.conf.all.log_martians=0" in scan_b["findings"][0]["summary"]

            prev_b = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool("preview_fix", {"rule_id": "system.sysctl_network"}),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )
            assert prev_b["preview_hash"] != hash_a

            # Now make the host fully compliant and scan again in the same session.
            live["net.ipv4.conf.all.log_martians"] = "1"
            scan_c = json.loads(
                _text_of(
                    await asyncio.wait_for(
                        c.call_tool("scan_system", {"rules": ["system.sysctl_network"]}),
                        timeout=ASYNC_TIMEOUT,
                    )
                )
            )
            assert scan_c["findings"] == []

    asyncio.run(asyncio.wait_for(_run(), timeout=ASYNC_TIMEOUT))


def test_mcp_ignores_env_locale_and_never_emits_ansi_across_all_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import wargline.i18n as i18n_mod
    import wargline.mcp.server as mcp_server_mod
    from wargline.core.engine import Engine
    from wargline.core.safety import LocalSafetyManager

    i18n_mod.clear_locale_cache()
    locales_dir = tmp_path / "locales"
    locales_dir.mkdir()
    en_text = (Path(__file__).resolve().parents[2] / "locales" / "en.yaml").read_text(
        encoding="utf-8"
    )
    (locales_dir / "en.yaml").write_text(en_text, encoding="utf-8")
    (locales_dir / "tr.yaml").write_text(
        en_text.replace("lang: en", "lang: tr", 1)
        .replace("OpenSSH daemon hardening", "OpenSSH arka plan program\u0131 sertleştirmesi")
        .replace(
            "Permissive SSH daemon settings expose remote login",
            "Gevşek SSH ayarlar\u0131 uzaktan girişi riske atar",
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(i18n_mod, "_find_locales_dir", lambda: locales_dir)
    monkeypatch.setenv("LANG", "tr_TR.UTF-8")
    monkeypatch.setenv("WARGLINE_LANG", "tr")
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setenv("CLICOLOR_FORCE", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)

    # 1. `wargline mcp` CLI entrypoint must NEVER call resolve_cli_lang.
    def _forbid_resolve(*args: object, **kwargs: object) -> object:
        raise AssertionError("wargline mcp must not call resolve_cli_lang")

    started: list[bool] = []
    monkeypatch.setattr(cli, "resolve_cli_lang", _forbid_resolve)
    monkeypatch.setattr(cli, "_is_root", lambda: True)
    monkeypatch.setattr(
        cli,
        "_build_default_context",
        lambda: make_test_context(runner=FakeCommandRunner(), fs=FakeFileSystem()),
    )
    monkeypatch.setattr(
        mcp_server_mod,
        "run_mcp_stdio_server",
        lambda *args, **kwargs: started.append(True),
    )
    mcp_res = cli_runner.invoke(cli.app, ["mcp"])
    assert mcp_res.exit_code == 0, mcp_res.output
    assert started == [True]

    # 2. Every MCP tool result stays English and contains no ANSI escape codes.
    ssh_runner = FakeCommandRunner(
        responses={
            ("sshd", "-T"): CommandResult(
                argv=["sshd", "-T"],
                returncode=0,
                stdout=read_fixture("sshd_T_insecure.txt"),
            ),
            (
                "sshd",
                "-T",
                "-C",
                "user=ops,host=192.0.2.42,addr=192.0.2.42",
            ): CommandResult(
                argv=["sshd", "-T", "-C", "user=ops,host=192.0.2.42,addr=192.0.2.42"],
                returncode=0,
                stdout=read_fixture("sshd_T_insecure.txt"),
            ),
        }
    )
    ssh_fs = FakeFileSystem(
        files={
            "/etc/ssh/sshd_config": read_fixture("sshd_config_default.txt"),
            "/home/ops/.ssh/authorized_keys": read_fixture("authorized_keys_valid.txt"),
            "/lib/systemd/system/ssh.service": "[Unit]\nDescription=OpenSSH\n",
        },
        dirs={"/run/systemd/system", "/etc/ssh/sshd_config.d", "/home/ops"},
        modes={
            "/home/ops": 0o750,
            "/home/ops/.ssh": 0o700,
            "/home/ops/.ssh/authorized_keys": 0o600,
        },
        user_homes={"ops": "/home/ops"},
    )
    ctx = make_test_context(runner=ssh_runner, fs=ssh_fs)
    state_root = tmp_path / "state"
    state_root.mkdir()
    wfs = LocalWritableFileSystem(root=state_root, enforce_ownership=False)
    safety = LocalSafetyManager(
        fs=wfs,
        runner=ctx.runner,
        ssh_connection=ctx.host.ssh_connection,
        session=ctx.host.session,
    )
    real_engine = Engine(
        ctx=ctx,
        registry=RuleRegistry.discover(),
        safety=safety,
        locales_dir=locales_dir,
    )
    srv = create_mcp_server(
        real_engine,
        allow_write=True,
        redact=True,
        request_store=RequestStore(fs=wfs),
        audit_logger=AuditLogger(root=tmp_path / "audit", enforce_ownership=False),
    )

    async def _run() -> None:
        async with Client(srv.server, mode="legacy", read_timeout_seconds=ASYNC_TIMEOUT) as c:
            scan_raw = _text_of(
                await asyncio.wait_for(
                    c.call_tool("scan_system", {"rules": ["ssh.hardening"]}),
                    timeout=ASYNC_TIMEOUT,
                )
            )
            assert "\x1b[" not in scan_raw
            scan_doc = json.loads(scan_raw)
            assert scan_doc["lang"] == "en"
            assert scan_doc["findings"][0]["explanation"]["lang"] == "en"
            assert scan_doc["findings"][0]["explanation"]["title"] == "OpenSSH daemon hardening"
            assert "arka plan program\u0131" not in scan_raw

            explain_raw = _text_of(
                await asyncio.wait_for(
                    c.call_tool("explain_rule", {"rule_id": "ssh.hardening"}),
                    timeout=ASYNC_TIMEOUT,
                )
            )
            assert "\x1b[" not in explain_raw
            explain_doc = json.loads(explain_raw)
            assert explain_doc["lang"] == "en"
            assert explain_doc["title"] == "OpenSSH daemon hardening"

            preview_raw = _text_of(
                await asyncio.wait_for(
                    c.call_tool("preview_fix", {"rule_id": "ssh.hardening"}),
                    timeout=ASYNC_TIMEOUT,
                )
            )
            assert "\x1b[" not in preview_raw
            preview_doc = json.loads(preview_raw)
            assert preview_doc["blocked"] is False, preview_doc

            export_raw = _text_of(
                await asyncio.wait_for(
                    c.call_tool("export_remediation", {"format": "bash"}),
                    timeout=ASYNC_TIMEOUT,
                )
            )
            assert "\x1b[" not in export_raw

            snaps_raw = _text_of(
                await asyncio.wait_for(
                    c.call_tool("list_snapshots", {}),
                    timeout=ASYNC_TIMEOUT,
                )
            )
            assert "\x1b[" not in snaps_raw

            req_res = await asyncio.wait_for(
                c.call_tool(
                    "request_apply",
                    {
                        "rule_id": "ssh.hardening",
                        "preview_hash": preview_doc["preview_hash"],
                    },
                ),
                timeout=ASYNC_TIMEOUT,
            )
            req_raw = _text_of(req_res)
            assert not req_res.is_error, req_raw
            assert "\x1b[" not in req_raw
            req_doc = json.loads(req_raw)

            status_raw = _text_of(
                await asyncio.wait_for(
                    c.call_tool("get_request_status", {"request_id": req_doc["request_id"]}),
                    timeout=ASYNC_TIMEOUT,
                )
            )
            assert "\x1b[" not in status_raw

    asyncio.run(asyncio.wait_for(_run(), timeout=ASYNC_TIMEOUT))

import os
import sys
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from conftest import (
    FakeCommandRunner,
    FakeFileSystem,
    FakeSafetyManager,
    make_test_context,
    read_fixture,
)
from wargline.core.models import CommandResult, FileOperation
from wargline.core.safety import SNAPSHOT_ID_PLACEHOLDER, resolve_python_executable
from wargline.rules.ssh_hardening import (
    SSHD_CONFIG_PATH,
    SSHD_DROPIN_PATH,
    SSHHardeningRule,
    check_ssh_key_preflight,
    check_sshd_include_precedence,
    collect_ssh_auth_telemetry,
    count_valid_authorized_keys,
    expand_authorized_keys_paths,
    parse_failed_ssh_log_lines,
    parse_sshd_test_output,
)

FIXED_NOW = datetime(2026, 11, 25, 12, 0, 0, tzinfo=UTC)
_JOURNALCTL_CMD = (
    "journalctl",
    "-u",
    "ssh",
    "-u",
    "sshd",
    "--since",
    "24 hours ago",
    "--no-pager",
)


def _insecure_runner(
    *,
    sshd_bin: str = "sshd",
    user_c_stdout: str | None = None,
) -> FakeCommandRunner:
    responses: dict[tuple[str, ...], CommandResult] = {
        (sshd_bin, "-T"): CommandResult(
            argv=[sshd_bin, "-T"],
            returncode=0,
            stdout=read_fixture("sshd_T_insecure.txt"),
        ),
        _JOURNALCTL_CMD: CommandResult(
            argv=list(_JOURNALCTL_CMD),
            returncode=0,
            stdout=read_fixture("journalctl_ssh_24h.txt"),
        ),
    }
    if user_c_stdout is not None:
        spec = "user=ops,host=192.0.2.42,addr=192.0.2.42"
        responses[(sshd_bin, "-T", "-C", spec)] = CommandResult(
            argv=[sshd_bin, "-T", "-C", spec],
            returncode=0,
            stdout=user_c_stdout,
        )
    return FakeCommandRunner(responses=responses)


def _hardened_safety(
    *, sshd_bin: str = "sshd", watchdog_unit: str | None = "wargline-rollback-snap01.timer"
) -> FakeSafetyManager:
    return FakeSafetyManager(
        validate_results={
            (sshd_bin, "-t"): CommandResult(argv=[sshd_bin, "-t"], returncode=0),
            (sshd_bin, "-T"): CommandResult(
                argv=[sshd_bin, "-T"],
                returncode=0,
                stdout=read_fixture("sshd_T_hardened.txt"),
            ),
        },
        watchdog_unit=watchdog_unit,
    )


def _default_fs(
    *, include_valid_key: bool = True, sshd_config: str | None = None
) -> FakeFileSystem:
    files = {
        SSHD_CONFIG_PATH: sshd_config or read_fixture("sshd_config_default.txt"),
        "/lib/systemd/system/ssh.service": "[Unit]\nDescription=OpenSSH\n",
    }
    modes = {
        SSHD_CONFIG_PATH: 0o644,
        "/home/ops": 0o750,
    }
    if include_valid_key:
        files["/home/ops/.ssh/authorized_keys"] = read_fixture("authorized_keys_valid.txt")
        modes["/home/ops/.ssh"] = 0o700
        modes["/home/ops/.ssh/authorized_keys"] = 0o600
    return FakeFileSystem(
        files=files,
        dirs={"/run/systemd/system", "/etc/ssh/sshd_config.d", "/home/ops"},
        modes=modes,
        user_homes={"ops": "/home/ops", "root": "/root"},
        user_uids={"ops": 1000, "root": 0},
        user_groups={"ops": ["ops", "sudo"], "root": ["root"]},
    )


def test_parse_sshd_test_output_preserves_first_match_and_case_for_paths() -> None:
    parsed = parse_sshd_test_output(
        "PermitRootLogin no\n"
        "permitrootlogin yes\n"
        "AuthorizedKeysFile /etc/ssh/AuthorizedKeys/%u\n"
        "allowusers ops\n"
        "allowusers deploy@192.0.2.*\n"
    )
    assert parsed["permitrootlogin"] == "no"
    assert parsed["authorizedkeysfile"] == "/etc/ssh/AuthorizedKeys/%u"
    assert parsed["allowusers"] == "ops deploy@192.0.2.*"


def test_detect_emits_critical_finding_with_deduplicated_telemetry() -> None:
    ctx = make_test_context(runner=_insecure_runner(), fs=_default_fs())
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)

    finding = rule.detect(ctx)
    assert finding is not None
    assert finding.rule_id == "ssh.hardening"
    assert finding.severity == "critical"
    assert finding.mitre_attack == ["T1110", "T1021.004"]
    assert finding.requires_deadman_switch is True

    telemetry = finding.metadata["telemetry"]
    assert telemetry["available"] is True
    assert telemetry["source"] == "journalctl"
    # Fixture has 5 unique (pid, ip, port) failed connections and 7 matching auth events
    # (1011/51204 has Invalid user + Failed password; 1020/49012 has Failed password + kbd-int).
    assert telemetry["failed_connections"] == 5
    assert telemetry["failed_auth_events"] == 7
    assert telemetry["unique_ips"] == 3
    assert finding.metadata["preflight"]["can_disable_password_auth"] is True
    assert finding.metadata["preflight"]["can_disable_root_login"] is True
    assert finding.metadata["service_name"] == "ssh"


def test_detect_returns_none_when_hardened() -> None:
    runner = FakeCommandRunner(
        responses={
            ("sshd", "-T"): CommandResult(
                argv=["sshd", "-T"],
                returncode=0,
                stdout=read_fixture("sshd_T_hardened.txt"),
            )
        }
    )
    ctx = make_test_context(runner=runner, fs=_default_fs())
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)
    assert rule.detect(ctx) is None


def test_detect_returns_none_when_sshd_binary_and_config_absent() -> None:
    ctx = make_test_context(runner=FakeCommandRunner(), fs=FakeFileSystem())
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)
    assert rule.detect(ctx) is None


def test_detect_resolves_usr_sbin_sshd_when_not_in_path() -> None:
    ctx = make_test_context(
        runner=_insecure_runner(sshd_bin="/usr/sbin/sshd"),
        fs=_default_fs(),
        is_root=False,
        effective_user="ops",
        sudo_user=None,
    )
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)
    finding = rule.detect(ctx)

    assert finding is not None
    assert finding.metadata["sshd_binary"] == "/usr/sbin/sshd"
    assert finding.metadata["config_source"] == "/usr/sbin/sshd -T"

    preview = rule.preview(ctx, finding)
    assert "/usr/sbin/sshd -t" in preview.commands
    assert "/usr/sbin/sshd -T" in preview.commands


def test_detect_falls_back_to_static_config_when_binary_missing_but_config_exists() -> None:
    ctx = make_test_context(
        runner=FakeCommandRunner(),
        fs=_default_fs(),
        is_root=False,
        effective_user="ops",
        sudo_user=None,
    )
    finding = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC).detect(ctx)

    assert finding is not None
    assert finding.metadata["config_source"] == SSHD_CONFIG_PATH
    assert finding.metadata["sshd_binary"] is None
    assert any("/usr/sbin/sshd" in note for note in finding.permission_notes)


def test_detect_falls_back_to_static_config_and_auth_log_without_root() -> None:
    runner = FakeCommandRunner(
        responses={
            ("sshd", "-T"): CommandResult(
                argv=["sshd", "-T"],
                returncode=1,
                stderr="Could not load host key: /etc/ssh/ssh_host_rsa_key",
                permission_denied=True,
            ),
            _JOURNALCTL_CMD: CommandResult(
                argv=list(_JOURNALCTL_CMD),
                returncode=1,
                stderr="Permission denied",
                permission_denied=True,
            ),
        }
    )
    fs = FakeFileSystem(
        files={
            SSHD_CONFIG_PATH: read_fixture("sshd_config_default.txt"),
            "/etc/ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication yes\n",
            "/var/log/auth.log": read_fixture("auth_log_sample.txt"),
            "/home/ops/.ssh/authorized_keys": read_fixture("authorized_keys_valid.txt"),
        },
        modes={
            "/home/ops": 0o750,
            "/home/ops/.ssh": 0o700,
            "/home/ops/.ssh/authorized_keys": 0o600,
        },
        user_homes={"ops": "/home/ops"},
    )
    ctx = make_test_context(
        runner=runner,
        fs=fs,
        is_root=False,
        effective_user="ops",
        sudo_user=None,
    )
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)

    finding = rule.detect(ctx)
    assert finding is not None
    assert finding.metadata["config_source"] == SSHD_CONFIG_PATH
    assert finding.permission_notes
    telemetry = finding.metadata["telemetry"]
    assert telemetry["available"] is True
    assert telemetry["source"] == "/var/log/auth.log"
    assert telemetry["failed_connections"] == 3
    assert telemetry["unique_ips"] == 2


def test_telemetry_deduplicates_connections_handles_patterns_and_rsyslog_repeats() -> None:
    sample = "\n".join(
        [
            "Nov 25 08:00:01 srv01 sshd[2001]: Invalid user bob from 192.0.2.10 port 50001",
            (
                "Nov 25 08:00:02 srv01 sshd[2001]: Failed password for invalid user bob "
                "from 192.0.2.10 port 50001 ssh2"
            ),
            (
                "Nov 25 08:00:03 srv01 sshd[2001]: maximum authentication attempts exceeded "
                "for invalid user bob from 192.0.2.10 port 50001 ssh2"
            ),
            (
                "Nov 25 08:00:04 srv01 sshd[2001]: Connection closed by invalid user bob "
                "192.0.2.10 port 50001 [preauth]"
            ),
            (
                "Nov 25 08:05:00 srv01 sshd[2002]: Disconnected from invalid user test "
                "198.51.100.9 port 51000 [preauth]"
            ),
            (
                "Nov 25 08:06:00 srv01 sshd[2003]: message repeated 3 times: "
                "[ Failed password for root from 203.0.113.8 port 52000 ssh2 ]"
            ),
        ]
    )
    telemetry = parse_failed_ssh_log_lines(sample, source="journalctl", now=FIXED_NOW, local_tz=UTC)
    assert telemetry.failed_connections == 3
    assert telemetry.failed_auth_events == 8
    assert telemetry.unique_ips == 3


def test_telemetry_includes_rotated_auth_log_1_and_converts_local_timezone() -> None:
    # Local tz UTC+3: FIXED_NOW (12:00 UTC) is 15:00 local; 24h cutoff is Nov 24 15:00 local.
    tz_plus3 = timezone(timedelta(hours=3))
    fs = FakeFileSystem(
        files={
            "/var/log/auth.log": (
                "Nov 25 10:00:00 srv01 sshd[3002]: Failed password for root "
                "from 192.0.2.20 port 40002 ssh2\n"
            ),
            "/var/log/auth.log.1": (
                "Nov 24 14:30:00 srv01 sshd[3000]: Failed password for root "
                "from 192.0.2.19 port 40000 ssh2\n"
                "Nov 24 16:00:00 srv01 sshd[3001]: Failed password for root "
                "from 198.51.100.30 port 40001 ssh2\n"
            ),
        }
    )
    ctx = make_test_context(runner=FakeCommandRunner(), fs=fs)
    telemetry, _ = collect_ssh_auth_telemetry(ctx, now=FIXED_NOW, local_tz=tz_plus3)

    assert telemetry.available is True
    assert telemetry.source == "/var/log/auth.log (+ .1)"
    # Nov 24 14:30+03 is 24.5h before Nov 25 15:00+03 (excluded); the 2 newer lines stay.
    assert telemetry.failed_connections == 2
    assert telemetry.unique_ips == 2


def test_detect_degrades_gracefully_when_all_logs_unreadable() -> None:
    runner = FakeCommandRunner(
        responses={
            ("sshd", "-T"): CommandResult(
                argv=["sshd", "-T"],
                returncode=0,
                stdout=read_fixture("sshd_T_insecure.txt"),
            ),
            _JOURNALCTL_CMD: CommandResult(
                argv=list(_JOURNALCTL_CMD),
                returncode=1,
                stderr="Permission denied",
                permission_denied=True,
            ),
        }
    )
    fs = FakeFileSystem(
        files={SSHD_CONFIG_PATH: read_fixture("sshd_config_default.txt")},
        unreadable={"/var/log/auth.log"},
        user_homes={"ops": "/home/ops"},
    )
    ctx = make_test_context(
        runner=runner, fs=fs, is_root=False, effective_user="ops", sudo_user=None
    )
    finding = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC).detect(ctx)

    assert finding is not None
    assert finding.metadata["telemetry"]["available"] is False
    assert any("/var/log/auth.log" in note for note in finding.permission_notes)


def test_authorized_keys_file_expansion_and_command_guardrails() -> None:
    assert expand_authorized_keys_paths(
        "/etc/ssh/authorized_keys/%u .ssh/keys %%/%h/%u",
        user="ops",
        home="/home/ops",
    ) == [
        "/etc/ssh/authorized_keys/ops",
        "/home/ops/.ssh/keys",
        "/home/ops/%/home/ops/ops",
    ]

    # Custom absolute path with %u (owned by root) succeeds.
    custom_fs = FakeFileSystem(
        files={"/etc/ssh/authorized_keys/ops": read_fixture("authorized_keys_valid.txt")},
        dirs={"/home/ops", "/etc/ssh/authorized_keys"},
        modes={
            "/home/ops": 0o750,
            "/etc/ssh/authorized_keys": 0o755,
            "/etc/ssh/authorized_keys/ops": 0o644,
        },
        uids={"/home/ops": 1000, "/etc/ssh/authorized_keys": 0, "/etc/ssh/authorized_keys/ops": 0},
        user_homes={"ops": "/home/ops"},
        user_uids={"ops": 1000},
    )
    pf_custom = check_ssh_key_preflight(
        make_test_context(fs=custom_fs),
        {"pubkeyauthentication": "yes", "authorizedkeysfile": "/etc/ssh/authorized_keys/%u"},
    )
    assert pf_custom.can_disable_password_auth is True

    # Multiple AuthorizedKeysFile entries: first missing, second valid -> succeeds.
    multi_fs = FakeFileSystem(
        files={"/home/ops/.ssh/extra_keys": read_fixture("authorized_keys_valid.txt")},
        modes={"/home/ops": 0o750, "/home/ops/.ssh": 0o700, "/home/ops/.ssh/extra_keys": 0o600},
        user_homes={"ops": "/home/ops"},
    )
    pf_multi = check_ssh_key_preflight(
        make_test_context(fs=multi_fs),
        {"pubkeyauthentication": "yes", "authorizedkeysfile": ".ssh/missing .ssh/extra_keys"},
    )
    assert pf_multi.can_disable_password_auth is True

    # Stale ~/.ssh/authorized_keys exists, but AuthorizedKeysFile points elsewhere -> MUST block.
    stale_fs = _default_fs(include_valid_key=True)
    pf_stale = check_ssh_key_preflight(
        make_test_context(fs=stale_fs),
        {"pubkeyauthentication": "yes", "authorizedkeysfile": "/etc/ssh/keys/%u"},
    )
    assert pf_stale.can_disable_password_auth is False

    # AuthorizedKeysCommand configured -> MUST block with specific reason.
    pf_cmd = check_ssh_key_preflight(
        make_test_context(fs=_default_fs(include_valid_key=True)),
        {
            "pubkeyauthentication": "yes",
            "authorizedkeyscommand": "/usr/bin/sss_ssh_authorizedkeys",
        },
    )
    assert pf_cmd.can_disable_password_auth is False
    assert pf_cmd.block_reason_key == "rules.ssh_hardening.block_reason_authorized_keys_command"


def test_strict_modes_checks_owner_writability_home_and_unreadable_stat() -> None:
    assert count_valid_authorized_keys(read_fixture("authorized_keys_valid.txt")) == 2
    assert count_valid_authorized_keys("# comment only\n\nnot-a-key abc\n") == 0

    # Group-writable home directory must fail StrictModes.
    writable_home_fs = FakeFileSystem(
        files={"/home/ops/.ssh/authorized_keys": read_fixture("authorized_keys_valid.txt")},
        modes={
            "/home/ops": 0o775,
            "/home/ops/.ssh": 0o700,
            "/home/ops/.ssh/authorized_keys": 0o600,
        },
        user_homes={"ops": "/home/ops"},
    )
    pf_home = check_ssh_key_preflight(
        make_test_context(fs=writable_home_fs), {"pubkeyauthentication": "yes"}
    )
    assert pf_home.can_disable_password_auth is False
    assert pf_home.key_statuses[0].permissions_ok is False

    # File owned by another non-root UID (2000 != 1000) must fail StrictModes.
    wrong_uid_fs = FakeFileSystem(
        files={"/home/ops/.ssh/authorized_keys": read_fixture("authorized_keys_valid.txt")},
        modes={
            "/home/ops": 0o750,
            "/home/ops/.ssh": 0o700,
            "/home/ops/.ssh/authorized_keys": 0o600,
        },
        uids={"/home/ops/.ssh/authorized_keys": 2000},
        user_homes={"ops": "/home/ops"},
        user_uids={"ops": 1000},
    )
    pf_uid = check_ssh_key_preflight(
        make_test_context(fs=wrong_uid_fs), {"pubkeyauthentication": "yes"}
    )
    assert pf_uid.can_disable_password_auth is False

    # Unreadable stat (None) on ~/.ssh must be treated as NOT ok.
    unstatable_fs = FakeFileSystem(
        files={"/home/ops/.ssh/authorized_keys": read_fixture("authorized_keys_valid.txt")},
        modes={"/home/ops": 0o750, "/home/ops/.ssh/authorized_keys": 0o600},
        unstatable={"/home/ops/.ssh"},
        user_homes={"ops": "/home/ops"},
    )
    pf_unstat = check_ssh_key_preflight(
        make_test_context(fs=unstatable_fs), {"pubkeyauthentication": "yes"}
    )
    assert pf_unstat.can_disable_password_auth is False


def test_preflight_evaluates_sshd_T_C_access_controls_and_auth_methods() -> None:
    # Match block via `sshd -T -C` disables pubkeyauthentication for ops -> must block.
    runner_match = _insecure_runner(user_c_stdout="pubkeyauthentication no\n")
    pf_match = check_ssh_key_preflight(
        make_test_context(runner=runner_match, fs=_default_fs()),
        {"pubkeyauthentication": "yes"},
        sshd_bin="sshd",
    )
    assert pf_match.can_disable_password_auth is False
    assert pf_match.block_reason_key == "rules.ssh_hardening.block_reason_pubkey_disabled"

    # DenyUsers blocks ops.
    pf_deny_user = check_ssh_key_preflight(
        make_test_context(fs=_default_fs()),
        {"pubkeyauthentication": "yes", "denyusers": "ops"},
    )
    assert pf_deny_user.can_disable_password_auth is False
    assert pf_deny_user.block_reason_key == "rules.ssh_hardening.block_reason_user_denied"

    # AllowUsers excludes ops.
    pf_allow_user = check_ssh_key_preflight(
        make_test_context(fs=_default_fs()),
        {"pubkeyauthentication": "yes", "allowusers": "deploy admin"},
    )
    assert pf_allow_user.can_disable_password_auth is False
    assert pf_allow_user.block_reason_key == "rules.ssh_hardening.block_reason_user_denied"

    # DenyGroups blocks ops (ops is in sudo).
    pf_deny_grp = check_ssh_key_preflight(
        make_test_context(fs=_default_fs()),
        {"pubkeyauthentication": "yes", "denygroups": "sudo"},
    )
    assert pf_deny_grp.can_disable_password_auth is False

    # AllowGroups permits ops when sudo matches, blocks when only wheel matches.
    pf_allow_grp_ok = check_ssh_key_preflight(
        make_test_context(fs=_default_fs()),
        {"pubkeyauthentication": "yes", "allowgroups": "sudo"},
    )
    assert pf_allow_grp_ok.can_disable_password_auth is True

    pf_allow_grp_bad = check_ssh_key_preflight(
        make_test_context(fs=_default_fs()),
        {"pubkeyauthentication": "yes", "allowgroups": "wheel"},
    )
    assert pf_allow_grp_bad.can_disable_password_auth is False

    # AuthenticationMethods requiring MFA cannot be satisfied by publickey alone.
    pf_mfa = check_ssh_key_preflight(
        make_test_context(fs=_default_fs()),
        {"pubkeyauthentication": "yes", "authenticationmethods": "publickey,keyboard-interactive"},
    )
    assert pf_mfa.can_disable_password_auth is False
    assert pf_mfa.block_reason_key == "rules.ssh_hardening.block_reason_auth_methods"

    # Alternative chain allowing standalone publickey passes.
    pf_alt = check_ssh_key_preflight(
        make_test_context(fs=_default_fs()),
        {
            "pubkeyauthentication": "yes",
            "authenticationmethods": "publickey publickey,keyboard-interactive",
        },
    )
    assert pf_alt.can_disable_password_auth is True


def test_direct_root_session_blocks_disabling_root_login() -> None:
    root_fs = FakeFileSystem(
        files={"/root/.ssh/authorized_keys": read_fixture("authorized_keys_valid.txt")},
        modes={"/root": 0o700, "/root/.ssh": 0o700, "/root/.ssh/authorized_keys": 0o600},
        user_homes={"root": "/root"},
        user_uids={"root": 0},
    )
    ctx_direct_root = make_test_context(fs=root_fs, effective_user="root", sudo_user=None)
    pf_root = check_ssh_key_preflight(ctx_direct_root, {"pubkeyauthentication": "yes"})
    assert pf_root.can_disable_password_auth is True
    assert pf_root.can_disable_root_login is False


def test_include_precedence_warns_and_blocks_preview() -> None:
    fs = _default_fs(sshd_config=read_fixture("sshd_config_late_include.txt"))
    ctx = make_test_context(runner=_insecure_runner(), fs=fs)
    ok, warnings = check_sshd_include_precedence(ctx)
    assert ok is False
    assert any("first-match-wins" in w for w in warnings)

    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)
    finding = rule.detect(ctx)
    assert finding is not None
    preview = rule.preview(ctx, finding)
    assert preview.blocked is True
    assert preview.block_reason is not None
    assert "Include /etc/ssh/sshd_config.d/*.conf" in preview.block_reason


def test_explain_and_preview_lists_all_apply_actions_in_order() -> None:
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)

    ctx_ok = make_test_context(runner=_insecure_runner(), fs=_default_fs(include_valid_key=True))
    finding_ok = rule.detect(ctx_ok)
    assert finding_ok is not None

    explanation = rule.explain(finding_ok, lang="en")
    assert explanation.title == "OpenSSH daemon hardening"
    assert "5 failed connection(s)" in explanation.evidence_summary
    assert "ops" in explanation.evidence_summary

    preview_ok = rule.preview(ctx_ok, finding_ok)
    assert preview_ok.blocked is False
    assert preview_ok.file_diffs[0].path == SSHD_DROPIN_PATH
    assert "+PermitRootLogin no" in preview_ok.file_diffs[0].unified_diff
    assert preview_ok.file_operations == [
        FileOperation(path=SSHD_DROPIN_PATH, action="create", mode=0o644)
    ]
    expected_python = resolve_python_executable(sys.executable)
    assert os.path.isabs(expected_python)
    assert preview_ok.command_argvs == [
        [
            "systemd-run",
            f"--unit=wargline-rollback-{SNAPSHOT_ID_PLACEHOLDER}",
            "--on-active=60s",
            "--timer-property=AccuracySec=1s",
            "--collect",
            expected_python,
            "-m",
            "wargline",
            "rollback",
            "--snapshot",
            SNAPSHOT_ID_PLACEHOLDER,
            "--force",
        ],
        ["systemctl", "is-active", f"wargline-rollback-{SNAPSHOT_ID_PLACEHOLDER}.timer"],
        ["sshd", "-t"],
        ["sshd", "-T"],
        ["systemctl", "try-reload-or-restart", "ssh"],
    ]
    assert not any(cmd.startswith("wargline snapshot") for cmd in preview_ok.commands)
    assert not any(cmd.startswith("write ") for cmd in preview_ok.commands)
    assert len(preview_ok.preview_hash) == 64

    # Blocked when missing authorized_keys.
    ctx_blocked = make_test_context(
        runner=_insecure_runner(), fs=_default_fs(include_valid_key=False)
    )
    finding_blocked = rule.detect(ctx_blocked)
    assert finding_blocked is not None
    preview_blocked = rule.preview(ctx_blocked, finding_blocked)
    assert preview_blocked.blocked is True
    assert preview_blocked.block_reason is not None
    assert "ssh-copy-id" in preview_blocked.block_reason


def test_apply_refuses_when_preflight_fails() -> None:
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)
    ctx = make_test_context(runner=_insecure_runner(), fs=_default_fs(include_valid_key=False))
    finding = rule.detect(ctx)
    assert finding is not None

    safety = _hardened_safety()
    result = rule.apply(ctx, finding, safety)
    assert result.success is False
    assert result.error is not None
    assert safety.events == []


def test_apply_happy_path_orders_snapshot_write_validate_watchdog_reload() -> None:
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)
    ctx = make_test_context(runner=_insecure_runner(), fs=_default_fs(include_valid_key=True))
    finding = rule.detect(ctx)
    assert finding is not None

    safety = _hardened_safety()
    result = rule.apply(ctx, finding, safety)

    assert result.success is True
    assert result.snapshot_id == "20261125-snap-01"
    assert result.watchdog_unit == "wargline-rollback-snap01.timer"
    assert SSHD_DROPIN_PATH in safety.written_files
    assert safety.events == [
        "snapshot:ssh.hardening:20261125-snap-01",
        "arm:20261125-snap-01",
        f"write:{SSHD_DROPIN_PATH}:0o644",
        "validate:sshd -t",
        "validate:sshd -T",
        "reload:ssh",
    ]


def test_apply_refuses_reload_without_watchdog_unless_explicitly_allowed() -> None:
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)
    ctx = make_test_context(runner=_insecure_runner(), fs=_default_fs(include_valid_key=True))
    finding = rule.detect(ctx)
    assert finding is not None

    safety_refused = _hardened_safety(watchdog_unit=None)
    res_refused = rule.apply(ctx, finding, safety_refused)
    assert res_refused.success is False
    assert res_refused.error is not None
    assert "--no-watchdog" in res_refused.error
    assert safety_refused.reloaded_services == []
    assert safety_refused.restored_snapshots == ["20261125-snap-01"]

    safety_allowed = _hardened_safety(watchdog_unit=None)
    res_allowed = rule.apply(ctx, finding, safety_allowed, allow_no_watchdog=True)
    assert res_allowed.success is True
    assert res_allowed.watchdog_unit is None
    assert safety_allowed.reloaded_services == ["ssh"]


def test_apply_restores_snapshot_when_sshd_T_directives_not_effective() -> None:
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)
    ctx = make_test_context(runner=_insecure_runner(), fs=_default_fs(include_valid_key=True))
    finding = rule.detect(ctx)
    assert finding is not None

    # `sshd -T` succeeds (exit 0) but still reports insecure values (e.g., drop-in ignored).
    safety = FakeSafetyManager(
        validate_results={
            ("sshd", "-t"): CommandResult(argv=["sshd", "-t"], returncode=0),
            ("sshd", "-T"): CommandResult(
                argv=["sshd", "-T"],
                returncode=0,
                stdout=read_fixture("sshd_T_insecure.txt"),
            ),
        }
    )
    result = rule.apply(ctx, finding, safety)
    assert result.success is False
    assert result.error is not None
    assert "PermitRootLogin=yes" in result.error
    assert "PasswordAuthentication=yes" in result.error
    assert safety.restored_snapshots == ["20261125-snap-01"]
    assert safety.armed_watchdogs == ["wargline-rollback-snap01.timer"]
    assert safety.disarmed_watchdogs == ["wargline-rollback-snap01.timer"]
    assert safety.reloaded_services == []


def test_apply_restores_snapshot_if_sshd_syntax_check_fails() -> None:
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)
    ctx = make_test_context(runner=_insecure_runner(), fs=_default_fs(include_valid_key=True))
    finding = rule.detect(ctx)
    assert finding is not None

    safety = FakeSafetyManager(
        validate_results={
            ("sshd", "-t"): CommandResult(
                argv=["sshd", "-t"], returncode=255, stderr="Bad configuration option"
            )
        }
    )
    result = rule.apply(ctx, finding, safety)
    assert result.success is False
    assert safety.restored_snapshots == ["20261125-snap-01"]
    assert safety.armed_watchdogs == ["wargline-rollback-snap01.timer"]
    assert safety.disarmed_watchdogs == ["wargline-rollback-snap01.timer"]
    assert safety.reloaded_services == []


def test_rollback_restores_snapshot_and_reloads_ssh() -> None:
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)
    safety = FakeSafetyManager()
    snapshot_id = safety.create_snapshot("ssh.hardening", [SSHD_DROPIN_PATH])

    res = rule.rollback(snapshot_id, safety)
    assert res.success is True
    assert res.restored_files == [SSHD_DROPIN_PATH]
    assert res.reloaded_services == ["sshd"]


def test_sshd_T_C_uses_client_addr_as_host_and_notes_failure() -> None:
    # Verify host= matches client IP (192.0.2.42), not server hostname (srv01).
    runner_ok = _insecure_runner(user_c_stdout="pubkeyauthentication yes\n")
    ctx_ok = make_test_context(
        runner=runner_ok,
        fs=_default_fs(),
        ssh_connection="192.0.2.42 55100 198.51.100.10 22",
    )
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)
    finding_ok = rule.detect(ctx_ok)
    assert finding_ok is not None
    assert ["sshd", "-T", "-C", "user=ops,host=192.0.2.42,addr=192.0.2.42"] in runner_ok.calls
    assert not any("Match blocks were not evaluated" in n for n in finding_ok.permission_notes)

    # When `sshd -T -C` fails (e.g. non-root), emit an explicit permission note.
    runner_fail = FakeCommandRunner(
        responses={
            ("sshd", "-T"): CommandResult(
                argv=["sshd", "-T"],
                returncode=0,
                stdout=read_fixture("sshd_T_insecure.txt"),
            ),
            ("sshd", "-T", "-C", "user=ops,host=192.0.2.42,addr=192.0.2.42"): CommandResult(
                argv=["sshd", "-T", "-C", "user=ops,host=192.0.2.42,addr=192.0.2.42"],
                returncode=1,
                stderr="Could not load host key",
                permission_denied=True,
            ),
            _JOURNALCTL_CMD: CommandResult(
                argv=list(_JOURNALCTL_CMD),
                returncode=0,
                stdout=read_fixture("journalctl_ssh_24h.txt"),
            ),
        }
    )
    ctx_fail = make_test_context(
        runner=runner_fail,
        fs=_default_fs(),
        is_root=False,
        effective_user="ops",
        sudo_user=None,
        ssh_connection="192.0.2.42 55100 198.51.100.10 22",
    )
    finding_fail = rule.detect(ctx_fail)
    assert finding_fail is not None
    assert any("Match blocks were not evaluated" in n for n in finding_fail.permission_notes)


def test_preflight_resolves_ssh_connection_from_proc_ancestor_and_checks_allowusers_addr() -> None:
    # No SSH_CONNECTION in env (simulating stock sudo env_reset); value only in ancestor environ.
    fs = FakeFileSystem(
        files={
            "/etc/hostname": "srv01\n",
            SSHD_CONFIG_PATH: read_fixture("sshd_config_default.txt"),
            "/home/ops/.ssh/authorized_keys": read_fixture("authorized_keys_valid.txt"),
            "/proc/self/stat": "600 (python3) S 500 600 600 0 -1\n",
            "/proc/self/sessionid": "77\n",
            "/proc/500/stat": "500 (sudo) S 400 500 500 0 -1\n",
            "/proc/500/environ": "USER=root\x00SUDO_USER=ops\x00",
            "/proc/400/stat": "400 (bash) S 300 400 400 0 -1\n",
            "/proc/400/environ": "SSH_CONNECTION=192.0.2.42 55100 198.51.100.10 22\x00",
            "/proc/300/stat": "300 (sshd) S 1 300 300 0 -1\n",
            "/proc/1/stat": "1 (systemd) S 0 1 1 0 -1\n",
        },
        dirs={"/run/systemd/system", "/etc/ssh/sshd_config.d", "/home/ops"},
        modes={
            "/home/ops": 0o750,
            "/home/ops/.ssh": 0o700,
            "/home/ops/.ssh/authorized_keys": 0o600,
        },
        user_homes={"ops": "/home/ops"},
        user_uids={"ops": 1000, "root": 0},
    )
    runner = _insecure_runner(user_c_stdout="pubkeyauthentication yes\nallowusers ops@192.0.2.*\n")
    from wargline.core.context import SystemContext

    ctx = SystemContext.collect(
        runner=runner,
        fs=fs,
        env={"USER": "root", "SUDO_USER": "ops"},
        kernel="6.8.0",
        is_root=True,
    )
    assert ctx.host.ssh_connection == "192.0.2.42 55100 198.51.100.10 22"
    assert ctx.host.session.kind == "ssh"

    pf_ok = check_ssh_key_preflight(ctx, {"pubkeyauthentication": "yes"}, sshd_bin="sshd")
    assert pf_ok.running_over_ssh is True
    assert pf_ok.can_disable_password_auth is True
    assert ["sshd", "-T", "-C", "user=ops,host=192.0.2.42,addr=192.0.2.42"] in runner.calls

    # AllowUsers user@host must match client address (192.0.2.42), NOT server hostname (srv01).
    pf_server_host = check_ssh_key_preflight(
        ctx, {"pubkeyauthentication": "yes", "allowusers": "ops@srv01"}
    )
    assert pf_server_host.can_disable_password_auth is False
    assert pf_server_host.block_reason_key == "rules.ssh_hardening.block_reason_user_denied"

    pf_other_client = check_ssh_key_preflight(
        ctx, {"pubkeyauthentication": "yes", "allowusers": "ops@203.0.113.*"}
    )
    assert pf_other_client.can_disable_password_auth is False
    assert pf_other_client.block_reason_key == "rules.ssh_hardening.block_reason_user_denied"


def test_apply_adds_socket_activation_hint_on_missing_privsep_dir() -> None:
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)
    ctx = make_test_context(runner=_insecure_runner(), fs=_default_fs(include_valid_key=True))
    finding = rule.detect(ctx)
    assert finding is not None

    safety = FakeSafetyManager(
        validate_results={
            ("sshd", "-t"): CommandResult(
                argv=["sshd", "-t"],
                returncode=255,
                stderr="Missing privilege separation directory: /run/sshd",
            )
        }
    )
    result = rule.apply(ctx, finding, safety)
    assert result.success is False
    assert result.error is not None
    assert "socket activation" in result.error
    assert "systemctl start ssh" in result.error


def test_rollback_uses_service_name_stored_in_manifest() -> None:
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)
    safety = FakeSafetyManager()
    snapshot_id = safety.create_snapshot("ssh.hardening", [SSHD_DROPIN_PATH], service_name="ssh")

    res = rule.rollback(snapshot_id, safety)
    assert res.success is True
    assert res.reloaded_services == ["ssh"]
    # Must reload stored service directly without guessing sshd first.
    assert safety.reloaded_services == ["ssh"]


class _UnexpectedApplyError(RuntimeError):
    pass


@pytest.mark.parametrize("exc_cls", [_UnexpectedApplyError, KeyboardInterrupt])
@pytest.mark.parametrize("fail_step", ["systemd_run", "write_dropin", "sshd_t", "reload"])
def test_ssh_apply_exception_recovery_restores_disarms_marks_failed_and_unblocks_next_apply(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    exc_cls: type[BaseException],
    fail_step: str,
) -> None:
    from wargline.core.safety import LocalSafetyManager, LocalWritableFileSystem

    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    active_timers: set[str] = set()
    injected = {"raised": False}

    def handler(cmd: list[str] | tuple[str, ...]) -> CommandResult:
        argv = list(cmd)
        if argv[0] == "systemd-run":
            if fail_step == "systemd_run" and not injected["raised"]:
                injected["raised"] = True
                raise exc_cls("boom at systemd-run")
            unit_arg = next(a for a in argv if a.startswith("--unit="))
            active_timers.add(f"{unit_arg.split('=', 1)[1]}.timer")
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["systemctl", "is-active"] and len(argv) >= 3:
            if argv[2] in active_timers:
                return CommandResult(argv=argv, returncode=0, stdout="active\n")
            return CommandResult(argv=argv, returncode=3, stdout="inactive\n")
        if argv[:2] == ["systemctl", "stop"] and len(argv) >= 3:
            active_timers.discard(argv[2])
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["systemctl", "reset-failed"]:
            return CommandResult(argv=argv, returncode=0)
        if argv == ["sshd", "-t"]:
            if fail_step == "sshd_t" and not injected["raised"]:
                injected["raised"] = True
                raise exc_cls("boom at sshd -t")
            return CommandResult(argv=argv, returncode=0)
        if argv == ["sshd", "-T"]:
            fixture = (
                "sshd_T_hardened.txt" if wfs.exists(SSHD_DROPIN_PATH) else "sshd_T_insecure.txt"
            )
            return CommandResult(argv=argv, returncode=0, stdout=read_fixture(fixture))
        if argv == ["sshd", "-T", "-C", "user=ops,host=192.0.2.42,addr=192.0.2.42"]:
            return CommandResult(
                argv=argv, returncode=0, stdout=read_fixture("sshd_T_insecure.txt")
            )
        if argv[:2] == ["systemctl", "try-reload-or-restart"]:
            if fail_step == "reload" and not injected["raised"]:
                injected["raised"] = True
                raise exc_cls("boom at reload")
            return CommandResult(argv=argv, returncode=0)
        if tuple(argv) == _JOURNALCTL_CMD:
            return CommandResult(
                argv=argv, returncode=0, stdout=read_fixture("journalctl_ssh_24h.txt")
            )
        return CommandResult(argv=argv, returncode=127, not_found=True)

    runner = FakeCommandRunner(handler=handler)
    ctx = make_test_context(runner=runner, fs=_default_fs(include_valid_key=True))
    safety = LocalSafetyManager(fs=wfs, runner=runner)
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)
    finding = rule.detect(ctx)
    assert finding is not None

    if fail_step == "write_dropin":
        orig_write = safety.write_dropin

        def failing_write(path: str, content: str, mode: int = 0o644) -> None:
            if not injected["raised"]:
                injected["raised"] = True
                raise exc_cls("boom at write_dropin")
            orig_write(path, content, mode=mode)

        monkeypatch.setattr(safety, "write_dropin", failing_write)

    with pytest.raises(exc_cls):
        rule.apply(ctx, finding, safety)

    assert not wfs.exists(SSHD_DROPIN_PATH)
    assert active_timers == set()
    snapshots = safety.list_snapshots()
    assert len(snapshots) == 1
    assert snapshots[0].state == "failed"

    # Next apply must succeed without ArmedSnapshotError.
    retry_res = rule.apply(ctx, finding, safety)
    assert retry_res.success is True, retry_res.error
    assert wfs.exists(SSHD_DROPIN_PATH)


def test_ssh_preview_with_no_watchdog_still_lists_arm_step_marked_continue_if_unavailable() -> None:
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)
    ctx = make_test_context(runner=_insecure_runner(), fs=_default_fs(include_valid_key=True))
    finding = rule.detect(ctx)
    assert finding is not None

    normal = rule.preview(ctx, finding, allow_no_watchdog=False)
    no_wd = rule.preview(ctx, finding, allow_no_watchdog=True)

    assert any(argv[0] == "systemd-run" for argv in no_wd.command_argvs)
    assert any(argv[:2] == ["systemctl", "is-active"] for argv in no_wd.command_argvs)
    assert no_wd.command_argvs == normal.command_argvs
    assert any(
        cmd.startswith("systemd-run ") and "continue if unavailable" in cmd
        for cmd in no_wd.commands
    )
    assert any("continue if unavailable" in w for w in no_wd.warnings)
    assert no_wd.preview_hash != normal.preview_hash


def test_apply_checks_lock_and_armed_snapshots_before_preflight(tmp_path: Path) -> None:
    from wargline.core.safety import (
        ArmedSnapshotError,
        LocalSafetyManager,
        LocalWritableFileSystem,
    )

    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    safety = LocalSafetyManager(fs=wfs, runner=FakeCommandRunner())
    safety.create_snapshot("ssh.hardening", [SSHD_DROPIN_PATH], service_name="ssh")

    # Context intentionally lacks authorized_keys so pre-flight would otherwise fail.
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)
    ctx = make_test_context(runner=_insecure_runner(), fs=_default_fs(include_valid_key=False))
    finding = rule.detect(ctx)
    assert finding is not None

    with pytest.raises(
        ArmedSnapshotError, match=r"Refusing apply while snapshot\(s\) remain armed"
    ):
        rule.apply(ctx, finding, safety)


def test_ssh_preview_warns_when_max_auth_tries_is_lowered() -> None:
    rule = SSHHardeningRule(clock=lambda: FIXED_NOW, local_tz=UTC)

    # 1. MaxAuthTries=6 -> lowered to 3 -> preview includes IdentitiesOnly/IdentityFile warning.
    ctx_lower = make_test_context(runner=_insecure_runner(), fs=_default_fs(include_valid_key=True))
    finding_lower = rule.detect(ctx_lower)
    assert finding_lower is not None
    preview_lower = rule.preview(ctx_lower, finding_lower)
    assert any("IdentitiesOnly yes" in w and "IdentityFile" in w for w in preview_lower.warnings)

    # 2. MaxAuthTries already 3 (only X11Forwarding non-compliant) -> warning omitted.
    x11_only_stdout = (
        "permitrootlogin no\n"
        "passwordauthentication no\n"
        "kbdinteractiveauthentication no\n"
        "maxauthtries 3\n"
        "x11forwarding yes\n"
        "pubkeyauthentication yes\n"
    )
    runner_x11 = FakeCommandRunner(
        responses={
            ("sshd", "-T"): CommandResult(
                argv=["sshd", "-T"], returncode=0, stdout=x11_only_stdout
            ),
            ("sshd", "-T", "-C", "user=ops,host=192.0.2.42,addr=192.0.2.42"): CommandResult(
                argv=["sshd", "-T", "-C", "user=ops,host=192.0.2.42,addr=192.0.2.42"],
                returncode=0,
                stdout=x11_only_stdout,
            ),
            _JOURNALCTL_CMD: CommandResult(argv=list(_JOURNALCTL_CMD), returncode=0, stdout=""),
        }
    )
    ctx_x11 = make_test_context(runner=runner_x11, fs=_default_fs(include_valid_key=True))
    finding_x11 = rule.detect(ctx_x11)
    assert finding_x11 is not None
    preview_x11 = rule.preview(ctx_x11, finding_x11)
    assert not any("IdentitiesOnly yes" in w for w in preview_x11.warnings)

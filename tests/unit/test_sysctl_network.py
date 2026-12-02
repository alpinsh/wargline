from collections.abc import Sequence
from pathlib import Path

import pytest

from conftest import FakeCommandRunner, FakeFileSystem, make_test_context, read_fixture
from wargline.core.models import CommandResult
from wargline.core.safety import LocalSafetyManager, LocalWritableFileSystem
from wargline.rules.sysctl_network import (
    MANAGED_SYSCTL_TARGETS,
    SYSCTL_DROPIN_PATH,
    SysctlNetworkRule,
)

# Real Ubuntu 24.04 (procps-ng 4.0.4) sample values from the specification.
UBUNTU_RUNTIME_DEFAULTS: dict[str, str | None] = {
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.conf.all.rp_filter": "0",
    "net.ipv4.conf.default.rp_filter": "0",
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.default.accept_redirects": "1",
    "net.ipv4.conf.all.send_redirects": "1",
    "net.ipv4.conf.default.send_redirects": "1",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.conf.default.accept_source_route": "0",
    "net.ipv4.conf.all.log_martians": "0",
    "net.ipv4.conf.default.log_martians": "0",
    # IPv6 disabled on this host: real procps-ng 4.0.4 returns exit 255 + cannot stat.
    "net.ipv6.conf.all.accept_redirects": None,
    "net.ipv6.conf.default.accept_redirects": None,
    "net.ipv6.conf.all.accept_source_route": None,
    "net.ipv6.conf.default.accept_source_route": None,
}

COMPLIANT_VALUES: dict[str, str | None] = {
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.conf.all.rp_filter": "2",
    "net.ipv4.conf.default.rp_filter": "2",
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.default.accept_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.default.send_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.conf.default.accept_source_route": "0",
    "net.ipv4.conf.all.log_martians": "1",
    "net.ipv4.conf.default.log_martians": "1",
    "net.ipv6.conf.all.accept_redirects": "0",
    "net.ipv6.conf.default.accept_redirects": "0",
    "net.ipv6.conf.all.accept_source_route": "0",
    "net.ipv6.conf.default.accept_source_route": "0",
}


def _make_sysctl_runner(
    runtime: dict[str, str | None],
    *,
    wfs: LocalWritableFileSystem | None = None,
    watchdog_ok: bool = True,
    load_exit_code: int = 0,
    load_stderr: str = "",
    load_apply_before_fail: bool = False,
    verify_override: dict[str, str] | None = None,
) -> FakeCommandRunner:
    live: dict[str, str | None] = dict(runtime)
    stopped: set[str] = set()
    applied_once = {"done": False}

    def handler(cmd: Sequence[str]) -> CommandResult:
        argv = list(cmd)
        if argv == ["systemd-detect-virt", "--container"]:
            return CommandResult(argv=argv, returncode=1, stdout="none\n")
        if argv[:2] == ["sysctl", "-n"] and len(argv) == 3:
            key = argv[2]
            if applied_once["done"] and verify_override and key in verify_override:
                return CommandResult(argv=argv, returncode=0, stdout=f"{verify_override[key]}\n")
            val = live.get(key)
            if val is None:
                proc_path = "/proc/sys/" + key.replace(".", "/")
                return CommandResult(
                    argv=argv,
                    returncode=255,
                    stderr=f"sysctl: cannot stat {proc_path}: No such file or directory\n",
                )
            return CommandResult(argv=argv, returncode=0, stdout=f"{val}\n")
        if argv[:2] == ["sysctl", "-p"] and len(argv) == 3:
            applied_once["done"] = True
            if load_exit_code != 0 and not load_apply_before_fail:
                return CommandResult(argv=argv, returncode=load_exit_code, stderr=load_stderr)
            if wfs is not None and wfs.exists(argv[2]):
                text = wfs.read_bytes(argv[2]).decode("utf-8")
                out_lines: list[str] = []
                for raw in text.splitlines():
                    line = raw.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, _, v = line.partition("=")
                    k = k.strip()
                    v = v.strip()
                    if live.get(k) is None:
                        proc_path = "/proc/sys/" + k.replace(".", "/")
                        return CommandResult(
                            argv=argv,
                            returncode=1,
                            stdout="\n".join(out_lines) + ("\n" if out_lines else ""),
                            stderr=f"sysctl: cannot stat {proc_path}: No such file or directory\n",
                        )
                    live[k] = v
                    out_lines.append(f"{k} = {v}")
                if load_exit_code != 0:
                    return CommandResult(
                        argv=argv,
                        returncode=load_exit_code,
                        stdout="\n".join(out_lines) + ("\n" if out_lines else ""),
                        stderr=load_stderr,
                    )
                return CommandResult(argv=argv, returncode=0, stdout="\n".join(out_lines) + "\n")
            if load_exit_code != 0:
                return CommandResult(argv=argv, returncode=load_exit_code, stderr=load_stderr)
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["sysctl", "-w"] and len(argv) == 3:
            k, _, v = argv[2].partition("=")
            if verify_override and k in verify_override:
                applied_once["done"] = False
            live[k] = v
            return CommandResult(argv=argv, returncode=0, stdout=f"{k} = {v}\n")
        if argv[0] == "systemd-run":
            if watchdog_ok:
                return CommandResult(argv=argv, returncode=0)
            return CommandResult(argv=argv, returncode=1, stderr="systemd unavailable")
        if argv[:2] == ["systemctl", "stop"] and len(argv) >= 3:
            stopped.add(argv[2])
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["systemctl", "reset-failed"]:
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["systemctl", "is-active"] and len(argv) >= 3:
            if not watchdog_ok or argv[2].endswith(".service") or argv[2] in stopped:
                return CommandResult(argv=argv, returncode=3, stdout="inactive\n")
            return CommandResult(argv=argv, returncode=0, stdout="active\n")
        return CommandResult(argv=argv, returncode=127, not_found=True)

    return FakeCommandRunner(handler=handler)


def test_detect_uses_runtime_values_even_when_file_says_compliant() -> None:
    # Real Ubuntu file says rp_filter=2 while runtime sysctl -n reports 0.
    fs = FakeFileSystem(
        files={
            "/etc/sysctl.d/10-network-security.conf": read_fixture(
                "sysctl_10_network_security.conf"
            ),
            "/etc/sysctl.d/99-sysctl.conf": "",
            "/etc/sysctl.d/README.sysctl": "README\n",
            "/usr/lib/sysctl.d/50-pid-max.conf": "kernel.pid_max = 4194304\n",
            "/usr/lib/sysctl.d/99-protect-links.conf": "fs.protected_symlinks = 1\n",
        }
    )
    runner = _make_sysctl_runner(UBUNTU_RUNTIME_DEFAULTS)
    ctx = make_test_context(runner=runner, fs=fs)

    rule = SysctlNetworkRule()
    finding = rule.detect(ctx)
    assert finding is not None
    assert finding.rule_id == "system.sysctl_network"
    assert finding.layer == "system"
    assert finding.mitre_attack == ["T1498", "T1557"]
    assert finding.requires_deadman_switch is True

    non_compliant_keys = {item["key"] for item in finding.metadata["non_compliant"]}
    assert "net.ipv4.conf.all.rp_filter" in non_compliant_keys
    assert "net.ipv4.conf.default.rp_filter" in non_compliant_keys
    assert "net.ipv4.conf.default.accept_redirects" in non_compliant_keys
    assert "net.ipv4.conf.all.send_redirects" in non_compliant_keys
    assert "net.ipv4.conf.all.log_martians" in non_compliant_keys
    assert "net.ipv4.tcp_syncookies" not in non_compliant_keys

    # Missing IPv6 keys must be skipped with notes, never reported as non-compliant findings.
    assert "net.ipv6.conf.all.accept_redirects" not in non_compliant_keys
    assert "net.ipv6.conf.all.accept_redirects" in finding.metadata["skipped_keys"]
    assert any("net.ipv6.conf.all.accept_redirects" in note for note in finding.permission_notes)

    explanation = rule.explain(finding)
    assert explanation.title == "Kernel network sysctl hardening"
    assert "net.ipv4.conf.all.rp_filter=0 -> 1 or 2" in explanation.evidence_summary


def test_rp_filter_1_and_2_are_both_compliant_and_missing_ipv6_is_skipped() -> None:
    rule = SysctlNetworkRule()

    # rp_filter = 1 (strict) with missing IPv6 keys -> compliant (no finding).
    strict_no_ipv6 = dict(COMPLIANT_VALUES)
    strict_no_ipv6["net.ipv4.conf.all.rp_filter"] = "1"
    strict_no_ipv6["net.ipv4.conf.default.rp_filter"] = "1"
    strict_no_ipv6["net.ipv6.conf.all.accept_redirects"] = None
    strict_no_ipv6["net.ipv6.conf.default.accept_redirects"] = None
    strict_no_ipv6["net.ipv6.conf.all.accept_source_route"] = None
    strict_no_ipv6["net.ipv6.conf.default.accept_source_route"] = None

    ctx_strict = make_test_context(runner=_make_sysctl_runner(strict_no_ipv6))
    assert rule.detect(ctx_strict) is None

    # rp_filter = 2 (loose) -> compliant (no finding).
    ctx_loose = make_test_context(runner=_make_sysctl_runner(COMPLIANT_VALUES))
    assert rule.detect(ctx_loose) is None


def test_per_interface_overrides_are_evidence_only() -> None:
    rule = SysctlNetworkRule()

    # Compliant all/default with non-effective per-interface values -> NO finding.
    fs_iface = FakeFileSystem(
        files={
            "/proc/sys/net/ipv4/conf/eth0/rp_filter": "0\n",
            "/proc/sys/net/ipv4/conf/eth0/accept_redirects": "1\n",
            "/proc/sys/net/ipv4/conf/eth0/forwarding": "1\n",
            "/proc/sys/net/ipv4/conf/eth0/accept_source_route": "1\n",
            "/proc/sys/net/ipv4/conf/lo/rp_filter": "0\n",
        }
    )
    ctx_ok = make_test_context(runner=_make_sysctl_runner(COMPLIANT_VALUES), fs=fs_iface)
    assert rule.detect(ctx_ok) is None

    # When all/default has a finding, non-effective overrides stay evidence-only (lo excluded).
    ctx_bad = make_test_context(runner=_make_sysctl_runner(UBUNTU_RUNTIME_DEFAULTS), fs=fs_iface)
    finding = rule.detect(ctx_bad)
    assert finding is not None
    overrides = finding.metadata["per_interface_overrides"]
    assert "net.ipv4.conf.eth0.accept_redirects=1" in overrides
    assert "net.ipv4.conf.eth0.accept_source_route=1" in overrides
    assert not any(".lo." in item for item in overrides)
    assert any(ev.label == "per_interface_overrides" for ev in finding.evidence)


def test_later_sorting_sysctl_file_blocks_preview_and_etc_wins_same_name() -> None:
    rule = SysctlNetworkRule()

    # 1. File sorting after 99-wargline.conf in /usr/lib/sysctl.d blocks and names the file.
    fs_blocked = FakeFileSystem(
        files={
            "/etc/sysctl.d/99-sysctl.conf": "net.ipv4.conf.all.rp_filter = 0\n",
            "/usr/lib/sysctl.d/99-z-override.conf": "net.ipv4.conf.all.rp_filter = 0\n",
        }
    )
    ctx_blocked = make_test_context(
        runner=_make_sysctl_runner(UBUNTU_RUNTIME_DEFAULTS), fs=fs_blocked
    )
    finding = rule.detect(ctx_blocked)
    assert finding is not None
    preview = rule.preview(ctx_blocked, finding)
    assert preview.blocked is True
    assert preview.block_reason is not None
    assert "/usr/lib/sysctl.d/99-z-override.conf" in preview.block_reason
    # 99-sysctl.conf sorts before 99-wargline.conf and must not be blamed.
    assert "99-sysctl.conf" not in preview.block_reason

    # 2. Same filename in /etc/sysctl.d shadows /usr/lib/sysctl.d (no managed key -> unblocked).
    fs_shadowed = FakeFileSystem(
        files={
            "/etc/sysctl.d/99-z-override.conf": "# empty override in /etc\n",
            "/usr/lib/sysctl.d/99-z-override.conf": "net.ipv4.conf.all.rp_filter = 0\n",
        }
    )
    ctx_shadowed = make_test_context(
        runner=_make_sysctl_runner(UBUNTU_RUNTIME_DEFAULTS), fs=fs_shadowed
    )
    finding_shadowed = rule.detect(ctx_shadowed)
    assert finding_shadowed is not None
    preview_shadowed = rule.preview(ctx_shadowed, finding_shadowed)
    assert preview_shadowed.blocked is False


def test_dropin_excludes_missing_keys_writes_rp_filter_2_and_never_touches_forwarding(
    tmp_path: Path,
) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    runner = _make_sysctl_runner(UBUNTU_RUNTIME_DEFAULTS, wfs=wfs)
    ctx = make_test_context(runner=runner)
    safety = LocalSafetyManager(fs=wfs, runner=runner)

    rule = SysctlNetworkRule()
    finding = rule.detect(ctx)
    assert finding is not None

    preview = rule.preview(ctx, finding, safety=safety, watchdog_timeout=45)
    assert preview.blocked is False
    assert preview.file_operations[0].path == SYSCTL_DROPIN_PATH
    assert preview.file_operations[0].mode == 0o644
    # Same plan format as SSH: watchdog arm/verify + sysctl -p + sysctl -n per present key.
    assert any(
        argv[0] == "systemd-run" and "--on-active=45s" in argv for argv in preview.command_argvs
    )
    assert any(argv[:2] == ["systemctl", "is-active"] for argv in preview.command_argvs)
    assert ["sysctl", "-p", SYSCTL_DROPIN_PATH] in preview.command_argvs
    assert ["sysctl", "-n", "net.ipv4.conf.all.rp_filter"] in preview.command_argvs
    assert ["sysctl", "-n", "net.ipv6.conf.all.accept_redirects"] not in preview.command_argvs

    # Apply and verify drop-in contents and runtime state.
    apply_res = rule.apply(ctx, finding, safety, watchdog_timeout=45)
    assert apply_res.success is True, apply_res.error
    assert apply_res.snapshot_id is not None
    assert apply_res.watchdog_unit is not None

    dropin_text = wfs.read_bytes(SYSCTL_DROPIN_PATH).decode("utf-8")
    assert "net.ipv4.conf.all.rp_filter = 2" in dropin_text
    assert "net.ipv4.conf.default.rp_filter = 2" in dropin_text
    assert "net.ipv4.conf.all.log_martians = 1" in dropin_text
    assert "net.ipv4.conf.all.send_redirects = 0" in dropin_text
    assert "net.ipv6.conf.all.accept_redirects" not in dropin_text
    assert "net.ipv6.conf.default.accept_source_route" not in dropin_text

    # Rollback restores drop-in removal and reverts runtime values.
    rb_res = rule.rollback(apply_res.snapshot_id, safety)
    assert rb_res.success is True, rb_res.error
    assert not wfs.exists(SYSCTL_DROPIN_PATH)
    assert ["sysctl", "-w", "net.ipv4.conf.all.rp_filter=0"] in runner.calls

    # Never read, modify, or write ip_forward / forwarding in drop-in or any argv.
    assert "ip_forward" not in dropin_text
    assert "forwarding" not in dropin_text
    for argv in [*preview.command_argvs, *runner.calls]:
        joined = " ".join(argv)
        assert "ip_forward" not in joined
        assert "forwarding" not in joined
    for target in MANAGED_SYSCTL_TARGETS:
        assert "ip_forward" not in target.key
        assert "forwarding" not in target.key


def test_apply_verify_failure_restores_files_and_runtime_values(tmp_path: Path) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    # Simulate sysctl -p succeeding while sysctl -n reports a mismatch on log_martians.
    runner = _make_sysctl_runner(
        UBUNTU_RUNTIME_DEFAULTS,
        wfs=wfs,
        verify_override={"net.ipv4.conf.all.log_martians": "0"},
    )
    ctx = make_test_context(runner=runner)
    safety = LocalSafetyManager(fs=wfs, runner=runner)

    rule = SysctlNetworkRule()
    finding = rule.detect(ctx)
    assert finding is not None

    res = rule.apply(ctx, finding, safety)
    assert res.success is False
    assert res.error is not None
    assert "net.ipv4.conf.all.log_martians" in res.error
    assert res.snapshot_id is not None

    # Drop-in was removed and previous runtime values were written back.
    assert not wfs.exists(SYSCTL_DROPIN_PATH)
    assert ["sysctl", "-w", "net.ipv4.conf.all.rp_filter=0"] in runner.calls
    assert ["sysctl", "-w", "net.ipv4.conf.all.log_martians=0"] in runner.calls
    assert safety.load_snapshot(res.snapshot_id).state == "rolled_back"


def test_apply_load_failure_restores_files_and_runtime_values(tmp_path: Path) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    runner = _make_sysctl_runner(
        UBUNTU_RUNTIME_DEFAULTS,
        wfs=wfs,
        load_exit_code=1,
        load_stderr=(
            "sysctl: cannot stat /proc/sys/net/ipv6/conf/all/accept_redirects: "
            "No such file or directory\n"
        ),
    )
    ctx = make_test_context(runner=runner)
    safety = LocalSafetyManager(fs=wfs, runner=runner)

    rule = SysctlNetworkRule()
    finding = rule.detect(ctx)
    assert finding is not None

    res = rule.apply(ctx, finding, safety)
    assert res.success is False
    assert res.snapshot_id is not None
    assert not wfs.exists(SYSCTL_DROPIN_PATH)
    assert ["sysctl", "-w", "net.ipv4.conf.all.rp_filter=0"] in runner.calls
    assert safety.load_snapshot(res.snapshot_id).state == "rolled_back"


def test_apply_load_nonzero_after_writing_keys_restores_files_and_runtime_values(
    tmp_path: Path,
) -> None:
    # Pre-existing drop-in file plus a sysctl -p invocation that mutates every present
    # runtime key before returning non-zero. If the load_res.returncode != 0 branch were
    # removed, post-apply sysctl -n checks would all match and apply would falsely succeed.
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    original_dropin = "# pre-existing local drop-in\nnet.ipv4.tcp_syncookies = 1\n"
    wfs.mkdir("/etc/sysctl.d", mode=0o755)
    wfs.atomic_write_bytes(SYSCTL_DROPIN_PATH, original_dropin.encode("utf-8"), mode=0o644)

    fs = FakeFileSystem(files={SYSCTL_DROPIN_PATH: original_dropin})
    runner = _make_sysctl_runner(
        UBUNTU_RUNTIME_DEFAULTS,
        wfs=wfs,
        load_exit_code=1,
        load_stderr="sysctl: setting key failed with exit 1\n",
        load_apply_before_fail=True,
    )
    ctx = make_test_context(runner=runner, fs=fs)
    safety = LocalSafetyManager(fs=wfs, runner=runner)

    rule = SysctlNetworkRule()
    finding = rule.detect(ctx)
    assert finding is not None

    calls_before_apply = len(runner.calls)
    res = rule.apply(ctx, finding, safety)
    assert res.success is False
    assert res.snapshot_id is not None
    assert res.error is not None
    assert "sysctl -p" in res.error
    assert "setting key failed" in res.error

    # Post-apply sysctl -n verification must not run once sysctl -p fails (only
    # restore_snapshot's sysctl -w / readback runs afterwards).
    apply_calls = runner.calls[calls_before_apply:]
    assert not any(cmd.startswith("sysctl -n ") for cmd in res.executed_commands)
    assert res.executed_commands[-1] == f"sysctl -p {SYSCTL_DROPIN_PATH}"

    # Original file content and previous runtime kernel values must both be restored.
    assert wfs.read_bytes(SYSCTL_DROPIN_PATH).decode("utf-8") == original_dropin
    assert ["sysctl", "-w", "net.ipv4.conf.all.rp_filter=0"] in apply_calls
    assert ["sysctl", "-w", "net.ipv4.conf.all.log_martians=0"] in apply_calls
    assert runner.run(["sysctl", "-n", "net.ipv4.conf.all.rp_filter"]).stdout.strip() == "0"
    assert runner.run(["sysctl", "-n", "net.ipv4.conf.all.log_martians"]).stdout.strip() == "0"
    assert safety.load_snapshot(res.snapshot_id).state == "rolled_back"


def test_apply_refuses_when_watchdog_cannot_be_armed_unless_overridden(tmp_path: Path) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    runner = _make_sysctl_runner(UBUNTU_RUNTIME_DEFAULTS, wfs=wfs, watchdog_ok=False)
    ctx = make_test_context(runner=runner)
    safety = LocalSafetyManager(fs=wfs, runner=runner)

    rule = SysctlNetworkRule()
    finding = rule.detect(ctx)
    assert finding is not None

    refused = rule.apply(ctx, finding, safety, allow_no_watchdog=False)
    assert refused.success is False
    assert refused.error is not None
    assert "Dead-man's switch" in refused.error
    assert not wfs.exists(SYSCTL_DROPIN_PATH)
    assert ["sysctl", "-p", SYSCTL_DROPIN_PATH] not in runner.calls

    allowed = rule.apply(ctx, finding, safety, allow_no_watchdog=True)
    assert allowed.success is True, allowed.error
    assert allowed.watchdog_unit is None
    assert wfs.exists(SYSCTL_DROPIN_PATH)


def test_container_detection_runs_but_refuses_apply(tmp_path: Path) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    fs = FakeFileSystem(
        files={
            "/.dockerenv": "",
            "/proc/mounts": "proc /proc/sys proc ro,nosuid,nodev,noexec,relatime 0 0\n",
        }
    )
    runner = _make_sysctl_runner(UBUNTU_RUNTIME_DEFAULTS, wfs=wfs)
    ctx = make_test_context(runner=runner, fs=fs)
    safety = LocalSafetyManager(fs=wfs, runner=runner)

    rule = SysctlNetworkRule()
    finding = rule.detect(ctx)
    assert finding is not None
    assert finding.metadata["is_container"] is True

    preview = rule.preview(ctx, finding, safety=safety)
    assert preview.blocked is True
    assert preview.block_reason is not None
    assert "container" in preview.block_reason.lower()

    res = rule.apply(ctx, finding, safety)
    assert res.success is False
    assert res.error is not None
    assert "container" in res.error.lower()
    assert not wfs.exists(SYSCTL_DROPIN_PATH)
    assert ["sysctl", "-p", SYSCTL_DROPIN_PATH] not in runner.calls


class _UnexpectedSysctlError(RuntimeError):
    pass


@pytest.mark.parametrize("exc_cls", [_UnexpectedSysctlError, KeyboardInterrupt])
@pytest.mark.parametrize("fail_step", ["systemd_run", "write_dropin", "sysctl_p", "verify_n"])
def test_sysctl_apply_exception_recovery_restores_files_runtime_disarms_and_unblocks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    exc_cls: type[BaseException],
    fail_step: str,
) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    live: dict[str, str | None] = dict(UBUNTU_RUNTIME_DEFAULTS)
    active_timers: set[str] = set()
    injected = {"raised": False}
    in_apply = {"active": False}

    def handler(cmd: Sequence[str]) -> CommandResult:
        argv = list(cmd)
        if argv == ["systemd-detect-virt", "--container"]:
            return CommandResult(argv=argv, returncode=1, stdout="none\n")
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
        if argv[:2] == ["sysctl", "-p"] and len(argv) == 3:
            if wfs.exists(argv[2]):
                for raw in wfs.read_bytes(argv[2]).decode("utf-8").splitlines():
                    line = raw.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, _, v = line.partition("=")
                    live[k.strip()] = v.strip()
            if fail_step == "sysctl_p" and not injected["raised"]:
                injected["raised"] = True
                raise exc_cls("boom at sysctl -p")
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["sysctl", "-n"] and len(argv) == 3:
            if fail_step == "verify_n" and in_apply["active"] and not injected["raised"]:
                injected["raised"] = True
                raise exc_cls("boom at sysctl -n verify")
            val = live.get(argv[2])
            if val is None:
                proc_path = "/proc/sys/" + argv[2].replace(".", "/")
                return CommandResult(
                    argv=argv,
                    returncode=255,
                    stderr=f"sysctl: cannot stat {proc_path}: No such file or directory\n",
                )
            return CommandResult(argv=argv, returncode=0, stdout=f"{val}\n")
        if argv[:2] == ["sysctl", "-w"] and len(argv) == 3:
            k, _, v = argv[2].partition("=")
            live[k] = v
            return CommandResult(argv=argv, returncode=0, stdout=f"{k} = {v}\n")
        return CommandResult(argv=argv, returncode=127, not_found=True)

    runner = FakeCommandRunner(handler=handler)
    ctx = make_test_context(runner=runner)
    safety = LocalSafetyManager(fs=wfs, runner=runner)
    rule = SysctlNetworkRule()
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

    in_apply["active"] = True
    with pytest.raises(exc_cls):
        rule.apply(ctx, finding, safety)
    in_apply["active"] = False

    assert not wfs.exists(SYSCTL_DROPIN_PATH)
    assert active_timers == set()
    assert live["net.ipv4.conf.all.rp_filter"] == "0"
    assert live["net.ipv4.conf.all.log_martians"] == "0"
    snapshots = safety.list_snapshots()
    assert len(snapshots) == 1
    assert snapshots[0].state == "failed"

    # Next apply must succeed without ArmedSnapshotError.
    retry_res = rule.apply(ctx, finding, safety)
    assert retry_res.success is True, retry_res.error
    assert wfs.exists(SYSCTL_DROPIN_PATH)
    assert live["net.ipv4.conf.all.rp_filter"] == "2"


def test_sysctl_preview_with_no_watchdog_lists_arm_step_marked_continue_if_unavailable() -> None:
    runner = _make_sysctl_runner(UBUNTU_RUNTIME_DEFAULTS)
    ctx = make_test_context(runner=runner)
    rule = SysctlNetworkRule()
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


def test_sysctl_apply_checks_armed_snapshots_before_container_preflight(tmp_path: Path) -> None:
    from wargline.core.safety import ArmedSnapshotError

    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    fs = FakeFileSystem(files={"/.dockerenv": ""})
    runner = _make_sysctl_runner(UBUNTU_RUNTIME_DEFAULTS, wfs=wfs)
    ctx = make_test_context(runner=runner, fs=fs)
    safety = LocalSafetyManager(fs=wfs, runner=runner)
    safety.create_snapshot("system.sysctl_network", [SYSCTL_DROPIN_PATH])

    rule = SysctlNetworkRule()
    finding = rule.detect(ctx)
    assert finding is not None

    with pytest.raises(
        ArmedSnapshotError, match=r"Refusing apply while snapshot\(s\) remain armed"
    ):
        rule.apply(ctx, finding, safety)


def test_sysctl_related_paths_lists_only_non_compliant_key_files_and_dropin() -> None:
    fs = FakeFileSystem(
        files={
            "/etc/sysctl.conf": "# default comments only\nkernel.printk = 3 4 1 3\n",
            "/etc/sysctl.d/10-bufferbloat.conf": "net.core.default_qdisc = fq_codel\n",
            "/etc/sysctl.d/10-console-messages.conf": "kernel.printk = 4 4 1 7\n",
            "/etc/sysctl.d/10-ipv6-privacy.conf": "net.ipv6.conf.all.use_tempaddr = 2\n",
            "/etc/sysctl.d/10-network-security.conf": read_fixture(
                "sysctl_10_network_security.conf"
            ),
            # Sets only an already-compliant managed key (tcp_syncookies=1).
            "/etc/sysctl.d/20-syncookies.conf": "net.ipv4.tcp_syncookies = 1\n",
            # Sets a non-compliant managed key (send_redirects=1).
            "/etc/sysctl.d/30-redirects.conf": "net.ipv4.conf.all.send_redirects = 1\n",
            "/usr/lib/sysctl.d/50-pid-max.conf": "kernel.pid_max = 4194304\n",
        }
    )
    runner = _make_sysctl_runner(UBUNTU_RUNTIME_DEFAULTS)
    ctx = make_test_context(runner=runner, fs=fs)

    finding = SysctlNetworkRule().detect(ctx)
    assert finding is not None
    assert finding.related_paths == [
        "/etc/sysctl.d/10-network-security.conf",
        "/etc/sysctl.d/30-redirects.conf",
        SYSCTL_DROPIN_PATH,
    ]


def test_sysctl_effective_values_per_key_semantics() -> None:
    rule = SysctlNetworkRule()

    # 1. eth0 send_redirects=1 with all=0 is a finding (OR semantics).
    fs_send = FakeFileSystem(
        files={
            "/proc/sys/net/ipv4/conf/eth0/send_redirects": "1\n",
            "/proc/sys/net/ipv4/conf/lo/send_redirects": "1\n",
        }
    )
    f_send = rule.detect(
        make_test_context(runner=_make_sysctl_runner(COMPLIANT_VALUES), fs=fs_send)
    )
    assert f_send is not None
    assert "send_redirects on eth0" in f_send.summary
    assert any("send_redirects on eth0" in ev.label for ev in f_send.evidence)
    assert "lo" not in f_send.summary

    # 2. log_martians all=1 with eth0=0 is compliant (OR semantics).
    fs_martians = FakeFileSystem(files={"/proc/sys/net/ipv4/conf/eth0/log_martians": "0\n"})
    assert (
        rule.detect(make_test_context(runner=_make_sysctl_runner(COMPLIANT_VALUES), fs=fs_martians))
        is None
    )

    # 3. accept_source_route all=0 with eth0=1 is compliant (AND semantics).
    fs_src = FakeFileSystem(files={"/proc/sys/net/ipv4/conf/eth0/accept_source_route": "1\n"})
    assert (
        rule.detect(make_test_context(runner=_make_sysctl_runner(COMPLIANT_VALUES), fs=fs_src))
        is None
    )

    # 4. IPv4 accept_redirects all=0, eth0=1: finding if forwarding=0, compliant if forwarding=1.
    fs_redir_nofwd = FakeFileSystem(
        files={
            "/proc/sys/net/ipv4/conf/eth0/accept_redirects": "1\n",
            "/proc/sys/net/ipv4/conf/eth0/forwarding": "0\n",
        }
    )
    f_redir = rule.detect(
        make_test_context(runner=_make_sysctl_runner(COMPLIANT_VALUES), fs=fs_redir_nofwd)
    )
    assert f_redir is not None
    assert "accept_redirects on eth0" in f_redir.summary

    fs_redir_fwd = FakeFileSystem(
        files={
            "/proc/sys/net/ipv4/conf/eth0/accept_redirects": "1\n",
            "/proc/sys/net/ipv4/conf/eth0/forwarding": "1\n",
        }
    )
    assert (
        rule.detect(
            make_test_context(runner=_make_sysctl_runner(COMPLIANT_VALUES), fs=fs_redir_fwd)
        )
        is None
    )

    # 5. IPv6 eth0 accept_redirects=1 with all=0 is a finding (interface value alone).
    fs_v6 = FakeFileSystem(files={"/proc/sys/net/ipv6/conf/eth0/accept_redirects": "1\n"})
    f_v6 = rule.detect(make_test_context(runner=_make_sysctl_runner(COMPLIANT_VALUES), fs=fs_v6))
    assert f_v6 is not None
    assert "accept_redirects on eth0" in f_v6.summary

    # 6. rp_filter all=2 eth0=0 is compliant (max), both 0 is a finding.
    fs_rp = FakeFileSystem(files={"/proc/sys/net/ipv4/conf/eth0/rp_filter": "0\n"})
    assert (
        rule.detect(make_test_context(runner=_make_sysctl_runner(COMPLIANT_VALUES), fs=fs_rp))
        is None
    )
    both_zero = dict(COMPLIANT_VALUES)
    both_zero["net.ipv4.conf.all.rp_filter"] = "0"
    f_rp_zero = rule.detect(make_test_context(runner=_make_sysctl_runner(both_zero), fs=fs_rp))
    assert f_rp_zero is not None
    assert "rp_filter on eth0" in f_rp_zero.summary

    # 7. Host with only lo behaves as before (compliant when all/default are compliant).
    fs_lo_only = FakeFileSystem(
        files={
            "/proc/sys/net/ipv4/conf/lo/send_redirects": "1\n",
            "/proc/sys/net/ipv4/conf/lo/accept_redirects": "1\n",
            "/proc/sys/net/ipv6/conf/lo/accept_redirects": "1\n",
        }
    )
    assert (
        rule.detect(make_test_context(runner=_make_sysctl_runner(COMPLIANT_VALUES), fs=fs_lo_only))
        is None
    )


def test_sysctl_apply_preview_and_rollback_non_virtual_vs_virtual_interfaces(
    tmp_path: Path,
) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    runtime = dict(COMPLIANT_VALUES)
    runtime["net/ipv4/conf/eth0/send_redirects"] = "1"
    runtime["net/ipv4/conf/docker0/send_redirects"] = "1"
    runtime["net/ipv6/conf/eth0/accept_redirects"] = "1"

    fs = FakeFileSystem(
        files={
            "/proc/sys/net/ipv4/conf/eth0/send_redirects": "1\n",
            "/proc/sys/net/ipv4/conf/docker0/send_redirects": "1\n",
            "/proc/sys/net/ipv6/conf/eth0/accept_redirects": "1\n",
        },
        dirs={"/sys/devices/virtual/net/docker0"},
    )
    runner = _make_sysctl_runner(runtime, wfs=wfs)
    ctx = make_test_context(runner=runner, fs=fs)
    safety = LocalSafetyManager(fs=wfs, runner=runner)

    rule = SysctlNetworkRule()
    finding = rule.detect(ctx)
    assert finding is not None

    preview = rule.preview(ctx, finding, safety=safety)
    assert preview.blocked is False
    diff_text = preview.file_diffs[0].unified_diff
    assert "+net/ipv4/conf/eth0/send_redirects = 0" in diff_text
    assert "+net/ipv6/conf/eth0/accept_redirects = 0" in diff_text
    assert "docker0" not in diff_text
    assert ["sysctl", "-w", "net/ipv4/conf/docker0/send_redirects=0"] in preview.command_argvs
    assert any("sysctl -w net/ipv4/conf/docker0/send_redirects=0" in c for c in preview.commands)

    # Preview hash must cover both per-interface file lines and virtual runtime-only commands.
    fs_no_docker = FakeFileSystem(
        files={
            "/proc/sys/net/ipv4/conf/eth0/send_redirects": "1\n",
            "/proc/sys/net/ipv6/conf/eth0/accept_redirects": "1\n",
        }
    )
    ctx_no_docker = make_test_context(runner=_make_sysctl_runner(runtime, wfs=wfs), fs=fs_no_docker)
    finding_no_docker = rule.detect(ctx_no_docker)
    assert finding_no_docker is not None
    preview_no_docker = rule.preview(ctx_no_docker, finding_no_docker, safety=safety)
    assert preview.preview_hash != preview_no_docker.preview_hash

    apply_res = rule.apply(ctx, finding, safety)
    assert apply_res.success is True, apply_res.error
    assert apply_res.snapshot_id is not None

    dropin_text = wfs.read_bytes(SYSCTL_DROPIN_PATH).decode("utf-8")
    assert "net/ipv4/conf/eth0/send_redirects = 0" in dropin_text
    assert "net/ipv6/conf/eth0/accept_redirects = 0" in dropin_text
    assert "docker0" not in dropin_text
    assert ["sysctl", "-w", "net/ipv4/conf/docker0/send_redirects=0"] in runner.calls

    manifest = safety.load_snapshot(apply_res.snapshot_id)
    assert manifest.runtime_values["net/ipv4/conf/eth0/send_redirects"] == "1"
    assert manifest.runtime_values["net/ipv4/conf/docker0/send_redirects"] == "1"
    assert manifest.runtime_values["net/ipv6/conf/eth0/accept_redirects"] == "1"

    # Rollback restores both non-virtual and virtual per-interface values.
    rb_res = rule.rollback(apply_res.snapshot_id, safety)
    assert rb_res.success is True, rb_res.error
    assert not wfs.exists(SYSCTL_DROPIN_PATH)
    assert ["sysctl", "-w", "net/ipv4/conf/eth0/send_redirects=1"] in runner.calls
    assert ["sysctl", "-w", "net/ipv4/conf/docker0/send_redirects=1"] in runner.calls
    assert ["sysctl", "-w", "net/ipv6/conf/eth0/accept_redirects=1"] in runner.calls


def test_sysctl_apply_effective_verification_failure_restores(tmp_path: Path) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    runtime = dict(COMPLIANT_VALUES)
    runtime["net/ipv4/conf/eth0/send_redirects"] = "1"
    runtime["net/ipv4/conf/docker0/send_redirects"] = "1"

    fs = FakeFileSystem(
        files={
            "/proc/sys/net/ipv4/conf/eth0/send_redirects": "1\n",
            "/proc/sys/net/ipv4/conf/docker0/send_redirects": "1\n",
        },
        dirs={"/sys/devices/virtual/net/docker0"},
    )
    runner = _make_sysctl_runner(
        runtime,
        wfs=wfs,
        verify_override={"net/ipv4/conf/eth0/send_redirects": "1"},
    )
    ctx = make_test_context(runner=runner, fs=fs)
    safety = LocalSafetyManager(fs=wfs, runner=runner)

    rule = SysctlNetworkRule()
    finding = rule.detect(ctx)
    assert finding is not None

    res = rule.apply(ctx, finding, safety)
    assert res.success is False
    assert res.error is not None
    assert "send_redirects" in res.error
    assert res.snapshot_id is not None
    assert not wfs.exists(SYSCTL_DROPIN_PATH)
    assert ["sysctl", "-w", "net/ipv4/conf/docker0/send_redirects=1"] in runner.calls
    assert safety.load_snapshot(res.snapshot_id).state == "rolled_back"


def test_sysctl_dotted_interface_names_use_slash_form_and_reject_dot_form(
    tmp_path: Path,
) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)

    # Map real /proc/sys paths -> current values; simulate procps sysctl separator rules:
    # if a key contains '/', '/' is the path separator (dots stay literal);
    # otherwise '.' is the path separator (so dotted iface names fail with cannot stat).
    proc_values: dict[str, str] = {
        f"/proc/sys/{k.replace('.', '/')}": v for k, v in COMPLIANT_VALUES.items() if v is not None
    }
    proc_values["/proc/sys/net/ipv4/conf/eth0.100/send_redirects"] = "1"
    proc_values["/proc/sys/net/ipv4/conf/ens3.20/send_redirects"] = "1"

    def _to_proc_path(key: str) -> str:
        rel = key if "/" in key else key.replace(".", "/")
        return f"/proc/sys/{rel}"

    def _strict_sysctl_handler(cmd: Sequence[str]) -> CommandResult:
        argv = list(cmd)
        if argv == ["systemd-detect-virt", "--container"]:
            return CommandResult(argv=argv, returncode=1, stdout="none\n")
        if argv[0] == "systemd-run":
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["systemctl", "is-active"]:
            return CommandResult(argv=argv, returncode=0, stdout="active\n")
        if argv[:2] in (["systemctl", "stop"], ["systemctl", "reset-failed"]):
            return CommandResult(argv=argv, returncode=0)
        if argv[:2] == ["sysctl", "-n"] and len(argv) == 3:
            proc_p = _to_proc_path(argv[2])
            if proc_p not in proc_values:
                return CommandResult(
                    argv=argv,
                    returncode=255,
                    stderr=f"sysctl: cannot stat {proc_p}: No such file or directory\n",
                )
            return CommandResult(argv=argv, returncode=0, stdout=f"{proc_values[proc_p]}\n")
        if argv[:2] == ["sysctl", "-w"] and len(argv) == 3:
            key, _, val = argv[2].partition("=")
            proc_p = _to_proc_path(key.strip())
            if proc_p not in proc_values:
                return CommandResult(
                    argv=argv,
                    returncode=255,
                    stderr=f"sysctl: cannot stat {proc_p}: No such file or directory\n",
                )
            proc_values[proc_p] = val.strip()
            return CommandResult(argv=argv, returncode=0, stdout=f"{key} = {val}\n")
        if argv[:2] == ["sysctl", "-p"] and len(argv) == 3:
            if not wfs.exists(argv[2]):
                return CommandResult(argv=argv, returncode=1, stderr="missing drop-in\n")
            for raw in wfs.read_bytes(argv[2]).decode("utf-8").splitlines():
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, _, v = line.partition("=")
                proc_p = _to_proc_path(k.strip())
                if proc_p not in proc_values:
                    return CommandResult(
                        argv=argv,
                        returncode=255,
                        stderr=f"sysctl: cannot stat {proc_p}: No such file or directory\n",
                    )
                proc_values[proc_p] = v.strip()
            return CommandResult(argv=argv, returncode=0)
        return CommandResult(argv=argv, returncode=127, not_found=True)

    fs = FakeFileSystem(
        files={
            "/proc/sys/net/ipv4/conf/eth0.100/send_redirects": "1\n",
            "/proc/sys/net/ipv4/conf/ens3.20/send_redirects": "1\n",
        },
        dirs={"/sys/devices/virtual/net/eth0.100"},
    )
    runner = FakeCommandRunner(handler=_strict_sysctl_handler)
    ctx = make_test_context(runner=runner, fs=fs)
    safety = LocalSafetyManager(fs=wfs, runner=runner)

    rule = SysctlNetworkRule()
    finding = rule.detect(ctx)
    assert finding is not None
    assert "send_redirects on eth0.100" in finding.summary
    assert "send_redirects on ens3.20" in finding.summary

    preview = rule.preview(ctx, finding, safety=safety)
    assert preview.blocked is False
    diff_text = preview.file_diffs[0].unified_diff
    assert "+net/ipv4/conf/ens3.20/send_redirects = 0" in diff_text
    assert "eth0.100" not in diff_text
    assert ["sysctl", "-w", "net/ipv4/conf/eth0.100/send_redirects=0"] in preview.command_argvs

    apply_res = rule.apply(ctx, finding, safety)
    assert apply_res.success is True, apply_res.error
    assert apply_res.snapshot_id is not None

    dropin_text = wfs.read_bytes(SYSCTL_DROPIN_PATH).decode("utf-8")
    assert "net/ipv4/conf/ens3.20/send_redirects = 0" in dropin_text
    assert "eth0.100" not in dropin_text
    # Base all/default keys remain in dot form.
    assert "net.ipv4.conf.all.send_redirects = 0" in dropin_text
    assert proc_values["/proc/sys/net/ipv4/conf/ens3.20/send_redirects"] == "0"
    assert proc_values["/proc/sys/net/ipv4/conf/eth0.100/send_redirects"] == "0"

    manifest = safety.load_snapshot(apply_res.snapshot_id)
    assert manifest.runtime_values["net/ipv4/conf/ens3.20/send_redirects"] == "1"
    assert manifest.runtime_values["net/ipv4/conf/eth0.100/send_redirects"] == "1"

    rb_res = rule.rollback(apply_res.snapshot_id, safety)
    assert rb_res.success is True, rb_res.error
    assert not wfs.exists(SYSCTL_DROPIN_PATH)
    assert proc_values["/proc/sys/net/ipv4/conf/ens3.20/send_redirects"] == "1"
    assert proc_values["/proc/sys/net/ipv4/conf/eth0.100/send_redirects"] == "1"
    assert safety.load_snapshot(apply_res.snapshot_id).state == "rolled_back"


UBUNTU_DEFAULT_UFW_SYSCTL = """\
#
# Configuration file for setting network variables. Please note these settings
# override /etc/sysctl.conf and /etc/sysctl.d.
#

# Ignore ICMP redirects
net/ipv4/conf/all/accept_redirects=0
net/ipv4/conf/default/accept_redirects=0
net/ipv6/conf/all/accept_redirects=0
net/ipv6/conf/default/accept_redirects=0

# Ignore ICMP broadcasts
net/ipv4/icmp_echo_ignore_broadcasts=1
net/ipv4/icmp_ignore_bogus_error_responses=1
net/ipv4/icmp_echo_ignore_all=0

# Log martian packets
net/ipv4/conf/all/log_martians=0
net/ipv4/conf/default/log_martians=0
"""


def test_ufw_enabled_boot_override_reports_log_martians_when_runtime_compliant(
    tmp_path: Path,
) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    fs = FakeFileSystem(
        files={
            "/etc/ufw/ufw.conf": "# ufw config\nENABLED=yes\nLOGLEVEL=low\n",
            "/etc/default/ufw": "IPV6=yes\nIPT_SYSCTL=/etc/ufw/sysctl.conf\n",
            "/etc/ufw/sysctl.conf": UBUNTU_DEFAULT_UFW_SYSCTL,
        }
    )
    runner = _make_sysctl_runner(COMPLIANT_VALUES, wfs=wfs)
    ctx = make_test_context(runner=runner, fs=fs)
    safety = LocalSafetyManager(fs=wfs, runner=runner)

    rule = SysctlNetworkRule()
    finding = rule.detect(ctx)
    assert finding is not None

    ev_by_label = {ev.label: ev for ev in finding.evidence}
    assert "net.ipv4.conf.all.log_martians" in ev_by_label
    assert "net.ipv4.conf.default.log_martians" in ev_by_label
    assert (
        ev_by_label["net.ipv4.conf.all.log_martians"].value
        == "runtime 1, set to 0 at boot by /etc/ufw/sysctl.conf (ufw)"
    )
    assert (
        ev_by_label["net.ipv4.conf.default.log_martians"].value
        == "runtime 1, set to 0 at boot by /etc/ufw/sysctl.conf (ufw)"
    )
    # Compliant keys in ufw's file (accept_redirects=0) must not be reported as findings.
    assert "net.ipv4.conf.all.accept_redirects" not in ev_by_label
    assert "net.ipv4.conf.default.accept_redirects" not in ev_by_label
    assert "net.ipv6.conf.all.accept_redirects" not in ev_by_label
    assert "net.ipv6.conf.default.accept_redirects" not in ev_by_label
    assert "/etc/ufw/sysctl.conf" in finding.related_paths

    preview = rule.preview(ctx, finding, safety=safety)
    assert preview.blocked is False
    ufw_warnings = [w for w in preview.warnings if "/etc/ufw/sysctl.conf" in w]
    assert len(ufw_warnings) == 1
    warn_text = ufw_warnings[0]
    assert "net.ipv4.conf.all.log_martians" in warn_text
    assert "net.ipv4.conf.default.log_martians" in warn_text
    assert "comment out" in warn_text.lower()
    assert "ufw reload" in warn_text

    # Apply still writes 99-wargline.conf and never edits ufw's file.
    apply_res = rule.apply(ctx, finding, safety)
    assert apply_res.success is True, apply_res.error
    assert wfs.exists(SYSCTL_DROPIN_PATH)
    assert not wfs.exists("/etc/ufw/sysctl.conf")


def test_ufw_disabled_gives_no_boot_override_finding() -> None:
    fs_disabled = FakeFileSystem(
        files={
            "/etc/ufw/ufw.conf": "ENABLED=no\n",
            "/etc/default/ufw": "IPT_SYSCTL=/etc/ufw/sysctl.conf\n",
            "/etc/ufw/sysctl.conf": UBUNTU_DEFAULT_UFW_SYSCTL,
        }
    )
    ctx_disabled = make_test_context(runner=_make_sysctl_runner(COMPLIANT_VALUES), fs=fs_disabled)
    rule = SysctlNetworkRule()
    assert rule.detect(ctx_disabled) is None

    # Missing /etc/ufw/ufw.conf also means ufw is not enabled.
    fs_no_conf = FakeFileSystem(
        files={
            "/etc/default/ufw": "IPT_SYSCTL=/etc/ufw/sysctl.conf\n",
            "/etc/ufw/sysctl.conf": UBUNTU_DEFAULT_UFW_SYSCTL,
        }
    )
    ctx_no_conf = make_test_context(runner=_make_sysctl_runner(COMPLIANT_VALUES), fs=fs_no_conf)
    assert rule.detect(ctx_no_conf) is None


def test_ufw_boot_override_dot_form_keys_and_custom_ipt_sysctl_path() -> None:
    custom_path = "/etc/ufw/custom-sysctl.conf"
    fs = FakeFileSystem(
        files={
            "/etc/ufw/ufw.conf": 'ENABLED="yes"\n',
            "/etc/default/ufw": f'IPT_SYSCTL="{custom_path}"\n',
            custom_path: (
                "# Dot-form sysctl entries\n"
                "\n"
                "net.ipv4.tcp_syncookies = 1\n"
                "net.ipv4.conf.all.rp_filter = 0\n"
                "net.ipv4.conf.default.log_martians = 0\n"
            ),
        }
    )
    ctx = make_test_context(runner=_make_sysctl_runner(COMPLIANT_VALUES), fs=fs)
    rule = SysctlNetworkRule()
    finding = rule.detect(ctx)
    assert finding is not None

    ev_by_label = {ev.label: ev for ev in finding.evidence}
    assert "net.ipv4.conf.all.rp_filter" in ev_by_label
    assert "net.ipv4.conf.default.log_martians" in ev_by_label
    assert "net.ipv4.tcp_syncookies" not in ev_by_label
    assert (
        ev_by_label["net.ipv4.conf.all.rp_filter"].value
        == f"runtime 2, set to 0 at boot by {custom_path} (ufw)"
    )
    assert (
        ev_by_label["net.ipv4.conf.default.log_martians"].value
        == f"runtime 1, set to 0 at boot by {custom_path} (ufw)"
    )
    assert custom_path in finding.related_paths

    preview = rule.preview(ctx, finding)
    assert preview.blocked is False
    assert any(
        custom_path in w
        and "net.ipv4.conf.all.rp_filter" in w
        and "net.ipv4.conf.default.log_martians" in w
        and "ufw reload" in w
        for w in preview.warnings
    )


def test_ufw_boot_override_default_ipt_sysctl_and_missing_file() -> None:
    # IPT_SYSCTL unset in /etc/default/ufw -> defaults to /etc/ufw/sysctl.conf.
    fs_default = FakeFileSystem(
        files={
            "/etc/ufw/ufw.conf": "ENABLED='yes'\n",
            "/etc/default/ufw": "IPV6=yes\n",
            "/etc/ufw/sysctl.conf": "net/ipv4/conf/all/log_martians=0\n",
        }
    )
    ctx_default = make_test_context(runner=_make_sysctl_runner(COMPLIANT_VALUES), fs=fs_default)
    rule = SysctlNetworkRule()
    finding = rule.detect(ctx_default)
    assert finding is not None
    assert any(
        ev.label == "net.ipv4.conf.all.log_martians"
        and ev.value == "runtime 1, set to 0 at boot by /etc/ufw/sysctl.conf (ufw)"
        for ev in finding.evidence
    )

    # Missing sysctl file referenced by IPT_SYSCTL -> no finding and no error.
    fs_missing = FakeFileSystem(
        files={
            "/etc/ufw/ufw.conf": "ENABLED=yes\n",
            "/etc/default/ufw": "IPT_SYSCTL=/etc/ufw/does-not-exist.conf\n",
        }
    )
    ctx_missing = make_test_context(runner=_make_sysctl_runner(COMPLIANT_VALUES), fs=fs_missing)
    assert rule.detect(ctx_missing) is None


def _render_base_dropin(*extra_lines: str) -> str:
    lines = ["# Managed by wargline (system.sysctl_network)"]
    for target in MANAGED_SYSCTL_TARGETS:
        lines.append(f"{target.key} = {target.apply_value}")
    lines.extend(extra_lines)
    return "\n".join(lines) + "\n"


def test_sysctl_plan_carries_over_existing_per_interface_lines_from_dropin() -> None:
    existing_dropin = _render_base_dropin(
        "net/ipv4/conf/eth0/send_redirects = 0",
        "net/ipv6/conf/eth0/accept_redirects = 0",
    )
    runtime = dict(COMPLIANT_VALUES)
    runtime["net.ipv4.conf.all.send_redirects"] = "0"
    runtime["net.ipv4.conf.all.log_martians"] = "0"
    runtime["net/ipv4/conf/eth0/send_redirects"] = "0"
    runtime["net/ipv6/conf/eth0/accept_redirects"] = "0"

    fs = FakeFileSystem(
        files={
            SYSCTL_DROPIN_PATH: existing_dropin,
            "/proc/sys/net/ipv4/conf/eth0/send_redirects": "0\n",
            "/proc/sys/net/ipv6/conf/eth0/accept_redirects": "0\n",
        }
    )
    ctx = make_test_context(runner=_make_sysctl_runner(runtime), fs=fs)
    rule = SysctlNetworkRule()
    finding = rule.detect(ctx)
    assert finding is not None

    preview = rule.preview(ctx, finding)
    assert preview.blocked is False
    diff_lines = preview.file_diffs[0].unified_diff.splitlines()
    assert not any(line.startswith("-net/ipv4/conf/eth0/") for line in diff_lines)
    assert not any(line.startswith("-net/ipv6/conf/eth0/") for line in diff_lines)
    assert ["sysctl", "-n", "net/ipv4/conf/eth0/send_redirects"] in preview.command_argvs
    assert ["sysctl", "-n", "net/ipv6/conf/eth0/accept_redirects"] in preview.command_argvs


def test_sysctl_plan_drops_missing_interface_from_dropin_with_warning() -> None:
    existing_dropin = _render_base_dropin(
        "net/ipv4/conf/eth9/send_redirects = 0",
    )
    runtime = dict(COMPLIANT_VALUES)
    runtime["net.ipv4.conf.all.log_martians"] = "0"

    fs = FakeFileSystem(
        files={
            SYSCTL_DROPIN_PATH: existing_dropin,
        }
    )
    ctx = make_test_context(runner=_make_sysctl_runner(runtime), fs=fs)
    rule = SysctlNetworkRule()
    finding = rule.detect(ctx)
    assert finding is not None

    preview = rule.preview(ctx, finding)
    assert preview.blocked is False
    diff_lines = preview.file_diffs[0].unified_diff.splitlines()
    assert "-net/ipv4/conf/eth9/send_redirects = 0" in diff_lines
    assert not any(line.startswith("+net/ipv4/conf/eth9/") for line in diff_lines)
    assert ["sysctl", "-n", "net/ipv4/conf/eth9/send_redirects"] not in preview.command_argvs
    assert any(
        "net/ipv4/conf/eth9/send_redirects" in w and "99-wargline.conf" in w
        for w in preview.warnings
    )


def test_sysctl_plan_drops_virtual_interface_from_dropin_with_warning() -> None:
    existing_dropin = _render_base_dropin(
        "net/ipv4/conf/veth0/send_redirects = 0",
    )
    runtime = dict(COMPLIANT_VALUES)
    runtime["net.ipv4.conf.all.log_martians"] = "0"
    runtime["net/ipv4/conf/veth0/send_redirects"] = "0"

    fs = FakeFileSystem(
        files={
            SYSCTL_DROPIN_PATH: existing_dropin,
            "/proc/sys/net/ipv4/conf/veth0/send_redirects": "0\n",
        },
        dirs={"/sys/devices/virtual/net/veth0"},
    )
    ctx = make_test_context(runner=_make_sysctl_runner(runtime), fs=fs)
    rule = SysctlNetworkRule()
    finding = rule.detect(ctx)
    assert finding is not None

    preview = rule.preview(ctx, finding)
    assert preview.blocked is False
    diff_lines = preview.file_diffs[0].unified_diff.splitlines()
    assert "-net/ipv4/conf/veth0/send_redirects = 0" in diff_lines
    assert not any(line.startswith("+net/ipv4/conf/veth0/") for line in diff_lines)
    assert ["sysctl", "-n", "net/ipv4/conf/veth0/send_redirects"] not in preview.command_argvs
    assert any(
        "net/ipv4/conf/veth0/send_redirects" in w
        and "99-wargline.conf" in w
        and "virtual" in w.lower()
        for w in preview.warnings
    )


def test_sysctl_second_apply_preserves_per_interface_lines_from_first_apply(
    tmp_path: Path,
) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    runtime = dict(COMPLIANT_VALUES)
    runtime["net/ipv4/conf/eth0/send_redirects"] = "1"
    runtime["net/ipv6/conf/eth0/accept_redirects"] = "1"

    runner = _make_sysctl_runner(runtime, wfs=wfs)
    safety = LocalSafetyManager(fs=wfs, runner=runner)
    rule = SysctlNetworkRule()

    # First apply: eth0 is non-compliant, so both eth0 lines are written to 99-wargline.conf.
    fs1 = FakeFileSystem(
        files={
            "/proc/sys/net/ipv4/conf/eth0/send_redirects": "1\n",
            "/proc/sys/net/ipv6/conf/eth0/accept_redirects": "1\n",
        }
    )
    ctx1 = make_test_context(runner=runner, fs=fs1)
    finding1 = rule.detect(ctx1)
    assert finding1 is not None
    apply1 = rule.apply(ctx1, finding1, safety)
    assert apply1.success is True, apply1.error
    assert apply1.snapshot_id is not None

    dropin_after_first = wfs.read_bytes(SYSCTL_DROPIN_PATH).decode("utf-8")
    assert "net/ipv4/conf/eth0/send_redirects = 0" in dropin_after_first
    assert "net/ipv6/conf/eth0/accept_redirects = 0" in dropin_after_first

    confirm1 = safety.confirm_snapshot(apply1.snapshot_id, console=True)
    assert confirm1.success is True, confirm1.error

    # Second apply: eth0 is compliant at runtime, while all.log_martians flipped to 0.
    runner.run(["sysctl", "-w", "net.ipv4.conf.all.log_martians=0"])
    fs2 = FakeFileSystem(
        files={
            SYSCTL_DROPIN_PATH: dropin_after_first,
            "/proc/sys/net/ipv4/conf/eth0/send_redirects": "0\n",
            "/proc/sys/net/ipv6/conf/eth0/accept_redirects": "0\n",
        }
    )
    ctx2 = make_test_context(runner=runner, fs=fs2)
    finding2 = rule.detect(ctx2)
    assert finding2 is not None

    preview2 = rule.preview(ctx2, finding2, safety=safety)
    assert preview2.blocked is False
    diff_lines = preview2.file_diffs[0].unified_diff.splitlines()
    assert not any(line.startswith("-net/ipv4/conf/eth0/") for line in diff_lines)
    assert not any(line.startswith("-net/ipv6/conf/eth0/") for line in diff_lines)

    calls_before_apply2 = len(runner.calls)
    apply2 = rule.apply(ctx2, finding2, safety)
    assert apply2.success is True, apply2.error

    apply2_calls = runner.calls[calls_before_apply2:]
    dropin_after_second = wfs.read_bytes(SYSCTL_DROPIN_PATH).decode("utf-8")
    assert "net/ipv4/conf/eth0/send_redirects = 0" in dropin_after_second
    assert "net/ipv6/conf/eth0/accept_redirects = 0" in dropin_after_second
    assert "net.ipv4.conf.all.log_martians = 1" in dropin_after_second
    assert ["sysctl", "-n", "net/ipv4/conf/eth0/send_redirects"] in apply2_calls
    assert ["sysctl", "-n", "net/ipv6/conf/eth0/accept_redirects"] in apply2_calls

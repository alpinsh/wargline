from collections.abc import Sequence
from pathlib import Path

from conftest import FakeCommandRunner, FakeFileSystem, make_test_context, read_fixture
from wargline.core.models import CommandResult
from wargline.core.safety import LocalSafetyManager, LocalWritableFileSystem
from wargline.rules.unattended_upgrades import (
    APT_AUTO_UPGRADES_CONTENT,
    APT_AUTO_UPGRADES_PATH,
    APT_TIMER_UNIT,
    UnattendedUpgradesRule,
)

_DPKG_CMD = ("dpkg-query", "-W", "-f=${Status}", "unattended-upgrades")
_APT_DUMP_CMD = ("apt-config", "dump", "APT::Periodic")
_APT_TIMER_CMD = ("systemctl", "is-enabled", APT_TIMER_UNIT)


def test_debian_enable_zero_override_is_finding_naming_file() -> None:
    fs = FakeFileSystem(
        files={
            "/etc/apt/apt.conf.d/20auto-upgrades": read_fixture("apt_20auto_upgrades.txt"),
            "/etc/apt/apt.conf.d/docker-disable-periodic-update": read_fixture(
                "apt_docker_disable_periodic_update.txt"
            ),
        }
    )
    runner = FakeCommandRunner(
        responses={
            _DPKG_CMD: CommandResult(
                argv=list(_DPKG_CMD), returncode=0, stdout="install ok installed\n"
            ),
            _APT_DUMP_CMD: CommandResult(
                argv=list(_APT_DUMP_CMD),
                returncode=0,
                stdout=read_fixture("apt_config_dump_periodic_disabled.txt"),
            ),
            _APT_TIMER_CMD: CommandResult(
                argv=list(_APT_TIMER_CMD), returncode=0, stdout="enabled\n"
            ),
        }
    )
    ctx = make_test_context(runner=runner, fs=fs, os_id="ubuntu")

    rule = UnattendedUpgradesRule()
    finding = rule.detect(ctx)
    assert finding is not None
    assert finding.rule_id == "system.unattended_upgrades"
    assert finding.layer == "system"
    assert finding.mitre_attack == ["T1190"]
    assert finding.requires_deadman_switch is False

    override_path = "/etc/apt/apt.conf.d/docker-disable-periodic-update"
    assert finding.metadata["enable_override_file"] == override_path
    assert override_path in finding.summary
    assert any(ev.source == override_path for ev in finding.evidence)

    explanation = rule.explain(finding)
    assert override_path in explanation.evidence_summary


def test_debian_compliant_host_returns_no_finding() -> None:
    fs = FakeFileSystem(
        files={"/etc/apt/apt.conf.d/20auto-upgrades": read_fixture("apt_20auto_upgrades.txt")}
    )
    runner = FakeCommandRunner(
        responses={
            _DPKG_CMD: CommandResult(
                argv=list(_DPKG_CMD), returncode=0, stdout="install ok installed\n"
            ),
            _APT_DUMP_CMD: CommandResult(
                argv=list(_APT_DUMP_CMD),
                returncode=0,
                stdout=read_fixture("apt_config_dump_periodic_enabled.txt"),
            ),
            _APT_TIMER_CMD: CommandResult(
                argv=list(_APT_TIMER_CMD), returncode=0, stdout="enabled\n"
            ),
        }
    )
    ctx = make_test_context(runner=runner, fs=fs, os_id="debian")
    assert UnattendedUpgradesRule().detect(ctx) is None


def test_debian_reports_every_failing_condition() -> None:
    runner = FakeCommandRunner(
        responses={
            _DPKG_CMD: CommandResult(
                argv=list(_DPKG_CMD),
                returncode=1,
                stderr="dpkg-query: no packages found matching unattended-upgrades\n",
            ),
            _APT_DUMP_CMD: CommandResult(
                argv=list(_APT_DUMP_CMD),
                returncode=0,
                stdout='APT::Periodic "";\nAPT::Periodic::Enable "0";\n',
            ),
            _APT_TIMER_CMD: CommandResult(
                argv=list(_APT_TIMER_CMD), returncode=1, stdout="disabled\n"
            ),
        }
    )
    fs = FakeFileSystem(
        files={
            "/etc/apt/apt.conf.d/docker-disable-periodic-update": read_fixture(
                "apt_docker_disable_periodic_update.txt"
            )
        }
    )
    ctx = make_test_context(runner=runner, fs=fs, os_id="ubuntu")
    rule = UnattendedUpgradesRule()
    finding = rule.detect(ctx)
    assert finding is not None

    conditions = finding.metadata["failing_conditions"]
    assert len(conditions) == 4
    assert any("unattended-upgrades" in c for c in conditions)
    assert any("APT::Periodic::Enable" in c for c in conditions)
    assert any("APT::Periodic::Unattended-Upgrade" in c for c in conditions)
    assert any("apt-daily-upgrade.timer" in c for c in conditions)


def test_debian_apply_restores_and_fails_when_override_persists(tmp_path: Path) -> None:
    override_path = "/etc/apt/apt.conf.d/docker-disable-periodic-update"
    original_20 = (
        'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "0";\n'
    )
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    wfs.atomic_write_bytes(APT_AUTO_UPGRADES_PATH, original_20.encode("utf-8"), mode=0o644)

    fs = FakeFileSystem(
        files={
            APT_AUTO_UPGRADES_PATH: original_20,
            override_path: read_fixture("apt_docker_disable_periodic_update.txt"),
        }
    )
    runner = FakeCommandRunner(
        responses={
            _DPKG_CMD: CommandResult(
                argv=list(_DPKG_CMD), returncode=0, stdout="install ok installed\n"
            ),
            # Even after writing 20auto-upgrades, docker-disable-periodic-update forces Enable "0".
            _APT_DUMP_CMD: CommandResult(
                argv=list(_APT_DUMP_CMD),
                returncode=0,
                stdout=read_fixture("apt_config_dump_periodic_disabled.txt"),
            ),
            _APT_TIMER_CMD: CommandResult(
                argv=list(_APT_TIMER_CMD), returncode=0, stdout="enabled\n"
            ),
        }
    )
    ctx = make_test_context(runner=runner, fs=fs, os_id="ubuntu")
    safety = LocalSafetyManager(fs=wfs, runner=runner)

    rule = UnattendedUpgradesRule()
    finding = rule.detect(ctx)
    assert finding is not None

    res = rule.apply(ctx, finding, safety)
    assert res.success is False
    assert res.error is not None
    assert override_path in res.error
    assert res.snapshot_id is not None

    # Original 20auto-upgrades content must be restored cleanly.
    assert wfs.read_bytes(APT_AUTO_UPGRADES_PATH).decode("utf-8") == original_20
    assert safety.load_snapshot(res.snapshot_id).state == "rolled_back"


def test_debian_apply_writes_20auto_upgrades_and_rolls_back(tmp_path: Path) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    fs = FakeFileSystem(dirs={"/etc/apt/apt.conf.d"})

    def handler(cmd: Sequence[str]) -> CommandResult:
        argv = list(cmd)
        if tuple(argv) == _DPKG_CMD:
            return CommandResult(argv=argv, returncode=0, stdout="install ok installed\n")
        if tuple(argv) == _APT_TIMER_CMD:
            return CommandResult(argv=argv, returncode=0, stdout="enabled\n")
        if tuple(argv) == _APT_DUMP_CMD:
            if wfs.exists(APT_AUTO_UPGRADES_PATH):
                return CommandResult(
                    argv=argv,
                    returncode=0,
                    stdout=read_fixture("apt_config_dump_periodic_enabled.txt"),
                )
            return CommandResult(
                argv=argv,
                returncode=0,
                stdout='APT::Periodic "";\nAPT::Periodic::Unattended-Upgrade "0";\n',
            )
        return CommandResult(argv=argv, returncode=127, not_found=True)

    runner = FakeCommandRunner(handler=handler)
    ctx = make_test_context(runner=runner, fs=fs, os_id="ubuntu")
    safety = LocalSafetyManager(fs=wfs, runner=runner)

    rule = UnattendedUpgradesRule()
    finding = rule.detect(ctx)
    assert finding is not None

    preview = rule.preview(ctx, finding, safety=safety)
    assert preview.blocked is False
    assert preview.file_operations[0].path == APT_AUTO_UPGRADES_PATH
    assert preview.command_argvs == [["apt-config", "dump", "APT::Periodic"]]

    res = rule.apply(ctx, finding, safety)
    assert res.success is True, res.error
    assert res.snapshot_id is not None
    assert wfs.read_bytes(APT_AUTO_UPGRADES_PATH).decode("utf-8") == APT_AUTO_UPGRADES_CONTENT
    assert safety.load_snapshot(res.snapshot_id).state == "confirmed"

    rb = rule.rollback(res.snapshot_id, safety)
    assert rb.success is True
    assert not wfs.exists(APT_AUTO_UPGRADES_PATH)


def test_debian_missing_package_and_disabled_timer_block_with_guidance(tmp_path: Path) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    rule = UnattendedUpgradesRule()

    # 1. Missing package -> blocked with `apt install unattended-upgrades` guidance, never installs.
    runner_missing = FakeCommandRunner(
        responses={
            _DPKG_CMD: CommandResult(argv=list(_DPKG_CMD), returncode=1, stderr="not found"),
            _APT_DUMP_CMD: CommandResult(
                argv=list(_APT_DUMP_CMD), returncode=0, stdout='APT::Periodic "";\n'
            ),
            _APT_TIMER_CMD: CommandResult(
                argv=list(_APT_TIMER_CMD), returncode=0, stdout="enabled\n"
            ),
        }
    )
    ctx_missing = make_test_context(runner=runner_missing, os_id="ubuntu")
    safety_missing = LocalSafetyManager(fs=wfs, runner=runner_missing)
    finding_missing = rule.detect(ctx_missing)
    assert finding_missing is not None

    preview_missing = rule.preview(ctx_missing, finding_missing, safety=safety_missing)
    assert preview_missing.blocked is True
    assert preview_missing.block_reason is not None
    assert "apt install unattended-upgrades" in preview_missing.block_reason

    apply_missing = rule.apply(ctx_missing, finding_missing, safety_missing)
    assert apply_missing.success is False
    assert not any(call[0] in {"apt", "apt-get"} for call in runner_missing.calls)
    assert not wfs.exists(APT_AUTO_UPGRADES_PATH)

    # 2. Disabled timer -> guidance only, never runs systemctl enable.
    runner_timer = FakeCommandRunner(
        responses={
            _DPKG_CMD: CommandResult(
                argv=list(_DPKG_CMD), returncode=0, stdout="install ok installed\n"
            ),
            _APT_DUMP_CMD: CommandResult(
                argv=list(_APT_DUMP_CMD),
                returncode=0,
                stdout=read_fixture("apt_config_dump_periodic_enabled.txt"),
            ),
            _APT_TIMER_CMD: CommandResult(
                argv=list(_APT_TIMER_CMD), returncode=1, stdout="disabled\n"
            ),
        }
    )
    ctx_timer = make_test_context(runner=runner_timer, os_id="ubuntu")
    safety_timer = LocalSafetyManager(fs=wfs, runner=runner_timer)
    finding_timer = rule.detect(ctx_timer)
    assert finding_timer is not None

    preview_timer = rule.preview(ctx_timer, finding_timer, safety=safety_timer)
    assert preview_timer.blocked is True
    assert preview_timer.block_reason is not None
    assert APT_TIMER_UNIT in preview_timer.block_reason

    apply_timer = rule.apply(ctx_timer, finding_timer, safety_timer)
    assert apply_timer.success is False
    assert not any(call[:2] == ["systemctl", "enable"] for call in runner_timer.calls)


def test_rhel_fedora_detection_and_guidance_only(tmp_path: Path) -> None:
    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    rule = UnattendedUpgradesRule()

    # Non-compliant RHEL host: apply_updates = no and timers disabled.
    fs_disabled = FakeFileSystem(
        files={"/etc/dnf/automatic.conf": read_fixture("dnf_automatic_disabled.conf")}
    )
    runner_disabled = FakeCommandRunner(
        responses={
            ("systemctl", "is-enabled", "dnf-automatic-install.timer"): CommandResult(
                argv=["systemctl", "is-enabled", "dnf-automatic-install.timer"],
                returncode=1,
                stdout="disabled\n",
            ),
            ("systemctl", "is-enabled", "dnf-automatic.timer"): CommandResult(
                argv=["systemctl", "is-enabled", "dnf-automatic.timer"],
                returncode=1,
                stdout="disabled\n",
            ),
        }
    )
    ctx_rhel = make_test_context(runner=runner_disabled, fs=fs_disabled, os_id="rocky")
    safety = LocalSafetyManager(fs=wfs, runner=runner_disabled)

    finding = rule.detect(ctx_rhel)
    assert finding is not None
    assert finding.metadata["distro_family"] == "rhel"
    assert finding.metadata["apply_updates"] == "no"
    assert len(finding.metadata["failing_conditions"]) == 2

    preview = rule.preview(ctx_rhel, finding, safety=safety)
    assert preview.blocked is True
    assert preview.block_reason is not None
    assert "dnf-automatic" in preview.block_reason

    apply_res = rule.apply(ctx_rhel, finding, safety)
    assert apply_res.success is False
    assert apply_res.error is not None
    assert "dnf-automatic" in apply_res.error

    # Compliant Fedora host: apply_updates = yes and dnf-automatic-install.timer enabled.
    fs_enabled = FakeFileSystem(
        files={"/etc/dnf/automatic.conf": "[commands]\napply_updates = yes\n"}
    )
    runner_enabled = FakeCommandRunner(
        responses={
            ("systemctl", "is-enabled", "dnf-automatic-install.timer"): CommandResult(
                argv=["systemctl", "is-enabled", "dnf-automatic-install.timer"],
                returncode=0,
                stdout="enabled\n",
            ),
            ("systemctl", "is-enabled", "dnf-automatic.timer"): CommandResult(
                argv=["systemctl", "is-enabled", "dnf-automatic.timer"],
                returncode=1,
                stdout="disabled\n",
            ),
        }
    )
    ctx_fedora = make_test_context(runner=runner_enabled, fs=fs_enabled, os_id="fedora")
    assert rule.detect(ctx_fedora) is None


def test_unattended_apply_checks_armed_snapshots_before_preflight(tmp_path: Path) -> None:
    import pytest

    from wargline.core.safety import ArmedSnapshotError

    wfs = LocalWritableFileSystem(root=tmp_path, enforce_ownership=False)
    runner = FakeCommandRunner(
        responses={
            _DPKG_CMD: CommandResult(argv=list(_DPKG_CMD), returncode=1),
            _APT_DUMP_CMD: CommandResult(
                argv=list(_APT_DUMP_CMD),
                returncode=0,
                stdout='APT::Periodic::Unattended-Upgrade "0";\n',
            ),
            _APT_TIMER_CMD: CommandResult(
                argv=list(_APT_TIMER_CMD),
                returncode=1,
                stdout="disabled\n",
            ),
        }
    )
    ctx = make_test_context(runner=runner, os_id="ubuntu")
    safety = LocalSafetyManager(fs=wfs, runner=runner)
    safety.create_snapshot("system.unattended_upgrades", [APT_AUTO_UPGRADES_PATH])

    rule = UnattendedUpgradesRule()
    finding = rule.detect(ctx)
    assert finding is not None

    with pytest.raises(
        ArmedSnapshotError, match=r"Refusing apply while snapshot\(s\) remain armed"
    ):
        rule.apply(ctx, finding, safety)

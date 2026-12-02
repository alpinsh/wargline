import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from conftest import FakeCommandRunner, FakeFileSystem, make_test_context
from wargline import cli
from wargline.core.context import SystemContext
from wargline.core.engine import Engine
from wargline.core.models import CommandResult, HostInfo, SessionInfo
from wargline.core.registry import RuleRegistry

FIXTURES_EXPORT_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "export"
cli_runner = CliRunner()


def _read_golden(name: str) -> str:
    return (FIXTURES_EXPORT_DIR / name).read_text(encoding="utf-8")


def test_export_bash_matches_golden_fixture() -> None:
    engine = Engine.for_export(registry=RuleRegistry.discover())
    rendered = engine.export("bash", generated_date="2026-11-28", version="0.1.0")

    assert rendered == _read_golden("hardening.sh")
    assert rendered.isascii()
    assert rendered.startswith("#!/usr/bin/env bash\n")
    assert "set -euo pipefail" in rendered
    assert "\neval " not in rendered
    assert "eval " not in rendered
    assert "systemctl stop " in rendered
    assert "wargline-export-rollback-" in rendered
    assert "[[ ! -w /proc/sys ]]" not in rendered
    assert "mkdir -p -m 0700" not in rendered
    assert "mkdir -p /var/lib/wargline\nchmod 0700 /var/lib/wargline" in rendered
    assert "[WARN] No changes applied: %s rule(s) skipped." in rendered
    assert "exit 3" in rendered


def test_export_ansible_matches_golden_fixture() -> None:
    engine = Engine.for_export(registry=RuleRegistry.discover())
    rendered = engine.export("ansible", generated_date="2026-11-28", version="0.1.0")

    assert rendered == _read_golden("hardening.yml")
    assert rendered.isascii()
    assert "[ ! -w /proc/sys ]" not in rendered
    assert "[OK] Already compliant; no changes needed." in rendered
    assert "[WARN] No changes applied:" in rendered
    assert "wargline_skipped_rules" in rendered

    plays = yaml.safe_load(rendered)
    assert isinstance(plays, list)
    assert len(plays) == 2

    play1, play2 = plays
    assert play1["hosts"] == "all"
    assert play1["become"] is True
    assert play1["serial"] == 1
    assert play1["gather_facts"] is True

    assert play2["hosts"] == "all"
    assert play2["become"] is True
    assert set(play2["tags"]) == {"confirm", "never"}

    # Verify every task/handler uses only ansible.builtin.* modules.
    non_module_keys = {
        "name",
        "when",
        "register",
        "changed_when",
        "failed_when",
        "args",
        "loop",
        "notify",
        "block",
        "rescue",
        "always",
        "tags",
    }

    def _check_tasks(tasks: list[dict[str, object]]) -> None:
        for task in tasks:
            if "block" in task:
                _check_tasks(task["block"])  # type: ignore[arg-type]
                if "rescue" in task:
                    _check_tasks(task["rescue"])  # type: ignore[arg-type]
                continue
            action_keys = [k for k in task if k not in non_module_keys]
            assert len(action_keys) == 1, f"Unexpected task keys: {task}"
            assert action_keys[0].startswith("ansible.builtin."), (
                f"Non-builtin Ansible module used: {action_keys[0]}"
            )

    _check_tasks(play1["tasks"])
    _check_tasks(play1["handlers"])
    _check_tasks(play2["tasks"])

    # Header documents both apply and confirm commands.
    header_lines = [line for line in rendered.splitlines() if line.startswith("#")]
    header_text = "\n".join(header_lines)
    assert "ansible-playbook" in header_text
    assert "--tags confirm" in header_text


def test_export_does_not_leak_host_context_or_evidence() -> None:
    class _ForbiddenRunner(FakeCommandRunner):
        def run(self, argv: Sequence[str], *, timeout: float = 10.0) -> CommandResult:
            del timeout
            raise AssertionError(f"Export must never run host commands: {argv}")

    class _ForbiddenFS(FakeFileSystem):
        def read_text(self, path: str) -> tuple[str | None, str | None]:
            raise AssertionError(f"Export must never read host files: {path}")

        def list_dir(self, path: str) -> list[str]:
            raise AssertionError(f"Export must never list host dirs: {path}")

    fake_ctx = SystemContext(
        host=HostInfo(
            hostname="srv01.example.com",
            os_id="ubuntu",
            os_version="24.04",
            os_pretty_name="Ubuntu 24.04 LTS on srv01.example.com",
            kernel="6.8.0-srv01-custom",
            init_system="systemd",
            is_root=True,
            effective_user="deploy",
            sudo_user="deploy",
            ssh_connection="192.0.2.10 54321 2001:db8::5 22",
            session=SessionInfo(
                kind="ssh",
                ssh_connection="192.0.2.10 54321 2001:db8::5 22",
                sshd_pid=1234,
                audit_session_id=99,
            ),
        ),
        runner=_ForbiddenRunner(),
        fs=_ForbiddenFS(
            files={
                "/etc/ssh/sshd_config": "Banner /etc/issue.leaked-evidence-token\n",
                "/home/deploy/.ssh/authorized_keys": (
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIdeploy\n"
                ),
            },
            user_homes={"deploy": "/home/deploy"},
        ),
    )

    engine = Engine(ctx=fake_ctx, registry=RuleRegistry.discover())
    bash_out = engine.export("bash", generated_date="2026-11-28", version="0.1.0")
    ansible_out = engine.export("ansible", generated_date="2026-11-28", version="0.1.0")

    forbidden = [
        "srv01.example.com",
        "srv01",
        "192.0.2.10",
        "2001:db8::5",
        "deploy",
        "leaked-evidence-token",
        "54321",
    ]
    for fmt_name, content in (("bash", bash_out), ("ansible", ansible_out)):
        for token in forbidden:
            assert token not in content, f"Leaked {token!r} into {fmt_name} export"


def test_export_bash_passes_bash_n(tmp_path: Path) -> None:
    bash_bin = shutil.which("bash")
    if bash_bin is None:
        pytest.skip("bash is not installed")

    engine = Engine.for_export(registry=RuleRegistry.discover())
    variants = {
        "all.sh": engine.export("bash", generated_date="2026-11-28", version="0.1.0"),
        "ssh_only.sh": engine.export(
            "bash", rule_ids=["ssh.hardening"], generated_date="2026-11-28", version="0.1.0"
        ),
        "sysctl_only.sh": engine.export(
            "bash",
            rule_ids=["system.sysctl_network"],
            generated_date="2026-11-28",
            version="0.1.0",
        ),
        "unattended_only.sh": engine.export(
            "bash",
            rule_ids=["system.unattended_upgrades"],
            generated_date="2026-11-28",
            version="0.1.0",
        ),
        "readonly_only.sh": engine.export(
            "bash",
            rule_ids=["firewall.docker_bypass"],
            generated_date="2026-11-28",
            version="0.1.0",
        ),
    }

    for name, script in variants.items():
        script_path = tmp_path / name
        script_path.write_text(script, encoding="utf-8", newline="\n")
        res = subprocess.run(
            [bash_bin, "-n", str(script_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, f"bash -n failed for {name}: {res.stderr}"


def test_export_bash_passes_shellcheck_when_installed(tmp_path: Path) -> None:
    shellcheck_bin = shutil.which("shellcheck")
    if shellcheck_bin is None:
        pytest.skip("shellcheck is not installed")

    engine = Engine.for_export(registry=RuleRegistry.discover())
    for name, rule_ids in (
        ("all.sh", None),
        ("ssh.sh", ["ssh.hardening"]),
        ("sysctl.sh", ["system.sysctl_network"]),
        ("unattended.sh", ["system.unattended_upgrades"]),
        ("readonly.sh", ["firewall.docker_bypass"]),
    ):
        script_path = tmp_path / name
        script_path.write_text(
            engine.export("bash", rule_ids=rule_ids, generated_date="2026-11-28", version="0.1.0"),
            encoding="utf-8",
            newline="\n",
        )
        res = subprocess.run(
            [shellcheck_bin, str(script_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, f"shellcheck failed for {name}:\n{res.stdout}\n{res.stderr}"


def test_export_ansible_passes_syntax_check_when_installed(tmp_path: Path) -> None:
    ansible_bin = shutil.which("ansible-playbook")
    if ansible_bin is None:
        pytest.skip("ansible-playbook is not installed")

    engine = Engine.for_export(registry=RuleRegistry.discover())
    playbook_path = tmp_path / "hardening.yml"
    playbook_path.write_text(
        engine.export("ansible", generated_date="2026-11-28", version="0.1.0"),
        encoding="utf-8",
        newline="\n",
    )
    res = subprocess.run(
        [ansible_bin, "--syntax-check", str(playbook_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, (
        f"ansible-playbook --syntax-check failed:\n{res.stdout}\n{res.stderr}"
    )


def test_cli_export_stdout_and_does_not_require_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    monkeypatch.setattr(
        cli,
        "_build_default_context",
        lambda: (_ for _ in ()).throw(AssertionError("export must not collect local context")),
    )

    bash_res = cli_runner.invoke(cli.app, ["export", "--format", "bash", "--timeout", "90"])
    assert bash_res.exit_code == 0, bash_res.output
    assert bash_res.stdout.startswith("#!/usr/bin/env bash\n")
    assert "TIMEOUT=90" in bash_res.stdout

    ansible_res = cli_runner.invoke(cli.app, ["export", "--format", "ansible", "--timeout", "90"])
    assert ansible_res.exit_code == 0, ansible_res.output
    assert "wargline_watchdog_timeout: 90" in ansible_res.stdout
    plays = yaml.safe_load(ansible_res.stdout)
    assert len(plays) == 2


def test_cli_export_output_file_modes_and_overwrite_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    recorded_modes: dict[Path, int] = {}
    real_chmod = os.chmod

    def _spy_chmod(path: os.PathLike[str] | str, mode: int) -> None:
        recorded_modes[Path(path)] = mode
        real_chmod(path, mode)

    monkeypatch.setattr(cli.os, "chmod", _spy_chmod)

    bash_file = tmp_path / "harden.sh"
    res_bash = cli_runner.invoke(
        cli.app, ["export", "--format", "bash", "--output", str(bash_file)]
    )
    assert res_bash.exit_code == 0, res_bash.output
    assert bash_file.is_file()
    assert recorded_modes[bash_file] == 0o700
    if sys.platform != "win32":
        assert stat.S_IMODE(bash_file.stat().st_mode) == 0o700

    ansible_file = tmp_path / "harden.yml"
    res_ansible = cli_runner.invoke(
        cli.app, ["export", "--format", "ansible", "--output", str(ansible_file)]
    )
    assert res_ansible.exit_code == 0, res_ansible.output
    assert ansible_file.is_file()
    assert recorded_modes[ansible_file] == 0o600
    if sys.platform != "win32":
        assert stat.S_IMODE(ansible_file.stat().st_mode) == 0o600

    # Refuses to overwrite existing file without --force.
    bash_file.write_text("sentinel\n", encoding="utf-8")
    refused = cli_runner.invoke(cli.app, ["export", "--format", "bash", "--output", str(bash_file)])
    assert refused.exit_code == 1
    assert "already exists" in refused.output
    assert bash_file.read_text(encoding="utf-8") == "sentinel\n"

    # Overwrites when --force is passed.
    forced = cli_runner.invoke(
        cli.app, ["export", "--format", "bash", "--output", str(bash_file), "--force"]
    )
    assert forced.exit_code == 0, forced.output
    assert bash_file.read_text(encoding="utf-8").startswith("#!/usr/bin/env bash\n")


def test_cli_export_unknown_format_and_bad_options_exit_2() -> None:
    bad_fmt = cli_runner.invoke(cli.app, ["export", "--format", "terraform"])
    assert bad_fmt.exit_code == 2

    bad_timeout = cli_runner.invoke(cli.app, ["export", "--format", "bash", "--timeout", "10"])
    assert bad_timeout.exit_code == 2

    bad_rule = cli_runner.invoke(
        cli.app, ["export", "--format", "bash", "--rule", "nonexistent.rule"]
    )
    assert bad_rule.exit_code == 2


def test_cli_export_readonly_rule_produces_only_manual_section() -> None:
    bash_res = cli_runner.invoke(
        cli.app, ["export", "--format", "bash", "--rule", "firewall.docker_bypass"]
    )
    assert bash_res.exit_code == 0, bash_res.output
    assert "Manual steps" in bash_res.stdout
    assert "firewall.docker_bypass" in bash_res.stdout
    assert "set -euo pipefail" not in bash_res.stdout
    assert "systemd-run" not in bash_res.stdout
    # Every non-empty line is a comment or shebang.
    for line in bash_res.stdout.splitlines():
        if line.strip():
            assert line.startswith("#")

    ansible_res = cli_runner.invoke(
        cli.app, ["export", "--format", "ansible", "--rule", "system.sudoers_audit"]
    )
    assert ansible_res.exit_code == 0, ansible_res.output
    assert "Manual steps" in ansible_res.stdout
    assert "system.sudoers_audit" in ansible_res.stdout
    assert "hosts: all" not in ansible_res.stdout
    assert "systemd-run" not in ansible_res.stdout
    for line in ansible_res.stdout.splitlines():
        if line.strip():
            assert line.startswith("#")


def test_export_plan_host_independence_for_all_builtin_rules() -> None:
    registry = RuleRegistry.discover()
    plans = [rule.export_plan("en") for rule in registry.list_rules()]
    assert all(p is not None for p in plans)
    apply_ids = [p.rule_id for p in plans if p is not None and p.apply_capable]
    manual_ids = [p.rule_id for p in plans if p is not None and not p.apply_capable]
    assert apply_ids == [
        "ssh.hardening",
        "system.sysctl_network",
        "system.unattended_upgrades",
    ]
    assert manual_ids == [
        "firewall.docker_bypass",
        "services.exposed_ports",
        "system.sudoers_audit",
    ]
    # Make sure no test helper context is needed anywhere.
    ctx = make_test_context()
    assert ctx.host.hostname == "srv01"


def _extract_bash_function(script: str, func_name: str) -> str:
    lines = script.splitlines()
    start_idx: int | None = None
    for idx, line in enumerate(lines):
        if line.startswith(f"{func_name}() {{"):
            start_idx = idx
            break
    assert start_idx is not None, f"Function {func_name} not found in bash export"
    collected: list[str] = []
    for line in lines[start_idx:]:
        collected.append(line)
        if line == "}":
            break
    return "\n".join(collected) + "\n"


def test_export_bash_is_container_env_execution(tmp_path: Path) -> None:
    bash_bin = shutil.which("bash")
    if bash_bin is None:
        pytest.skip("bash is not installed")

    engine = Engine.for_export(registry=RuleRegistry.discover())
    script = engine.export("bash", generated_date="2026-11-28", version="0.1.0")
    func_src = _extract_bash_function(script, "is_container_env")
    assert "-w /proc/sys" not in func_src

    def _run_case(
        *,
        mounts_text: str,
        dockerenv: bool = False,
        containerenv: bool = False,
    ) -> int:
        case_dir = tmp_path / f"case_{dockerenv}_{containerenv}_{abs(hash(mounts_text))}"
        case_dir.mkdir(parents=True, exist_ok=True)
        dockerenv_path = case_dir / "dockerenv"
        containerenv_path = case_dir / "containerenv"
        mounts_path = case_dir / "mounts"
        if dockerenv:
            dockerenv_path.write_text("", encoding="utf-8")
        if containerenv:
            containerenv_path.write_text("", encoding="utf-8")
        mounts_path.write_text(mounts_text, encoding="utf-8", newline="\n")

        patched = (
            func_src.replace("/.dockerenv", dockerenv_path.as_posix())
            .replace("/run/.containerenv", containerenv_path.as_posix())
            .replace("/proc/mounts", mounts_path.as_posix())
        )
        harness = f"set -u\nsystemd-detect-virt() {{ return 1; }}\n{patched}\nis_container_env\n"
        res = subprocess.run(
            [bash_bin, "-c", harness],
            capture_output=True,
            text=True,
            check=False,
        )
        return res.returncode

    # Normal host with rw /proc/sys mount must NOT be treated as a container.
    assert (
        _run_case(
            mounts_text="proc /proc/sys proc rw,nosuid,nodev,noexec,relatime 0 0\n",
        )
        == 1
    )
    # Read-only /proc/sys mount must be detected as a container.
    assert (
        _run_case(
            mounts_text="proc /proc/sys proc ro,nosuid,nodev,noexec,relatime 0 0\n",
        )
        == 0
    )
    # Remounted rw after ro follows the last entry (not a container).
    assert (
        _run_case(
            mounts_text=(
                "proc /proc/sys proc ro,relatime 0 0\nproc /proc/sys proc rw,relatime 0 0\n"
            ),
        )
        == 1
    )
    # Marker files trigger container detection even when /proc/sys is rw.
    assert (
        _run_case(
            mounts_text="proc /proc/sys proc rw,relatime 0 0\n",
            dockerenv=True,
        )
        == 0
    )
    assert (
        _run_case(
            mounts_text="proc /proc/sys proc rw,relatime 0 0\n",
            containerenv=True,
        )
        == 0
    )


def test_export_ansible_sysctl_builds_dropin_from_validated_keys_not_raw_stdout() -> None:
    import re

    engine = Engine.for_export(registry=RuleRegistry.discover())
    rendered = engine.export("ansible", generated_date="2026-11-28", version="0.1.0")
    plays = yaml.safe_load(rendered)
    play1 = plays[0]

    # Playbook defines fixed sysctl values in vars.
    sysctl_values = play1["vars"]["wargline_sysctl_values"]
    assert isinstance(sysctl_values, dict)
    assert sysctl_values["net.ipv4.tcp_syncookies"] == "1"
    assert sysctl_values["net.ipv4.conf.all.rp_filter"] == "2"

    tasks_by_name = {t["name"]: t for t in play1["tasks"]}

    # Pre-flight prints only eligible key names ($tmp_keys), not drop-in content ($tmp_staged),
    # and suppresses stdout of container check helpers.
    preflight_shell = tasks_by_name[
        "Pre-flight container, runtime key, and diff check for system.sysctl_network"
    ]["ansible.builtin.shell"]
    assert 'cat "$tmp_keys"' in preflight_shell
    assert 'cat "$tmp_staged"' not in preflight_shell
    assert "systemd-detect-virt --container --quiet >/dev/null 2>&1" in preflight_shell
    assert "/proc/mounts >/dev/null 2>&1" in preflight_shell

    # Separate validation task rejects any stdout line not matching ^net[./][A-Za-z0-9_./-]+$ or
    # not an expected base/per-interface key.
    validate_task = tasks_by_name["Validate sysctl pre-flight key names for system.sysctl_network"]
    that_clauses = validate_task["ansible.builtin.assert"]["that"]
    assert any("reject('match', '^net[./][A-Za-z0-9_./-]+$')" in clause for clause in that_clauses)
    assert any("wargline_sysctl_values.keys()" in clause for clause in that_clauses)

    # Confirm the regex rejects stray helper words and accepts valid net.* / net/* sysctl keys.
    key_re = re.compile(r"^net[./][A-Za-z0-9_./-]+$")
    assert all(key_re.match(k) for k in sysctl_values)
    for stray in ("none", "docker", "net.ipv4.tcp_syncookies = 1", "# Managed", "foo.bar"):
        assert key_re.match(stray) is None

    # Separate task builds wargline_sysctl_dropin_content from eligible keys and fixed values,
    # never directly from pre-flight stdout.
    build_task = tasks_by_name["Build sysctl drop-in content from eligible keys and fixed values"]
    tmpl = build_task["ansible.builtin.set_fact"]["wargline_sysctl_dropin_content"]
    assert "wargline_sysctl_preflight.stdout" not in tmpl
    assert "wargline_sysctl_eligible_keys" in tmpl
    assert "wargline_sysctl_values[key]" in tmpl

    # SSH service detection output is also strictly validated against allowed unit names.
    ssh_val_task = tasks_by_name["Validate detected SSH systemd unit name for ssh.hardening"]
    ssh_clauses = ssh_val_task["ansible.builtin.assert"]["that"]
    assert any("stdout_lines | length == 1" in clause for clause in ssh_clauses)
    assert any("in ['ssh', 'sshd']" in clause for clause in ssh_clauses)
    ssh_store = tasks_by_name["Store detected SSH systemd unit name"]["ansible.builtin.set_fact"]
    assert ssh_store["wargline_ssh_service"] == "{{ wargline_ssh_service_cmd.stdout_lines[0] }}"


def test_export_sysctl_detects_non_virtual_interfaces_at_runtime() -> None:
    engine = Engine.for_export(registry=RuleRegistry.discover())
    bash_out = engine.export("bash", generated_date="2026-11-28", version="0.1.0")
    ansible_out = engine.export("ansible", generated_date="2026-11-28", version="0.1.0")

    for content in (bash_out, ansible_out):
        assert "/sys/devices/virtual/net/" in content
        assert "/proc/sys/net/ipv4/conf/" in content
        assert "/proc/sys/net/ipv6/conf/" in content
        # Must never bake concrete interface names from generating host.
        assert "eth0" not in content
        assert "ens3" not in content
        assert "docker0" not in content


def test_export_bash_confirm_command_uses_sudo_when_sudo_user_is_set() -> None:
    engine = Engine.for_export(registry=RuleRegistry.discover())
    bash_out = engine.export("bash", generated_date="2026-11-28", version="0.1.0")
    assert 'if [[ -n "${SUDO_USER:-}" ]]; then' in bash_out
    assert "sudo systemctl stop %s" in bash_out
    assert "  systemctl stop %s" in bash_out


def test_export_sysctl_per_interface_keys_use_slash_form_and_allow_dots() -> None:
    engine = Engine.for_export(registry=RuleRegistry.discover())
    bash_out = engine.export("bash", generated_date="2026-11-28", version="0.1.0")
    ansible_out = engine.export("ansible", generated_date="2026-11-28", version="0.1.0")

    for content in (bash_out, ansible_out):
        assert 'iface_key="net/ipv4/conf/${iface}/${param}"' in content
        assert 'iface_key="net/ipv6/conf/${iface}/${param}"' in content
        assert 'iface_key="net.ipv4.conf.${iface}.${param}"' not in content
        assert 'iface_key="net.ipv6.conf.${iface}.${param}"' not in content

    # Ansible key validation regex must accept slash-form per-interface keys with dotted names.
    docs = yaml.safe_load(ansible_out)
    tasks_by_name = {task["name"]: task for task in docs[0]["tasks"]}
    validate_task = tasks_by_name["Validate sysctl pre-flight key names for system.sysctl_network"]
    that_clauses = validate_task["ansible.builtin.assert"]["that"]
    assert any("net/(" in clause for clause in that_clauses)
    assert any("[A-Za-z0-9_.-]+" in clause for clause in that_clauses)

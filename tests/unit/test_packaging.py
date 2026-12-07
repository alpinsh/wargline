import importlib.metadata
import importlib.resources
import importlib.util
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

import pytest
from typer.testing import CliRunner

from wargline import __version__, cli
from wargline.core.netinfo import load_high_risk_ports
from wargline.i18n import load_locale
from wargline.rules.sudoers_audit import load_gtfobins_sudo

REPO_ROOT = Path(__file__).resolve().parents[2]
cli_runner = CliRunner()


def test_package_data_paths_resolve_via_importlib_resources_and_loaders() -> None:
    pkg_root = importlib.resources.files("wargline")
    high_risk_res = pkg_root.joinpath("data", "high_risk_ports.yaml")
    gtfobins_res = pkg_root.joinpath("data", "gtfobins_sudo.yaml")

    assert high_risk_res.is_file()
    assert gtfobins_res.is_file()
    assert "ports:" in high_risk_res.read_text(encoding="utf-8")
    assert "binaries:" in gtfobins_res.read_text(encoding="utf-8")

    # Existing loaders parse the packaged data files cleanly.
    ports = load_high_risk_ports()
    assert len(ports) >= 10
    assert any(entry.port == 6379 for entry in ports)

    gtfobins = load_gtfobins_sudo()
    assert len(gtfobins) >= 10
    assert any(entry.basename == "vim" for entry in gtfobins)

    # Locale loader resolves en.yaml (either packaged wargline/locales or checkout locales/).
    catalog = load_locale("en")
    assert catalog.get("meta", {}).get("lang") == "en"
    assert "rules" in catalog
    packaged_locale = pkg_root.joinpath("locales", "en.yaml")
    checkout_locale = REPO_ROOT / "locales" / "en.yaml"
    assert packaged_locale.is_file() or checkout_locale.is_file()


def test_pyproject_packaging_metadata_and_urls() -> None:
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    urls = data["project"]["urls"]
    assert set(urls.keys()) == {"Homepage", "Source", "Issues", "Changelog"}
    for url in urls.values():
        assert url.startswith("https://github.com/alpinsh/wargline")

    wheel_cfg = data["tool"]["hatch"]["build"]["targets"]["wheel"]
    assert wheel_cfg["packages"] == ["src/wargline"]
    assert wheel_cfg["force-include"]["locales"] == "wargline/locales"

    sdist_cfg = data["tool"]["hatch"]["build"]["targets"]["sdist"]
    assert "/integrations" in sdist_cfg["include"]
    assert "/.claude-plugin" in sdist_cfg["include"]
    assert (REPO_ROOT / "integrations" / "SKILL.md").is_file()
    assert (REPO_ROOT / "integrations" / "hermes" / "LICENSE").is_file()
    assert (REPO_ROOT / ".claude-plugin" / "marketplace.json").is_file()


def test_built_sdist_contains_hermes_license_and_marketplace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sdist_path: Path | None = None

    if importlib.util.find_spec("hatchling") is not None:
        from hatchling.build import build_sdist

        monkeypatch.chdir(REPO_ROOT)
        filename = build_sdist(str(tmp_path))
        sdist_path = tmp_path / filename
    elif importlib.util.find_spec("build") is not None:
        proc = subprocess.run(
            [sys.executable, "-m", "build", "--sdist", "--no-isolation", "--outdir", str(tmp_path)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr or proc.stdout
        matches = sorted(tmp_path.glob("wargline-*.tar.gz"))
        assert len(matches) == 1
        sdist_path = matches[0]
    elif (uv_bin := shutil.which("uv")) is not None:
        proc = subprocess.run(
            [uv_bin, "build", "--sdist", "--out-dir", str(tmp_path)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr or proc.stdout
        matches = sorted(tmp_path.glob("wargline-*.tar.gz"))
        assert len(matches) == 1
        sdist_path = matches[0]
    else:
        pytest.skip("hatchling, build, or uv is not installed")

    assert sdist_path is not None and sdist_path.is_file()
    with tarfile.open(sdist_path, "r:gz") as archive:
        members = archive.getnames()
    assert any(name.endswith("/integrations/hermes/LICENSE") for name in members), members
    assert any(name.endswith("/.claude-plugin/marketplace.json") for name in members), members


def test_cli_version_flag_and_module_entrypoint() -> None:
    expected_version = importlib.metadata.version("wargline")
    assert expected_version == __version__

    res = cli_runner.invoke(cli.app, ["--version"])
    assert res.exit_code == 0, res.output
    assert res.stdout.strip() == f"wargline {expected_version}"

    proc = subprocess.run(
        [sys.executable, "-m", "wargline", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == f"wargline {expected_version}"


def test_readme_and_skill_md_cover_agent_integration_and_install_requirements() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    skill = (REPO_ROOT / "integrations" / "SKILL.md").read_text(encoding="utf-8")

    # ASCII only.
    assert readme.isascii()
    assert skill.isascii()

    # README Install: binary first, verification, root-owned PyPI/pipx/venv steps.
    assert "sha256sum -c SHA256SUMS --ignore-missing" in readme
    assert "gh attestation verify" in readme
    assert "--repo alpinsh/wargline" in readme
    assert "sudo tar -xzf wargline-<version>-linux-<arch>.tar.gz -C /opt" in readme
    assert "Ubuntu 22.04" in readme
    assert "root-owned" in readme
    assert "/opt/wargline" in readme
    assert "pipx install --global" in readme
    assert (
        "PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install 'wargline[mcp,tui]'" in readme
    )
    assert "per-user `pipx install`" in readme.lower()
    # RHEL 9 family install steps and Tested on line.
    assert "dnf install python3.12 python3.12-pip" in readme
    assert "python3.12 -m venv /opt/wargline-venv" in readme
    assert "/opt/wargline-venv/bin/pip install 'wargline[mcp,tui]'" in readme
    assert "/usr/bin/wargline" in readme
    assert "secure_path" in readme
    assert "AlmaLinux 9.9" in readme
    assert "SELinux enforcing" in readme
    assert "Debian was not tested on a real server" in readme
    assert "glibc older than 2.28" in readme
    # ufw note under sysctl rule description.
    assert "/etc/ufw/sysctl.conf" in readme
    assert "ufw reload" in readme

    # README "What the safety model does not cover": three new lines.
    assert "MCP read-only mode does not make the agent read-only" in readme
    assert "keep wrong results too" in readme
    assert "not at files the command reads" in readme

    # README Agent integration: non-root sudoers, visudo -cf, MCP config, reconnect note.
    assert "<agent> ALL=(root) NOPASSWD: /usr/local/bin/wargline mcp" in readme
    assert "visudo -cf" in readme
    assert "separate rule" in readme.lower()
    assert '"/usr/bin/sudo"' in readme
    assert '"-n"' in readme
    assert '"/usr/local/bin/wargline"' in readme
    assert "reconnect" in readme.lower()

    # SKILL.md: three new agent rules.
    assert "99-wargline.conf" in skill
    assert "00-wargline.conf" in skill
    assert "20auto-upgrades" in skill
    assert "scan_system" in skill
    assert "before saying a rule is clean" in skill.lower()
    assert "sudo password" in skill.lower()


def test_integration_dockerfile_does_not_chain_commands_with_or_true() -> None:
    dockerfile = (REPO_ROOT / "tests" / "integration" / "Dockerfile").read_text(encoding="utf-8")
    # A `RUN a && b && cmd || true` chain swallows failures in `a` and `b`.
    lines = dockerfile.splitlines()
    for line in lines:
        if "|| true" in line:
            assert "&&" not in line, f"Swallowing earlier failures in Dockerfile line: {line!r}"


def test_cli_help_version_is_plain_flag_without_bool() -> None:
    res = cli_runner.invoke(cli.app, ["--help"])
    assert res.exit_code == 0, res.output
    # Typer forces colour output when GITHUB_ACTIONS is set, so strip ANSI codes first.
    plain = re.sub(r"\x1b\[[0-9;]*m", "", res.stdout)
    version_lines = [line for line in plain.splitlines() if "--version" in line]
    assert version_lines, plain
    for line in version_lines:
        assert "<bool>" not in line, f"--version should be a plain flag, got: {line!r}"
        assert "BOOLEAN" not in line, f"--version should be a plain flag, got: {line!r}"


def test_integration_sysctl_scenario_checks_eth0_effective_apply_and_rollback() -> None:
    scenarios = (REPO_ROOT / "tests" / "integration" / "test_scenarios.py").read_text(
        encoding="utf-8"
    )
    assert "net.ipv4.conf.eth0.send_redirects" in scenarios
    assert "eth0" in scenarios
    assert "state=confirmed" in scenarios


def test_release_packaging_scripts_workflows_and_docs() -> None:
    import yaml

    releasing = (REPO_ROOT / "RELEASING.md").read_text(encoding="utf-8")
    assert releasing.isascii()
    assert "--index-url https://test.pypi.org/simple/" in releasing
    assert "--extra-index-url https://pypi.org/simple/" in releasing

    for rel_path in (
        "packaging/wargline.spec",
        "packaging/requirements-binary.in",
        "packaging/build-binary.sh",
        "packaging/smoke-binary.sh",
        "packaging/smoke-pipx.sh",
    ):
        content = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        assert content.isascii(), f"{rel_path} must be ASCII"
        assert "\r\n" not in content, f"{rel_path} must use LF line endings"

    conftest_text = (REPO_ROOT / "tests" / "integration" / "conftest.py").read_text(
        encoding="utf-8"
    )
    assert "WARGLINE_INTEGRATION_TARBALL" in conftest_text

    ci_doc = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text("utf-8"))
    assert "workflow_call" in ci_doc[True]

    rel_doc = yaml.safe_load(
        (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text("utf-8")
    )
    assert rel_doc["permissions"] == {}
    assert "push" in rel_doc[True]
    assert "workflow_dispatch" in rel_doc[True]
    expected_jobs = {
        "version-check",
        "ci",
        "build-python",
        "build-binary",
        "smoke-binary",
        "integration-binary",
        "smoke-pipx",
        "checksums-and-attest",
        "publish-testpypi",
        "publish-pypi",
        "github-release",
    }
    assert expected_jobs.issubset(set(rel_doc["jobs"].keys()))


def test_pyinstaller_spec_collects_builtin_rule_modules_explicitly() -> None:
    spec_text = (REPO_ROOT / "packaging" / "wargline.spec").read_text(encoding="utf-8")
    assert "BUILTIN_RULE_MODULES" in spec_text
    assert "hiddenimports" in spec_text


def test_smoke_binary_checks_all_rules_and_build_checks_pyinstaller_log() -> None:
    smoke_text = (REPO_ROOT / "packaging" / "smoke-binary.sh").read_text(encoding="utf-8")
    assert "rules_evaluated" in smoke_text
    for rule_id in (
        "firewall.docker_bypass",
        "services.exposed_ports",
        "ssh.hardening",
        "system.sudoers_audit",
        "system.sysctl_network",
        "system.unattended_upgrades",
    ):
        assert rule_id in smoke_text, f"smoke-binary.sh missing check for {rule_id}"

    build_text = (REPO_ROOT / "packaging" / "build-binary.sh").read_text(encoding="utf-8")
    assert "Failed to collect submodules" in build_text
    assert "Hidden import" in build_text
    assert "not found" in build_text


def test_container_scripts_pass_stdin_check_completion_and_create_opt() -> None:
    expected_sentinels = {
        "packaging/build-binary.sh": "[OK] build complete",
        "packaging/smoke-binary.sh": "[OK] smoke complete",
        "packaging/smoke-pipx.sh": "[OK] smoke complete",
    }
    for rel_path, sentinel in expected_sentinels.items():
        text = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        # Every docker run reading a heredoc on stdin must pass -i.
        assert "docker run --rm -i" in text, f"{rel_path} missing `docker run --rm -i`"
        # Sentinel must appear twice: printed inside the container and checked on the host.
        assert text.count(sentinel) >= 2, f"{rel_path} must print and verify {sentinel!r}"
        assert "grep -Fqx" in text, f"{rel_path} must fail if sentinel line is missing"

    build_text = (REPO_ROOT / "packaging" / "build-binary.sh").read_text(encoding="utf-8")
    # Host must verify the built tarball exists after docker run.
    after_eof = build_text.rsplit("\nEOF\n", maxsplit=1)[1]
    assert "${REPO_ROOT}/dist/" in after_eof

    smoke_text = (REPO_ROOT / "packaging" / "smoke-binary.sh").read_text(encoding="utf-8")
    mkdir_pos = smoke_text.find("mkdir -p /opt")
    tar_pos = smoke_text.find("tar -xzf /mnt/wargline.tar.gz -C /opt")
    assert mkdir_pos != -1 and tar_pos != -1 and mkdir_pos < tar_pos


def test_lock_command_matches_universal_hash_command() -> None:
    expected_cmd = (
        "uv pip compile packaging/requirements-binary.in --universal "
        "--python-version 3.12 --generate-hashes --no-emit-package wargline "
        "-o packaging/requirements-binary.txt"
    )
    releasing = (REPO_ROOT / "RELEASING.md").read_text(encoding="utf-8")
    req_in = (REPO_ROOT / "packaging" / "requirements-binary.in").read_text(encoding="utf-8")
    assert expected_cmd in releasing
    assert expected_cmd in req_in

    lock = (REPO_ROOT / "packaging" / "requirements-binary.txt").read_text(encoding="utf-8")
    assert expected_cmd in lock
    assert "--hash=sha256:" in lock
    assert not any(line.startswith("wargline") for line in lock.splitlines())


def test_workflows_and_dependabot_pinning_and_hardening() -> None:
    import re

    import yaml

    expected_pins = {
        "actions/checkout": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
        "actions/setup-python": (
            "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0"
        ),
        "actions/upload-artifact": (
            "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2"
        ),
        "actions/download-artifact": (
            "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2"
        ),
        "actions/attest-build-provenance": (
            "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2"
        ),
        "pypa/gh-action-pypi-publish": (
            "pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086 # v1.14.3"
        ),
        "gitleaks/gitleaks-action": (
            "gitleaks/gitleaks-action@e0c47f4f8be36e29cdc102c57e68cb5cbf0e8d1e # v3"
        ),
    }

    for wf_rel in (".github/workflows/ci.yml", ".github/workflows/release.yml"):
        wf_text = (REPO_ROOT / wf_rel).read_text(encoding="utf-8")
        assert "<sha>" not in wf_text, f"{wf_rel} still contains <sha> placeholder"
        for line in wf_text.splitlines():
            m = re.match(r"^\s*uses:\s+([^\s@]+@.+)$", line)
            if not m:
                continue
            uses_rhs = m.group(1).strip()
            action_name = uses_rhs.split("@", 1)[0]
            assert action_name in expected_pins, f"Unexpected action {action_name} in {wf_rel}"
            assert uses_rhs == expected_pins[action_name], (
                f"{wf_rel}: expected {expected_pins[action_name]!r}, got {uses_rhs!r}"
            )

    ci_doc = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text("utf-8"))
    checkout_steps = [
        step
        for job in ci_doc["jobs"].values()
        for step in job.get("steps", [])
        if str(step.get("uses", "")).startswith("actions/checkout@")
    ]
    assert len(checkout_steps) == 3
    for step in checkout_steps:
        assert step.get("with", {}).get("persist-credentials") is False
    gitleaks_checkout = ci_doc["jobs"]["gitleaks"]["steps"][0]
    assert gitleaks_checkout["with"]["fetch-depth"] == 0
    assert gitleaks_checkout["with"]["persist-credentials"] is False

    rel_text = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert (
        "uses: ./.github/workflows/ci.yml "
        "# zizmor: ignore[self-repository] actionlint does not support $/ yet"
    ) in rel_text

    dep_doc = yaml.safe_load((REPO_ROOT / ".github" / "dependabot.yml").read_text("utf-8"))
    assert len(dep_doc["updates"]) == 2
    for entry in dep_doc["updates"]:
        assert entry.get("cooldown", {}).get("default-days") == 7


def test_smoke_pipx_matches_updated_install_path_refusal_text() -> None:
    smoke_pipx = (REPO_ROOT / "packaging" / "smoke-pipx.sh").read_text(encoding="utf-8")
    assert "pipx install --global" not in smoke_pipx
    assert "/opt/wargline" in smoke_pipx
    assert "root-owned venv" in smoke_pipx
    assert "root-owned pipx install" in smoke_pipx
    assert 'README "Install"' in smoke_pipx

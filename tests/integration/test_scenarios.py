from __future__ import annotations

import json
import re
import time
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from integration.conftest import ContainerRunner

pytestmark = pytest.mark.integration

_SSH_TEST_KEY = "/home/ops/.ssh/id_ed25519"
_SSH_DROPIN_INSECURE = "/etc/ssh/sshd_config.d/10-test-insecure.conf"
_SSH_DROPIN_WARGLINE = "/etc/ssh/sshd_config.d/00-wargline.conf"
_SYSCTL_DROPIN_WARGLINE = "/etc/sysctl.d/99-wargline.conf"
_SNAPSHOT_ID_RE = re.compile(r"\(snapshot:\s*([A-Za-z0-9_-]+)\)")
_EXPORT_TIMER_RE = re.compile(
    r"Watchdog timer:\s*(wargline-export-rollback-[A-Za-z0-9_.-]+\.timer)"
)


def _ssh_cmd_args(remote_command: str) -> list[str]:
    return [
        "ssh",
        "-i",
        _SSH_TEST_KEY,
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "ops@127.0.0.1",
        remote_command,
    ]


def _parse_sshd_t(container: ContainerRunner) -> dict[str, str]:
    res = container.exec(["sshd", "-T"], check=True)
    values: dict[str, str] = {}
    for line in res.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            values[parts[0].lower()] = parts[1].strip().lower()
    return values


def _cleanup_wargline_state(container: ContainerRunner) -> None:
    container.exec_sh(
        """
        set +e
        for unit in $(systemctl list-timers --all --plain --no-legend 'wargline-*.timer' \
            | awk '{print $NF}' | grep -E '^wargline-.*\\.timer$'); do
            systemctl stop "$unit" >/dev/null 2>&1 || true
            systemctl reset-failed "$unit" >/dev/null 2>&1 || true
        done
        rm -f /etc/ssh/sshd_config.d/00-wargline.conf /etc/ssh/sshd_config.d/10-test-insecure.conf
        rm -f /etc/sysctl.d/99-wargline.conf /tmp/h.sh
        rm -rf /var/lib/wargline/snapshots /var/lib/wargline/export-*
        systemctl try-reload-or-restart ssh >/dev/null 2>&1 || true
        """,
        timeout=30.0,
    )


def _write_insecure_ssh_dropin(container: ContainerRunner) -> None:
    container.exec_sh(
        f"""
        set -eu
        cat <<'EOF' > {_SSH_DROPIN_INSECURE}
PermitRootLogin yes
PasswordAuthentication yes
KbdInteractiveAuthentication yes
MaxAuthTries 6
X11Forwarding yes
EOF
        chmod 0644 {_SSH_DROPIN_INSECURE}
        sshd -t
        systemctl try-reload-or-restart ssh
        """,
        check=True,
    )


def test_integration_scan_json_contract(integration_container: ContainerRunner) -> None:
    proc = integration_container.exec(["wargline", "scan", "--format", "json"], check=True)
    payload = json.loads(proc.stdout)
    assert "schema_version" in payload
    assert payload["schema_version"]
    assert "summary" in payload
    assert set(payload["summary"].keys()) == {"critical", "high", "medium", "low", "info"}
    assert all(isinstance(v, int) for v in payload["summary"].values())


def test_integration_ssh_apply_and_timer_rollback(
    integration_container: ContainerRunner,
) -> None:
    _cleanup_wargline_state(integration_container)
    try:
        _write_insecure_ssh_dropin(integration_container)
        before = _parse_sshd_t(integration_container)
        assert before["passwordauthentication"] == "yes"
        assert before["permitrootlogin"] == "yes"

        apply_proc = integration_container.exec(
            [
                "sudo",
                "-u",
                "ops",
                "sudo",
                "wargline",
                "fix",
                "--rule",
                "ssh.hardening",
                "--timeout",
                "30",
            ],
            check=True,
            timeout=60.0,
        )
        match = _SNAPSHOT_ID_RE.search(apply_proc.stdout)
        assert match is not None, f"Snapshot ID missing from output:\n{apply_proc.stdout}"
        snap_id = match.group(1)

        hardened = _parse_sshd_t(integration_container)
        assert hardened["passwordauthentication"] == "no"
        assert hardened["permitrootlogin"] == "no"
        assert hardened["kbdinteractiveauthentication"] == "no"
        assert hardened["maxauthtries"] == "3"
        assert hardened["x11forwarding"] == "no"

        # Wait past the 30s rollback timer without confirming.
        time.sleep(35.0)

        restored = _parse_sshd_t(integration_container)
        assert restored["passwordauthentication"] == "yes"
        assert restored["permitrootlogin"] == "yes"
        dropin_check = integration_container.exec(["test", "-e", _SSH_DROPIN_WARGLINE])
        assert dropin_check.returncode != 0

        list_proc = integration_container.exec(["wargline", "rollback", "--list"], check=True)
        assert snap_id in list_proc.stdout
        assert "state=rolled_back" in list_proc.stdout
    finally:
        _cleanup_wargline_state(integration_container)


def test_integration_ssh_apply_and_confirm_from_new_ssh_connection(
    integration_container: ContainerRunner,
) -> None:
    _cleanup_wargline_state(integration_container)
    try:
        _write_insecure_ssh_dropin(integration_container)

        # Apply over an SSH session so the snapshot records a resolved SSH session.
        apply_proc = integration_container.exec(
            _ssh_cmd_args("sudo wargline fix --rule ssh.hardening --timeout 45"),
            check=True,
            timeout=60.0,
        )
        match = _SNAPSHOT_ID_RE.search(apply_proc.stdout)
        assert match is not None, f"Snapshot ID missing from output:\n{apply_proc.stdout}"
        snap_id = match.group(1)
        timer_unit = f"wargline-rollback-{snap_id}.timer"

        # Confirm from a new SSH connection inside the container.
        confirm_proc = integration_container.exec(
            _ssh_cmd_args(f"sudo wargline confirm {snap_id}"),
            check=True,
            timeout=30.0,
        )
        assert "[OK]" in confirm_proc.stdout

        list_proc = integration_container.exec(["wargline", "rollback", "--list"], check=True)
        assert snap_id in list_proc.stdout
        assert "state=confirmed" in list_proc.stdout

        timer_state = integration_container.exec(["systemctl", "is-active", timer_unit])
        assert timer_state.returncode != 0
        assert timer_state.stdout.strip() != "active"
    finally:
        _cleanup_wargline_state(integration_container)


def test_integration_sysctl_apply_and_rollback(
    integration_container: ContainerRunner,
) -> None:
    _cleanup_wargline_state(integration_container)
    orig_redirects = integration_container.exec(
        ["sysctl", "-n", "net.ipv4.conf.all.accept_redirects"], check=True
    ).stdout.strip()
    orig_martians = integration_container.exec(
        ["sysctl", "-n", "net.ipv4.conf.all.log_martians"], check=True
    ).stdout.strip()
    orig_eth0_send_redirects = integration_container.exec(
        ["sysctl", "-n", "net.ipv4.conf.eth0.send_redirects"], check=True
    ).stdout.strip()
    detect_virt_path = integration_container.exec_sh(
        "command -v systemd-detect-virt", check=True
    ).stdout.strip()
    had_dockerenv = integration_container.exec(["test", "-f", "/.dockerenv"]).returncode == 0
    mounted_fake = False

    try:
        # Hide container markers so sysctl apply is allowed.
        integration_container.exec_sh(
            f"""
            set -eu
            rm -f /.dockerenv
            cat <<'EOF' > /tmp/fake-systemd-detect-virt
#!/bin/sh
exit 1
EOF
            chmod 0755 /tmp/fake-systemd-detect-virt
            mount --bind /tmp/fake-systemd-detect-virt {detect_virt_path}
            """,
            check=True,
        )
        mounted_fake = True

        # Ensure managed keys and container eth0 (a virtual veth) are non-compliant before apply.
        integration_container.exec(
            ["sysctl", "-w", "net.ipv4.conf.all.accept_redirects=1"], check=True
        )
        integration_container.exec(["sysctl", "-w", "net.ipv4.conf.all.log_martians=0"], check=True)
        integration_container.exec(
            ["sysctl", "-w", "net.ipv4.conf.eth0.send_redirects=1"], check=True
        )

        apply_proc = integration_container.exec(
            ["wargline", "fix", "--rule", "system.sysctl_network", "--timeout", "30"],
            check=True,
            timeout=60.0,
        )
        match = _SNAPSHOT_ID_RE.search(apply_proc.stdout)
        assert match is not None, f"Snapshot ID missing from output:\n{apply_proc.stdout}"
        snap_id = match.group(1)

        assert (
            integration_container.exec(
                ["sysctl", "-n", "net.ipv4.conf.all.accept_redirects"], check=True
            ).stdout.strip()
            == "0"
        )
        assert (
            integration_container.exec(
                ["sysctl", "-n", "net.ipv4.conf.all.log_martians"], check=True
            ).stdout.strip()
            == "1"
        )
        # Container eth0 is a virtual veth: updated at runtime only, never written to the drop-in.
        assert (
            integration_container.exec(
                ["sysctl", "-n", "net.ipv4.conf.eth0.send_redirects"], check=True
            ).stdout.strip()
            == "0"
        )
        dropin_text = integration_container.exec(
            ["cat", _SYSCTL_DROPIN_WARGLINE], check=True
        ).stdout
        assert "net.ipv4.conf.eth0.send_redirects" not in dropin_text

        # Wait past the 30s timeout without confirming; verify runtime values are restored.
        time.sleep(35.0)

        assert (
            integration_container.exec(
                ["sysctl", "-n", "net.ipv4.conf.all.accept_redirects"], check=True
            ).stdout.strip()
            == "1"
        )
        assert (
            integration_container.exec(
                ["sysctl", "-n", "net.ipv4.conf.all.log_martians"], check=True
            ).stdout.strip()
            == "0"
        )
        assert (
            integration_container.exec(
                ["sysctl", "-n", "net.ipv4.conf.eth0.send_redirects"], check=True
            ).stdout.strip()
            == "1"
        )
        assert integration_container.exec(["test", "-e", _SYSCTL_DROPIN_WARGLINE]).returncode != 0

        list_proc = integration_container.exec(["wargline", "rollback", "--list"], check=True)
        assert snap_id in list_proc.stdout
        assert "state=rolled_back" in list_proc.stdout

        # Second apply followed by explicit confirmation disarms the timer and keeps changes.
        confirm_apply = integration_container.exec(
            ["wargline", "fix", "--rule", "system.sysctl_network", "--timeout", "45"],
            check=True,
            timeout=60.0,
        )
        confirm_match = _SNAPSHOT_ID_RE.search(confirm_apply.stdout)
        assert confirm_match is not None, (
            f"Snapshot ID missing from second apply output:\n{confirm_apply.stdout}"
        )
        snap_confirm_id = confirm_match.group(1)
        confirm_timer = f"wargline-rollback-{snap_confirm_id}.timer"

        confirm_proc = integration_container.exec(
            ["wargline", "confirm", snap_confirm_id],
            check=True,
            timeout=30.0,
        )
        assert "[OK]" in confirm_proc.stdout

        list_after_confirm = integration_container.exec(
            ["wargline", "rollback", "--list"], check=True
        )
        assert snap_confirm_id in list_after_confirm.stdout
        assert "state=confirmed" in list_after_confirm.stdout

        timer_state = integration_container.exec(["systemctl", "is-active", confirm_timer])
        assert timer_state.returncode != 0
        assert timer_state.stdout.strip() != "active"
        assert integration_container.exec(["test", "-f", _SYSCTL_DROPIN_WARGLINE]).returncode == 0
        assert (
            integration_container.exec(
                ["sysctl", "-n", "net.ipv4.conf.all.accept_redirects"], check=True
            ).stdout.strip()
            == "0"
        )
        assert (
            integration_container.exec(
                ["sysctl", "-n", "net.ipv4.conf.all.log_martians"], check=True
            ).stdout.strip()
            == "1"
        )
        assert (
            integration_container.exec(
                ["sysctl", "-n", "net.ipv4.conf.eth0.send_redirects"], check=True
            ).stdout.strip()
            == "0"
        )
    finally:
        if mounted_fake:
            integration_container.exec(["umount", detect_virt_path], timeout=15.0)
        integration_container.exec(["rm", "-f", "/tmp/fake-systemd-detect-virt"], timeout=15.0)
        if had_dockerenv:
            integration_container.exec(["touch", "/.dockerenv"], timeout=15.0)
        integration_container.exec(
            ["sysctl", "-w", f"net.ipv4.conf.all.accept_redirects={orig_redirects}"], timeout=15.0
        )
        integration_container.exec(
            ["sysctl", "-w", f"net.ipv4.conf.all.log_martians={orig_martians}"], timeout=15.0
        )
        integration_container.exec(
            ["sysctl", "-w", f"net.ipv4.conf.eth0.send_redirects={orig_eth0_send_redirects}"],
            timeout=15.0,
        )
        _cleanup_wargline_state(integration_container)


def test_integration_exported_bash_apply_confirm_and_idempotent(
    integration_container: ContainerRunner,
) -> None:
    _cleanup_wargline_state(integration_container)
    try:
        _write_insecure_ssh_dropin(integration_container)

        integration_container.exec_sh(
            "wargline export --format bash > /tmp/h.sh && chmod 0755 /tmp/h.sh",
            check=True,
        )

        first_run = integration_container.exec(
            ["sudo", "-u", "ops", "sudo", "/tmp/h.sh", "--timeout", "30"],
            check=True,
            timeout=60.0,
        )
        match = _EXPORT_TIMER_RE.search(first_run.stdout)
        assert match is not None, f"Watchdog timer missing from export output:\n{first_run.stdout}"
        timer_unit = match.group(1)

        # Confirm by stopping the rollback timer from a new SSH connection.
        integration_container.exec(
            _ssh_cmd_args(f"sudo systemctl stop {timer_unit}"),
            check=True,
            timeout=30.0,
        )
        timer_check = integration_container.exec(["systemctl", "is-active", timer_unit])
        assert timer_check.returncode != 0

        # Second run must report already compliant and arm no new rollback timer.
        second_run = integration_container.exec(
            ["sudo", "-u", "ops", "sudo", "/tmp/h.sh", "--timeout", "30"],
            check=True,
            timeout=60.0,
        )
        assert "already compliant" in second_run.stdout.lower()

        active_timers = integration_container.exec(
            [
                "systemctl",
                "list-timers",
                "--plain",
                "--no-legend",
                "wargline-export-rollback-*.timer",
            ]
        )
        assert "wargline-export-rollback-" not in active_timers.stdout
    finally:
        _cleanup_wargline_state(integration_container)


def test_integration_approve_without_tty_exits_2(
    integration_container: ContainerRunner,
) -> None:
    proc = integration_container.exec(
        ["wargline", "approve", "req-20261128T120000Z-deadbeef"],
        timeout=30.0,
    )
    assert proc.returncode == 2
    assert "interactive terminal" in (proc.stdout + proc.stderr).lower()

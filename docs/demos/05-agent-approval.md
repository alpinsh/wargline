# Agent request approved by a human

Captured with wargline 0.1.0 in a disposable Ubuntu 24.04 systemd container (host name `srv01`). The agent side is a minimal MCP client over stdio; the human side is an SSH session as `ops`. Tool results are shown as returned (redaction is on by default).

## 1. The agent previews and requests

The MCP server runs with write requests enabled:

```
sudo wargline mcp --allow-write
```

The agent calls `preview_fix` for `ssh.hardening`, then `request_apply` with the returned `preview_hash`. `request_apply` changes nothing on the host; it returns:

```json
{
  "approve_command": "sudo wargline approve req-20261128T204955Z-1f1b478f",
  "created_at": "2026-11-28T20:49:55.624641+00:00",
  "expires_at": "2026-11-28T20:59:55.624641+00:00",
  "preview_hash": "bf7727fb4101662c442c6c713e5a0b16227c9445cb33ee40479ac1a12b5b034d",
  "preview_summary": {
    "changed_paths": [
      "/etc/ssh/sshd_config.d/00-wargline.conf"
    ],
    "commands": [
      "systemd-run '--unit=wargline-rollback-<snapshot-id>' --on-active=60s --timer-property=AccuracySec=1s --collect /opt/wargline/bin/python -m wargline rollback --snapshot '<snapshot-id>' --force",
      "systemctl is-active 'wargline-rollback-<snapshot-id>.timer'",
      "sshd -t",
      "sshd -T",
      "systemctl try-reload-or-restart ssh"
    ],
    "warnings": []
  },
  "reject_command": "sudo wargline approve req-20261128T204955Z-1f1b478f --reject",
  "request_id": "req-20261128T204955Z-1f1b478f",
  "rule_id": "ssh.hardening",
  "state": "pending"
}
```

The agent shows the human the request id and the approve command.

## 2. The human reviews and applies in a terminal

```
sudo wargline approve req-20261128T204955Z-1f1b478f
```

```text
Preview: ssh.hardening [READY]
Blast radius:
  Risk level: high
  Restarts services: sshd
  Disrupts active sessions: no
Watchdog: systemd rollback timer (60s)
File changes:
  [create] /etc/ssh/sshd_config.d/00-wargline.conf
    --- /dev/null
    +++ b/etc/ssh/sshd_config.d/00-wargline.conf
    @@ -0,0 +1,6 @@
    +# Managed by wargline (ssh.hardening)
    +PermitRootLogin no
    +PasswordAuthentication no
    +KbdInteractiveAuthentication no
    +MaxAuthTries 3
    +X11Forwarding no
Commands:
  -> systemd-run '--unit=wargline-rollback-<snapshot-id>' --on-active=60s
--timer-property=AccuracySec=1s --collect /opt/wargline/bin/python -m wargline rollback --snapshot
'<snapshot-id>' --force
  -> systemctl is-active 'wargline-rollback-<snapshot-id>.timer'
  -> sshd -t
  -> sshd -T
  -> systemctl try-reload-or-restart ssh
Preview hash: bf7727fb4101662c442c6c713e5a0b16227c9445cb33ee40479ac1a12b5b034d
Type 'ssh.hardening' to approve and apply (anything else cancels): ssh.hardening
[OK] Applied ssh.hardening (snapshot: 20261128T205009Z-7fef3f26).
[WARN] Dead-man's switch 'wargline-rollback-20261128T205009Z-7fef3f26.timer' armed for 60s.
Open a new SSH connection and run `sudo wargline confirm 20261128T205009Z-7fef3f26` before the timer
 expires.
```

## 3. The agent checks the status

`get_request_status` now reports the apply and tells the agent what to ask for next:

```json
{
    "confirm_command": "sudo wargline confirm 20261128T205009Z-7fef3f26",
    "created_at": "2026-11-28T20:49:55.624641+00:00",
    "error": null,
    "expires_at": "2026-11-28T20:59:55.624641+00:00",
    "next_step": "Ask the human operator to open a new SSH session and run `sudo wargline confirm 20261128T205009Z-7fef3f26` before the rollback timer expires.",
    "request_id": "req-20261128T204955Z-1f1b478f",
    "rule_id": "ssh.hardening",
    "session_kind": "ssh",
    "snapshot_id": "20261128T205009Z-7fef3f26",
    "state": "applied",
    "watchdog_unit": "wargline-rollback-20261128T205009Z-7fef3f26.timer"
}
```

## 4. The human confirms from a new SSH session

```
sudo wargline confirm 20261128T205009Z-7fef3f26
```

```text
[OK] Confirmed snapshot 20261128T205009Z-7fef3f26 and disarmed rollback timer.
```

```json
{
    "created_at": "2026-11-28T20:49:55.624641+00:00",
    "error": null,
    "expires_at": "2026-11-28T20:59:55.624641+00:00",
    "request_id": "req-20261128T204955Z-1f1b478f",
    "rule_id": "ssh.hardening",
    "session_kind": "ssh",
    "snapshot_id": "20261128T205009Z-7fef3f26",
    "state": "confirmed",
    "watchdog_unit": "wargline-rollback-20261128T205009Z-7fef3f26.timer"
}
```

There is no MCP tool for apply, confirm or rollback. If the human had not confirmed, the timer would have restored the previous configuration and the status would read `rolled_back`.

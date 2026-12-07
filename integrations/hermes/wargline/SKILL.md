---
name: wargline
description: Audit Linux server hardening and preview safe fixes.
version: 1.0.0
author: Alpin Karagözoğlu (alpinsh)
license: MIT
platforms: [linux]
metadata:
  hermes:
    tags: [Security, Linux, Hardening, MCP, Audit]
    homepage: https://github.com/alpinsh/wargline
prerequisites:
  commands: [wargline]
---

# wargline Skill

Run read-only Linux server hardening audits on the local host through the `wargline` MCP server, inspect concrete host evidence with MITRE ATT&CK mappings, preview exact unified diffs, and export host-independent remediation scripts or Ansible playbooks. When the server is started with `--allow-write`, submit pending apply requests for human approval. The agent never applies, confirms, or rolls back host changes; a human operator always executes those actions in an interactive terminal.

## When to Use

- Auditing SSH configuration, Docker firewall exposure, wildcard listening services, sudoers rules, kernel network sysctl settings, and automatic security upgrades on the local Linux host.
- Running scheduled drift checks to detect newly exposed ports, stale armed snapshots, or hardening regressions.
- Explaining a finding with concrete host evidence, risk summary, MITRE ATT&CK references, and blast radius before proposing remediation.
- Previewing exact configuration diffs and shell commands for a human to review, or exporting a standalone Bash script or Ansible playbook for other hosts.
- Submitting a pending apply request when the operator has explicitly enabled `--allow-write`.

## Prerequisites

1. Install `wargline` in a root-owned location (for example `/opt/wargline` or a root-owned virtual environment). Follow the [wargline install guide](https://github.com/alpinsh/wargline#install).

2. Grant the user Hermes runs as a narrow sudoers rule in `/etc/sudoers.d/wargline-mcp` (mode `0440`, owned by `root:root`):

```sudoers
hermes ALL=(root) NOPASSWD: /opt/wargline/bin/wargline mcp
```

Validate the file with `visudo -c` before installing it:

```sh
sudo visudo -cf /etc/sudoers.d/wargline-mcp
```

Because `sudo` matches the exact command and arguments, this rule allows only the read-only MCP server. Running `wargline mcp --allow-write`, `wargline scan`, `wargline mcp --no-redact`, or any mutating subcommand still asks for a password and fails under `sudo -n`.

3. Register the `wargline` MCP server in `~/.hermes/config.yaml`:

```yaml
mcp_servers:
  wargline:
    command: "/usr/bin/sudo"
    args: ["-n", "/opt/wargline/bin/wargline", "mcp"]
```

Restart the Hermes gateway after editing `~/.hermes/config.yaml` so the updated server configuration takes effect.

4. Write requests are opt-in and off by default. To enable them, add a separate sudoers rule (validated with `visudo -c`) and append `"--allow-write"` to `args`:

```sudoers
hermes ALL=(root) NOPASSWD: /opt/wargline/bin/wargline mcp --allow-write
```

```yaml
mcp_servers:
  wargline:
    command: "/usr/bin/sudo"
    args: ["-n", "/opt/wargline/bin/wargline", "mcp", "--allow-write"]
```

Write mode exposes `request_apply` and `get_request_status` only. Neither tool modifies system configuration or reloads services; a human still approves and applies each change in an interactive terminal with `sudo wargline approve <request-id>`.

## How to Run

Call the `wargline` MCP server tools directly for all audits, explanations, previews, exports, and status checks. Every tool call refreshes host telemetry before running so results reflect live system state rather than cached output.

For recurring drift checks, schedule a task with the Hermes `cronjob` tool. A weekly read-only schedule works well:

- Call `scan_system` with no filters so all six built-in rules run.
- Compare the active rule IDs, severities, stale snapshot warnings, and rule errors against the previous baseline.
- Report only newly introduced findings, severity increases, or rule errors instead of repeating unchanged items.

CLI fallback note: running `wargline scan` through `terminal` without root produces partial results (sudoers inspection and socket process names need root), and an agent limited to the narrow MCP sudoers rule above cannot run `sudo wargline scan` without a password. Use the `wargline` MCP server instead of `terminal`.

## Quick Reference

| Tool | Mode | Arguments | Purpose |
| --- | --- | --- | --- |
| `scan_system` | Read-only | `layers?`, `rules?` | Run hardening checks and return a structured `ScanReport`. |
| `explain_rule` | Read-only | `rule_id` | Return risk, evidence summary, remediation overview, blast radius, and MITRE IDs. |
| `preview_fix` | Read-only | `rule_id` | Return unified diffs, exact commands, warnings, block status, and `preview_hash`. |
| `export_remediation` | Read-only | `format`, `rules?` | Export a host-independent `bash` script or `ansible` playbook. |
| `list_snapshots` | Read-only | None | List stored apply snapshots and their states (`armed`, `confirmed`, `rolled_back`, `failed`). |
| `request_apply` | `--allow-write` | `rule_id`, `preview_hash` | Create a 10-minute pending human-approval request without modifying the host. |
| `get_request_status` | `--allow-write` | `request_id` | Check request state (`pending`, `expired`, `rejected`, `applied`, `confirmed`, `rolled_back`, `failed`). |

Built-in rules and apply capability:

| Rule ID | Layer | Mode |
| --- | --- | --- |
| `ssh.hardening` | `access` | Apply (dead-man timer) |
| `firewall.docker_bypass` | `network` | Read-only |
| `services.exposed_ports` | `services` | Read-only |
| `system.sudoers_audit` | `system` | Read-only |
| `system.sysctl_network` | `system` | Apply (dead-man timer) |
| `system.unattended_upgrades` | `system` | Apply (Debian/Ubuntu), Read-only (RHEL/Fedora) |

Argument constraints:

- `layers`: optional array of `access`, `network`, `services`, `system`.
- `format`: `bash` or `ansible`.

There are no MCP tools for `apply`, `confirm`, or `rollback`.

## Procedure

1. Call `scan_system` (with `layers` or `rules` if the operator asked for a specific scope) to gather active findings, warnings, stale armed snapshots, and any rule errors.
2. Call `list_snapshots` if the scan reports stale or armed snapshots so you can flag pending rollbacks or confirmations before proposing new changes.
3. Call `explain_rule(rule_id)` for each finding that matters and present concrete evidence, risk, MITRE ATT&CK IDs, and blast radius concisely.
4. Call `preview_fix(rule_id)` for any rule the operator wants to remediate. Inspect `blocked`, `block_reason`, `file_diffs`, `commands`, `warnings`, and `preview_hash`.
5. If the rule is read-only (`firewall.docker_bypass`, `services.exposed_ports`, `system.sudoers_audit`) or `blocked` is true, present the manual remediation guidance from the preview and stop.
6. In read-only mode, present the preview diffs, commands, and blast radius to the human operator, or call `export_remediation(format, rules?)` to hand over a reviewable Bash script or Ansible playbook.
7. When `--allow-write` is enabled and the operator asks to apply an unblocked rule, call `request_apply(rule_id, preview_hash)` using the exact `preview_hash` from `preview_fix`.
8. Give the human the `request_id`, a concise summary of the files and services affected, and the exact terminal commands:

```sh
sudo wargline approve <request-id>
sudo wargline approve <request-id> --reject
```

9. After the human acts, call `get_request_status(request_id)` instead of asking the human to paste terminal output.
10. When the state is `applied`, relay the returned `confirm_command` (for example `sudo wargline confirm <snapshot-id>`, or with `--console` if the session was unresolved) and tell the human to run it from a new SSH session before the rollback timer expires.
11. Poll `get_request_status(request_id)` until the state is `confirmed` or `rolled_back`, then call `scan_system` again before reporting that the rule is clean.

## Pitfalls

- **Redaction is enabled by default:** Every `wargline` MCP tool replaces hostnames, FQDNs, non-loopback IP addresses, MAC addresses, non-root usernames, and `SSH_CONNECTION` values with stable placeholders (`host-1`, `ip-1`, `user-1`, `mac-1`). Treat placeholders as redacted tokens, not literal addresses or hostnames.
- **Root requirement for `terminal` scans:** Running `wargline scan` via `terminal` needs root for full telemetry. Under the narrow sudoers rule above, `sudo -n wargline scan` is denied, so an agent with that rule must use the `wargline` MCP server.
- **Threat model boundary:** An agent that also has a root shell can bypass every MCP restriction and human approval gate. Keep the Hermes user limited to the narrow sudoers rule; see the [wargline threat model](https://github.com/alpinsh/wargline#agent-integration-mcp).
- **Never run mutating CLI commands:** Never attempt to run `wargline fix`, `wargline confirm`, `wargline rollback`, or `wargline approve` through `terminal` or any subprocess. Never ask the human for a sudo password and never store one.
- **Never edit managed drop-in files:** You may inspect readable config files with `read_file` when explaining context, but never modify `wargline`-managed files (`00-wargline.conf`, `99-wargline.conf`, `20auto-upgrades`) directly; propose fixes through `request_apply` or a separate drop-in.
- **Request expiry and hash mismatch:** Pending requests expire after 10 minutes, and any host change between `preview_fix` and `approve` invalidates `preview_hash`. On expiry or mismatch, call `preview_fix` again and present the updated diff before submitting a new request.
- **One armed change at a time:** Do not submit a new request while an earlier snapshot remains `armed`, and do not resubmit a `rejected` request unless the human explicitly asks.

## Verification

Ask the agent to run a read-only check by calling `scan_system` with no arguments, then confirm that:

1. The call succeeds through the `wargline` MCP server without prompting for a password.
2. `rules_evaluated` lists all six built-in rules (`firewall.docker_bypass`, `services.exposed_ports`, `ssh.hardening`, `system.sudoers_audit`, `system.sysctl_network`, `system.unattended_upgrades`).
3. Host identifiers in the output are redacted (for example `host-1` instead of the real hostname).

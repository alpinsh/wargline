# wargline Agent Skill

## What wargline Does

`wargline` audits and hardens Linux servers with pre-flight safety checks, atomic
drop-in configuration writes, snapshots, and a `systemd` dead-man's switch rollback
timer. Its MCP server exposes typed, audited operations over `stdio` so an agent
can inspect findings, preview exact diffs, export scripts or playbooks, and submit
apply requests for human approval.

## Threat Model

wargline cannot enforce human approval against an agent that also has a root shell on the host; give agents wargline instead of a shell.

The MCP server separates inspection from mutation:

- Read-only mode (`wargline mcp`) exposes inspection and export tools only.
- Request mode (`sudo wargline mcp --allow-write`) adds `request_apply` and
  `get_request_status`. Neither tool writes configuration files or reloads services.
- Only a human operator in an interactive terminal can approve and apply a request
  with `sudo wargline approve <request-id>`, and only a human in a new SSH session
  can confirm the rollback timer with `sudo wargline confirm <snapshot-id>`.
- Tool outputs are redacted by default (hostnames, IPs, MAC addresses, usernames,
  and `SSH_CONNECTION` values are replaced with stable placeholders).

## Tools and When to Use Each

Always available (read-only):

- `scan_system(layers?, rules?)`
  Run read-only hardening checks and return a structured `ScanReport` with
  findings, evidence, warnings, and errors. Filter by `layers` (`access`,
  `network`, `services`, `system`) or `rules` (rule IDs) to keep output small.
- `explain_rule(rule_id)`
  Return localized risk, evidence summary, remediation overview, blast radius,
  and MITRE ATT&CK references for a single rule.
- `preview_fix(rule_id)`
  Compute the exact unified file diffs, planned shell commands, warnings, block
  reason (if any), and `preview_hash` without modifying the host.
- `export_remediation(format, rules?)`
  Generate a host-independent hardening script (`bash`) or playbook (`ansible`)
  for review or execution on other hosts. Read-only rules appear as commented
  manual steps.
- `list_snapshots()`
  List stored apply snapshots and their current states (`armed`, `confirmed`,
  `rolled_back`, `failed`).

Available only when the server is started with `--allow-write` (as root):

- `request_apply(rule_id, preview_hash)`
  Validate that `rule_id` is apply-capable, no active armed snapshot exists, the
  preview is not blocked, and `preview_hash` still matches the live preview.
  Creates a pending request valid for 10 minutes and returns `request_id` and
  the exact command for the human (`sudo wargline approve <request-id>`).
- `get_request_status(request_id)`
  Check the current state of a request: `pending`, `expired`, `rejected`,
  `applied` (with `snapshot_id` and `watchdog_unit`, waiting for human confirm),
  `confirmed`, `rolled_back`, or `failed` (with the error).

There are no MCP tools for `apply`, `confirm`, or `rollback`.

## Workflow

Follow these steps in order when hardening a host:

1. **Scan:** Call `scan_system` (optionally scoped by `layers` or `rules`) to
   discover active findings and check for stale snapshots or rule errors.
2. **Explain:** Call `explain_rule(rule_id)` for each finding you plan to address
   so you can report concrete local evidence, risk, and blast radius to the human.
3. **Preview:** Call `preview_fix(rule_id)` and inspect `blocked`, `block_reason`,
   `file_diffs`, `commands`, `warnings`, and `preview_hash`. If the rule is
   read-only or blocked, present the manual guidance and stop.
4. **Request approval:** Call `request_apply(rule_id, preview_hash)` using the
   exact `preview_hash` returned by `preview_fix`.
5. **Hand off to the human:** Give the human the `request_id`, a concise summary
   of what will change, and the exact approval command:
   `sudo wargline approve <request-id>`
   (or `sudo wargline approve <request-id> --reject` to decline).
6. **Poll status:** Call `get_request_status(request_id)` when the human says
   they have responded (or after waiting).
7. **Hand off confirmation:** When `get_request_status` returns `applied` with a
   `snapshot_id` and `watchdog_unit`, tell the human to open a **new SSH session**
   before the rollback timer expires and run:
   `sudo wargline confirm <snapshot-id>`
   Then poll `get_request_status(request_id)` until the state is `confirmed` or
   `rolled_back`.

## Hard Rules for the Agent

- Never attempt to run `wargline approve`, `wargline confirm`, or
  `wargline rollback` yourself, through a shell, subprocess, or any other tool.
- Never ask the human to paste the terminal output of `wargline approve` back
  into chat; use `get_request_status(request_id)` to observe the outcome.
- Never retry a `rejected` request unless the human explicitly asks you to
  submit a new request.
- Never apply more than one rule while a previous snapshot is still `armed`.
- Always pass the exact `preview_hash` from a fresh `preview_fix` call. If
  `request_apply` reports a hash mismatch, call `preview_fix` again and present
  the updated diff before submitting a new request.
- Never edit files that wargline manages (`99-wargline.conf`,
  `00-wargline.conf`, `20auto-upgrades`); propose fixes through `request_apply`
  or a separate drop-in file.
- Before saying a rule is clean after a fix, check again with `scan_system`.
- Never ask the human for a sudo password and never store one.

## Starting the Server

Install the optional MCP dependency:

```sh
pip install 'wargline[mcp]'
```

Start in read-only mode (unprivileged or root):

```sh
wargline mcp
```

Start with human-gated write requests enabled (requires root):

```sh
sudo wargline mcp --allow-write
```

Generic MCP client configuration example using placeholders:

```json
{
  "mcpServers": {
    "wargline": {
      "command": "sudo",
      "args": [
        "/path/to/wargline",
        "mcp",
        "--allow-write"
      ]
    }
  }
}
```

For read-only inspection without root, omit `sudo` and `--allow-write`:

```json
{
  "mcpServers": {
    "wargline": {
      "command": "/path/to/wargline",
      "args": [
        "mcp"
      ]
    }
  }
}
```

For agent-specific packaging, see [integrations/hermes/wargline/SKILL.md](hermes/wargline/SKILL.md) (Hermes Agent) and [integrations/claude-code/](claude-code/) (Claude Code plugin).

---
name: wargline
description: Use when auditing Linux server hardening, checking for configuration drift, explaining a finding, or previewing a safe fix on the local Linux host through the wargline MCP server.
---

# wargline

Use the `wargline` MCP server to audit local Linux host hardening, explain findings with MITRE ATT&CK mappings and local evidence, preview exact unified diffs, and export host-independent remediation scripts or playbooks. When the server runs with `--allow-write`, submit pending apply requests for human approval. Never apply, confirm, or roll back host changes yourself.

## Tools

Read-only tools (always available):

- `scan_system(layers?, rules?)`: run hardening checks and return a structured `ScanReport` (`layers`: `access`, `network`, `services`, `system`).
- `explain_rule(rule_id)`: return risk, evidence summary, remediation overview, blast radius, and MITRE ATT&CK references.
- `preview_fix(rule_id)`: return unified diffs, exact shell commands, warnings, block status, and `preview_hash`.
- `export_remediation(format, rules?)`: generate a host-independent `bash` script or `ansible` playbook.
- `list_snapshots()`: list stored apply snapshots and their states (`armed`, `confirmed`, `rolled_back`, `failed`).

Write-request tools (only when started with `--allow-write`):

- `request_apply(rule_id, preview_hash)`: create a 10-minute pending human-approval request without modifying the host.
- `get_request_status(request_id)`: check request state (`pending`, `expired`, `rejected`, `applied`, `confirmed`, `rolled_back`, `failed`).

There are no MCP tools for `apply`, `confirm`, or `rollback`.

## Workflow

1. Call `scan_system` (filter by `layers` or `rules` for targeted checks) to list active findings, warnings, stale armed snapshots, and rule errors.
2. Call `list_snapshots` if stale or armed snapshots appear.
3. Call `explain_rule(rule_id)` for each finding that matters so you can report local evidence, risk, and blast radius.
4. Call `preview_fix(rule_id)` before proposing remediation. Inspect `blocked`, `block_reason`, `file_diffs`, `commands`, `warnings`, and `preview_hash`.
5. If a rule is read-only (`firewall.docker_bypass`, `services.exposed_ports`, `system.sudoers_audit`) or `blocked` is true, present the manual guidance and stop.
6. In read-only mode, hand the preview diff and blast radius to the human operator, or call `export_remediation(format, rules?)` to produce a reviewable script or playbook.
7. When `--allow-write` is enabled and the human asks to prepare a fix, call `request_apply(rule_id, preview_hash)` with the exact `preview_hash` from `preview_fix`, then give the human the `request_id` and exact commands:

```sh
sudo wargline approve <request-id>
sudo wargline approve <request-id> --reject
```

8. Call `get_request_status(request_id)` after the human responds. When the state is `applied`, tell the human to open a new SSH session and run the returned `confirm_command` (for example `sudo wargline confirm <snapshot-id>`) before the rollback timer expires.
9. Poll `get_request_status(request_id)` until `confirmed` or `rolled_back`, then re-run `scan_system` before reporting the rule clean.

## Guardrails

- All `wargline` MCP tool outputs are redacted by default (`host-1`, `ip-1`, `user-1`, `mac-1`); do not treat placeholders as literal host values.
- Never run `wargline fix`, `wargline approve`, `wargline confirm`, or `wargline rollback` through the Bash tool or any subprocess.
- Never ask the human for a sudo password and never store one.
- Never edit `wargline`-managed drop-ins (`00-wargline.conf`, `99-wargline.conf`, `20auto-upgrades`) directly; propose fixes through `request_apply` or a separate drop-in.
- Do not submit a new request while another snapshot is `armed`, and do not resubmit a `rejected` request unless the human explicitly asks.
- Pending requests expire after 10 minutes, and host changes invalidate `preview_hash`; re-run `preview_fix` before submitting a new request.

# wargline Claude Code Plugin

Read-only Linux server hardening audits, diff previews, and remediation exports via the `wargline` MCP server.

## Install

Add the marketplace and install the plugin:

```sh
claude plugin marketplace add alpinsh/wargline
claude plugin install wargline@wargline
```

Install `wargline` in a root-owned location first. See the [install instructions](../../README.md#install).

## Sudoers Setup

The plugin starts `sudo -n wargline mcp`. Give the user Claude Code runs as a narrow sudoers rule in `/etc/sudoers.d/wargline-mcp` (mode `0440`, owned by `root:root`) using the exact path `sudo` resolves `wargline` to on that host (for example `/usr/local/bin/wargline` on Debian/Ubuntu or `/usr/bin/wargline` on the RHEL family):

```sudoers
<agent-user> ALL=(root) NOPASSWD: /usr/local/bin/wargline mcp
```

Validate with `visudo -c` before installing:

```sh
sudo visudo -cf /etc/sudoers.d/wargline-mcp
```

Because `sudo` matches the exact command and arguments, this rule allows only the read-only MCP server: `wargline mcp --allow-write`, `wargline mcp --no-redact`, `wargline scan`, and mutating subcommands still ask for a password and fail under `sudo -n`.

## Threat Model

Claude Code has a Bash tool. If the user it runs as can run other commands as root, the read-only MCP server does not limit it. The real control is the sudoers rule: that user gets only `wargline mcp`.

As an extra layer, deny `sudo` in Claude Code's `permissions` settings (`~/.claude/settings.json` or project settings):

```json
{
  "permissions": {
    "deny": ["Bash(sudo *)"]
  }
}
```

Permission rules are a convenience, not a sandbox.

## Enabling Write Requests (Opt-In)

Write requests are disabled by default. To expose `request_apply` and `get_request_status`:

1. Add a separate sudoers rule (validated with `visudo -cf`) for `<path>/wargline mcp --allow-write`.
2. Edit `.mcp.json` to append `"--allow-write"` to `args`:

```json
{
  "mcpServers": {
    "wargline": {
      "command": "sudo",
      "args": ["-n", "wargline", "mcp", "--allow-write"]
    }
  }
}
```

3. Restart or reconnect the MCP session.

Even with `--allow-write`, the agent cannot apply, confirm, or roll back changes; a human still runs `sudo wargline approve <request-id>` in an interactive terminal and confirms from a new SSH session.

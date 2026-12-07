# wargline

`wargline` is a Linux server hardening audit and remediation tool for Python 3.11+. It collects local host evidence alongside MITRE ATT&CK references, previews exact unified diffs and shell commands, writes drop-in configuration files under snapshots, and arms an out-of-band `systemd` rollback timer that restores the previous state unless confirmed from a new session.

## Install

### Standalone Linux binary

Download `wargline-<version>-linux-<arch>.tar.gz` (`amd64` or `arm64`) and `SHA256SUMS` from GitHub Releases, then verify the checksum and build provenance attestation:

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify wargline-<version>-linux-<arch>.tar.gz --repo alpinsh/wargline
```

Extract as root into `/opt` (creates `/opt/wargline`):

```sh
sudo tar -xzf wargline-<version>-linux-<arch>.tar.gz -C /opt
```

Create a symlink in a directory on sudo's `secure_path`:

- Debian and Ubuntu:

```sh
sudo ln -sf /opt/wargline/wargline /usr/local/bin/wargline
```

- RHEL family (AlmaLinux, Rocky Linux, RHEL; sudo's default `secure_path` does not include `/usr/local/bin`):

```sh
sudo ln -sf /opt/wargline/wargline /usr/bin/wargline
```

The standalone binary bundles `[mcp]` and `[tui]` and needs no system Python. It is the only install route on Ubuntu 22.04, whose Python 3.10 is too old for the Python package.

### From PyPI (Python 3.11+)

For `fix` and `approve`, the installation must be root-owned: the executable (unresolved and resolved), `sys.prefix` and `pyvenv.cfg` (or `sys._MEIPASS` for frozen builds), the `wargline` package directory, and every parent directory up to `/` (including sticky world-writable directories such as `/tmp`) must be owned by `root` and not group- or world-writable. Because the rollback timer runs as root, apply refuses any user-writable install.

With `pipx` 1.5 or newer:

```sh
sudo pipx install --global 'wargline[mcp,tui]'
```

On Ubuntu 24.04 (apt `pipx` is 1.4.3 and does not support `--global`):

```sh
sudo PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install 'wargline[mcp,tui]'
```

A per-user `pipx install` (into `~/.local`) is refused by `apply`.

On the RHEL 9 family (AlmaLinux 9, Rocky Linux 9, RHEL 9) without the binary, install Python 3.12 (the default `python3` is 3.9), create `/opt/wargline-venv`, and symlink into `/usr/bin/wargline`:

```sh
sudo dnf install python3.12 python3.12-pip
sudo python3.12 -m venv /opt/wargline-venv
sudo /opt/wargline-venv/bin/pip install 'wargline[mcp,tui]'
sudo ln -sf /opt/wargline-venv/bin/wargline /usr/bin/wargline
```

`uv` follows the same rule: use root-owned tool and bin directories.

Optional extras:

- `[tui]`: interactive terminal wizard (`textual`).
- `[mcp]`: Model Context Protocol stdio server (`mcp`).

Check the installed version:

```sh
wargline --version
```

Tested on: Ubuntu 24.04 and AlmaLinux 9.9 with SELinux enforcing, on real servers; release binaries smoke-tested in containers on Ubuntu 22.04, 24.04 and 26.04, Debian 12 and AlmaLinux 9; Debian was not tested on a real server; systems with glibc older than 2.28 (Ubuntu 18.04, CentOS 7) are not supported.

## Quickstart

Run a read-only audit (unprivileged runs degrade gracefully with permission notes; run with `sudo` for full telemetry):

```sh
sudo wargline scan
```

Open the interactive TUI wizard on a TTY (requires root and the `[tui]` extra):

```sh
sudo wargline fix
```

Preview a single rule without changing the host:

```sh
sudo wargline fix --rule ssh.hardening --dry-run
```

Apply a single rule non-interactively with a 60-second rollback timer:

```sh
sudo wargline fix --rule ssh.hardening --timeout 60
```

After apply, open a new SSH session (for example, to `srv01.example.com`) and confirm before the timer expires:

```sh
sudo wargline confirm <snapshot-id>
```

Inspect stored snapshots or roll back manually:

```sh
sudo wargline rollback --list
sudo wargline rollback --snapshot <snapshot-id>
sudo wargline rollback --latest
```

Plain-text demo transcripts are stored under [docs/demos/](docs/demos/) and are captured from disposable test containers.

## Safety model

Lockout prevention in `wargline` reduces lockout risk through five mechanisms:

- **Snapshots:** Before writing any file, `wargline` saves original file contents, modes, ownership, SHA-256 digests, and (for `sysctl`) previous kernel runtime values under `/var/lib/wargline/snapshots/<timestamp>-<id>/` (`0700`, `root:root`). Restoring a snapshot puts back modified files, deletes newly created drop-ins, restores runtime sysctl values, and reloads the recorded service with `systemctl try-reload-or-restart`.
- **Dead-man timer:** Before modifying SSH or sysctl state, `wargline` arms a transient `systemd-run` timer (`wargline-rollback-<id>.timer`, default 60s, minimum 30s) invoking the absolute Python interpreter path (`-m wargline rollback --snapshot <id> --force`) and verifies it with `systemctl is-active`. If the timer cannot be armed, apply aborts unless `--no-watchdog` is passed explicitly.
- **New-session confirm:** Reloading `sshd` does not drop an existing SSH session, so `wargline confirm <snapshot-id>` refuses when the current session matches the apply session by `SSH_CONNECTION`, ancestor `sshd` PID, or audit `sessionid` (walking `/proc` across `sudo` `env_reset`). If the apply session could not be resolved across `sudo`, confirm requires `--console`.
- **Preview hash:** `preview()` builds its plan from the same `SafetyManager` code path used by `apply()` and computes a SHA-256 `preview_hash` over `rule_id`, diffs, file operations, and exact command argvs. Interactive and agent-requested applies refuse if the live preview hash changed since review.
- **Pre-flight key check:** Before disabling SSH password or root login, `wargline` evaluates effective `sshd -T -C` settings (including `Match` blocks), checks `AllowUsers`/`DenyUsers`/`AllowGroups`/`DenyGroups` and `AuthenticationMethods`, resolves `AuthorizedKeysFile`, verifies StrictModes ownership and permissions up to the home directory, and validates syntax and effective values with `sshd -t` and `sshd -T`. A global lock (`/run/wargline.lock`) prevents concurrent applies, confirms, or rollbacks.

## What the safety model does not cover

- An agent with a root shell: local approval cannot stop an agent that also has unrestricted root shell access on the host from changing the system directly.
- `kill -9` during apply: an already started child process may finish, and the rollback timer restores the previous state when it fires.
- Containers: `system.sysctl_network` apply is refused inside containers or when `/proc/sys` is read-only.
- `tmux` or `screen` sessions: reattaching from a new SSH connection can inherit the multiplexer's original process tree, which can make `confirm` refuse (failing in the safe direction).
- `firewalld` and `nftables` coverage limits: `wargline` checks active zones and `input` hook chains for evidence, not every custom table, forward chain, or rich rule.
- Docker rules are read-only in v0.1: `firewall.docker_bypass` and `services.exposed_ports` detect exposures and provide manual guidance without editing compose files or firewall rules.
- An agent with its own shell may still try `sudo`; MCP read-only mode does not make the agent read-only.
- Agents that learn skills or memories from tool output keep wrong results too; review what they write.
- Sudoers checks look at the command and its parent directories, not at files the command reads (compose files, build contexts, config files).

## Rules

| Rule ID | Layer | Mode | MITRE ATT&CK |
| --- | --- | --- | --- |
| `ssh.hardening` | `access` | Apply (dead-man timer) | `T1110`, `T1021.004` |
| `firewall.docker_bypass` | `network` | Read-only | `T1190`, `T1562.004` |
| `services.exposed_ports` | `services` | Read-only | `T1046`, `T1190` |
| `system.sudoers_audit` | `system` | Read-only | `T1548.003` |
| `system.sysctl_network` | `system` | Apply (dead-man timer) | `T1498`, `T1557` |
| `system.unattended_upgrades` | `system` | Apply (Debian/Ubuntu), Read-only (RHEL/Fedora) | `T1190` |

Note on `system.sysctl_network` and `ufw`: when `ufw` is enabled (`ENABLED=yes` in `/etc/ufw/ufw.conf`), it loads its own sysctl file (`IPT_SYSCTL` in `/etc/default/ufw`, default `/etc/ufw/sysctl.conf`) after `systemd-sysctl` at boot. `wargline` detects managed keys set to non-compliant values there (such as Ubuntu's default `log_martians=0`) even when runtime values are compliant, warns in preview, and still writes `/etc/sysctl.d/99-wargline.conf` without editing `ufw`'s file; change or comment out those lines in `ufw`'s file and run `ufw reload`.

## Output formats, redaction, and exit codes

`wargline scan` supports three output formats via `--format` (`-f`):

- `text` (default): grouped by layer with severity tags (`[CRIT]`, `[HIGH]`, `[MED]`, `[LOW]`, `[INFO]`), evidence lines, MITRE IDs, warnings, and errors. Respects `NO_COLOR` and omits ANSI escapes when stdout is not a TTY.
- `json`: structured `ScanReport` JSON with top-level `schema_version` and `summary` counts.
- `sarif`: SARIF 2.1.0 with rule metadata, `security-severity`, file or logical locations, and rule execution notifications.

Filter scans with repeatable `--layer` (`access`, `network`, `services`, `system`), repeatable `--rule`, and `--lang` (default `en`):

```sh
sudo wargline scan --format json --layer access --layer system
sudo wargline scan --format sarif --rule ssh.hardening --redact
sudo wargline scan --fail-on high
```

Passing `--redact` replaces hostnames, FQDNs (for example `srv01.example.com`), non-loopback IPv4/IPv6 addresses (for example `192.0.2.10`), MAC addresses, non-root usernames, `/home/<user>` paths, and `SSH_CONNECTION` values with stable placeholders (`host-1`, `ip-1`, `user-1`, `mac-1`) across all formats. Loopback and wildcard addresses (`127.0.0.1`, `::1`, `0.0.0.0`, `::`), ports, `root`, and system paths remain intact.

`wargline scan` exit codes:

- `0`: scan completed cleanly (or findings are below `--fail-on`).
- `1`: `--fail-on <severity>` was given and at least one finding meets or exceeds that severity.
- `2`: CLI usage error (invalid format, layer, rule ID, or severity).
- `3`: one or more rules raised an error during detection (and exit code is not already `1`).

## Language

Only English (`en`) ships today. Terminal messages (CLI status lines, preview output, approval prompts, text scan output, and the TUI wizard) select a locale in this order, first match wins:

1. `--lang <code>` (global option; `scan --lang <code>` overrides it for `scan`)
2. `WARGLINE_LANG`
3. `LC_ALL`
4. `LC_MESSAGES`
5. `LANG`
6. `en` (default)

From environment variables, `wargline` strips `.codeset` and `@modifier`, lowercases the tag, and tries `ll_cc` then `ll` against `locales/`. `C`, `POSIX`, empty values, and non-UTF-8 codesets resolve to `en`. An unknown explicit `--lang` or a stdout encoding that cannot represent the selected catalog falls back to `en` with a warning.

ANSI status and preview colors are enabled per stream when the target stream is a TTY, and disabled when `NO_COLOR` is non-empty or global `--no-color` is passed. Fixed ASCII tags (`[OK]`, `[WARN]`, `[FAIL]`, `[CRIT]`, `[HIGH]`, `[MED]`, `[LOW]`, `[INFO]`) are always printed.

Machine-consumed outputs never follow environment locale variables and never contain ANSI escapes: JSON and SARIF stay English unless `--lang` is passed explicitly, and export scripts/playbooks, the MCP audit log, and MCP tool results stay English (unless a tool's own `lang` argument requests otherwise).

## Export

Generate host-independent remediation artifacts without root privileges and without reading local host state:

```sh
wargline export --format bash --timeout 60 --output harden.sh
wargline export --format ansible --rule ssh.hardening --output harden.yml
```

Use `--force` to overwrite an existing `--output` file. Omit `--output` to write to stdout. Read-only rules appear only as commented manual guidance.

What the generated artifacts do on the target host:

- **Bash script (`--format bash`):** runs with `set -euo pipefail` and no `eval`. Re-runs every pre-flight check on the target (SSH key check for `SUDO_USER` or `root`, container and runtime key check for `sysctl`, `unattended-upgrades` package and `APT::Periodic::Enable` check). Skips ineligible rules without aborting other rules. Before writing, backs up modified files and runtime sysctl values to `/var/lib/wargline/export-<timestamp>/`, writes `rollback.sh`, and arms a transient `systemd-run` timer (`wargline-export-rollback-<timestamp>.timer`). Prints the `systemctl stop <unit>` command to run from a new SSH session. Supports `--timeout N`, `--no-watchdog`, and `--dry-run`, and is idempotent on already compliant hosts.
- **Ansible playbook (`--format ansible`):** uses only `ansible.builtin` modules with `become: true` and `serial: 1`. Runs target pre-flight checks, validates command output strictly before building drop-in files, backs up state, arms the `systemd-run` timer, writes drop-ins, validates with `sshd -t` or `sysctl -p`, and flushes handlers inside a `block`/`rescue` that runs `rollback.sh` on failure. A second play tagged `confirm` stops the rollback timers in a separate `ansible-playbook` invocation over new SSH connections.

## Agent integration (MCP)

`wargline` includes an optional stdio MCP server (`[mcp]` extra) for agent workflows.

Threat model: wargline cannot enforce human approval against an agent that also has a root shell on the host; give agents wargline instead of a shell.

Start the server in read-only mode (redacted by default; pass `--no-redact` to disable redaction with a start-up warning):

```sh
wargline mcp
```

Start with human-gated apply requests enabled (requires root):

```sh
sudo wargline mcp --allow-write
```

### Non-root agent setup

Run a non-root agent user through one fixed sudoers rule whose arguments match exactly, so the agent cannot add `--allow-write` or `--no-redact`:

```sudoers
<agent> ALL=(root) NOPASSWD: /usr/local/bin/wargline mcp
```

Write mode (`request_apply` and `get_request_status`) requires a separate rule with `--allow-write`:

```sudoers
<agent> ALL=(root) NOPASSWD: /usr/local/bin/wargline mcp --allow-write
```

Install the rule in `/etc/sudoers.d/wargline-mcp` (mode `0440`, `root:root`) and validate before saving:

```sh
sudo visudo -cf /etc/sudoers.d/wargline-mcp
```

Generic MCP client configuration example (read-only mode using non-interactive `sudo -n`):

```json
{
  "mcpServers": {
    "wargline": {
      "command": "/usr/bin/sudo",
      "args": [
        "-n",
        "/usr/local/bin/wargline",
        "mcp"
      ]
    }
  }
}
```

Note: MCP clients that start one server process per session must reconnect (or restart their session) after changing client configuration or sudoers rules.

Exposed MCP tools:

- Always available (read-only): `scan_system`, `explain_rule`, `preview_fix`, `export_remediation`, `list_snapshots`.
- Added with `--allow-write`: `request_apply` (stores a 10-minute pending request under `/run/wargline/requests/` without modifying the host) and `get_request_status`.

There is no MCP tool to apply, confirm, or roll back. A human operator reviews and applies (or declines) a request from an interactive terminal:

```sh
sudo wargline approve <request-id>
sudo wargline approve <request-id> --reject
```

`wargline approve` refuses without TTY stdin/stdout, refuses when `WARGLINE_MCP_SERVER=1` is set or when an MCP server PID is an ancestor process, re-checks `preview_hash`, requires typing the exact `rule_id`, and arms the standard rollback timer. Confirmation still requires `sudo wargline confirm <snapshot-id>` (or `--console` if the session was unresolved). Tool calls and approval actions are logged as JSON lines to `/var/log/wargline/mcp.log` without tool result payloads.

See [integrations/SKILL.md](integrations/SKILL.md) for agent usage instructions and client configuration examples.

### Hermes Agent

See [integrations/hermes/](integrations/hermes/) (MIT-licensed skill at [integrations/hermes/wargline/SKILL.md](integrations/hermes/wargline/SKILL.md)). Configure the narrow sudoers rule from [Non-root agent setup](#non-root-agent-setup), add the server block to `~/.hermes/config.yaml`, and restart the Hermes gateway:

```yaml
mcp_servers:
  wargline:
    command: "/usr/bin/sudo"
    args: ["-n", "/opt/wargline/bin/wargline", "mcp"]
```

### Claude Code

See [integrations/claude-code/](integrations/claude-code/) for the Claude Code plugin (bundled read-only `.mcp.json` and skill). Configure the narrow sudoers rule from [Non-root agent setup](#non-root-agent-setup), then install the plugin:

```sh
claude plugin marketplace add alpinsh/wargline
claude plugin install wargline@wargline
```

Or register the MCP server directly without the plugin:

```sh
claude mcp add --transport stdio wargline -- sudo -n /opt/wargline/bin/wargline mcp
```

## How it differs from Lynis and similar auditors

Those tools report findings; `wargline` also previews, applies, and rolls back a fix with a timer.

## Limitations and roadmap

Current v0.1 limitations:

- Targets Linux hosts with `systemd` for watchdog rollback; non-`systemd` hosts require `--no-watchdog`.
- `system.unattended_upgrades` applies only on Debian/Ubuntu (`apt`); RHEL/Fedora (`dnf-automatic`) is detection and guidance only.
- `firewall.docker_bypass`, `services.exposed_ports`, and `system.sudoers_audit` are read-only in v0.1.
- Ships with English (`en`) locale copy only.
- The optional `[tui]` extra pins `textual<2` for v0.1.

Planned post-0.1 work:

- Additional distribution coverage, rules, and locale translations.
- Upgrade to a newer major `textual` release.

## License

`integrations/hermes/` is MIT licensed; everything else is Apache-2.0. See LICENSE and NOTICE.

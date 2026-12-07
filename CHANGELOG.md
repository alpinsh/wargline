# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-07

### Added

- **Terminal status levels (`formatters/status.py`):**
  - `status_line(level, key, *, lang, **kwargs)` for `ok`, `warn`, `fail`, and `info` CLI status output with fixed tags (`[OK]`, `[WARN]`, `[FAIL]`), per-stream TTY color detection (`fail` on stderr, others on stdout), and `NO_COLOR` / `--no-color` support.
  - Global `--lang` and `--no-color` options on the root `wargline` command (with `scan --lang` overriding the global value for `scan`).
  - Red framed session-disruption notice (Rich `Panel`, ASCII box when color is off) above the typed confirmation prompt in `approve` and before non-interactive `fix` applies for rules with `disrupts_active_sessions=True` or `risk_level` `high`/`critical`.
- **Language resolution and CLI localization (`i18n.py`, `locales/en.yaml`):**
  - `resolve_cli_lang()` implementing `--lang` > `WARGLINE_LANG` > `LC_ALL` > `LC_MESSAGES` > `LANG` > `en`, UTF-8 codeset filtering, `C`/`POSIX` handling, explicit unknown-locale warnings, and stdout encoding fallback.
  - Locale keys under `cli.*`, `preview.*`, and `status.*` in `locales/en.yaml`, plus catalog parity tests and AST checks covering `status_line` call sites.
- **Agent integrations (`integrations/hermes/`, `integrations/claude-code/`, `.claude-plugin/`):**
  - MIT-licensed Hermes Agent skill (`integrations/hermes/wargline/SKILL.md` and `integrations/hermes/LICENSE`) covering read-only MCP setup, narrow sudoers rules, `cronjob` drift checks, and opt-in `--allow-write` approval handoff.
  - Apache-2.0 Claude Code plugin (`integrations/claude-code/` with `.claude-plugin/plugin.json`, read-only `.mcp.json`, `skills/wargline/SKILL.md`, and `README.md`) plus repository marketplace manifest (`.claude-plugin/marketplace.json`).

### Changed

- `cli.py` routes all human-facing status lines through `status_line`, passes the resolved language to the TUI wizard, keeps environment-driven locale resolution out of JSON/SARIF/export/audit/MCP outputs and keeps them free of ANSI escapes, and ensures `wargline mcp` never runs environment-based locale resolution.
- `formatters/text_fmt.py` localizes `format_preview_text` and warnings/errors headers under `preview.*` and adds risk-level, service-restart, session-disruption, and dead-man switch coloring when color is enabled.
- `--self-test` validates every locale catalog in `locales/` across all required namespaces.
- Dependency ranges: `rich>=13.7,<16` (was `<15`) and the `[tui]` extra `textual>=1.0,<9` (was `>=0.80,<2`). The binary build lock moves to `rich` 15.0.0 and `textual` 8.2.8.

### Fixed

- `wargline scan --format json|sarif`: restored v0.1 behavior so an explicit `--lang` (either global or on `scan`) localizes rule copy in JSON and SARIF reports, environment variables (`WARGLINE_LANG`, `LC_*`, `LANG`) never affect JSON or SARIF, and an explicit unknown locale code falls back to `en` with the warning placed in `report.warnings` instead of printed to the terminal.
- Claude Code plugin version: `plugin.json` carries the release version without the PEP 440 pre-release suffix, because Claude Code expects semver.

## [0.1.0] - 2026-12-02

### Added

- **Core engine and safety:**
  - Read-only `SystemContext` collector with `/proc` ancestor session resolution across `sudo` `env_reset`.
  - Shared `core/netinfo.py` telemetry collectors for listening sockets (`ss` and `/proc/net` fallback), firewalls (`ufw`, `firewalld`, `nftables`), VPN interfaces, and Docker published ports.
  - Atomic drop-in writer with path allowlist and symlink refusal, root-owned snapshots under `/var/lib/wargline/snapshots/`, global apply/confirm/rollback lock (`/run/wargline.lock`), and `systemd-run` dead-man rollback timer with new-session confirmation.
  - Stable placeholder redaction (`core/redact.py`) across scan reports, previews, explanations, snapshots, and MCP results.
  - Dynamic rule plugin discovery (`RuleRegistry`) and English locale catalog (`locales/en.yaml`).
- **Hardening rules:**
  - `ssh.hardening`: OpenSSH effective config audit (`sshd -T` / `-C`), 24-hour failed auth telemetry, StrictModes key pre-flight guard, `00-wargline.conf` apply with dead-man timer and rollback.
  - `firewall.docker_bypass`: Docker published port exposure detection across iptables and nftables backends with compose and firewall guidance (read-only).
  - `services.exposed_ports`: wildcard listener audit against `data/high_risk_ports.yaml` and `/var/run/docker.sock` permission checks (read-only).
  - `system.sudoers_audit`: `cvtsudoers` JSON and fallback audit for `NOPASSWD: ALL`, GTFOBins entries (`data/gtfobins_sudo.yaml`), risky `Defaults`, file permissions, and `docker` group members (read-only).
  - `system.sysctl_network`: runtime kernel parameter audit, precedence checks, container guard, `99-wargline.conf` apply with runtime value rollback and dead-man timer.
  - `system.unattended_upgrades`: `apt-config dump` audit and `20auto-upgrades` apply on Debian/Ubuntu, plus `dnf-automatic` read-only detection on RHEL/Fedora.
- **CLI and formatters:**
  - `wargline` CLI with `scan`, `fix`, `confirm`, `rollback`, `export`, `approve`, `mcp`, `--version`, and hidden `--self-test` packaging verification.
  - `text`, `json` (`schema_version: "1"`), and `sarif` (2.1.0) scan output formatters, `--redact`, `--lang`, and `--fail-on` exit codes.
- **Interactive TUI wizard (`[tui]`):**
  - Five-screen Textual wizard for browsing findings, inspecting evidence, reviewing previews, typing exact `rule_id` confirmation with `preview_hash` verification, and viewing new-session confirm instructions.
- **Host-independent export:**
  - Standalone Bash script (`--format bash`) and Ansible playbook (`--format ansible`) generators with target-side pre-flight checks, backup and `rollback.sh`, `systemd-run` timers, strict command-output validation, and commented manual guidance for read-only rules.
- **MCP server and human approval (`[mcp]`):**
  - Stdio MCP server redacted by default with read-only tools (`scan_system`, `explain_rule`, `preview_fix`, `export_remediation`, `list_snapshots`) and `--allow-write` request tools (`request_apply`, `get_request_status`).
  - Terminal-gated `wargline approve <request-id>` (and `--reject`) with TTY, environment, and process ancestry checks, JSONL audit logging (`/var/log/wargline/mcp.log`), and portable agent skill guide (`integrations/SKILL.md`).
- **Testing, CI, and packaging:**
  - Unit test suite with mocked OS fixtures and Docker-based systemd integration tests (`tests/integration/`, with `WARGLINE_INTEGRATION_TARBALL` support for testing release binaries).
  - Standalone Linux one-directory release binaries (`amd64` and `arm64`, glibc 2.28) with PyInstaller spec, build script, container smoke scripts (`packaging/`), `SHA256SUMS`, and build provenance attestations.
  - GitHub Actions CI for Python 3.11 to 3.14 unit tests, integration tests, `gitleaks` scanning, Dependabot configuration, and release workflow (`.github/workflows/release.yml`) with TestPyPI/PyPI OIDC trusted publishing and `RELEASING.md`.

### Changed

- `system.sysctl_network`: format evidence for keys compliant at runtime but overridden at boot by `ufw` as `runtime <value>, set to <ufw_value> at boot by <file> (ufw)` instead of `<value> (recommended: <expected>); overridden at boot by ...`.

### Fixed

- `system.sysctl_network`: a second sysctl fix no longer removes per-interface lines that an earlier fix wrote to `/etc/sysctl.d/99-wargline.conf` while the interface still exists and is not virtual, and warns in preview when dropping entries for missing or virtual interfaces.
- Frozen-build install-path check: when `sys.frozen` is set, validate both the unresolved and resolved executable, `sys._MEIPASS` (e.g. `<install dir>/_internal`), and every parent directory of both, refusing world-writable parents such as `/tmp` one-file extractions.

- `system.sysctl_network`: detect managed sysctl keys overridden to non-compliant values at boot by `ufw` (`/etc/ufw/ufw.conf`, `/etc/default/ufw`, default `/etc/ufw/sysctl.conf`), report them even when runtime values are currently compliant, and warn in preview to update or comment out those lines and run `ufw reload` without editing `ufw`'s file.
- Printed `wargline` commands: build confirm, rollback, approve, and wizard commands through one helper that omits `sudo` when run as root without `SUDO_USER`, checks sudo's `secure_path` from `cvtsudoers` JSON, and prints the absolute entry-point path when bare `wargline` would not resolve to the running executable.
- `system.sysctl_network`: evaluate effective per-interface kernel values (skipping `lo`) using kernel per-key semantics; write per-interface lines to `/etc/sysctl.d/99-wargline.conf` for non-virtual interfaces and apply runtime-only `sysctl -w` with rollback for virtual interfaces; detect non-virtual interfaces at runtime in bash and Ansible exports.
- MCP server and TUI wizard: refresh `SystemContext` and clear command/network caches before every MCP tool call and every wizard rescan so results always reflect live host state.
- `system.sudoers_audit`: ignore UID 0 user principals (`root`, `#0`, and other UID 0 users) in sudoers and `docker` group membership while recording them in an `ignored_uid0` note; group principals are never ignored.
- Rollback timer and `approve`: verify that the resolved interpreter, package directory (or frozen binary), and all parent directories up to `/` are root-owned and not group- or world-writable before arming or applying.
- `firewall.docker_bypass`: recognize `DOCKER-USER` DROP/REJECT rules using `-m conntrack --ctorigdstport <port>` (for IPv4 and IPv6 separately) and equivalent pre-Docker nftables forward chains as `mitigated` (`info`), and explain why partial rules such as post-DNAT `--dport` do not mitigate exposure.
- `wargline approve`: add `--timeout N` (default 60, minimum 30), pass it through to the engine, print it in confirmation instructions, and record it on the request state.
- Redaction: redact non-22 server ports in `SSH_CONNECTION` (`port-2`) while keeping port 22 and all other report ports unchanged.
- Audit log and request state: update approve-created requests to `confirmed` or `rolled_back` and append an audit log entry with the `request_id` when `confirm` or `rollback` (including timer-driven rollback) completes.
- `ssh.hardening`: include a preview warning about `IdentitiesOnly yes` and `IdentityFile` when lowering `MaxAuthTries`.
- Bash export: prefix the printed `systemctl stop` confirm command with `sudo` when `SUDO_USER` is set.
- CLI help, wizard result footer, integration Dockerfile and sysctl scenario, and agent documentation (`README.md`, `integrations/SKILL.md`, `CONTRIBUTING.md`).


#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf 'Usage: %s <tarball> <image>\n' "$0" >&2
    exit 2
}

if [ "$#" -ne 2 ]; then
    usage
fi

TARBALL="$1"
IMAGE="$2"

if [ ! -f "$TARBALL" ]; then
    printf '[FAIL] Tarball not found: %s\n' "$TARBALL" >&2
    exit 1
fi

TARBALL_ABS="$(cd "$(dirname "$TARBALL")" && pwd)/$(basename "$TARBALL")"
TARBALL_NAME="$(basename "$TARBALL")"

# Expected filename: wargline-<version>-linux-<arch>.tar.gz
case "$TARBALL_NAME" in
    wargline-*-linux-*.tar.gz) ;;
    *)
        printf '[FAIL] Tarball name must match wargline-<version>-linux-<arch>.tar.gz: %s\n' "$TARBALL_NAME" >&2
        exit 1
        ;;
esac

STRIPPED="${TARBALL_NAME#wargline-}"
STRIPPED="${STRIPPED%.tar.gz}"
EXPECTED_VERSION="${STRIPPED%-linux-*}"
ARCH="${STRIPPED##*-linux-}"
case "$ARCH" in
    amd64|arm64) ;;
    *)
        printf '[FAIL] Unsupported architecture in tarball name: %s\n' "$ARCH" >&2
        exit 1
        ;;
esac

# Taken from mcp.server.runner.LATEST_HANDSHAKE_VERSION in the bundled mcp 2.3.0 library.
MCP_PROTOCOL_VERSION="2025-11-25"

SMOKE_OUT="$(mktemp)"
trap 'rm -f "$SMOKE_OUT"' EXIT

{
    docker run --rm -i \
        --platform "linux/${ARCH}" \
        --tmpfs /tmp:rw,noexec,nosuid \
        -v "${TARBALL_ABS}:/mnt/wargline.tar.gz:ro" \
        -e "EXPECTED_VERSION=${EXPECTED_VERSION}" \
        -e "MCP_PROTOCOL_VERSION=${MCP_PROTOCOL_VERSION}" \
        "$IMAGE" \
        /bin/sh -eu -s <<'EOF'
mkdir -p /opt
tar -xzf /mnt/wargline.tar.gz -C /opt

if [ ! -x /opt/wargline/wargline ] || [ ! -d /opt/wargline/_internal ]; then
    printf '[FAIL] Extracted bundle missing /opt/wargline/wargline or _internal\n' >&2
    exit 1
fi

ACTUAL_VERSION="$(/opt/wargline/wargline --version)"
if [ "$ACTUAL_VERSION" != "wargline ${EXPECTED_VERSION}" ]; then
    printf '[FAIL] Expected version "wargline %s", got "%s"\n' "$EXPECTED_VERSION" "$ACTUAL_VERSION" >&2
    exit 1
fi
printf '[OK] --version: %s\n' "$ACTUAL_VERSION"

/opt/wargline/wargline --self-test
printf '[OK] --self-test passed\n'

SCAN_JSON="$(/opt/wargline/wargline scan --format json)"
if ! printf '%s\n' "$SCAN_JSON" | grep -q '"schema_version"'; then
    printf '[FAIL] scan --format json output missing schema_version\n' >&2
    exit 1
fi
if printf '%s\n' "$SCAN_JSON" | grep -Eq '"rules_evaluated":[[:space:]]*\[\]'; then
    printf '[FAIL] scan --format json rules_evaluated is empty\n' >&2
    exit 1
fi
RULES_EVALUATED_BLOCK="$(printf '%s\n' "$SCAN_JSON" | sed -n '/"rules_evaluated":[[:space:]]*\[/,/\]/p')"
for rule_id in \
    firewall.docker_bypass \
    services.exposed_ports \
    ssh.hardening \
    system.sudoers_audit \
    system.sysctl_network \
    system.unattended_upgrades; do
    if ! printf '%s\n' "$RULES_EVALUATED_BLOCK" | grep -Fq "\"${rule_id}\""; then
        printf '[FAIL] scan --format json rules_evaluated missing rule: %s\n' "$rule_id" >&2
        exit 1
    fi
done
printf '[OK] scan --format json contains schema_version and all 6 rules in rules_evaluated\n'

# Verify rule locale strings load for ssh.hardening even in minimal containers without sshd.
RULE_SARIF="$(/opt/wargline/wargline scan --format sarif --rule ssh.hardening)"
if ! printf '%s\n' "$RULE_SARIF" | grep -q 'OpenSSH daemon hardening'; then
    printf '[FAIL] Localized rule description missing for ssh.hardening\n' >&2
    exit 1
fi
printf '[OK] locale strings loaded for ssh.hardening\n'

INIT_REQ="{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"${MCP_PROTOCOL_VERSION}\",\"capabilities\":{},\"clientInfo\":{\"name\":\"wargline-smoke\",\"version\":\"0.1\"}}}"
INIT_NOTIF='{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}'
TOOLS_REQ='{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'

MCP_OUT="$(
    (
        printf '%s\n%s\n%s\n' "$INIT_REQ" "$INIT_NOTIF" "$TOOLS_REQ"
        sleep 1
    ) | /opt/wargline/wargline mcp
)"

for tool_name in scan_system explain_rule preview_fix export_remediation list_snapshots; do
    if ! printf '%s\n' "$MCP_OUT" | grep -q "\"${tool_name}\""; then
        printf '[FAIL] MCP tools/list reply missing read-only tool: %s\n' "$tool_name" >&2
        printf '%s\n' "$MCP_OUT" >&2
        exit 1
    fi
done
printf '[OK] MCP stdio handshake and tools/list passed\n'
printf '[OK] smoke complete\n'
EOF
} | tee "$SMOKE_OUT"

if ! grep -Fqx '[OK] smoke complete' "$SMOKE_OUT"; then
    printf '[FAIL] In-container smoke script did not finish.\n' >&2
    exit 1
fi

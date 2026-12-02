#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf 'Usage: %s <wheel>\n' "$0" >&2
    exit 2
}

if [ "$#" -ne 1 ]; then
    usage
fi

WHEEL="$1"
if [ ! -f "$WHEEL" ]; then
    printf '[FAIL] Wheel not found: %s\n' "$WHEEL" >&2
    exit 1
fi

WHEEL_NAME="$(basename "$WHEEL")"
case "$WHEEL_NAME" in
    *.whl) ;;
    *)
        printf '[FAIL] Expected a .whl file, got: %s\n' "$WHEEL_NAME" >&2
        exit 1
        ;;
esac

WHEEL_ABS="$(cd "$(dirname "$WHEEL")" && pwd)/${WHEEL_NAME}"

SMOKE_OUT="$(mktemp)"
trap 'rm -f "$SMOKE_OUT"' EXIT

{
    docker run --rm -i \
        -v "${WHEEL_ABS}:/mnt/${WHEEL_NAME}:ro" \
        -e "WHEEL_NAME=${WHEEL_NAME}" \
        ubuntu:24.04 \
        /bin/bash -euo pipefail -s <<'EOF'
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends pipx ca-certificates

# Confirm sshd is absent so `wargline fix --rule ssh.hardening` exercises the 4.2
# install-path check (run before detect()) and exits without modifying the system.
if [ -e /etc/ssh/sshd_config ] || command -v sshd >/dev/null 2>&1; then
    printf '[FAIL] Unexpected sshd present in base ubuntu:24.04 image.\n' >&2
    exit 1
fi

# 1. Root-owned pipx install under /opt/pipx must pass the 4.2 install-path check.
PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install "/mnt/${WHEEL_NAME}[mcp,tui]"
/usr/local/bin/wargline --version
/usr/local/bin/wargline --self-test
/usr/local/bin/wargline fix --rule ssh.hardening

if [ -e /var/lib/wargline ]; then
    printf '[FAIL] Expected no system changes under /var/lib/wargline.\n' >&2
    exit 1
fi
printf '[OK] Root-owned /opt/pipx install passed 4.2 install-path check\n'

# 2. Per-user pipx install as a normal user must be refused with the documented reason.
useradd -m -s /bin/bash ops
su - ops -c "pipx install '/mnt/${WHEEL_NAME}[mcp,tui]'"

set +e
REFUSAL_OUT="$(/home/ops/.local/bin/wargline fix --rule ssh.hardening 2>&1)"
REFUSAL_RC=$?
set -e

if [ "$REFUSAL_RC" -eq 0 ]; then
    printf '[FAIL] Per-user pipx install unexpectedly passed install-path check.\n' >&2
    printf '%s\n' "$REFUSAL_OUT" >&2
    exit 1
fi

case "$REFUSAL_OUT" in
    *'Refusing to arm rollback timer: unsafe install path'*) ;;
    *)
        printf '[FAIL] Refusal missing expected unsafe install path reason:\n%s\n' "$REFUSAL_OUT" >&2
        exit 1
        ;;
esac

case "$REFUSAL_OUT" in
    *'/home/ops'*) ;;
    *)
        printf '[FAIL] Refusal did not name the user-owned path:\n%s\n' "$REFUSAL_OUT" >&2
        exit 1
        ;;
esac

case "$REFUSAL_OUT" in
    *'release binary under `/opt/wargline`, a root-owned venv, or a root-owned pipx install (see README "Install")'*) ;;
    *)
        printf '[FAIL] Refusal did not include root-owned install recommendation:\n%s\n' "$REFUSAL_OUT" >&2
        exit 1
        ;;
esac

if [ -e /var/lib/wargline ]; then
    printf '[FAIL] Expected no system changes under /var/lib/wargline after refusal.\n' >&2
    exit 1
fi

printf '[OK] Per-user pipx install refused with documented reason\n'
printf '[OK] smoke complete\n'
EOF
} | tee "$SMOKE_OUT"

if ! grep -Fqx '[OK] smoke complete' "$SMOKE_OUT"; then
    printf '[FAIL] In-container pipx smoke script did not finish.\n' >&2
    exit 1
fi

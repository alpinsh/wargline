#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf 'Usage: %s <amd64|arm64>\n' "$0" >&2
    exit 2
}

if [ "$#" -ne 1 ]; then
    usage
fi

ARCH="$1"
case "$ARCH" in
    amd64|arm64) ;;
    *) usage ;;
esac

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
LOCK_FILE="${REPO_ROOT}/packaging/requirements-binary.txt"

if [ ! -f "$LOCK_FILE" ]; then
    printf '[FAIL] Missing locked requirements file: %s\n' "$LOCK_FILE" >&2
    printf 'Generate it on Linux with --generate-hashes from packaging/requirements-binary.in.\n' >&2
    exit 1
fi

mkdir -p "${REPO_ROOT}/dist"

BUILD_OUT="$(mktemp)"
trap 'rm -f "$BUILD_OUT"' EXIT

# Build inside almalinux:8 (glibc 2.28) with AppStream python3.12 so libpython3.12.so
# is shared (required by PyInstaller) and the output runs on RHEL 8+, Debian 10+, Ubuntu 20.04+.
{
    docker run --rm -i \
        --platform "linux/${ARCH}" \
        -v "${REPO_ROOT}:/src:ro" \
        -v "${REPO_ROOT}/dist:/out" \
        -e "ARCH=${ARCH}" \
        almalinux:8 \
        /bin/bash -euo pipefail -s <<'EOF'
dnf -y install \
    python3.12 \
    python3.12-devel \
    python3.12-pip \
    gcc \
    binutils \
    tar \
    gzip \
    findutils

# Copy repository to a writable working directory so the host tree stays clean.
mkdir -p /tmp/work
tar -C /src \
    --exclude='.git' \
    --exclude='.venv' \
    --exclude='dist' \
    --exclude='build' \
    --exclude='__pycache__' \
    -cf - . | tar -C /tmp/work -xf -

python3.12 -m venv /tmp/build-venv
/tmp/build-venv/bin/pip install --no-cache-dir --require-hashes --no-deps \
    -r /tmp/work/packaging/requirements-binary.txt
/tmp/build-venv/bin/pip install --no-cache-dir --no-deps --no-build-isolation /tmp/work

VERSION="$(/tmp/build-venv/bin/python -c 'import wargline; print(wargline.__version__)')"
if [ -z "$VERSION" ]; then
    printf '[FAIL] Could not determine wargline version.\n' >&2
    exit 1
fi

PYI_LOG="/tmp/pyinstaller.log"
/tmp/build-venv/bin/pyinstaller \
    --noconfirm \
    --clean \
    --distpath /tmp/pyi-dist \
    --workpath /tmp/pyi-work \
    /tmp/work/packaging/wargline.spec 2>&1 | tee "$PYI_LOG"

if grep -Fq 'Failed to collect submodules' "$PYI_LOG"; then
    printf '[FAIL] PyInstaller failed to collect submodules (see %s).\n' "$PYI_LOG" >&2
    exit 1
fi
if grep -Eq "Hidden import ['\"]wargline[^'\"]*['\"] not found" "$PYI_LOG"; then
    printf '[FAIL] PyInstaller reported a missing wargline hidden import (see %s).\n' "$PYI_LOG" >&2
    exit 1
fi

if [ ! -x /tmp/pyi-dist/wargline/wargline ]; then
    printf '[FAIL] Expected executable /tmp/pyi-dist/wargline/wargline was not created.\n' >&2
    exit 1
fi

LIBPYTHON_MATCHES="$(find /tmp/pyi-dist/wargline/_internal -maxdepth 2 -name 'libpython3.12.so*')"
if [ -z "$LIBPYTHON_MATCHES" ]; then
    printf '[FAIL] Expected libpython3.12.so* not found under wargline/_internal.\n' >&2
    exit 1
fi

# Strip group/world write bits so root extraction satisfies SPEC 4.2 install-path checks.
chmod -R go-w /tmp/pyi-dist/wargline
BAD_PERMS="$(find /tmp/pyi-dist/wargline -perm /022)"
if [ -n "$BAD_PERMS" ]; then
    printf '[FAIL] Group- or world-writable files remain in bundle:\n%s\n' "$BAD_PERMS" >&2
    exit 1
fi

ARCHIVE="/out/wargline-${VERSION}-linux-${ARCH}.tar.gz"
tar --owner=0 --group=0 --numeric-owner \
    -C /tmp/pyi-dist \
    -czf "$ARCHIVE" \
    wargline
chmod 0644 "$ARCHIVE"

# Verify archive contains a single top-level directory `wargline/`.
TOP_DIRS="$(tar -tzf "$ARCHIVE" | cut -d/ -f1 | sort -u)"
if [ "$TOP_DIRS" != "wargline" ]; then
    printf '[FAIL] Unexpected top-level archive entries:\n%s\n' "$TOP_DIRS" >&2
    exit 1
fi

printf '[OK] Built %s\n' "$ARCHIVE"
printf '[OK] build complete\n'
EOF
} | tee "$BUILD_OUT"

if ! grep -Fqx '[OK] build complete' "$BUILD_OUT"; then
    printf '[FAIL] In-container build script did not finish.\n' >&2
    exit 1
fi

BUILT_NAME="$(sed -n 's|^\[OK\] Built /out/||p' "$BUILD_OUT" | tail -n 1)"
if [ -z "$BUILT_NAME" ] || [ ! -s "${REPO_ROOT}/dist/${BUILT_NAME}" ]; then
    printf '[FAIL] Expected tarball not found on host under %s/dist/.\n' "$REPO_ROOT" >&2
    exit 1
fi

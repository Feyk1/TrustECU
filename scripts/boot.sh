#!/usr/bin/env bash
# Boot the built TF-M image in QEMU mps2-an521 and capture artifacts/boot.log.
#
# With --check-reset, also drives a `system_reset` through the QEMU monitor to
# prove the emulated flash survives a reset (see scripts/qemu_boot.py).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOCKER_IMAGE="${DOCKER_IMAGE:-trustecu/toolchain:1.0}"

mkdir -p "$ROOT/artifacts"

docker run --rm \
    -v "$ROOT:/work" \
    -w /work \
    -e HOST_UID="$(id -u)" \
    -e HOST_GID="$(id -g)" \
    "$DOCKER_IMAGE" \
    bash -c 'python3 /work/scripts/qemu_boot.py "$@"; rc=$?; chown -R "$HOST_UID:$HOST_GID" /work/artifacts 2>/dev/null || true; exit $rc' _ "$@"

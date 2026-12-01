#!/usr/bin/env bash
# Generate the demo command-signing keypair for TrustECU.
#
# The private key lands in artifacts/test-keys/ (gitignored) and the public key
# is written as a C header that the secure image embeds. Runs inside the pinned
# Docker image when the host Python lacks `cryptography`.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOCKER_IMAGE="${DOCKER_IMAGE:-trustecu/toolchain:1.0}"
OUT_DIR="$ROOT/artifacts/test-keys"

if python3 -c 'import cryptography' >/dev/null 2>&1; then
    python3 "$ROOT/scripts/gen_test_keys.py" "$OUT_DIR"
else
    mkdir -p "$OUT_DIR"
    sg docker -c "docker run --rm -v '$ROOT:/work' -w /work -e HOST_UID=$(id -u) -e HOST_GID=$(id -g) '$DOCKER_IMAGE' bash -c 'python3 scripts/gen_test_keys.py artifacts/test-keys; chown -R \"\$HOST_UID:\$HOST_GID\" artifacts'"
fi

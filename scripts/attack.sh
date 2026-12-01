#!/usr/bin/env bash
# B07 attack suite: run every attack, record evidence and the event log.
#
#   make attack              # build (if needed) + run the full suite
#   make attack ARGS="--only A06,A13"
#   bash scripts/attack.sh --list
#
# The suite runs inside the pinned Docker image. Host-side preparation (OTA
# package signing) happens here, exactly like scripts/test.sh. Evidence lands
# in artifacts/attack/ (gitignored) and the host event log is appended to.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOCKER_IMAGE="${DOCKER_IMAGE:-trustecu/toolchain:1.0}"

if [ ! -f "$ROOT/build/ns/tfm_s_ns_signed.bin" ]; then
    echo "error: gateway image missing; run 'make build' first" >&2
    exit 1
fi

# Pre-sign the OTA packages the attacks consume. sign-image.sh runs in the
# pinned image itself; these calls happen on the host (they enter Docker).
if [ -f "$ROOT/build/ns/tfm_s_ns_signed.bin" ]; then
    sign() { bash "$ROOT/scripts/sign-image.sh" "$@" >/dev/null; }
    sign --bump ns --label b05-ns
    sign --bump none --label b05-none
    sign --bump ns --label b12-ns
    sign --bump ns --kek-file artifacts/test-keys/kek_wrong.b64 --label b12-wrongkek
    sign --bump none --label b12-downgrade
fi

docker run --rm \
    -v "$ROOT:/work" \
    -w /work \
    -e HOST_UID="$(id -u)" \
    -e HOST_GID="$(id -g)" \
    -e TRUSTECU_HW_ID_TAG="${TRUSTECU_HW_ID_TAG:-0x00A4}" \
    -e TRUSTECU_HW_ID_LEN="${TRUSTECU_HW_ID_LEN:-8}" \
    -e TRUSTECU_HW_ID_VALUE="${TRUSTECU_HW_ID_VALUE:-TRUSTECU}" \
    "$DOCKER_IMAGE" \
    bash -c '
        set -euo pipefail
        finish() { chown -R "$HOST_UID:$HOST_GID" /work/build /work/artifacts 2>/dev/null || true; }
        trap finish EXIT
        cd /work
        pip3 install --break-system-packages --no-deps -e /work/build/deps/tf-m >/dev/null 2>&1 || true
        python3 tests/qemu/run_b07.py "$@"
    ' _ "$@"

echo ""
echo "== Attack suite finished. Evidence: $ROOT/artifacts/attack/ =="
echo "   Report:  $ROOT/artifacts/attack/report.jsonl"
echo "   Summary: $ROOT/artifacts/attack/summary.md"
echo "   Event log: $ROOT/artifacts/event.log"
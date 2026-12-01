#!/usr/bin/env bash
# Launch QEMU + the TrustECU dashboard (B04) on http://127.0.0.1:8000.
#
#   make demo                # sign the OTA package if missing and serve the UI
#   TRUSTECU_PORT=9000 make demo
#
# The container shares the host network so the FastAPI app binds 127.0.0.1 and
# is reachable only from localhost. The browser never receives private keys.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOCKER_IMAGE="${DOCKER_IMAGE:-trustecu/toolchain:1.0}"
PORT="${TRUSTECU_PORT:-8000}"

if [ ! -f "$ROOT/build/ns/tfm_s_ns_signed.bin" ]; then
    echo "error: gateway image missing; run 'make build' first" >&2
    exit 1
fi

# The OTA panel needs a signed NS package. Always sign it from the current
# build: reusing an older package leaves the pinned measurements stale after a
# rebuild, and the post-reboot attestation fails.
bash "$ROOT/scripts/sign-image.sh" --bump ns --label b05-ns >/dev/null

exec docker run --rm --network host \
    -v "$ROOT:/work" \
    -w /work \
    -e HOST_UID="$(id -u)" \
    -e HOST_GID="$(id -g)" \
    -e TRUSTECU_PORT="$PORT" \
    "$DOCKER_IMAGE" \
    bash -c '
        set -euo pipefail
        cd /work
        mkdir -p artifacts
        rm -f artifacts/serial.sock artifacts/qemu-gdb-demo.sock artifacts/qemu-mon-demo.sock

        finish() {
            kill "$APPID" "$QPID" 2>/dev/null || true
            wait 2>/dev/null || true
            chown -R "$HOST_UID:$HOST_GID" artifacts 2>/dev/null || true
        }
        trap finish EXIT

        qemu-system-arm -M mps2-an521 \
            -S -gdb unix:artifacts/qemu-gdb-demo.sock,server=on,wait=off \
            -serial unix:artifacts/serial.sock,server=on,wait=off \
            -monitor unix:artifacts/qemu-mon-demo.sock,server,nowait \
            -display none &
        QPID=$!

        for _ in $(seq 1 100); do
            [ -S artifacts/serial.sock ] && [ -S artifacts/qemu-gdb-demo.sock ] && break
            sleep 0.1
        done

        # Start the dashboard first so it connects the serial before the image is
        # loaded (otherwise the boot banner is lost), then load and reset.
        python3 -m host.dashboard.app \
            --socket artifacts/serial.sock \
            --events artifacts/event.log \
            --package artifacts/ota/b05-ns \
            --host 127.0.0.1 --port "$TRUSTECU_PORT" \
            >artifacts/dashboard.log 2>&1 &
        APPID=$!
        for _ in $(seq 1 100); do
            code=$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:${TRUSTECU_PORT}/" || true)
            [ "$code" = "200" ] && break
            sleep 0.2
        done

        python3 scripts/qemu_load.py \
            --gdb artifacts/qemu-gdb-demo.sock \
            --monitor artifacts/qemu-mon-demo.sock \
            --bl2 build/spe/build-spe/bin/bl2.bin \
            --image build/ns/tfm_s_ns_signed.bin

        echo "TrustECU dashboard on http://127.0.0.1:${TRUSTECU_PORT}"
        wait "$APPID"
    '

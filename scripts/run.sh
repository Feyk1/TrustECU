#!/usr/bin/env bash
# Start QEMU with a unix serial socket and run the TrustECU CLI against it.
#
#   make run                 # read the counters (default)
#   make run ARGS="attest"   # request and verify an attestation token
#   make run ARGS="auth"     # sign and send a 0x29 proof
#   make run ARGS="calibrate"
#   make run ARGS="replay"; make run ARGS="forge"
#   make run ARGS="watch"    # tail the device output
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOCKER_IMAGE="${DOCKER_IMAGE:-trustecu/toolchain:1.0}"

if [ ! -f "$ROOT/build/ns/tfm_s_ns_signed.bin" ]; then
    echo "error: gateway image missing; run 'make build' first" >&2
    exit 1
fi

if [ "$#" -eq 0 ]; then
    set -- state
fi

docker run --rm \
    -v "$ROOT:/work" \
    -w /work \
    -e HOST_UID="$(id -u)" \
    -e HOST_GID="$(id -g)" \
    "$DOCKER_IMAGE" \
    bash -c '
        set -euo pipefail
        cd /work
        mkdir -p artifacts
        rm -f artifacts/serial.sock artifacts/qemu-mon-run.sock

        finish() {
            kill "$QPID" 2>/dev/null || true
            wait "$QPID" 2>/dev/null || true
            chown -R "$HOST_UID:$HOST_GID" artifacts 2>/dev/null || true
        }
        trap finish EXIT

        qemu-system-arm -M mps2-an521 \
            -S -gdb unix:artifacts/qemu-gdb-run.sock,server=on,wait=off \
            -serial unix:artifacts/serial.sock,server=on,wait=off \
            -monitor unix:artifacts/qemu-mon-run.sock,server,nowait \
            -display none &
        QPID=$!

        for _ in $(seq 1 100); do
            [ -S artifacts/serial.sock ] && [ -S artifacts/qemu-gdb-run.sock ] && break
            sleep 0.1
        done

        # Start the CLI first so it connects the serial and waits for ns_ready,
        # then load BL2+image into SRAM through the gdbstub (not a ROM blob) and
        # reset+cont. The loaded RAM persists across reset, which the OTA needs.
        python3 -m host.cli --events artifacts/event.log "$@" &
        CLIPID=$!
        sleep 0.5
        python3 scripts/qemu_load.py \
            --gdb artifacts/qemu-gdb-run.sock \
            --monitor artifacts/qemu-mon-run.sock \
            --bl2 build/spe/build-spe/bin/bl2.bin \
            --image build/ns/tfm_s_ns_signed.bin
        wait "$CLIPID"
    ' _ "$@"

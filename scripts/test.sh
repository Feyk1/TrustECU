#!/usr/bin/env bash
# Run the B02 host tests and the QEMU integration test inside the pinned image.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOCKER_IMAGE="${DOCKER_IMAGE:-trustecu/toolchain:1.0}"

# Pre-sign the B05 OTA packages on the host (needs the build; sign-image.sh
# itself runs in the pinned image). run_b05.py consumes them in the container.
if [ -f "$ROOT/build/ns/tfm_s_ns_signed.bin" ]; then
    sign() { bash "$ROOT/scripts/sign-image.sh" "$@" >/dev/null; }
    sign --bump ns --label b05-ns
    sign --bump s --label b05-s
    sign --bump both --label b05-both
    sign --bump ns --s-min-version 9.9.9 --label b05-dep
    sign --bump none --label b05-none
    # B12: encrypted NS packages (default encrypts NS; wrong KEK + downgrade)
    sign --bump ns --label b12-ns
    sign --bump ns --kek-file artifacts/test-keys/kek_wrong.b64 --label b12-wrongkek
    sign --bump none --label b12-downgrade
fi

docker run --rm \
    -v "$ROOT:/work" \
    -w /work \
    -e HOST_UID="$(id -u)" \
    -e HOST_GID="$(id -g)" \
    "$DOCKER_IMAGE" \
    bash -c '
        set -euo pipefail
        finish() { chown -R "$HOST_UID:$HOST_GID" /work/build /work/artifacts 2>/dev/null || true; }
        trap finish EXIT

        echo "== host unit tests =="
        PYTHONPATH=/work python3 -m unittest discover -s tests/host -p 'test_*.py' -v

        echo "== B03 end-to-end test =="
        python3 tests/qemu/run_b03.py

        echo "== B06 attestation end-to-end test =="
        python3 tests/qemu/run_b06.py

        echo "== B14 measured-boot end-to-end test =="
        python3 tests/qemu/run_b14.py

        echo "== B13 custom IAK end-to-end test =="
        python3 tests/qemu/run_b13.py

        echo "== B05 OTA end-to-end test =="
        python3 tests/qemu/run_b05.py

        echo "== B11 hardware ID TLV end-to-end test =="
        python3 tests/qemu/run_b11.py

        echo "== B12 NS image encryption end-to-end test =="
        python3 tests/qemu/run_b12.py

        echo "== B10 challenge-response end-to-end test =="
        python3 tests/qemu/run_b10.py

        echo "== ARoT -> PRoT negative isolation test =="
        python3 tests/qemu/run_isolation.py
    '

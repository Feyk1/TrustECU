#!/usr/bin/env bash
# Build TF-M v2.3.1 for QEMU AN521: BL2 (MCUboot) + secure world + the
# TrustECU non-secure driver, with the vehicle_policy partition, FWU and
# isolation level 2.
#
# Runs inside the pinned Docker image (trustecu/toolchain). The repository is
# mounted at /work, so build outputs land in build/ on the host. Network access
# is required the first time: TF-M fetches MCUboot and TF-PSA-Crypto at pinned
# versions during the configure step.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/build"
DEPS="$BUILD/deps"
TFM="$DEPS/tf-m"
TESTS="$DEPS/tf-m-tests/tests_reg"
EXTRAS="$DEPS/tf-m-extras"

DOCKER_IMAGE="${DOCKER_IMAGE:-trustecu/toolchain:1.0}"
HOST_UID="$(id -u)"
HOST_GID="$(id -g)"

# Hardware ID (B11): single source of truth shared by BL2 and the signing side.
# shellcheck disable=SC1091
. "$ROOT/scripts/trustecu_hw_id.conf"

if [ ! -d "$TFM" ] || [ ! -d "$TESTS" ] || [ ! -d "$EXTRAS" ]; then
    echo "error: dependencies missing; run scripts/fetch-deps.sh first" >&2
    exit 1
fi

mkdir -p "$BUILD"

# The build runs as root inside the container (pip needs to write site-packages).
# A final chown, always executed, gives the outputs back to the host user even
# when the build fails partway through.
echo "== building TF-M inside $DOCKER_IMAGE =="
docker run --rm \
    -v "$ROOT:/work" \
    -w /work \
    -e HOST_UID="$HOST_UID" \
    -e HOST_GID="$HOST_GID" \
    -e TRUSTECU_HW_ID_TAG="$TRUSTECU_HW_ID_TAG" \
    -e TRUSTECU_HW_ID_LEN="$TRUSTECU_HW_ID_LEN" \
    -e TRUSTECU_HW_ID_VALUE="$TRUSTECU_HW_ID_VALUE" \
    "$DOCKER_IMAGE" \
    bash -c '
        set -euo pipefail
        TFM=/work/build/deps/tf-m
        TESTS=/work/build/deps/tf-m-tests/tests_reg
        EXTRAS=/work/build/deps/tf-m-extras
        BUILD=/work/build

        finish() {
            # Give the outputs back to the host user, success or failure.
            chown -R "$HOST_UID:$HOST_GID" /work/build /work/artifacts 2>/dev/null || true
        }
        trap finish EXIT

        # Install TF-M Python tooling (imgtool wrapper + assemble) without the
        # heavy optional deps; the base deps are already in the image.
        pip3 install --break-system-packages --no-deps -e "$TFM" >/dev/null

        # 1. Demo command keypair: private key under artifacts/, public key as
        #    a header embedded by the secure image.
        python3 /work/scripts/gen_kek.py /work/artifacts/test-keys
python3 /work/scripts/gen_test_keys.py /work/artifacts/test-keys

        # 1b. Attestation verifier key material (B06): the TF-M dummy IAK is
        #     private to the pinned dependency; only its public part is exported.
        #     The dummy public key is kept as the "old/revoked" reference for the
        #     B13 negative tests (a token signed by the dummy IAK is rejected).
        python3 /work/scripts/gen_attest_keys.py "$TFM" /work/artifacts/test-keys

        # 1c. Custom per-device IAK (B13): generated here, its private scalar
        #     injected into the SPE provisioning data (trustecu_iak.h) and its
        #     public key exported for the verifier. Never committed (ADR-008).
        python3 /work/scripts/gen_iak.py /work/artifacts/test-keys

        # Start from a clean secure/NS build tree so stale CMake caches from a
        # different source tree cannot leak in. build/deps is preserved.
        rm -rf "$BUILD/spe" "$BUILD/ns" "$BUILD/ns-isolation" "$BUILD/ns-secureread"

        # --- SPE: BL2 + secure image (exports the NS API to api_ns/) ---
        cmake -S "$TESTS/spe" -B "$BUILD/spe" -G Ninja \
            -DTFM_PLATFORM=arm/mps2/an521 \
            -DCONFIG_TFM_SOURCE_PATH="$TFM" \
            -DTFM_TOOLCHAIN_FILE="$TFM/toolchain_GNUARM.cmake" \
            -DCMAKE_BUILD_TYPE=RelWithDebInfo \
            -DBL2=ON \
            -DTFM_ISOLATION_LEVEL=2 \
            -DTFM_PARTITION_CRYPTO=ON \
            -DTFM_PARTITION_INTERNAL_TRUSTED_STORAGE=ON \
            -DTFM_PARTITION_INITIAL_ATTESTATION=ON \
            -DTFM_PARTITION_PLATFORM=ON \
            -DTFM_PARTITION_FIRMWARE_UPDATE=ON \
            -DPLATFORM_HAS_FIRMWARE_UPDATE_SUPPORT=ON \
            -DMCUBOOT_DATA_SHARING=ON \
            -DMCUBOOT_IMAGE_NUMBER=2 \
            -DMCUBOOT_UPGRADE_STRATEGY=SWAP_USING_MOVE \
            -DMCUBOOT_SIGNATURE_TYPE=EC-P256 \
            -DTFM_SPM_LOG_LEVEL=LOG_LEVEL_INFO \
            -DTFM_PARTITION_LOG_LEVEL=LOG_LEVEL_INFO \
            -DTFM_PARTITION_VEHICLE_POLICY=ON \
            -DTFM_EXTRA_MANIFEST_LIST_FILES=/work/secure/vehicle_policy/tfm_vehicle_policy_manifest_list.yaml \
            -DTFM_EXTRA_PARTITION_PATHS=/work/secure/vehicle_policy \
            -DVEHICLE_CMD_PUBKEY_DIR=/work/artifacts/test-keys \
            -DTRUSTECU_IAK_INCLUDE_DIR=/work/artifacts/test-keys \
            -DTRUSTECU_HW_ID_TAG="$TRUSTECU_HW_ID_TAG" \
            -DTRUSTECU_HW_ID_LEN="$TRUSTECU_HW_ID_LEN" \
            -DTRUSTECU_HW_ID_VALUE="$TRUSTECU_HW_ID_VALUE" \
            -DMCUBOOT_ENC_IMAGES=ON \
            -DMCUBOOT_ENCRYPT_KW=ON \
            -DMCUBOOT_ENC_KEY_LEN=256 \
            -DMCUBOOT_KEY_ENC=/work/artifacts/test-keys/kek_ns.b64 \
            -DMCUBOOT_KEY_ENC_NS=/work/artifacts/test-keys/kek_ns.b64
        cmake --build "$BUILD/spe" -- install

        # --- NSPE: TrustECU gateway + signed/combined image ---
        cmake -S /work/ns -B "$BUILD/ns" -G Ninja \
            -DCONFIG_SPE_PATH="$BUILD/spe/api_ns" \
            -DCMAKE_BUILD_TYPE=RelWithDebInfo \
            -DTFM_TOOLCHAIN_FILE="$BUILD/spe/api_ns/cmake/toolchain_ns_GNUARM.cmake"
        cmake --build "$BUILD/ns" --target tfm_s_ns_signed_bin

        # Mark the factory image confirmed (READY) in its MCUboot trailer. The
        # signed image boots in TRIAL; on AN521 MCUboot clears image_ok on the
        # next boot while copy_done is erased, so the factory image never reaches
        # READY and psa_fwu_start fails. OTA candidates stay TRIAL and still
        # require their own accept. The trailer is outside the measured area.
        python3 /work/scripts/confirm_factory_image.py \
            "$BUILD/ns/tfm_s_ns_signed.bin"

        # Expected measured-boot values (B14): extract the MCUboot image hashes
        # from the exact combined image QEMU boots, so the verifier manifest
        # can never drift from the deployed images.
        python3 /work/scripts/gen_measurements.py \
            "$BUILD/ns/tfm_s_ns_signed.bin" /work/artifacts/measurements.json

        # --- Isolation-test NS variant (L2 ARoT -> PRoT negative test) ---
        # Reuses the same api_ns; a separate build dir keeps the demo image
        # free of the deliberate fault path.
        cmake -S /work/ns -B "$BUILD/ns-isolation" -G Ninja \
            -DCONFIG_SPE_PATH="$BUILD/spe/api_ns" \
            -DCMAKE_BUILD_TYPE=RelWithDebInfo \
            -DTFM_TOOLCHAIN_FILE="$BUILD/spe/api_ns/cmake/toolchain_ns_GNUARM.cmake" \
            -DVEHICLE_TEST_ISOLATION=ON
        cmake --build "$BUILD/ns-isolation" --target tfm_s_ns_signed_bin

        # --- Secure-read NS variant (B07): NS dereferences a secure address. ---
        cmake -S /work/ns -B "$BUILD/ns-secureread" -G Ninja \
            -DCONFIG_SPE_PATH="$BUILD/spe/api_ns" \
            -DCMAKE_BUILD_TYPE=RelWithDebInfo \
            -DTFM_TOOLCHAIN_FILE="$BUILD/spe/api_ns/cmake/toolchain_ns_GNUARM.cmake" \
            -DVEHICLE_TEST_SECURE_READ=ON
        cmake --build "$BUILD/ns-secureread" --target tfm_s_ns_signed_bin

        echo "build-ok"
    '
rc=$?

echo "== build exit code: $rc =="
if [ "$rc" -ne 0 ]; then
    echo "build FAILED; see the output above" >&2
    exit "$rc"
fi

echo "== build complete =="
echo "Artifacts under build/:"
find "$BUILD" -maxdepth 5 -type f \( -name '*.bin' -o -name '*.axf' -o -name '*.hex' -o -name '*.elf' \) 2>/dev/null | sort | sed 's|^|  |'

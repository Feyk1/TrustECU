#!/usr/bin/env bash
# scripts/sign-image.sh -- sign S/NS images for an OTA package (B05).
#
# Reuses the build's private test keys, signing layout objects and the TF-M
# imgtool wrapper, so a re-signed image is faithful to the build image except
# the (non-deterministic) ECDSA signature: header, payload, protected TLV and
# IMAGE_TLV_SHA256 are identical. Emits artifacts/ota/<label>/ with
# signed_s.bin, signed_ns.bin and manifest.json (B14-compatible measurements).
#
# The signing runs inside the pinned Docker image (like scripts/build.sh).
#
# Usage:
#   scripts/sign-image.sh [--bump none|ns|s|both] [--label LABEL]
#                         [--s-version V] [--s-security-counter N]
#                         [--ns-version V] [--ns-security-counter N]
#                         [--s-min-version V] [--ns-min-version V]
#                         [--out-dir DIR]
#
# --bump defaults (explicit --*-version/--*-security-counter always win):
#   none: S 2.3.1/1, NS 0.0.0/1      (re-sign only; matches the build)
#   ns:   S 2.3.1/1, NS 0.1.0/2      (default; the common "update the app" case)
#   s:    S 2.3.1+1/2, NS 0.0.0/1
#   both: S 2.3.1+1/2, NS 0.1.0/2
#
# Dependencies default to "(1,0.0.0+0)" for S and "(0,0.0.0+0)" for NS; override
# with --ns-min-version / --s-min-version to exercise a dependency failure.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOCKER_IMAGE="${DOCKER_IMAGE:-trustecu/toolchain:1.0}"

# Hardware ID (B11): single source of truth shared by BL2 and the signing side.
# shellcheck disable=SC1091
. "$ROOT/scripts/trustecu_hw_id.conf"

bump="ns"
label=""
out_dir=""
s_version=""
s_counter=""
ns_version=""
ns_counter=""
s_min="0.0.0+0"
ns_min="0.0.0+0"
kek_rel="artifacts/test-keys/kek_ns.b64"
encrypt_ns=1

usage() {
    sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --bump) bump="$2"; shift 2 ;;
        --label) label="$2"; shift 2 ;;
        --out-dir) out_dir="$2"; shift 2 ;;
        --s-version) s_version="$2"; shift 2 ;;
        --s-security-counter) s_counter="$2"; shift 2 ;;
        --ns-version) ns_version="$2"; shift 2 ;;
        --ns-security-counter) ns_counter="$2"; shift 2 ;;
        --s-min-version) s_min="$2"; shift 2 ;;
        --ns-min-version) ns_min="$2"; shift 2 ;;
        --kek-file) kek_rel="$2"; shift 2 ;;
        --no-encrypt) encrypt_ns=0; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

case "$bump" in
    none) def_s_version="2.3.1";   def_s_counter=1; def_ns_version="0.0.0"; def_ns_counter=1 ;;
    ns)   def_s_version="2.3.1";   def_s_counter=1; def_ns_version="0.1.0"; def_ns_counter=2 ;;
    s)    def_s_version="2.3.1+1"; def_s_counter=2; def_ns_version="0.0.0"; def_ns_counter=1 ;;
    both) def_s_version="2.3.1+1"; def_s_counter=2; def_ns_version="0.1.0"; def_ns_counter=2 ;;
    *) echo "error: invalid --bump '$bump' (none|ns|s|both)" >&2; exit 2 ;;
esac

s_version="${s_version:-$def_s_version}"
s_counter="${s_counter:-$def_s_counter}"
ns_version="${ns_version:-$def_ns_version}"
ns_counter="${ns_counter:-$def_ns_counter}"

label="${label:-b05-$bump}"
label="$(printf '%s' "$label" | sed 's/[^A-Za-z0-9._-]/-/g')"
out_dir="${out_dir:-artifacts/ota/$label}"

for required in \
    "$ROOT/build/spe/api_ns/bin/tfm_s.bin" \
    "$ROOT/build/ns/bin/tfm_ns.bin" \
    "$ROOT/build/spe/api_ns/image_signing/layout_files/signing_layout_s.o" \
    "$ROOT/build/spe/api_ns/image_signing/layout_files/signing_layout_ns.o" \
    "$ROOT/build/spe/api_ns/image_signing/keys/image_s_signing_private_key.pem" \
    "$ROOT/build/spe/api_ns/image_signing/keys/image_ns_signing_private_key.pem"; do
    if [ ! -f "$required" ]; then
        echo "error: missing build artifact: $required" >&2
        echo "       run 'make build' first" >&2
        exit 1
    fi
done

mkdir -p "$ROOT/$out_dir"

echo "== signing OTA package '$label' (bump=$bump) inside $DOCKER_IMAGE =="
echo "   S : $s_version counter=$s_counter dep=(1,$ns_min)"
echo "   NS: $ns_version counter=$ns_counter dep=(0,$s_min)"
echo "   out: $out_dir"

docker run --rm \
    -v "$ROOT:/work" \
    -w /work \
    -e HOST_UID="$(id -u)" \
    -e HOST_GID="$(id -g)" \
    -e TRUSTECU_HW_ID_TAG="$TRUSTECU_HW_ID_TAG" \
    -e TRUSTECU_HW_ID_LEN="$TRUSTECU_HW_ID_LEN" \
    -e TRUSTECU_HW_ID_VALUE="$TRUSTECU_HW_ID_VALUE" \
    -e OUT_DIR="$out_dir" \
    -e LABEL="$label" \
    -e S_VERSION="$s_version" \
    -e S_COUNTER="$s_counter" \
    -e NS_VERSION="$ns_version" \
    -e NS_COUNTER="$ns_counter" \
    -e S_MIN="$s_min" \
    -e NS_MIN="$ns_min" \
    -e KEK_REL="$kek_rel" \
    -e ENCRYPT_NS="$encrypt_ns" \
    "$DOCKER_IMAGE" \
    bash -c '
        set -euo pipefail
        finish() { chown -R "$HOST_UID:$HOST_GID" "/work/$OUT_DIR" 2>/dev/null || true; }
        trap finish EXIT

        pip3 install --break-system-packages --no-deps -e /work/build/deps/tf-m >/dev/null 2>&1

        OUT="/work/$OUT_DIR"
        SCRIPTS=/work/build/spe/api_ns/image_signing/scripts
        LAYOUT=/work/build/spe/api_ns/image_signing/layout_files
        KEYS=/work/build/spe/api_ns/image_signing/keys

        cd "$SCRIPTS"

        # Secure image: key root-EC-P256.pem, TFM_S_KEY_ID=2147451243.
        mcuboot_imagesign_wrapper -v "$S_VERSION" \
            --layout "$LAYOUT/signing_layout_s.o" \
            -k "$KEYS/image_s_signing_private_key.pem" \
            --public-key-format hash --align 1 --pad --pad-header -H 0x400 \
            -s "$S_COUNTER" -L 128 -d "(1,$NS_MIN)" --measured-boot-record \
            --custom-tlv "$TRUSTECU_HW_ID_TAG" "$TRUSTECU_HW_ID_VALUE" \
            /work/build/spe/api_ns/bin/tfm_s.bin "$OUT/signed_s.bin" \
            --psa-key-ids 2147451243

        # Non-secure image: key root-EC-P256_1.pem, TFM_NS_KEY_ID=2147451244.
        # B12: encrypt the NS payload with the test KEK (AES-256-KW) unless
        # --no-encrypt is given; -L 256 matches the 32-byte KEK in BL2.
        ns_enc_flag=""
        if [ "$ENCRYPT_NS" = "1" ]; then
            ns_enc_flag="-E /work/$KEK_REL"
        fi
        mcuboot_imagesign_wrapper --version "$NS_VERSION" \
            --layout "$LAYOUT/signing_layout_ns.o" \
            --key "$KEYS/image_ns_signing_private_key.pem" \
            --public-key-format hash --align 1 --pad --pad-header -H 0x400 \
            -s "$NS_COUNTER" -L 256 -d "(0,$S_MIN)" --measured-boot-record \
            $ns_enc_flag \
            --custom-tlv "$TRUSTECU_HW_ID_TAG" "$TRUSTECU_HW_ID_VALUE" \
            /work/build/ns/bin/tfm_ns.bin "$OUT/signed_ns.bin" \
            --psa-key-ids 2147451244

        python3 /work/scripts/gen_ota_package.py "$OUT" "$LABEL"
    '

echo "== OTA package ready under $out_dir =="
ls -l "$ROOT/$out_dir"

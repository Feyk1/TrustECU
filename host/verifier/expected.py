"""Expected attestation claims for TF-M dummy provisioning (B06).

These are the well-known constants the pinned TF-M release provisions when
`TFM_DUMMY_PROVISIONING=ON` (see `platform/ext/common/provisioning.c` in the
TF-M dependency). They are *not* secrets: every dummy-provisioned device shares
them. The verifier compares the token claims against them, which is the point
of B06.

The boot seed is a build-time constant under dummy provisioning, not a per-boot
random value. This is an honest limitation of B06 and is called out in ADR-006
and ADR-010. The token also carries SPE/NSPE SW_COMPONENTS (MCUboot measures
the images and TF-M shares the boot data), but B06 does not pin their expected
hashes; that is B14.
"""

import hashlib

from cryptography.hazmat.primitives import serialization

# Fixed by TF-M dummy provisioning: 0xA0..0xBF.
EXPECTED_BOOT_SEED = bytes(range(0xA0, 0xC0))

# Fixed by TF-M dummy provisioning: 8 x 0xAA, 8 x 0xBB, 8 x 0xCC, 8 x 0xDD.
EXPECTED_IMPLEMENTATION_ID = (
    b"\xAA" * 8 + b"\xBB" * 8 + b"\xCC" * 8 + b"\xDD" * 8
)

# `attest_add_profile_definition` emits this when the platform HAL returns no
# profile (the template HAL returns size 0).
EXPECTED_PROFILE_ID = "PSA_IOT_PROFILE_1"

NONCE_LEN = 32
BOOT_SEED_LEN = 32
IMPLEMENTATION_ID_LEN = 32
INSTANCE_ID_LEN = 33          # 0x01 (UEID type byte) || SHA-256(COSE_Key)
MAX_TOKEN_LEN = 0x250          # PSA_INITIAL_ATTEST_MAX_TOKEN_SIZE for AN521

# Measured boot (B14). The token's SW_COMPONENTS carry MCUboot's image hash in
# MEASUREMENT_VALUE (SHA-256 of header + payload + protected TLV area), with
# MEASUREMENT_DESCRIPTION "SHA256". Both images of the multi-image layout must
# be pinned and match.
MEASUREMENT_LEN = 32
MEASUREMENT_DESCRIPTION = "SHA256"
REQUIRED_SW_COMPONENTS = ("SPE", "NSPE")


def derive_instance_id(public_key_pem):
    """Return ``0x01 || SHA-256(COSE_Key)`` exactly as TF-M computes it.

    TF-M's ``t_cose_key_encode`` emits a 4-entry CBOR map
    ``{1: 2 (EC2), -1: 1 (P-256), -2: x, -3: y}`` with uncompressed
    coordinates. We rebuild that byte string by hand rather than trusting a
    third-party COSE encoder whose key layout may differ, so the expected
    instance ID always matches the device.
    """
    if isinstance(public_key_pem, str):
        public_key_pem = public_key_pem.encode("ascii")
    public_key = serialization.load_pem_public_key(public_key_pem)
    numbers = public_key.public_numbers()
    x = numbers.x.to_bytes(32, "big")
    y = numbers.y.to_bytes(32, "big")
    cose_key = (
        b"\xa4"                      # map(4)
        + b"\x01\x02"                # 1: kty = EC2
        + b"\x20\x01"                # -1: crv = P-256
        + b"\x21\x58\x20" + x        # -2: x coordinate (byte string, 32 bytes)
        + b"\x22\x58\x20" + y        # -3: y coordinate (byte string, 32 bytes)
    )
    return b"\x01" + hashlib.sha256(cose_key).digest()

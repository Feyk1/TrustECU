# ADR-012 — Hardware ID TLV (B11)

- **Date:** 2026-11-29
- **Status:** Accepted
- **Decision makers:** Francisco Torres
- **Project context:** B11 implements the hardware ID TLV accepted in ADR-005; this ADR fixes the concrete format, the single source of truth and the fail-closed semantics without rewriting ADR-005 or ADR-008.

## Context

ADR-005 accepts a custom hardware ID TLV in BL2 that rejects an image signed for another board, and ADR-008 lists the hardware ID as a compiled test constant (no real provisioning). B11 needs the exact tag, value format and length, where the value lives, where the check runs, and how the signing side injects the same TLV into both images.

## Decision

- **Tag:** `TRUSTECU_HW_ID_TAG = 0x00A4`, a vendor-reserved tag placed in the image's **protected** TLV area (covered by the ECDSA signature and `IMAGE_TLV_SHA256`).
- **Value:** a fixed 8-byte ASCII value (`TRUSTECU`), compared byte-for-byte with the compiled-in device ID.
- **Single source of truth:** `scripts/trustecu_hw_id.conf` (git-tracked, public test data). `scripts/build.sh` injects it into BL2 (via CMake → `mcuboot_config.h`) and into the build signing; `scripts/sign-image.sh` injects it into the OTA signing. The value lives once; BL2 and the signing side derive it mechanically.
- **Check placement:** inside MCUboot's `bootutil_img_validate` (a new `case TRUSTECU_HW_ID_TAG:` plus a post-loop "exactly one" check). This runs on the primary slot at every boot and on the secondary candidate **before** the swap, so a wrong or malformed candidate is rejected and the previous image stays intact. A check in the TF-M BL2 wrapper loop (`bl2_main.c`) would run after the swap and overwrite the previous image, so it is not used.
- **Fail-closed semantics:** the image must carry exactly one hardware ID TLV with the fixed length and value; missing, duplicated, truncated, oversized or mismatched TLVs all reject the image. The comparison is constant-time via `boot_fih_memequal` (fault-injection hardened).
- **Mechanism:** MCUboot is patched by a new `lib/ext/mcuboot/0002-trustecu-hw-id.patch` (applied by TF-M's `fetch_remote_library`); the TF-M wrapper gains a protected `--custom-tlv` option (the existing `--extra-tlv` is unprotected and silently drops TLVs). Both image-signing paths (`bl2/ext/mcuboot/CMakeLists.txt` and `cmake/spe-CMakeLists.cmake`, plus `sign-image.sh`) add the TLV.

## Alternatives considered

### Alternative A — MCUboot image access hook (`boot_image_check_hook`)

**Advantages:**
- The check logic stays in TF-M BL2 code, outside the fetched MCUboot.

**Drawbacks:**
- Enabling `MCUBOOT_IMAGE_ACCESS_HOOKS` for AN521 pulls in four more hooks that must be stubbed as pass-throughs, and one of them (`boot_read_image_header_hook`) skips the header read if mis-stubbed.

**Discarded because:** a `case` in `bootutil_img_validate` models the existing `IMAGE_TLV_SEC_CNT`/`IMAGE_TLV_UUID_VID` checks with a smaller, more reviewable delta.

### Alternative B — MCUboot UUID VID/CID mechanism

**Advantages:**
- Built into MCUboot already.

**Drawbacks:**
- Different semantics (UUID identifiers), not the custom TLV ADR-005 asked for.

**Discarded because:** ADR-005 specifies a custom TLV.

### Alternative C — check after `boot_go_for_image_id` in `bl2_main.c`

**Advantages:**
- Simplest to place.

**Drawbacks:**
- Runs after the swap; a wrong-ID OTA candidate would already overwrite the previous image.

**Discarded because:** it breaks the "previous image intact" acceptance criterion.

## Consequences

### Positive

- An image signed for another board is rejected before it can boot or replace the running image.
- The TLV is covered by signature and measurement, so it cannot be forged or silently dropped.
- One value, injected mechanically into both BL2 and the signing side.

### Negative

- A second patch layer (MCUboot is fetched separately); drift risk if MCUboot changes (pinned at v2.4.0).
- The hardware ID is a test constant; real provisioning and rotation are out of scope (ADR-008).
- Adding the TLV changes `IMAGE_TLV_SHA256`, so the measured-boot manifest regenerates on every build.

### Neutral

- The dashboard does not display the hardware ID yet; the value stays in BL2.

## Complexity and review

| Change | Complexity | Review |
| :--- | :--- | :--- |
| `bootutil_img_validate` hardware ID case | High | Human line by line (bounds, duplicate, constant-time) |
| `wrapper.py` `--custom-tlv` + CMake plumbing | Medium | Human (protected area, single source) |
| `fabricate_hw_id_tlv.py` re-sign helper | Medium | Human (no secret leak, correct re-sign) |

## References

- ADR-005 and ADR-008.
- MCUboot image format and `bootutil_img_validate` (v2.4.0).
- TF-M `fetch_remote_library` and the existing MCUboot patch mechanism.

# ADR-005 — OTA: PSA FWU 1.0 with separate images, hardware ID and NS encryption

- **Date:** 2026-11-27
- **Status:** Accepted
- **Decision makers:** Francisco Torres
- **Project context:** A secure A/B update with separate secure and non-secure images, trial, confirmation, rollback, anti-rollback, hardware binding and image confidentiality on QEMU AN521.

## Context

TF-M provides a Firmware Update partition that implements the PSA Firmware Update API 1.0 (IHI 0093). It supports query, preparation, installation and trial, and uses MCUboot as the default bootloader shim. The default MCUboot strategy is `OVERWRITE_ONLY`, which cannot revert to the previous image. Trial and rollback require a swap strategy. FWU is not supported in `DIRECT_XIP` or `RAM_LOAD` mode.

A real ECU usually updates the non-secure application more often than the secure firmware. That argues for separate secure and non-secure images, each signed independently. The demo also needs hardware binding (reject an image for another board), image confidentiality for the application IP, and anti-rollback.

MCUboot supports multiple images, custom TLVs, per-image signatures and encrypted images. The cost is a larger memory layout, more keys, a multi-component FWU flow and a security-critical review of BL2.

## Decision

We will use **PSA FWU 1.0 with MCUboot `SWAP_USING_MOVE`**, **`MCUBOOT_IMAGE_NUMBER=2`** (separate secure and non-secure images), and **two ECDSA P-256 signing keys**: one for the secure image and one for the non-secure image. Each image is signed independently.

We will add a **hardware ID custom TLV** to both images. BL2 reads it with the MCUboot TLV iterator and compares it with the device hardware ID; a missing, duplicated, malformed or mismatched TLV rejects the image. The check is **fail-closed** and runs in BL2, not only in FWU.

We will encrypt the **non-secure image** with MCUboot's encrypted-image support (`MCUBOOT_ENC_IMAGES=ON`, AES key wrap or RSA-wrapped key, `MCUBOOT_KEY_ENC_NS`). The secure image remains signed but unencrypted. The key-encryption key (KEK) is a test key embedded in BL2 in QEMU; production would use OTP/HSM.

FWU will run with `FWU_COMPONENT_NUMBER=2`; the non-secure client writes and accepts both components, and the health check covers both. Anti-rollback uses the per-image **security counter** in the signed manifest. There is no hardware NV counter in QEMU. If FWU integration blocks, the fallback is a **direct MCUboot upgrade**, not secure-boot-only: the OTA story is not optional.

## Alternatives considered

### Alternative A — Single image (`MCUBOOT_IMAGE_NUMBER=1`)

**Advantages:**
- Simpler memory layout.
- One signature and one FWU component.
- Lower risk for B05.

**Drawbacks:**
- Every update touches the secure image.
- Cannot update the application alone.
- Less realistic for an ECU.

**Discarded because:** the project wants the “update the app without touching secure” story and a production-like flow.

### Alternative B — `OVERWRITE_ONLY`

**Advantages:**
- Simplest strategy.
- No scratch area.
- Fail-safe against power loss.

**Drawbacks:**
- No trial, no confirm, no rollback.
- The old image is overwritten.

**Discarded because:** it cannot demonstrate the recovery story.

### Alternative C — `SWAP_USING_SCRATCH`

**Advantages:**
- Well-established swap mode.
- Trial and rollback work.

**Drawbacks:**
- Needs a scratch area and a larger flash layout.
- More moving parts than `SWAP_USING_MOVE`.

**Discarded because:** `SWAP_USING_MOVE` gives the same behavior without scratch.

### Alternative D — Direct MCUboot upgrade without PSA FWU

**Advantages:**
- Fewer layers.
- More control from the non-secure client.

**Drawbacks:**
- The client must understand slots and boot state.
- Less realistic than the PSA service.

**Discarded as the primary path; kept as the fallback.**

### Alternative E — Secure boot only, no OTA

**Advantages:**
- Smallest scope.

**Drawbacks:**
- Loses the update and recovery story.

**Discarded because:** OTA is a committed part of the project.

### Alternative F — One signing key for both images

**Advantages:**
- Simpler key management.
- Fewer provisioning artifacts.

**Drawbacks:**
- The secure and non-secure images share a trust anchor.
- Less separation between platform and application ownership.

**Discarded because:** two independent signatures are closer to a real ECU, where the secure firmware and the application can be owned by different teams.

### Alternative G — Encrypt both images

**Advantages:**
- Confidentiality for the secure and non-secure firmware.
- One consistent mechanism.

**Drawbacks:**
- A second KEK and a larger test matrix.
- The secure image's secrets live in ITS, not in the image, so the marginal confidentiality is lower.

**Discarded for v1 because:** encrypting the non-secure application covers the IP story with one KEK. Encrypting both remains a documented option.

## Consequences

### Positive

- The application can be updated without touching the secure image.
- Two independent signatures separate platform and application trust.
- A signed image for another board is rejected by the hardware ID TLV.
- The non-secure image is encrypted at rest in the staging slot.
- Trial, health check, confirm, rollback and anti-rollback are demonstrated.
- The fallback still delivers OTA.

### Negative

- The memory layout changes to the multiple-image layout.
- Two signing keys and one KEK add key-management work.
- FWU multi-component adds state and tests to the non-secure client.
- BL2 TLV parsing and KEK handling are security-critical and need human review.
- FWU does not recover a partial download after a reboot.
- The MCUboot shim does not record install failures.
- No hardware NV counter; anti-rollback is relative to the running image.
- The KEK is a test key in QEMU; confidentiality is only as strong as its custody.

### Neutral

- `SWAP_USING_MOVE` avoids the scratch area but still needs the A/B slots.
- Encrypting the secure image later does not change the external contract.

## Complexity and review

| Change | Complexity | Review | Model |
| :--- | :--- | :--- | :--- |
| Separate S/NS images and layout | Medium-high | Linker, flash layout, FWU multi-component; human | Advanced |
| Hardware ID TLV in BL2 | High | TLV parsing, bounds, fail-closed; human line-by-line | Advanced |
| NS image encryption and KEK | High | BL2 decrypt path, KEK custody, test matrix; human | Advanced |
| Two signing keys | Medium | Trust anchors, provisioning, rotation; human | Advanced |
| FWU trial/accept per component | Medium | State machine, health check, rollback; human | Advanced |

**Handoff rule:** when generating B05, B11 or B12 code, switch to the most capable model and review the BL2, TLV, KEK, linker and MPU changes by hand. Do not generate security-critical bootloader code with a fast model.

## Implementation notes

### Memory layout (multiple-image reference)

| Region | Address | Size | Use |
| :--- | :--- | ---: | :--- |
| BL2 | `0x10000000` | 512 KiB | MCUboot |
| Primary secure | `0x10080000` | 512 KiB | Active secure image |
| Primary non-secure | `0x10100000` | 512 KiB | Active non-secure image |
| Secondary secure | `0x10180000` | 512 KiB | Staging secure image |
| Secondary non-secure | `0x10200000` | 512 KiB | Staging non-secure image |
| Scratch (reserved) | `0x10280000` | 512 KiB | Only with `SWAP_USING_SCRATCH`; reserved otherwise |

Verify the addresses and sizes against `flash_layout.h` and the pinned TF-M version; the actual image sizes may require different slot sizes.

### Build and signing

- `-DTFM_PARTITION_FIRMWARE_UPDATE=ON`
- `-DMCUBOOT_UPGRADE_STRATEGY=SWAP_USING_MOVE`
- `-DMCUBOOT_SIGNATURE_TYPE=EC-P256`
- `-DMCUBOOT_IMAGE_NUMBER=2`
- `-DMCUBOOT_ENC_IMAGES=ON`
- `-DMCUBOOT_ENCRYPT_KW` (or `MCUBOOT_ENCRYPT_RSA`) and `-DMCUBOOT_KEY_ENC_NS=<test KEK>`
- `-DFWU_COMPONENT_NUMBER=2`
- Set `IMAGE_VERSION_S`, `IMAGE_VERSION_NS`, `SECURITY_COUNTER_S` and `SECURITY_COUNTER_NS` explicitly.
- Sign the secure and non-secure images with their own keys; add the hardware ID with `imgtool --custom_tlv`.
- Encrypt the non-secure image with the NS image-encryption key wrapped by the KEK.

### Verification and tests

- BL2 checks the hardware ID TLV on both images; reject missing, duplicate, malformed, truncated or oversized TLVs.
- BL2 verifies signature, hash, version and security counter per image.
- BL2 decrypts the non-secure image during swap; the staging slot holds ciphertext.
- FWU writes and installs both components; trial and `psa_fwu_accept` per component; health check covers both.
- Tests: NS-only update; S-only update; both; incompatible versions; wrong hardware ID; missing/duplicate/truncated TLV; wrong KEK; corrupt ciphertext; downgrade; unconfirmed trial; reset during write.
- Run the OTA demo inside one QEMU process and use `system_reset`; a full QEMU restart loses the emulated flash.
- Confirm the running image before starting a new update, or `psa_fwu_start` returns `PSA_ERROR_BAD_STATE`.
- Document the absence of hardware NV counter, the KEK custody limitation and the TLV review.

## References

- TF-M Firmware Update service design document.
- PSA Certified Firmware Update API 1.0 (IHI 0093).
- TF-M Secure boot and “Integration with Firmware Update service” documentation.
- TF-M advisory TFMV-9 / CVE-2025-53022 (TLV length bug; fixed before v2.3.x).
- MCUboot encrypted images and custom TLV documentation.
- ADR-001, ADR-008 and ADR-009.

# ADR-001 — Target platform: QEMU AN521 with TF-M v2.3.1-LTS

- **Date:** 2026-11-27
- **Status:** Accepted
- **Decision makers:** Francisco Torres
- **Project context:** A TrustZone-M/TF-M gateway demo that must run without hardware, be reproducible in CI and demonstrate secure boot, FWU and a custom secure partition.

## Context

The target must provide Armv8-M TrustZone, a Cortex-M33 profile, BL2/MCUboot, PSA Crypto, ITS, Initial Attestation and Firmware Update, and it must run on a free, scriptable platform. There is no hardware. The two realistic paths are QEMU `mps2-an521` and the Arm FVP `FVP_MPS2_AEMv8M`. AN547 (Cortex-M55) is also available but adds no value for the Cortex-M33 story.

TF-M v2.3.0 is an LTS release (May 2026); v2.3.1-LTS adds security and bug fixes. v2.3.0 replaced Mbed Crypto with TF-PSA-Crypto 1.1.0, so the crypto backend and the PSA API surface must be pinned together.

## Decision

We will target **QEMU `mps2-an521`** (Cortex-M33) with **TF-M v2.3.1-LTS**, MCUboot pinned by `MCUBOOT_VERSION`, and a Docker-pinned Arm GNU toolchain. If the B01 spike shows that QEMU cannot boot the required combination, we will fall back to **FVP_MPS2_AEMv8M**, which is the platform TF-M documents for AN521.

## Alternatives considered

### Alternative A — AN547 (Cortex-M55)

**Advantages:**
- Newer Armv8.1-M profile.
- Supports more modern features.

**Drawbacks:**
- No benefit for the Cortex-M33/ECU story.
- More platform surface and less community material for this demo.

**Discarded because:** it adds complexity without improving the demonstration.

### Alternative B — FVP_MPS2_AEMv8M as the primary target

**Advantages:**
- The platform TF-M documents and tests for AN521.
- Closer to the reference flow, including the OTA commands.

**Drawbacks:**
- Requires an Arm FVP download/licence and a heavier setup.
- Harder to run in a clean CI container than QEMU.

**Discarded because:** QEMU is the better default for reproducibility; FVP remains the fallback.

### Alternative C — Real hardware (B-U585I-IOT02A or nRF5340-DK)

**Advantages:**
- Real silicon, real lifecycle and real provisioning.

**Drawbacks:**
- Not available for this project.
- Porting flash layout, provisioning and debug authentication is a separate project.

**Discarded because:** it is explicitly out of scope for v1.

## Consequences

### Positive

- Free and scriptable; suitable for CI with TCG.
- Cortex-M33 matches the TrustZone-M target and the interview story.
- LTS pin gives security fixes and a stable API for three years.

### Negative

- QEMU AN521 is not TF-M's primary CI target, so a porting risk remains.
- QEMU does not model BL1, eFUSE, lifecycle or debug authentication.
- TF-M v2.3.x uses TF-PSA-Crypto, not the older Mbed Crypto integration.

### Neutral

- The exact flash layout and build flags must be verified against the pinned version.

## Implementation notes

- Pin `TFM_VERSION=v2.3.1-LTS`, `MCUBOOT_VERSION`, the QEMU version and the toolchain in `docker/`.
- Build with `-DTFM_PLATFORM=arm/mps2/an521 -DBL2=ON`.
- Verify `TFM_PARTITION_FIRMWARE_UPDATE`, `TFM_PARTITION_CRYPTO`, `TFM_PARTITION_INTERNAL_TRUSTED_STORAGE` and `TFM_PARTITION_INITIAL_ATTESTATION`.
- Capture `artifacts/boot.log` and record the exact command line.
- B01 is the go/no-go gate; do not write OTA code before it passes.

## References

- TF-M v2.3.0 release announcement, 2026-05-13.
- TF-M v2.3.1-LTS release notes.
- TF-M “Supported Platforms” and “Secure boot” documentation.
- QEMU `mps2-an521` machine documentation.

# ADR-006 — Attestation: custom IAK and measured boot claims

- **Date:** 2026-11-27
- **Status:** Accepted
- **Decision makers:** Francisco Torres
- **Project context:** The device must prove its identity and the software state to a verifier, with a real signature, measured claims and a fresh token.

## Context

TF-M provides the PSA Initial Attestation service. It signs an EAT/COSE token with the Initial Attestation Key (IAK) and includes claims such as the instance ID, implementation ID, boot seed and challenge (nonce). Additional claims (SW type, client ID, hardware/software version, security lifecycle, profile) are optional. Per-image measurements require Measured Boot (`TFM_PARTITION_MEASURED_BOOT`) and platform support.

The demo must be honest: a token with only a boot seed proves that the device is running the expected boot image, but it does not prove the hash of the secure or non-secure image. A custom per-device IAK gives a stronger identity than the TF-M dummy key. Both are worth doing; both add provisioning and measurement work.

## Decision

The **final target** is:

- A **custom per-device IAK**, generated or provisioned in the secure world and stored in ITS. The public key is registered with the verifier out-of-band. The TF-M dummy IAK is only a stage 1 bootstrap.
- **Measured Boot** enabled (`TFM_PARTITION_MEASURED_BOOT`), with measurements for the secure and non-secure images included in the token. The verifier compares them with the expected values.
- Verification with **`check_iat`**, a 32-byte nonce, standard EAT/COSE claims: instance ID, implementation ID, boot seed, challenge, measurements and security lifecycle.
- A **fail-closed gate**: if the token is missing, invalid, stale or the measurements do not match, OTA and sensitive commands are not released. A recovery path is documented.

The work is split for incremental delivery:

- **B06 (base):** token, nonce, `check_iat`, boot seed and gate with the built-in dummy IAK. This proves the flow.
- **B13 (committed):** replace the dummy IAK with a custom per-device IAK and register its public key.
- **B14 (committed):** enable Measured Boot and add the secure/non-secure measurements to the token and the verifier.

Stage 2 is committed; B13 and B14 are not optional stretch goals.

## Alternatives considered

### Alternative A — Built-in IAK only

**Advantages:**
- Fastest path to a real token.
- No provisioning work.

**Drawbacks:**
- The dummy key is not a per-device identity.
- The public key is shared by every device.
- Weak production story.

**Discarded as the final target; kept as the B06 bootstrap.**

### Alternative B — Token without signature verification

**Advantages:**
- Trivial to show claims.

**Drawbacks:**
- Proves nothing about authenticity.
- Would overclaim the security property.

**Discarded because:** the signature is the point.

### Alternative C — Boot seed only

**Advantages:**
- Simple; no measurement store.
- Defensible link between the token and the booted image.

**Drawbacks:**
- No per-image hash.
- Cannot prove which exact secure/non-secure image is running.

**Discarded as the final target; kept as the B06 bootstrap.**

### Alternative D — Custom IAK and Measured Boot (chosen)

**Advantages:**
- Per-device identity.
- Measured claims for S and NS.
- Stronger fail-closed gate and a stronger interview story.

**Drawbacks:**
- Provisioning and public-key registration.
- Measurement store and platform support.
- More verifier logic and tests.

**Chosen because:** it is the strongest attestation story that remains feasible without a PKI.

### Alternative E — Full PKI / X.509 attestation

**Advantages:**
- Closest to a production certificate chain.

**Drawbacks:**
- Certificate parsing, trust anchors, revocation and lifecycle are a separate project.

**Discarded because:** out of scope (ADR-004 and PDR-005).

## Consequences

### Positive

- Per-device identity instead of a shared dummy key.
- Measured claims for the secure and non-secure images.
- The verifier can reject a device running unexpected software.
- The gate is explicit and fail-closed.
- A strong, defensible attestation story.

### Negative

- Custom IAK provisioning adds key lifecycle work.
- Measured Boot adds a partition, a measurement store and platform support; AN521/QEMU support must be verified.
- The verifier must know the expected measurements and the IAK public key.
- Fail-closed can block the demo if the verifier or the token is unavailable; a recovery path is required.
- The test IAK in QEMU is not a production root.

### Neutral

- The boot seed remains as a useful claim alongside the measurements.
- B06 delivers a working token before B13/B14.

## Complexity and review

| Change | Complexity | Review | Model |
| :--- | :--- | :--- | :--- |
| Custom IAK provisioning and public-key registration | High | Key lifecycle, ITS/OTP, verifier trust; human | Advanced |
| Measured Boot and measurement store | High | TF-M partition, platform support, measurement format; human | Advanced |
| Verifier claims and expected values | Medium | Nonce, claims, measurement comparison; human | Advanced |
| Fail-closed gate and recovery | Medium | Availability, recovery path, bypass tests; human | Advanced |

**Handoff rule:** B06, B13 and B14 are security-critical. Switch to the most capable model and review the IAK, measurement, verifier and gate code by hand.

## Implementation notes

### B06 base

- Request a 32-byte nonce from the verifier.
- Call `psa_initial_attest_get_token` with the nonce.
- Verify with `check_iat` and the dummy IAK public key.
- Check the nonce, instance ID, implementation ID and boot seed.
- Gate OTA and commands on a matching boot seed; fail-closed with a documented recovery.

### B13 custom IAK

- Generate or provision a per-device IAK in the secure world; store it in ITS. **Note (ADR-014):** in TF-M v2.3.1-LTS the IAK is a *builtin key* loaded from emulated OTP, not an ITS object; B13 generates the key at build time and injects its private scalar into the OTP provisioning data (`platform/ext/common/provisioning.c`). "Stored in ITS" above is corrected by ADR-014.
- Replace the dummy IAK in the attestation service.
- Register the IAK public key with the verifier out-of-band.
- Test the token with the custom key; reject a token signed by the dummy key.
- Document rotation and revocation as future work.

### B14 Measured Boot

- Enable `TFM_PARTITION_MEASURED_BOOT` and the measurement store.
- Measure the secure and non-secure images; include the measurements in the token.
- The verifier compares the measurements with the expected values for the release.
- Test: correct measurements pass; a modified image or a wrong expected value fails.
- Verify AN521/QEMU support before committing the block; if it is not supported, document the limitation and keep the boot seed as the fallback claim.

### Gate

- Fail-closed: no OTA or sensitive commands without a valid, fresh token with matching claims.
- Recovery: reset, a signed recovery command, or a documented demo mode; never a silent bypass.
- Log the attestation result and the reason in the event log.

## References

- PSA Certified Initial Attestation API 1.0.
- TF-M Initial Attestation service documentation.
- TF-M Measured Boot (`TFM_PARTITION_MEASURED_BOOT`) documentation.
- ADR-008 and PDR-005.

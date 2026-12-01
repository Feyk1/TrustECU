# ADR-008 — Key provisioning and simulation limits

- **Date:** 2026-11-27
- **Status:** Accepted
- **Decision makers:** Francisco Torres
- **Project context:** A QEMU-based security demo with no hardware root, no eFUSE and no production key management.

## Context

A secure system depends on a root of trust. QEMU has no BL1 ROM, eFUSE, OTP, lifecycle state or debug authentication. The project needs keys to sign the secure and non-secure images, sign commands, attest and encrypt the non-secure image, but it must not pretend that demo keys are production keys. Private keys must never be committed.

TF-M provides dummy provisioning for the initial attestation key and MCUboot provides development keys. Those are suitable for a demo and unsuitable for production. The OTA design (ADR-005) adds two image-signing keys and one key-encryption key (KEK) for the non-secure image. The attestation design (ADR-006) replaces the dummy IAK with a custom per-device IAK in B13 and adds Measured Boot in B14.

## Decision

We will use **demo/test keys only**, generated outside the repository. The inventory is:

| Asset | Purpose | Demo location | Production path |
| :--- | :--- | :--- | :--- |
| Secure image signing private key | Sign the secure image | Host test key | HSM |
| Secure image public key | Verify the secure image | BL2 trust anchor | OTP/eFUSE |
| Non-secure image signing private key | Sign the non-secure image | Host test key | HSM |
| Non-secure image public key | Verify the non-secure image | BL2 trust anchor | OTP/eFUSE |
| Command signing private key | Sign diagnostic commands | Host test key | HSM |
| Command public key | Verify commands | Embedded in `vehicle_policy` | Provisioned in ITS |
| Device identity private key | Device identity | ITS | ITS/secure element |
| Initial Attestation Key | Attestation | TF-M dummy (B06) → custom per-device (B13) | OTP per device (builtin key, confirmed by ADR-014) |
| Measurement store | Measured boot claims | Secure flash/ITS | Secure flash |
| Non-secure image encryption key | Encrypt the NS image | Wrapped in the image | Generated and wrapped |
| Key-encryption key (KEK) | Wrap the NS image key | Embedded test KEK in BL2 | OTP/HSM |
| Hardware ID | Bind an image to a board | Compiled test ID in BL2 | OTP/provisioned |

No private key is committed. No key is represented as production-grade. BL2 is the **practical root** in QEMU; BL1 and eFUSE are documented as absent. The emulated flash persists across `system_reset` in the same QEMU process, but not across a process restart.

## Alternatives considered

### Alternative A — Real provisioning with an HSM/OTP

**Advantages:**
- Closer to production.
- Per-device keys, rotation and revocation.

**Drawbacks:**
- No hardware, no HSM, no OTP.
- Out of scope.

**Discarded because:** it is impossible in this environment.

### Alternative B — No keys, token without signatures

**Advantages:**
- Simplest.

**Drawbacks:**
- No secure boot, no command authentication, no attestation, no image encryption.
- The demo would prove nothing.

**Discarded because:** it removes the core properties.

### Alternative C — Commit demo keys for convenience

**Advantages:**
- Reproducible out of the box.

**Drawbacks:**
- Normalizes committing private keys.
- A public repo would teach the wrong habit.

**Discarded because:** test keys are generated, not committed.

### Alternative D — One image-signing key for both images

**Advantages:**
- Fewer keys and a simpler provisioning story.

**Drawbacks:**
- The secure and non-secure images share a trust anchor.
- Less separation between platform and application ownership.

**Discarded because:** ADR-005 chooses two independent signatures.

## Consequences

### Positive

- Safe, reproducible and honest.
- No secret leaks in the repository.
- Clear separation between demo and production.
- The key inventory matches the OTA and command-authentication designs.

### Negative

- The demo is not a production identity.
- The root of trust and the KEK custody are weaker than on silicon.
- More keys mean more tests and more review.
- Flash persistence depends on the QEMU process.

### Neutral

- The provisioning path can be replaced later without changing the API.

## Complexity and review

| Change | Complexity | Review | Model |
| :--- | :--- | :--- | :--- |
| Two image-signing keys and trust anchors | Medium | BL2/ROTPK, provisioning, rotation; human | Advanced |
| Hardware ID in BL2 | High | TLV parsing, bounds, fail-closed; human | Advanced |
| NS image KEK and decrypt path | High | Key custody, BL2 decrypt, test matrix; human | Advanced |
| Command key embedded in `vehicle_policy` | Medium | Key provisioning and update path; human | Advanced |
| Custom IAK and attestation keys | High | Per-device key, ITS/OTP, public-key registration, rotation; human | Advanced |
| Measured boot and measurement store | High | TF-M partition, platform support, expected values; human | Advanced |

**Handoff rule:** when generating B01/B02/B03/B04/B05/B06/B11/B12/B13/B14 code, switch to the most capable model and review the BL2, TLV, KEK, IAK, measurement, linker and MPU changes by hand. Do not generate security-critical key-handling code with a fast model.

## Implementation notes

- Add `*.pem`, `*.key`, `*.der`, `*.crt` and `secrets/` to `.gitignore`.
- Generate test keys in `scripts/` or in the test setup; never commit them.
- Document the dummy IAK, the two image keys and the test KEK.
- State in the README and threat model that BL1/eFUSE/lifecycle are absent and the KEK is a test key.
- Run the OTA demo inside one QEMU process; use `system_reset`, not a process restart.
- Do not reuse a key across purposes; S, NS, command, identity, IAK and KEK are distinct.
- Record the key identifiers and fingerprints in the artifacts, never the private material.

## References

- TF-M dummy provisioning and initial attestation documentation.
- MCUboot `imgtool`, encrypted images and development keys.
- ADR-002, ADR-003, ADR-005 and ADR-006.

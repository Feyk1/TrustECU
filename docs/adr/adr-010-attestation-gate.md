# ADR-010 — Attestation gate: host-side, fail-closed

- **Date:** 2026-11-27
- **Status:** Accepted
- **Decision makers:** Francisco Torres
- **Project context:** B06 establishes the attestation flow; the gate must decide where and how a failed attestation blocks OTA and sensitive commands.

## Context

The Initial Attestation token is produced and signed in the secure world (TF-M) with the IAK, but it is *verified* off-device: only an external verifier can hold the expected claims and check the signature against the IAK public key. A device verifying its own token would be circular. The question is where the fail-closed gate lives so that a missing, invalid, stale or mismatched token prevents OTA and sensitive commands from being released.

Three forces shape the answer:

1. The host already holds the command-signing private key, so it is already able to authorise every command. A gate that the host enforces is therefore a real availability/integrity control for an honest-but-misconfigured host, not a device security boundary.
2. The device's real boundary is the signature and the replay counter enforced in `vehicle_policy`. Any device-side gate must therefore be driven by an external verification result anyway.
3. The demo must be able to *show* the gate blocking, without a silent bypass that would undermine the story.

## Decision

We will enforce the attestation gate **in the host bridge**:

- The bridge starts **closed** and opens only after `check_iat` accepts a token signed by the expected IAK and the claims (nonce, boot seed, implementation ID, instance ID, security lifecycle, client ID) match the expected values.
- While closed, the bridge refuses to sign the sensitive commands that reach `vehicle_execute` — `0x29` (auth), `0x31` (routine) and `0x11` (reset) — and will refuse OTA in B05. It returns the host-side reason `ATTESTATION_REQUIRED` without sending anything to the device.
- The gate closes on a new connection and on a signed reset.
- The device does **not** gate on attestation. The secure boundary stays the signature and the counter; the host gate is a policy layer on top of it.
- The recovery path is: request a fresh nonce and re-attest; reset the ECU (QEMU monitor) and re-attest; if the device runs unexpected software, reflash a signed image (B05) and re-attest. There is **no** bypass flag, environment variable or demo mode that skips verification.

In B06 the boot seed is the dummy-provisioning constant (fixed per build), so the gate proves identity, nonce freshness and the expected boot image *via the boot seed only*. The per-image hashes (SW_COMPONENTS) are already present in the token because MCUboot measures and shares the boot data, but B06 does not pin their expected values; that is B14.

## Alternatives considered

### Alternative A — Device-side gate via a signed "attestation passed" command

The host verifies the token, then signs a dedicated command whose payload carries the verified claims; `vehicle_policy` stores a flag and `execute` requires it.

**Advantages:**

- The device enforces the policy itself.

**Drawbacks:**

- The same host key signs both the "attestation passed" command and the sensitive command, so a compromised host can produce both; it adds no security over withholding the signature.
- It adds a new secure operation, state and ITS writes to the small secure world, without strengthening the actual boundary.

**Discarded because:** it moves the gate into the TCB without adding protection.

### Alternative B — Non-secure-side gate

The non-secure gateway refuses to forward commands until a host message marks it verified.

**Advantages:**

- Simple; no host library changes.

**Drawbacks:**

- The non-secure world is untrusted by design; a compromised NS can ignore the gate.
- It is strictly weaker than the host gate.

**Discarded because:** the NS is an untrusted surface, not a place to enforce policy.

### Alternative C — Host-side gate (chosen)

**Advantages:**

- Enforced by the same host that holds the signing key, so it is coherent with the existing TCB.
- No new secure code, state or contract on the device.
- The block and the recovery are directly observable in the demo.

**Drawbacks:**

- A compromised host can sign commands regardless of the gate (but it already could).
- The gate is an availability/integrity control, not a device security boundary.

**Chosen because:** it is the simplest honest place to enforce the policy without pretending the device can verify its own token.

## Consequences

### Positive

- A clear, fail-closed policy that OTA and sensitive commands are not released to a device whose attestation fails.
- No expansion of the secure world's responsibilities.
- The gate's behaviour and recovery are testable end-to-end.

### Negative

- The host is now an explicit part of the attestation TCB (it already held the command key).
- An out-of-band QEMU-monitor reset is not visible to the bridge, so it cannot invalidate the gate in that specific path; the signed `0x11` reset does invalidate it.
- In B06 the boot seed is fixed by dummy provisioning, so the gate cannot detect a modified image on its own; B14 closes that gap with expected measurement values.

### Neutral

- The token carries SPE/NSPE SW_COMPONENTS; B06 accepts but does not compare them.

## Implementation notes

- `host/verifier/` runs `check_iat` (pinned in the toolchain image) and enforces the claim policy; it never implements signature verification itself.
- `host/bridge/api.py` owns the `AttestationGate` and refuses `0x29`/`0x31`/`0x11` while closed, returning `ATTESTATION_REQUIRED`.
- The `attest` request/response extends the UART JSON contract (§10.1); responses carrying a token may be up to 2048 bytes.
- Recovery is documented in `docs/01-architecture.md` §9; there is no bypass.
- The verifier, gate and recovery code are security-critical and require human line-by-line review.

## References

- ADR-006 (attestation: custom IAK and measured boot claims).
- ADR-008 (key provisioning and simulation limits).
- [`docs/11-threat-model.md`](../11-threat-model.md).
- PSA Initial Attestation and the `iat-verifier` (`check_iat`) tooling.

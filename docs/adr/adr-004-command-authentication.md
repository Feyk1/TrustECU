# ADR-004 — Command authentication: ECDSA mapped to UDS 0x29 proof of ownership

- **Date:** 2026-11-27
- **Status:** Accepted
- **Decision makers:** Francisco Torres
- **Project context:** Sensitive diagnostic commands must be authorized in the secure world, with replay protection and a modern, defensible story.

## Context

UDS offers two common authentication mechanisms. `0x27` SecurityAccess is a seed/key exchange: simple, widely implemented and symmetric in practice. `0x29` Authentication (ISO 14229-1:2020) is certificate- and challenge-based, with sub-functions such as `requestChallengeForAuthentication` (0x05) and `verifyProofOfOwnership` (0x06). A full `0x29` implementation requires certificate exchange, trust anchors and a PKI lifecycle that are out of scope.

The demo needs to prove that a command is authorized by a key that never reaches the device, that a replayed command fails, and that the non-secure side cannot forge an authorization. A signed envelope over the command, counter and payload satisfies the core property without a full PKI. An explicit challenge adds freshness and closer `0x29` fidelity, but it needs secure-generated state and an API extension.

## Decision

For **v1**, we will implement **one-shot ECDSA P-256 command authentication** over `SHA-256("TRUSTECU-CMD-v1" || cmd || counter || payload)`, framed as a **UDS `0x29` proof-of-ownership subset**. The counter is persistent in ITS (ADR-003), so replay protection survives reboots.

For **stage 2**, we will add the explicit **challenge-response flow** (`0x29` `0x05` request challenge, `0x06` verify proof) defined in [ADR-009](adr-009-challenge-response.md). Stage 2 is a committed part of the project, not an optional stretch.

`0x27` is documented as a comparison, not implemented as the primary path. We will explicitly declare that this is **not** an ISO 14229-1 conformant implementation: no X.509 certificate exchange, no certificate revocation, no PKI lifecycle.

## Alternatives considered

### Alternative A — `0x27` seed/key only

**Advantages:**
- Simple and fast.
- Widely understood.

**Drawbacks:**
- Weaker story for connected vehicles.
- The secret or the algorithm often lives on both sides.
- Less interesting for a security review.

**Discarded because:** it does not demonstrate the asymmetric trust model we want.

### Alternative B — Full `0x29` with X.509 certificates

**Advantages:**
- Closest to a production PKI flow.
- Strongest conformance story.

**Drawbacks:**
- Certificate parsing, trust anchors, revocation and lifecycle are a project of their own.
- Too much surface for this project.

**Discarded because:** it does not fit the scope and adds little to the core boundary.

### Alternative C — Both `0x27` and `0x29`

**Advantages:**
- Shows the classical and the modern path.

**Drawbacks:**
- Doubles the authentication surface and the tests.

**Discarded because:** one well-explained path is better than two shallow ones.

### Alternative D — Challenge-response in v1

**Advantages:**
- Closer to `0x29` from the first version.
- Freshness from the start.

**Drawbacks:**
- Requires a secure-generated challenge and an API extension before the first demo.
- Adds state, timeout and consumption tests to B02/B03.

**Discarded for v1 because:** the persistent counter already prevents replay; the challenge is a stage 2 fidelity improvement. Stage 2 is committed (ADR-009).

## Consequences

### Positive

- Modern, asymmetric story aligned with connected vehicles.
- The private key never reaches the device.
- Replay protection is explicit through the persistent counter.
- The signature binds the command, counter and payload, preventing substitution.
- Stage 2 adds an explicit challenge for freshness and closer `0x29` fidelity.

### Negative

- v1 is a one-shot proof, not the two-step `0x29` flow; the documentation must say so.
- No certificate revocation or key rotation lifecycle.
- The host signer is part of the demo TCB.
- Stage 2 adds API and state work; it is committed, so the plan includes it.

### Neutral

- The `0x27` comparison can live in the docs without code.
- The NRC mapping and attempt limit are implemented in the non-secure layer and the secure policy.

## Implementation notes

- Sign `SHA-256("TRUSTECU-CMD-v1" || cmd || counter || payload)` with ECDSA P-256; transmit the 64-byte `r||s` signature.
- Accept a counter only if it is strictly greater than the last stored value; persist before the action (ADR-003).
- Use UDS sub-functions `0x05`/`0x06` as the logical framing; document that v1 is one-shot.
- Map `vehicle_reason_t` to UDS Negative Response Codes in the non-secure layer:
  - `BAD_SIGNATURE` → `0x35` invalidKey.
  - `REPLAY` → `0x24` requestSequenceError.
  - `NOT_PERMITTED` → `0x22` conditionsNotCorrect.
  - `RANGE` → `0x31` requestOutOfRange.
  - `BAD_STATE` → `0x22` or `0x24` as appropriate.
- Limit failed attempts in secure (3 attempts, soft lockout/cooldown); do not implement a permanent lockout that can break the demo.
- Do not use timestamps; QEMU has no RTC. Freshness comes from the counter (v1) and the challenge (stage 2).
- Declare the subset in `README.md`, `docs/01-architecture.md` and PDR-005.
- Stage 2: implement ADR-009 and update the API contract.

## References

- ISO 14229-1:2020, service `0x29` Authentication.
- ISO 14229-1:2020, service `0x27` SecurityAccess.
- PSA Crypto API, ECDSA P-256 and SHA-256.
- ADR-003, ADR-009 and PDR-005.

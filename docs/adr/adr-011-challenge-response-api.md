# ADR-011 — Challenge-response API (B10)

- **Date:** 2026-11-28
- **Status:** Accepted
- **Decision makers:** Francisco Torres
- **Project context:** B10 implements the challenge-response flow accepted in ADR-009 on top of ADR-003; this ADR fixes the concrete API without rewriting them.

## Context

ADR-009 accepted a one-time + replace challenge with a secure-generated nonce and a `TRUSTECU-CMD-v2` signature domain. B10 needs the exact function IDs, wire packing, secure state and error mapping so the partition, the non-secure gateway and the host agree.

## Decision

- Two new IPC function IDs on the existing `TFM_VEHICLE_POLICY_SERVICE`: `3` `vehicle_get_challenge`, `4` `vehicle_execute_v2`.
- `vehicle_get_challenge` returns a 32-byte nonce from `psa_generate_random`, stored in secure RAM. Each call replaces the previous unconsumed challenge; a reboot invalidates it. A per-boot counter (4096) bounds RNG use (QEMU has no reliable timer).
- `vehicle_execute_v2` packs `{function_id, cmd, counter, challenge[32]}` in in-vec 0, the payload in in-vec 1 and the 64-byte signature in in-vec 2 (3 in + 1 out, within `PSA_MAX_IOVEC`).
- Signature: ECDSA P-256 over `SHA-256("TRUSTECU-CMD-v2" || challenge || u32_le(cmd) || u32_le(counter) || payload)`.
- The presented challenge must equal the current unconsumed one; it is consumed on **any** use (success or failure). A reused or replaced challenge returns `REPLAY`; a bad signature returns `BAD_SIGNATURE` (then `NOT_PERMITTED` after three consecutive failures).
- The authorization policy (allowlist, range, counter write-before/commit, CMAC) is the same code path as `vehicle_execute`.
- The one-shot `vehicle_execute` (`0x29 sub 0x01`, `TRUSTECU-CMD-v1`) stays as the compile-time fallback.

## Alternatives considered

Already covered by ADR-009 (one-shot only, full X.509, per-session challenge, timer expiry); not reopened here.

## Consequences

### Positive

- Freshness from the secure world, not only from the counter.
- Closer to UDS `0x29` `0x05`/`0x06`; one-time + replace is easy to test.

### Negative

- Secure RAM state; a challenge never consumed stays valid until replaced (a documented window, not a clock timeout).
- The secure partition grows; the state machine needs line-by-line human review.

### Neutral

- A timer-based expiry can be added later without changing the external contract.

## Complexity and review

| Change | Complexity | Review |
| :--- | :--- | :--- |
| Secure challenge state machine | Medium-high | Human line by line (state, consume, replay) |
| NS gateway `0x05`/`0x06` | Medium | Human (parsing, error mapping) |
| Host envelope v2 | Medium | Human (domain separation) |

## References

- ADR-003, ADR-004 and ADR-009.
- ISO 14229-1:2020 service `0x29`, sub-functions `0x05` and `0x06`.

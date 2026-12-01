# ADR-003 — `vehicle_policy` API and authorization model

- **Date:** 2026-11-27
- **Status:** Accepted
- **Decision makers:** Francisco Torres
- **Project context:** A custom secure partition that authorizes and executes sensitive diagnostic operations while keeping the TCB small.

## Context

The non-secure gateway receives UDS commands over UART. A sensitive command must not be executed just because the non-secure side parsed it. The secure side must verify the command signature, enforce a monotonic counter, apply the policy, execute the sensitive operation and record the outcome.

A decision-only API (`authorize` returning `ALLOW`/`DENY`) is a policy oracle: a compromised non-secure side can ignore the answer and run the operation itself if the operation lives in the non-secure world. The API must therefore **perform** the sensitive operation in the secure world, or release a capability that the non-secure side cannot forge.

The partition is an Application RoT at isolation level 2 (ADR-002). It uses the IPC model, depends on Crypto and ITS, and must stay small and reviewable.

## Decision

We will implement `vehicle_policy` as an **Application RoT partition using the IPC model**, with **one service and three function IDs**:

```c
typedef enum {
    VEHICLE_OK = 0,
    VEHICLE_BAD_SIGNATURE,
    VEHICLE_REPLAY,
    VEHICLE_NOT_PERMITTED,
    VEHICLE_BAD_STATE,
    VEHICLE_RANGE,
    VEHICLE_INTERNAL
} vehicle_reason_t;

/* Verifies the command, enforces the counter and policy, and executes the
 * sensitive operation. The output is the operation result (for example a
 * CMAC), never a key. */
psa_status_t vehicle_execute(uint32_t cmd,
                             uint32_t counter,
                             const uint8_t *payload,
                             size_t payload_len,
                             const uint8_t *sig,
                             size_t sig_len,
                             uint8_t *out,
                             size_t out_size,
                             size_t *out_len,
                             vehicle_reason_t *reason);

/* Returns the device identity public key (65 bytes, uncompressed). */
psa_status_t vehicle_get_pubkey(uint8_t out[65]);

/* Returns audit counters and the last accepted counter for host resync. */
psa_status_t vehicle_get_state(uint32_t *allowed,
                               uint32_t *denied,
                               uint32_t *last_counter);
```

The signature covers `SHA-256("TRUSTECU-CMD-v1" || cmd || counter || payload)` with ECDSA P-256. The counter is persistent in ITS, strictly monotonic, written **before** the sensitive operation, and protected by a small high-watermark to reduce the power-loss window. `last_counter` lets the host resynchronize after losing its own counter.

The first sensitive operation is a **calibration proof**: a calibration key stored in ITS is used by Crypto to compute a CMAC over the signed challenge in the payload. The key never leaves the secure world; the non-secure side receives only the CMAC and the reason.

The command verification public key is **embedded in the secure image** for v1. A signed provisioning manifest is a stage 2 objective. The SID, stack size and manifest fields are finalized in B02 with human review. The service version is 1 with `version_policy: STRICT`; all three functions are callable from the non-secure side.

Vehicle state (speed, service mode) is **advisory input**, not a security boundary, because it comes from the non-secure side. The enforced conditions are signature, counter, command allowlist, parameter range and attempt limit.

## Alternatives considered

### Alternative A — A single `authorize` API that only returns a decision

**Advantages:**
- Smallest API and TCB.
- Fastest to implement.

**Drawbacks:**
- A compromised non-secure side can ignore the decision and execute the operation itself.
- It is a policy oracle, not an access control.
- No result to show for the sensitive operation.

**Discarded because:** it does not enforce the property the project exists to demonstrate.

### Alternative B — Full API (policy configuration, audit log, key rotation)

**Advantages:**
- More complete product behavior.

**Drawbacks:**
- Expands the TCB and the attack surface.
- Policy configuration from the non-secure side defeats the purpose.

**Discarded because:** it is out of scope and weakens the design.

### Alternative C — Three separate services

**Advantages:**
- Per-function access control.
- Clear service boundaries.

**Drawbacks:**
- More manifest and IPC plumbing.
- The non-secure side is one security domain; per-client ACLs buy little.

**Discarded because:** one service with three function IDs is simpler and sufficient.

### Alternative D — SFN (Secure Function) model

**Advantages:**
- Lower overhead for stateless calls.

**Drawbacks:**
- Less material in `tf-m-extras`; the draft manifest mixed SFN with `connection_based`.
- The counter and audit state need a persistent store anyway.

**Discarded because:** IPC is the documented, lower-risk path for this partition.

### Alternative E — Policy in the non-secure side

**Advantages:**
- Simpler firmware.

**Drawbacks:**
- A compromised non-secure side can bypass it.
- It contradicts the threat model.

**Discarded because:** it removes the property the project exists to demonstrate.

### Alternative F — Provisioned command key in v1

**Advantages:**
- Closer to production: per-device or per-batch keys, rotation, no firmware rebuild.

**Drawbacks:**
- Adds a provisioning manifest, a trust anchor, an ITS slot, a tool and a CI fixture.
- Adds a bootstrapping problem and a new critical asset.
- The clean-clone demo needs a provisioning step before the first command.

**Discarded for v1 because:** the embedded key is sufficient for the threat model and reproducible. Provisioning is the stage 2 objective.

## Consequences

### Positive

- The sensitive operation is enforced in the secure world, not just authorized.
- The calibration key never leaves ITS/Crypto.
- Replay protection survives reboots through the persistent counter.
- The caller can distinguish bad signature, replay, policy denial and range errors.
- The host can resynchronize with `last_counter`.
- The API is stable for the CLI and the dashboard.

### Negative

- More API surface than a single decision call.
- ITS writes add latency and wear; the power-loss window must be handled.
- The CMAC operation and calibration key add work to B02.
- The command key is embedded, so rotation requires a firmware update in v1.
- The manifest, SID, stack and MPU regions need human review.

### Neutral

- SID, stack and manifest values are finalized in B02.
- The provisioning manifest is documented but not implemented in v1.

## Implementation notes

- Use the IPC model with one service and function IDs for `execute`, `get_pubkey` and `get_state`.
- Declare the service as Application RoT; depend on Crypto and ITS; use `non_secure_clients: true`; version 1 with `version_policy: STRICT`.
- Include the domain prefix and `cmd`, `counter` and `payload` in the signed digest.
- Persist the counter in ITS before the CMAC operation; use a high-watermark and document the residual power-loss window.
- Store the calibration key in ITS; never return it. Return only the CMAC and the reason.
- Validate all pointers and lengths from the non-secure side; do not trust them.
- Add tests for: valid command, bad signature, replay, range, attempt limit, no-command calibration failure, isolation ARoT→PRoT, and host resync with `last_counter`.
- Review the manifest, linker, SAU/MPU and key provisioning by hand before merging.

## References

- PSA Firmware Framework for M 1.0/1.1.
- PSA Crypto and PSA ITS APIs.
- `tf-m-extras/examples/example_partition`.
- ADR-002, ADR-004, ADR-008 and PDR-005.

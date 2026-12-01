# ADR-002 — Secure environment: TF-M, bare-metal non-secure side, isolation level 2 with L1 fallback

- **Date:** 2026-11-27
- **Status:** Accepted
- **Decision makers:** Francisco Torres
- **Project context:** A Cortex-M33 gateway where the non-secure side is treated as compromised and the secure world holds keys, policy and counters.

## Context

The target is an MCU without Linux, so the secure environment must be a PSA-compliant SPE for Armv8-M, not a TEE for an application processor. The non-secure runtime could be bare-metal, Zephyr or FreeRTOS. TF-M supports isolation levels 1, 2 and 3; the choice changes the manifest, MPU regions, linker layout, memory budget and debugging cost.

The security story is “the non-secure side may be compromised; keys and policy do not live there”. That story needs the NS↔S boundary. The project also has a custom secure partition, `vehicle_policy`, which is the least mature secure component. Isolation level 2 protects the PSA Root of Trust (PRoT) from that Application Root of Trust (ARoT), which matches the threat model better than leaving both in one secure domain.

## Decision

We will use **TF-M** as the secure environment, a **bare-metal non-secure application**, and **isolation level 2** as the target for v1. `vehicle_policy` is the ARoT; Crypto, ITS, Attestation, FWU and the SPM form the PRoT.

If L2 cannot be stabilized by the end of B02, the documented fallback is **isolation level 1**: the NS↔S boundary remains, but `vehicle_policy` shares the secure domain with the PRoT. L3 is out of scope for v1; the project will document what it would require and why the current threat model does not need it.

## Alternatives considered

### Alternative A — OP-TEE

**Advantages:**
- Mature TEE with dynamic Trusted Applications.
- Strong fit for rich OS, DRM and payments.

**Drawbacks:**
- Targets Cortex-A with Linux/Android, not a Cortex-M ECU.
- Much larger surface and a different boot chain (TF-A, U-Boot, Linux).

**Discarded because:** it is the wrong profile for this target.

### Alternative B — Zephyr or FreeRTOS on the non-secure side

**Advantages:**
- More realistic RTOS integration.
- Zephyr has a documented TF-M integration.

**Drawbacks:**
- Adds build, configuration and debugging work.
- The previous project already demonstrates FreeRTOS.

**Discarded because:** bare-metal keeps the demo small; Zephyr is a documented stretch.

### Alternative C — Isolation level 1 only

**Advantages:**
- Smallest integration cost.
- Enough to demonstrate the NS↔S boundary.
- Lowest risk for B02 and the first demo.

**Drawbacks:**
- `vehicle_policy` shares the secure domain with Crypto, ITS and Attestation.
- A bug in the custom partition could touch the PRoT services.
- Weaker production story: the custom partition is the least mature secure code.

**Discarded as the target because:** L2 protects the PRoT from the ARoT and is the better fit for the threat model. L1 is kept as the fallback.

### Alternative D — Isolation level 3

**Advantages:**
- Isolates secure partitions from each other.
- Strongest internal isolation.

**Drawbacks:**
- Requires per-partition MPU regions, stacks and assets, plus SPRTL and linker work.
- Several days of debugging; little threat reduction for this demo.
- The PSA services are reviewed TF-M reference code; the custom partition is already covered by L2.

**Discarded because:** the cost is not justified by the threat model. L3 remains documented as future work.

## Consequences

### Positive

- The PRoT (keys, Crypto, ITS, Attestation, FWU) is protected from a bug in `vehicle_policy`.
- The demo can show a negative test: an access from the ARoT to a PRoT asset faults.
- The architecture is closer to a production ECU with an application secure partition.
- L1 remains a safe fallback, so the demo is not blocked by L2.

### Negative

- More manifest, linker, MPU and stack work in B02.
- Estimate: +1–2 days over L1, with uncertainty; the linker and manifest can fight back.
- More debugging: a legitimate API call and an illegal memory access can look similar at first.
- L2 is not guaranteed until the B02 gate; the fallback must be recorded.

### Neutral

- The external API and the NS contract do not change.
- L3 is documented but not implemented.

## Implementation notes

- Build with `-DTFM_ISOLATION_LEVEL=2`.
- Declare `vehicle_policy` as an Application RoT partition; keep Crypto, ITS, Attestation, FWU and the SPM in the PRoT.
- Separate PRoT and ARoT code and data in the linker; review the MPU regions, stacks and assets by hand.
- Add a negative test: `vehicle_policy` attempts to read a PRoT asset; expect a fault, not a silent read.
- At the B02 gate, if L2 is not stable, switch to `-DTFM_ISOLATION_LEVEL=1`, record the reason and keep the L2 design as the next step.
- Document the L3 path and why it is out of scope.

## References

- TF-M “FF-M Isolation” design document.
- Arm PSA Firmware Framework for M 1.0/1.1.
- ADR-003 and PDR-005.

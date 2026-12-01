# ADR-014 — Custom IAK provisioning (per-device, build-injected)

- **Date:** 2026-11-30
- **Status:** Accepted
- **Decision makers:** Francisco Torres
- **Project context:** B13 replaces the TF-M dummy IAK with a per-device custom IAK and registers its public key with the verifier. ADR-006 committed to a custom IAK but said it was "stored in ITS"; ADR-008 listed "OTP per device" as the production path. The TF-M v2.3.1-LTS mechanism had to be reconciled with those statements.

## Context

TF-M v2.3.1-LTS does not store the Initial Attestation Key in ITS. The IAK is a **builtin key** (`TFM_BUILTIN_KEY_ID_IAK` / `TFM_BUILTIN_KEY_SLOT_IAK`), loaded at boot by `tfm_builtin_key_loader_init()` via `tfm_plat_get_iak()`, which reads the private scalar from emulated OTP (`PLAT_OTP_ID_IAK`). Under `TFM_DUMMY_PROVISIONING=ON` the SPE provisions that OTP region at first boot from `platform/ext/common/provisioning.c` (`psa_rot_prov_data`), writing the shared dummy scalar `0xa9b4…585f` (the same key as `tfm_initial_attestation_key.pem`).

So "stored in ITS" (ADR-006) is imprecise for this TF-M version, and "OTP per device" (ADR-008) is the mechanism that actually applies in the demo. The question B13 had to answer: *how* to replace the dummy scalar with a per-device custom key without (a) committing secrets, (b) inflating the secure world, or (c) fighting TF-M's boot order (the builtin loader reads OTP during crypto init, before ITS is usable).

## Decision

The custom IAK is **generated at build time** and **provisioned into the emulated OTP through the existing dummy-provisioning path**:

- `scripts/gen_iak.py` generates/reuses a P-256 keypair under `artifacts/test-keys/` (gitignored). It emits:
  - `iak-device-priv.pem` — the private key (never committed, never leaves secure),
  - `iak-device-pub.pem` — the registered public key (consumed by the verifier),
  - `trustecu_iak.h` — the 32-byte private scalar as a C macro initializer.
- `patches/tf-m/0004-trustecu-custom-iak.patch` makes `platform/ext/common/provisioning.c` `#include "trustecu_iak.h"` and use `TRUSTECU_IAK_PRIV_BYTES` instead of the hardcoded dummy scalar, and exposes the generated header to the `platform_s` target via `TRUSTECU_IAK_INCLUDE_DIR`. Everything else of the dummy provisioning (HUK, boot seed, implementation ID, entropy seed) is left untouched.
- The public key is registered out-of-band by pointing the verifier at `iak-device-pub.pem` (`host/bridge/api.py`).
- The private scalar is compiled into the secure image and written to OTP at first boot; it is never exported to the host or the non-secure world.
- The instance ID (`0x01 || SHA-256(COSE_Key(pub IAK))`) is derived by the verifier from the registered public key, so it stays coherent when the IAK changes.

This extends ADR-006 and ADR-008; it does not supersede them. ADR-006's "stored in ITS" wording is corrected to "provisioned into emulated OTP (builtin key)" and ADR-008's "OTP per device" is confirmed as the demo mechanism.

## Alternatives considered

### Alternative A — ITS storage (literal ADR-006)

Generate the key in the secure world at first boot, store it in ITS, and have the builtin loader read it from there.

**Advantages:** matches the original ADR-006 wording; closer to "generated in secure".
**Drawbacks:** the builtin loader reads OTP during crypto init, before ITS (a PSA partition whose own init depends on crypto) is usable. Requires double storage, a boot-ordering fix and more secure code. No gain in QEMU.
**Discarded because:** it fights TF-M's mechanism and adds risk to the small secure world for no demo benefit.

### Alternative B — Build-time key injected into the provisioning data (chosen)

**Advantages:** minimal, honest, matches TF-M's real mechanism and ADR-008 ("test keys generated, not committed", "OTP per device"). Reuses the existing provisioning path; the private scalar never leaves secure. The negative tests (dummy-signed token rejected, wrong key rejected) work directly.
**Drawbacks:** the key is per-build, not per-physical-device; QEMU has no per-device OTP anyway.
**Chosen because:** it is the smallest change that delivers a custom IAK and keeps the secure world small.

### Alternative C — Keep the TF-M dummy IAK

**Advantages:** nothing to do.
**Drawbacks:** shared global key, no per-device identity, weak demo story.
**Discarded because:** B13 is committed stage-2 work, not optional.

## Consequences

### Positive

- A device-specific IAK instead of the shared TF-M dummy; the instance ID changes accordingly.
- The verifier rejects a token signed by the dummy IAK or by any unregistered key (fail-closed).
- No secret is committed; the private scalar lives only in the secure image and emulated OTP.
- The secure world is not enlarged: provisioning already existed.

### Negative

- The key is a generated test key, not a production root; rotation and revocation are out of scope (documented).
- The emulated OTP is part of the QEMU flash image; it persists across `system_reset` in one process but not across a process restart (ADR-008).
- HUK, boot seed, implementation ID and entropy seed remain dummy-provisioned; the "NOT SECURE" IAK warning disappears but the general `TFM_DUMMY_PROVISIONING` warning stays (honest).

### Neutral

- ADR-006 and ADR-008 are extended, not superseded.
- The boot seed and measured boot (B14) are untouched; `artifacts/measurements.json` remains valid.

## Implementation notes

- `scripts/gen_iak.py` generates/reuses the keypair; output under `artifacts/test-keys/` (gitignored).
- `patches/tf-m/0004-trustecu-custom-iak.patch` touches `platform/ext/common/provisioning.c` and the AN521 `CMakeLists.txt`; applied by `scripts/fetch-deps.sh` (idempotent via `git apply`).
- `scripts/build.sh` runs `gen_iak.py` and passes `-DTRUSTECU_IAK_INCLUDE_DIR=/work/artifacts/test-keys`.
- `host/bridge/api.py` `DEFAULT_IAK_PUBLIC_KEY` points at `iak-device-pub.pem`.
- Tests: `tests/qemu/run_b13.py` (custom OK, dummy-signed REJECT, wrong key REJECT, simulated rotation). `run_b06.py` and `run_b14.py` were repointed to the custom key; B14's wrong-measurement negative now re-signs with the custom private key.
- The instance ID is derived dynamically by `host/verifier/expected.derive_instance_id`, so no hardcoded value changes.
- The TF-M dummy private key (`platform/ext/common/template/tfm_initial_attestation_key.pem`) is retained only to fabricate the "dummy rejected" negative token.

## References

- ADR-006 (attestation: custom IAK and measured boot claims) — extended.
- ADR-008 (key provisioning and simulation limits) — extended.
- ADR-010 (attestation gate: host-side, fail-closed).
- `docs/01-architecture.md` §9 (attestation flow).
- TF-M v2.3.1-LTS `platform/ext/common/provisioning.c`, `secure_fw/spm/core/main.c` (provisioning entry point), `secure_fw/partitions/initial_attestation/attest_asymmetric_key.c` (`TFM_BUILTIN_KEY_ID_IAK`).

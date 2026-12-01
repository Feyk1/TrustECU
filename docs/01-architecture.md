# 01 — Architecture

> Public document. Describes the implemented system and the security boundary. Implementation status is tracked in the README and [Status](07-status.md).
> The secure world is intentionally small: keys, policy, verification and counters. The application lives in the non-secure world.

## 1. Overview

TrustECU runs on QEMU `mps2-an521` (Arm Cortex-M33, TrustZone-M). TF-M provides the Secure Processing Environment (SPE): SPM, Crypto, ITS, Initial Attestation and Firmware Update. A custom secure partition, `vehicle_policy`, authorizes sensitive diagnostic commands. The non-secure side is a bare-metal gateway that parses UART JSON, speaks a UDS subset, downloads OTA images and reports telemetry.

```mermaid
flowchart LR
  subgraph HOST["Host / OEM tooling"]
    DASH["Dashboard"]
    SIGN["Command signer"]
    OTAS["OTA signer"]
    VER["Attestation verifier"]
  end

  subgraph ECU["QEMU AN521 · Cortex-M33"]
    BL2["BL2 / MCUboot"]
    subgraph SEC["Secure world · TF-M"]
      SPM["SPM"]
      CRYPTO["Crypto"]
      ITS["ITS"]
      ATTEST["Attestation"]
      FWU["FWU"]
      POLICY["vehicle_policy"]
    end
    subgraph NS["Non-secure world"]
      GW["Gateway"]
      UDS["UDS handler"]
      OTAC["OTA client"]
      TEL["Telemetry"]
    end
  end

  DASH <-->|UART JSON| GW
  OTAS -->|signed image| OTAC
  VER -->|nonce / token| GW
  GW -->|PSA IPC| SPM
  SPM --> CRYPTO
  SPM --> ITS
  SPM --> ATTEST
  SPM --> FWU
  SPM --> POLICY
  BL2 --> SPM
  BL2 --> GW
```

The host and the non-secure world are untrusted surfaces. The host signs commands and serves images; the non-secure side routes and executes. Neither can read the device's private keys or change the policy.

## 2. Components

| Component | Runs in | Responsibility |
| :--- | :--- | :--- |
| BL2 / MCUboot | Secure, before TF-M | Verifies signature, hash, version and security counter; installs, tests and rolls back images |
| TF-M | Secure | SPM, isolation, Crypto, ITS, Initial Attestation, Firmware Update, platform |
| `vehicle_policy` | Secure | Verifies command signatures, enforces the replay counter and the policy, keeps audit counters |
| Non-secure gateway | Non-secure | UART framing, UDS parsing, authorization requests, telemetry |
| OTA client | Non-secure | Downloads the image, writes it with `psa_fwu_write`, runs the health check, calls `psa_fwu_accept` |
| Host bridge | Host | Serial transport, HTTP/WebSocket API, event stream |
| Dashboard | Host | State, commands, OTA, attestation and event log |
| Flash (emulated) | QEMU | BL2, primary/secondary slots, ITS and non-volatile data |

## 3. Boot flow

```text
Power-on / reset
   │
   ▼
BL1 (ROM, not modelled in QEMU)
   │
   ▼
BL2 / MCUboot
   ├─ reads the image header and trailer
   ├─ verifies ECDSA P-256 signature, SHA-256 hash, version and security counter
   ├─ if a candidate image is pending: swap and boot it in trial
   ├─ if the trial image is not confirmed: roll back on the next boot
   └─ jumps to TF-M
   │
   ▼
TF-M
   ├─ configures SAU/MPU
   ├─ initializes SPM, Crypto, ITS, Attestation, FWU and vehicle_policy
   └─ jumps to the non-secure world
   │
   ▼
Non-secure application
   ├─ initializes UART, the gateway and the OTA client
   ├─ optionally requests an attestation token at boot
   └─ serves commands
```

In QEMU there is no BL1, eFUSE or OTP: **BL2 is the practical root of trust**. On real hardware, BL1/ROM and the HSM/eFUSE are the physical root. This difference is documented rather than hidden.

## 4. Memory layout (AN521 reference)

| Region | Address | Size | Use |
| :--- | :--- | ---: | :--- |
| BL2 | `0x10000000` | 512 KiB | MCUboot |
| Primary secure | `0x10080000` | 512 KiB | Active secure image |
| Primary non-secure | `0x10100000` | 512 KiB | Active non-secure image |
| Secondary secure | `0x10180000` | 512 KiB | Staging secure image |
| Secondary non-secure | `0x10200000` | 512 KiB | Staging non-secure image |
| Scratch (reserved) | `0x10280000` | 512 KiB | Only with `SWAP_USING_SCRATCH`; reserved otherwise |
| Secure SRAM | per TF-M linker | — | Secure stacks, heaps and partitions |
| Non-secure SRAM | per NS linker | — | NS stacks, heaps and data |
| ITS / NV data | inside the emulated flash | — | Keys, counters and critical configuration |

> These addresses follow the multiple-image layout used by TF-M/MCUboot with separate secure and non-secure images. They must be verified against `flash_layout.h` and the linker scripts of the pinned TF-M version before being hardcoded. The spike B01 owns this verification.

## 5. Secure / non-secure boundary

| Function | World | Why |
| :--- | :--- | :--- |
| Image verification | BL2 / secure | Must run before untrusted code |
| Device private keys | Secure / ITS | The non-secure side must never read them |
| Command public key | Secure | The non-secure side must not be able to replace it |
| Anti-replay counter | Secure / ITS | The non-secure side must not be able to reset it |
| Diagnostic policy | Secure | A compromised NS must not bypass it |
| Command signature verification | Secure (PSA Crypto) | Decision and cryptography stay in the TCB |
| Attestation | Secure | The IAK never leaves the secure world |
| UDS parsing | Non-secure | Untrusted input; validated before acting |
| OTA download | Non-secure | I/O; real verification is done by FWU/BL2 |
| Telemetry | Non-secure | Not critical; may be lost or forged |
| Dashboard / host | Host | External tooling; not part of the device TCB |
| Debug / lifecycle | Platform / HSM | TF-M does not solve it alone |

### 5.1 What isolation level 2 protects

TF-M isolation level 2 (FF-M) places **two boundaries**:

1. **Non-secure ↔ secure**, which protects the whole SPE from the NSPE.
2. **Application Root of Trust (ARoT) ↔ PSA Root of Trust (PRoT)**.

In TrustECU, `vehicle_policy` is the ARoT. Crypto, ITS, Attestation, FWU and the SPM form the PRoT. At L2:

- `vehicle_policy` can call the PRoT services through their PSA APIs.
- It cannot read or write PRoT memory. A bug in the custom partition is contained.
- The NSPE cannot read secure memory; a non-secure read raises a SecureFault.

The PRoT services are not isolated from each other at L2; that would require L3, which is out of scope for v1. If B02 cannot stabilize L2, the fallback is L1: the NS↔S boundary remains, but `vehicle_policy` shares the secure domain with the PRoT. See ADR-002.

## 6. TF-M services and `vehicle_policy`

| Service | API | Use |
| :--- | :--- | :--- |
| Crypto | PSA Crypto (TF-PSA-Crypto 1.1.0 in TF-M v2.3.x) | ECDSA P-256 verification, SHA-256, CMAC |
| ITS | PSA ITS | Keys, replay counter, configuration |
| Initial Attestation | PSA Initial Attestation | EAT/COSE token for the verifier |
| Measured Boot | PSA Measured Boot | Measurements of the secure and non-secure images |
| Firmware Update | PSA FWU 1.0 | Staging, install, trial, accept |
| Platform | PSA Platform | Platform services |
| `vehicle_policy` | Custom IPC API | Command authorization and audit |

### 6.1 `vehicle_policy` API

```c
#include <stdint.h>
#include <stddef.h>
#include "psa/error.h"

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

/* B10 (ADR-009/ADR-011): request a 32-byte challenge (one-time + replace). */
psa_status_t vehicle_get_challenge(uint8_t out[32], size_t *out_len);

/* B10: challenge-response execute; the signature buys freshness, the counter
 * still prevents cross-reboot replay. */
psa_status_t vehicle_execute_v2(uint32_t cmd, uint32_t counter,
                                const uint8_t challenge[32],
                                const uint8_t *payload, size_t payload_len,
                                const uint8_t *sig, size_t sig_len,
                                uint8_t *out, size_t out_size,
                                size_t *out_len, vehicle_reason_t *reason);
```

The partition uses the IPC model, is an **Application RoT**, depends on Crypto and ITS, and declares **one connection-based service with three function IDs**. The values below are frozen in B02:

| Field | Value |
| :--- | :--- |
| SID | `0x00001001` (vendor `0x00001`, function `0x001`) |
| Model | IPC, `connection_based: true`, `non_secure_clients: true` |
| Stack | `0x2000` (the original `0x1000` overflowed with nested PSA calls; see the B02 log) |
| Version | 1, `version_policy: STRICT` |
| Function IDs | `0` execute, `1` get_pubkey, `2` get_state, `3` get_challenge, `4` execute_v2 |

The first in vec carries the function ID. `execute` packs the function ID, command and counter in in vec 0, then payload and signature, so it uses **3 in + 1 out vectors**, within `in_len + out_len <= PSA_MAX_IOVEC (4)`. `get_pubkey` and `get_state` use 1 in + 1 out. The wire structs live in `secure/vehicle_policy/include/vehicle_policy_ipc.h`. Stage 2 extends the service with `vehicle_get_challenge` and `vehicle_execute_v2` under ADR-009.

The first sensitive operation is a **calibration proof**: a calibration key stored in ITS is used by Crypto to compute a CMAC over the signed challenge in the payload. The key never leaves the secure world; the caller receives only the CMAC and the reason. The command verification public key is embedded in the secure image for v1; a signed provisioning manifest is a stage 2 objective.

### 6.2 Authorization policy

The secure decision checks:

1. The signature is valid for the command, counter and payload, with domain separation.
2. The counter is strictly greater than the last accepted counter in ITS.
3. The command is allowed for the running software version.
4. The parameter range is valid.
5. The attempt limit is not exceeded (optional in v1; recommended).

**Frozen encoding (B02).** The digest is `SHA-256("TRUSTECU-CMD-v1" || u32_le(cmd) || u32_le(counter) || payload)`; the signature is ECDSA P-256 over that digest in 64-byte `r||s` form. The check order is **signature → allowlist → range → counter**. The allowlist is `{1 = calibrate}`, the payload range is `1..64` bytes, and three consecutive signature failures trigger a soft lockout that a valid signature clears (ADR-004).

**Counter (B02).** Two ITS slots hold `last_counter` (committed high-watermark) and `counter_pending` (write-before). `execute` writes `counter_pending` before the CMAC and commits `last_counter` after it; on boot, `pending > last` is rolled forward, so a power loss cannot open a replay window. The calibration key is a 16-byte test AES key stored in ITS and imported as a volatile Crypto key; only the CMAC over the payload is returned. `last_counter` lets the host resynchronize after losing its own counter.

**What is not a security boundary:** vehicle speed, service mode and similar state are reported by the non-secure side. A compromised NS can lie about them, so they are illustrative policy inputs, not a security guarantee. The real boundary is the signature, the replay counter, key custody and the fact that the sensitive operation runs in secure.

## 7. UDS subset

| UDS | Function | Secure? | Demo policy |
| :--- | :--- | :--- | :--- |
| `0x22` | Read Data by Identifier (VIN, version) | No | Read-only public data |
| `0x29` | Authentication (proof of ownership) | Yes | ECDSA proof and counter; challenge-response (`0x05`/`0x06`) |
| `0x31` | Routine Control | Yes | Service state, limits, signature, counter, calibration proof |
| `0x11` | ECU Reset | Yes | Service mode and confirmation |
| `0x2E` | Write Data by Identifier (optional) | Yes | Range, signature, counter |
| `0x34/0x36/0x37` | Download / Transfer / Exit (optional) | Yes | Signature, security counter, A/B |

`0x29` is implemented as a one-shot proof-of-ownership subset and as an explicit challenge-response flow (B10, ADR-009/ADR-011). The one-shot path is an ECDSA signature over the command, counter and payload, with the persistent counter as the freshness mechanism. The challenge-response path returns a 32-byte secure challenge that is one-time and replaced on the next request, with no wall-clock timeout; the proof is an ECDSA signature over `SHA-256("TRUSTECU-CMD-v2" || challenge || cmd || counter || payload)`. The flow is inspired by ISO 14229-1:2020 sub-functions `requestChallengeForAuthentication` (0x05) and `verifyProofOfOwnership` (0x06), but it is **not** a conformant implementation (no X.509 certificate exchange, no PKI lifecycle). `0x27` seed/key is documented as a comparison, not implemented as the primary path. See ADR-004 and ADR-009.

**B03 frozen mapping.** The non-secure gateway implements this subset:

- `0x22` (unsigned): `0xF190` returns the VIN, `0xF195` the software version and `0xE001` the audit counters (`u32_le allowed`, `u32_le denied`, `u32_le last_counter`).
- `0x29 sub 0x01` (signed): the one-shot proof. It forwards the envelope to `vehicle_execute(cmd=1)`, returns the CMAC and, on success, opens the non-secure session. It does not require a session.
- `0x29 sub 0x05`/`0x06` (B10, ADR-009/ADR-011): challenge-response. `0x05` returns a fresh 32-byte secure challenge (**one-time + replace**, no clock timeout); `0x06` sends the challenge, counter, payload and an ECDSA signature over `SHA-256("TRUSTECU-CMD-v2" || challenge || cmd || counter || payload)`. The secure partition consumes the challenge on any use and rejects a reused or replaced one with `REPLAY`; a reboot invalidates it. The persistent counter still prevents cross-reboot replay, and `0x29 sub 0x01` remains as the compile-time fallback.
- `0x31 sub 0x01` (signed): the calibration routine; it requires the non-secure session. `0x31 sub 0x03` returns the cached last result without a secure call.
- `0x11 sub 0x01` (signed): an authorized reset; it requires the session and, on `VEHICLE_OK`, calls the TF-M platform reset. The reset action is non-secure, but it only happens after the secure side accepts the signed envelope.
- The **session** is a non-secure UX gate (`default → authenticated` after a valid `0x29`); the secure partition still verifies signature, counter and policy on every command. A reset clears the session.
- `0x2E` and `0x34/0x36/0x37` remain out of B03 (optional lines in the table above).

## 8. OTA flow

1. The host signs the secure and non-secure images independently with `imgtool` (ECDSA P-256, two keys, image version and security counter per image). It adds the hardware ID TLV and encrypts the non-secure image with the NS image-encryption key wrapped by the KEK.
2. The non-secure client writes both components to the secondary slots with `psa_fwu_write`.
3. `psa_fwu_install` marks both components as candidates.
4. The device resets; MCUboot verifies each image: signature, hash, version, security counter and hardware ID TLV. It rejects missing, duplicate or malformed TLVs, and decrypts the non-secure image during the swap.
5. The new images boot in **trial** with `SWAP_USING_MOVE`.
6. The non-secure client runs a health check that covers both components and calls `psa_fwu_accept` per component.
7. If it does not confirm, the next boot attempts to roll back to the previous image. On QEMU AN521 with NS image encryption, MCUboot preserves the factory image's confirmed trailer across the swap, so automatic revert of an unconfirmed trial is not guaranteed; the limitation is documented in `docs/07-status.md`.
8. A downgrade is rejected by the per-image security counter in the signed manifest.
9. The verifier requests attestation and checks the boot seed.

Configuration: `TFM_PARTITION_FIRMWARE_UPDATE=ON`, `FWU_COMPONENT_NUMBER=2`, `MCUBOOT_UPGRADE_STRATEGY=SWAP_USING_MOVE`, `MCUBOOT_SIGNATURE_TYPE=EC-P256`, `MCUBOOT_IMAGE_NUMBER=2`, `MCUBOOT_ENC_IMAGES=ON`, `MCUBOOT_ENCRYPT_KW` (or `MCUBOOT_ENCRYPT_RSA`), `MCUBOOT_KEY_ENC_NS=<test KEK>`. FWU does not support `DIRECT_XIP` or `RAM_LOAD`, so those are not used.

**Honest limits:** MCUboot's anti-rollback is relative to the signed security counter of the running image; there is no hardware NV counter in QEMU. The MCUboot-based FWU implementation does not recover a partial download after a reboot, and it does not record install failures. The hardware ID check runs in BL2 and is fail-closed. The KEK is a test key in BL2; production would use OTP/HSM. The secure image is signed but not encrypted in v1; encrypting both is a documented option. See ADR-005.

**B11 implementation (hardware ID TLV).** Each image carries a custom `0x00A4` TLV in its protected area with the fixed 8-byte device ID (`TRUSTECU`), injected at signing time from `scripts/trustecu_hw_id.conf` (ADR-012). BL2 enforces it inside MCUboot's `bootutil_img_validate`, so the check runs on the primary slot at every boot and on the secondary candidate before the swap: an image with a missing, duplicated, truncated, oversized or mismatched hardware ID is rejected and the previous image stays intact. The comparison is constant-time (`boot_fih_memequal`). The ID is a compiled test constant, not real provisioning (ADR-008).

**B12 implementation (NS image encryption).** The non-secure image is encrypted at rest in the staging slot and decrypted by BL2 during the swap. Cipher: AES-256-CTR over the payload, key wrapped with AES-256-KW (RFC 3394) under the test KEK (`enc_key_ns[32]` from TF-M `keys_enc.c`, materialised to `artifacts/test-keys/kek_ns.b64`). The secure image stays signed but unencrypted. The factory NS image is signed with `-E <KEK> --clear` (flag `ENCRYPTED` + `ENCKW` TLV + plaintext payload) so it boots as a primary and re-encrypts whenever MCUboot moves it to staging; OTA candidates are fully encrypted. BL2 decrypts the candidate on the fly during pre-swap validation (`bootutil_img_hash`, `MUST_DECRYPT`) and verifies signature/hash over plaintext, then decrypts block by block during the swap; revert re-encrypts the previous image. Fail-closed: a missing/malformed `ENCKW` TLV, a wrong KEK (unwrap integrity failure) or corrupt ciphertext (signed-hash mismatch) rejects the candidate before the swap. The KEK is a public test constant; production would use OTP/HSM (ADR-008). The PSA-based KW shim and the `encrypted_psa.c` AES-CTR backend are added by `patches/tf-m/0003-trustecu-ns-encryption.patch`.

## 9. Attestation flow

1. The verifier sends a 32-byte nonce in an `attest` request.
2. The non-secure side calls `psa_initial_attest_get_token`.
3. TF-M signs the token (EAT/COSE, ECDSA P-256) with the IAK.
4. The verifier checks the signature and structure with `check_iat`, then enforces the claim policy: nonce, boot seed, implementation ID, instance ID, security lifecycle and client ID.
5. On success the host-side gate opens; on failure it stays closed.
6. If the token is invalid, stale or the claims do not match, OTA and sensitive commands are not released (fail-closed). A recovery path is documented.

B06 establishes the flow with the TF-M dummy IAK and the boot seed; the gate lives in the host bridge (ADR-010). B13 replaces the dummy IAK with a custom per-device IAK generated at build time and provisioned into emulated OTP, and registers its public key. B14 pins the expected secure/non-secure measurement values in the attestation token. B13 and B14 are implemented.

**B06 implementation.** The gate is host-side by design: verification is off-device and the host already holds the command-signing key, so the bridge refuses to sign `0x29`/`0x31`/`0x11` (and, in B05, OTA) while the gate is closed, returning the host-side reason `ATTESTATION_REQUIRED`. The device still decides every command by signature and counter; the gate is a policy layer, not the device boundary (ADR-010). The token carries SPE/NSPE `SW_COMPONENTS` because MCUboot measures the images and shares the boot data; B14 pins their expected values.

**B14 implementation (measured boot).** The measurement in `SW_COMPONENTS` is MCUboot's `IMAGE_TLV_SHA256`: the SHA-256 over the image header, the payload and the protected TLV area, computed by `imgtool` at signing time and read back by MCUboot into the boot record. It is **not** the hash of the raw `.bin`. `scripts/gen_measurements.py` extracts both image hashes from the exact combined image QEMU boots and writes `artifacts/measurements.json`; the verifier compares each `SW_COMPONENTS` entry by `SW_COMPONENT_TYPE` against that manifest, and the bridge loads it at start-up and fails closed if it is missing or invalid. The tf-m-extras measured-boot partition is **not** needed: without `TFM_PARTITION_MEASURED_BOOT`, the attestation partition reads the boot records from the shared area, which already carry the measurements.

**B13 implementation (custom IAK).** The IAK is a *builtin key* (`TFM_BUILTIN_KEY_ID_IAK`) in TF-M v2.3.1-LTS, loaded from emulated OTP (`PLAT_OTP_ID_IAK`) by the builtin key loader; it is not an ITS object. `TFM_DUMMY_PROVISIONING=ON` provisions that OTP region at first boot from `platform/ext/common/provisioning.c`. B13 replaces the shared dummy scalar (`0xa9b4…585f`, the same key as `tfm_initial_attestation_key.pem`) with a per-device key generated at build time by `scripts/gen_iak.py` (`iak-device-priv.pem`, gitignored), whose 32-byte private scalar is injected into the provisioning data via the generated `trustecu_iak.h` and `patches/tf-m/0004-trustecu-custom-iak.patch`. Only the public key is exported (`iak-device-pub.pem`) and registered with the verifier (`host/bridge/api.py`). A token signed by the dummy IAK or verified against any unregistered public key is rejected (fail-closed). The instance ID (`0x01 || SHA-256(COSE_Key(pub IAK))`) is derived dynamically by `host/verifier/expected.derive_instance_id`, so it stays coherent when the IAK changes. Rotation and revocation remain documented out-of-scope (test key only). See ADR-014.

**Recovery (fail-closed, no bypass):** re-request a fresh nonce and re-attest; reset the ECU via the QEMU monitor and re-attest; if the device runs unexpected software, reflash a signed image (B05) and re-attest. There is no flag, environment variable or demo mode that skips verification.

**Honest limits:** the boot seed is a dummy-provisioning constant (fixed per build), so in B06 it cannot detect a modified image on its own; B14 pins the individual image hashes through the build-time manifest. Because that manifest is generated from the current build, the measurement check detects a **different signed image** (another build or a rollback), not a tampered image that MCUboot already rejects by signature. The custom IAK is a test key in QEMU; production would provision it in OTP/HSM. The instance ID is `0x01 || SHA-256(COSE_Key(public IAK))`, computed by the verifier from the registered public key. See ADR-006 and ADR-010.

## 10. Contracts

### 10.1 UART JSON (host ↔ non-secure)

Line-based JSON, one object per line. Requests are at most 512 bytes; responses are at most 2048 bytes because an attestation token (up to 0x250 bytes, hex-encoded) is returned in a single line. The device accepts only a flat object of string and unsigned-number fields (no nesting, arrays or escapes).

```json
{"v":1,"id":"c-001","type":"uds","sid":"0x31","sub":"0x01","payload":"5452","ctr":42,"sig":"<128 hex>"}
{"v":1,"id":"a-001","type":"attest","nonce":"<64 hex>"}
{"v":1,"id":"c-001","type":"result","status":"OK","reason":"VEHICLE_OK","data":"<hex>"}
```

- `id` is `[A-Za-z0-9._-]{1,32}` and is echoed. `sid`/`sub` are hex strings; `payload`/`sig` are hex; `ctr` is unsigned decimal.
- `type` is `uds` for the command subset or `attest` for the attestation request. An `attest` request carries a 32-byte `nonce` (64 hex chars); the result's `data` is the token (COSE/CBOR, hex).
- `status` is `OK` (accepted), `DENY` (policy or crypto rejection) or `ERROR` (malformed or internal). `reason` is the `vehicle_reason_t` name, or `ATTESTATION_REQUIRED` when the host gate is closed (ADR-010).
- The device result has **no** `latency_ms`; the bridge measures end-to-end latency and adds it to its own event and dashboard response.
- At boot the gateway prints `{"v":1,"test":"ns_ready"}`. Malformed input yields `{"v":1,"id":"?","type":"result","status":"ERROR","reason":"INTERNAL","data":""}` and never crashes the gateway.

**OTA request (B05).** A flat `type:"ota"` object with `op` ∈ `query|start|write|finish|install|accept|reject|reboot`:

```json
{"v":1,"id":"o-1","type":"ota","op":"write","component":1,"offset":0,"data":"<1024 hex>"}
```

`component` is `0` (secure) or `1` (non-secure) for the per-component ops (`query/start/write/finish`). `write` carries `offset` and `data` (hex, ≤512 B per chunk so the line stays under 2048). `install`, `accept`, `reboot` are component-less; `reject` takes an optional numeric `error`. The result's `reason` is `VEHICLE_OK`, `OTA_REBOOT` (install/reject), `BAD_STATE`, `DEPENDENCY_NEEDED`, `RANGE`, `NOT_PERMITTED` or `INTERNAL`; a `query` returns `data` = six little-endian `u32` (state, version major/minor/patch/build, max size). The bridge gates every mutating OTA op behind the attestation gate (ADR-010) and keeps `artifacts/measurements.json` in sync: after `install`+reboot it pins the package measurements so the gate re-opens for the trial image, and restores them on rollback.

### 10.2 Event stream (non-secure/host ↔ dashboard)

```json
{"v":1,"ts":0,"source":"BL2|TFM|NS|HOST","event":"...","result":"OK|ALLOW|DENY|REJECT|FAULT","detail":{}}
```

Attack attempts are recorded as `source:"HOST"`, `event:"attack.<id>"` (B07) with
`detail` carrying `origin`, `expected`, `observed`, `passed` and the evidence
path. The result field holds the control's decision (`REPLAY`, `BAD_SIGNATURE`,
`REJECT`, `DENY`, `FAULT`, `ATTESTATION_REQUIRED`), not the test verdict; the
verdict is `detail.passed`. The host log is evidence, not a trusted audit store:
the secure counters remain the trusted record (ADR-010, threat model §6).

### 10.3 Error codes

| Code | Meaning |
| :--- | :--- |
| `OK` | Accepted |
| `DENIED` | Policy denied |
| `REPLAY` | Counter is not newer |
| `BAD_SIGNATURE` | Signature verification failed |
| `NOT_PERMITTED` | Command not allowed for this software version |
| `RANGE` | Parameter out of the allowed range |
| `BAD_STATE` | FWU or session is in the wrong state |
| `IO` | Transport or storage error |
| `INTERNAL` | Unexpected secure-side error |
| `ATTESTATION_REQUIRED` | Host-side only: the attestation gate is closed, so the bridge refused to sign (ADR-010) |

`vehicle_policy` returns `vehicle_reason_t`; the non-secure layer maps it to UDS NRC (ADR-004): `BAD_SIGNATURE → 0x35`, `REPLAY → 0x24`, `NOT_PERMITTED → 0x22`, `RANGE → 0x31`, `BAD_STATE → 0x22/0x24`. The UART JSON error string is derived from the same reason. `ATTESTATION_REQUIRED` is produced by the host before anything reaches the device, so it has no UDS NRC.

The secure IPC contract (§6.1), the reason codes and the UART JSON (§10.1) were **frozen in B02** before B03 and B04 worked in parallel.

## 11. Simulation fidelity

| Capability | Fidelity | Note |
| :--- | :--- | :--- |
| NS/S isolation (SAU/MPU, SecureFault) | High | Can be triggered and debugged |
| Secure boot BL2/MCUboot | High | Signature, hash, version, rollback |
| OTA A/B, trial, confirm, anti-rollback | High | FWU on AN521; security counter in the image |
| PSA Crypto, ITS, Attestation | High | Software crypto; real EAT token |
| Custom secure partition | High | Based on `example_partition` |
| Separate S/NS images and FWU multi-component | High | MCUboot multi-image; two slots per image |
| Hardware ID TLV in BL2 | High | Custom TLV, fail-closed, negative tests |
| NS image encryption | High | Test KEK in BL2; QEMU custody is not production |
| Custom IAK provisioning | High | Test IAK in emulated OTP; no hardware OTP in QEMU |
| Measured Boot | High | Depends on platform support; verify in B14 |
| Debug auth, RDP, lifecycle, eFUSE | Low | Not modelled |
| Tamper, side-channel, fault injection | None | Not representable |
| Real CAN/BLE/NFC | Low | Simulated over UART |
| Power and timing | None | QEMU is not a benchmark |
| Flash persistence across processes | Medium | `system_reset` preserves; a QEMU restart does not |

## 12. Technical questions (resolved)

| # | Question | Owner | Block |
| :--- | :--- | :--- | :--- |
| Q1 | Does QEMU `mps2-an521` boot TF-M v2.3.1-LTS with BL2 and FWU? | Author | B01 |
| Q2 | Are the multi-image slot addresses and sizes correct in the pinned `flash_layout.h`? | Author | B01 |
| Q3 | Does the hardware ID TLV check work in BL2 with the pinned MCUboot? | Author | B11 |
| Q4 | Does the flash/ITS content survive `system_reset`? | Author | B01 |
| Q5 | Does L2 remain stable through B02, or do we fall back to L1? | Author | B02 |
| Q6 | Does the encrypted NS image work with FWU + `SWAP_USING_MOVE`? | Author | B12 |
| Q7 | Does AN521/QEMU support `TFM_PARTITION_MEASURED_BOOT`? | Author | B14 |
| Q8 | What exact API does the stage 2 challenge-response extension expose? | Author | B10 |
| Q9 | Does custom IAK provisioning work in QEMU? | Author | B13 |

**Answered in B01–B03.** Q1–Q4: the boot chain (`BL2 → TF-M → NS`), the multi-image flash layout, the hardware-ID path and flash/ITS persistence are covered by the boot log and the end-to-end suites.

**Answered in B02.** Q5: L2 is stable with `TFM_ISOLATION_LEVEL=2`; the full command suite passes and the ARoT→PRoT read raises a Data Abort (no silent access). The `vehicle_policy` stack was raised from `0x1000` to `0x2000` after a verified stack overflow (STKOF) with nested PSA calls. No L1 fallback was needed.

**Answered in B14.** Q7: the tf-m-extras measured-boot partition is **not** required. MCUboot already measures the SPE and NSPE images and shares the boot records; without `TFM_PARTITION_MEASURED_BOOT`, the initial attestation partition encodes those records directly as `SW_COMPONENTS`. B14 therefore adds the expected values (a build-time manifest) and the verifier comparison, not a new partition. The measurement is MCUboot's `IMAGE_TLV_SHA256` (header + payload + protected TLV area), verified against the deployed image.

**Answered in B13.** Q9: custom IAK provisioning works in QEMU, but not via ITS. The IAK is a *builtin key* in TF-M v2.3.1-LTS loaded from emulated OTP; B13 generates the key at build time and injects its private scalar into the OTP provisioning data (`platform/ext/common/provisioning.c`). The public key is registered with the verifier. See ADR-014.

**Answered in B12.** Q6: the encrypted NS image works with FWU and `SWAP_USING_MOVE`. BL2 decrypts the candidate during pre-swap validation and block by block during the swap; revert re-encrypts. Wrong KEK, corrupt ciphertext and downgrade are rejected before the swap.

**Answered in B10.** Q8: the challenge-response extension exposes `vehicle_get_challenge` (32-byte secure challenge, one-time + replace, no clock timeout) and `vehicle_execute_v2` over `TRUSTECU-CMD-v2`. The one-shot `vehicle_execute` path remains as a compile-time fallback.

## 13. Related documents

- [`docs/11-threat-model.md`](11-threat-model.md)
- [`docs/12-demo-script.md`](12-demo-script.md)
- [`docs/04-decisions.md`](04-decisions.md)
- ADR-001 to ADR-014
- [Why it matters](15-why-it-matters.md)

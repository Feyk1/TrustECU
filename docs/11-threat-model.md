# 11 — Threat model

> Public document. Scope: the TrustECU gateway on QEMU AN521, the host tooling and the update flow.
> This is a lightweight, ranked model. It is not a certification artifact and does not claim UN R155 or ISO/SAE 21434 compliance.

## 1. Scope and assumptions

**In scope:** the boot chain (BL2, TF-M, non-secure application), the `vehicle_policy` partition, the UART JSON transport, the host bridge and dashboard, the OTA flow and the attestation flow.

**Assumptions:**

- The non-secure side can be fully compromised; it is the main attack surface.
- The host can be compromised; in the demo it holds the command-signing key.
- The secure world is small and reviewed by a human.
- QEMU models the CPU, TrustZone, memory and flash, but not physical effects.
- No hardware root (BL1, eFUSE, OTP, lifecycle) exists in the model.

**Out of scope:** physical access, side-channel, fault injection, real CAN/Ethernet/radio, production PKI/HSM, certification, and any vendor's proprietary ECU.

## 2. Assets

| Asset | Confidentiality | Integrity | Availability | Where it lives | If compromised |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Image-signing private key | High | High | Medium | Host/HSM, outside the device | Malicious images can be signed |
| Image-verification public key | Low | High | Medium | BL2 | Substitution would accept malicious images |
| Hardware ID | Medium | High | Medium | BL2/provisioning | An image for another board is accepted |
| Image-encryption KEK | High | High | Medium | BL2/test KEK | Firmware confidentiality lost |
| Non-secure image encryption key | High | High | Medium | Wrapped in the image | Firmware confidentiality lost |
| Command-signing private key | High | High | Medium | Host; demo key | Forged diagnostic commands |
| Command-verification public key | Low | High | Medium | `vehicle_policy` | Substitution would accept forged commands |
| Calibration key | High | High | Medium | Secure/ITS | Unauthorized calibration proof |
| Initial Attestation Key (IAK), the device identity | High | High | Medium | Secure; emulated OTP (B13, ADR-014) | False attestation tokens; device impersonation |
| Measurement store | High | High | Medium | Secure boot records (device); verifier manifest (host) | Wrong measured claims |
| Expected measurements / IAK public key | High | High | Medium | Verifier (host) | Wrong acceptance decision |
| Replay/audit counters | Medium | High | Medium | Secure/ITS | Replay detection lost |
| Diagnostic policy | High | High | Medium | Secure | Safety limits bypassed |
| OTA images | Medium | High | Medium | Emulated flash | Unauthorized code execution |
| Event log | Low | Medium | Low | Host/NS | Loss of evidence |

## 3. Actors

| Actor | Capability | Trust |
| :--- | :--- | :--- |
| OEM backend | Publishes signed images and commands; verifies attestation | High, outside the device |
| Host/tester | Signs commands, serves OTA, runs the dashboard | High, but can be compromised |
| Non-secure gateway | Parses UART, routes UDS, downloads OTA, reports telemetry | **Low**; exposed surface |
| Secure world | Holds keys, verifies, decides, audits | High; small TCB |
| BL2 / MCUboot | Verifies and boots images | High; practical root in QEMU |
| Network attacker | Sends arbitrary commands and images | Untrusted |
| Attacker with NS control | Runs code on the gateway | Untrusted |
| Physical attacker | Probes, glitches, reads memory | Out of scope |

## 4. Trust boundaries and surfaces

| Boundary | What crosses | Protection |
| :--- | :--- | :--- |
| Host ↔ non-secure | UART JSON (simulates CAN/Ethernet) | ECDSA signature, counter/nonce, validation |
| Non-secure ↔ secure | PSA IPC | SPM, SAU/MPU, policy in secure |
| BL2 ↔ images | Emulated flash | ECDSA P-256, SHA-256, version, security counter |
| Secure ↔ ITS | Internal store | PSA ITS, secure-only access |
| Backend ↔ host | Outside the demo | TLS/attestation, documented as out of scope |
| Dashboard ↔ host | HTTP/WebSocket | Localhost by default; not hardened for public exposure |

## 5. Threats (ranked)

| ID | Threat | Likelihood | Impact | Priority | Mitigation | Test |
| :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| T1 | Replay of a valid command | High | High | **High** | Monotonic counter in ITS; reject `counter <= last` | Replay returns `DENY`/`REPLAY` |
| T2 | Forged command signature | High | High | **High** | ECDSA P-256 verification in secure; key never leaves secure | Forged signature returns `DENY` |
| T3 | NS reads secure memory or keys | Medium | High | **High** | SAU/MPU boundary; SecureFault | Secure read triggers `SecureFault` |
| T4 | NS bypasses the policy | Medium | High | **High** | Decision and counter in secure; NS can only ask | NS cannot force `ALLOW` |
| T5 | Tampered OTA image | Medium | High | **High** | MCUboot signature and hash; FWU staging in secure | Corrupt image `REJECT` |
| T6 | Downgrade to a vulnerable image | Medium | High | **High** | Security counter in the signed manifest | Downgrade `REJECT` |
| T7 | Image signed with another key | Medium | High | **High** | ROTPK/public key verification | Wrong-key image `REJECT` |
| T8 | Forged attestation token | Medium | High | **High** | IAK signature; nonce; `check_iat` | Invalid token rejected |
| T9 | Audit tampering from NS | Medium | Medium | **Medium** | Audit counters in ITS; no NS write path | NS cannot clear counters |
| T10 | Denial of service on the gateway | Medium | Medium | **Medium** | Timeouts, bounded parser, watchdog | Fuzz/oversized input does not hang |
| T11 | Host signing key compromise | Medium | High | **Medium** | Demo key, documented; production HSM out of scope | Documented, not mitigated |
| T12 | Supply-chain compromise | Low | High | **Medium** | Pinned versions, locked dependencies, review | Version pin check |
| T13 | Physical/side-channel attack | Low | High | **Out** | Not modelled in QEMU | — |

## 6. Mitigations and residual risk

| Mitigation | Where | Residual risk |
| :--- | :--- | :--- |
| ECDSA P-256 command signature | `vehicle_policy` via PSA Crypto | Host signer is in the demo TCB; key compromise is out of scope |
| Monotonic counter in ITS | Secure | ITS is not transactional; a power loss can leave a window |
| Calibration key in ITS + `vehicle_execute` | Secure | The key never leaves secure; the caller receives only the CMAC |
| SAU/MPU NS↔S + ARoT/PRoT boundaries | TF-M L2 target | PRoT services are not isolated from each other (L3 out of scope); L1 fallback if B02 blocks |
| ECDSA P-256 image signature | MCUboot | Test keys; no HSM |
| Two independent image keys | MCUboot/BL2 | Test keys; no HSM; rotation is manual |
| Hardware ID TLV in BL2 | BL2 | Test ID in QEMU; fail-closed; TLV parsing reviewed |
| NS image encryption + KEK | BL2 | Test KEK; QEMU custody is not production |
| Security counter | MCUboot | Relative to the running image; no hardware NV counter in QEMU |
| Attestation with custom IAK + measured boot | TF-M IAK (generated test key in emulated OTP, ADR-014) + MCUboot image hash | Test IAK in QEMU; measurement = MCUboot `IMAGE_TLV_SHA256` pinned by the build manifest; boot seed remains |
| Nonce and `check_iat` | Verifier | The verifier is host-side in the demo |
| Fail-closed attestation gate | NS/verifier | Availability; a documented recovery path is required |
| Server-side signing; no keys in the browser | Host/bridge | The bridge is in the demo TCB; the host is trusted |
| Localhost-only host API | Host | A public deployment needs auth, rate limit and sandbox |
| SecureFault | TrustZone | QEMU fidelity; no physical attacks |
| Event log | Host/NS | The NS can lose or forge its own log; secure counters are the trusted part |

## 7. Accepted risks

- **Vehicle state is advisory.** Speed and service mode come from the non-secure side and can be forged. The policy uses them for illustration; the security boundary is the signature, the counter and key custody.
- **Isolation level.** TF-M runs at isolation level 2; `vehicle_policy` (ARoT) is isolated from the PRoT services. The PRoT services are not isolated from each other; that would require level 3, which is out of scope. No level 1 fallback is used.
- **No hardware NV counter.** Anti-rollback is relative to the signed security counter, not an absolute hardware counter.
- **Measured boot.** The token carries MCUboot's `IMAGE_TLV_SHA256` for the secure and non-secure images as `SW_COMPONENTS`, compared with a manifest generated from the exact deployed image. It detects a different signed image (another build or a rollback), not a tamper that MCUboot already rejects by signature.
- **Challenge-response.** The `0x29` challenge flow is implemented with a 32-byte secure nonce, one-time + replace semantics and no wall-clock timeout because QEMU has no reliable timer. The persistent counter remains the cross-reboot anti-replay mechanism.
- **The host signer is in the demo TCB.** A compromised host can sign commands with the demo key.
- **KEK custody.** The NS image KEK is a test key in BL2; QEMU cannot protect it. Production would use OTP/HSM.
- **Two image keys.** S and NS use separate test keys; rotation is manual.
- **Custom IAK in QEMU.** The IAK is a generated test key provisioned into emulated OTP (ADR-014); production would use hardware OTP/HSM and a registered per-device public key.
- **Fail-closed availability.** Without a valid token, OTA and sensitive commands are blocked; the recovery path must be documented and tested.
- **Host/browser trust.** The bridge is in the demo TCB and holds test private keys; the browser never receives them. The dashboard binds to localhost and is not hardened for public exposure.
- **QEMU fidelity.** No BL1, eFUSE, lifecycle, RDP or physical effects.

## 8. Attack-to-test map

| Attack | Expected result | Evidence |
| :--- | :--- | :--- |
| Replay a valid command | `DENY` / `REPLAY` | Event log |
| Reuse or replace a challenge | `REPLAY` / `BAD_STATE` | Event log |
| Forge a signature | `DENY` / `BAD_SIGNATURE` | Event log |
| Call the calibration operation without a valid command | `DENY` / no CMAC | Event log |
| Read a secure address from NS | `SecureFault` | Fault log |
| Read a PRoT asset from `vehicle_policy` (ARoT) | Fault | Fault log |
| Upload a corrupt OTA image | `REJECT` | OTA log |
| Downgrade the image | `REJECT` | OTA log |
| Upload an image for another hardware ID | `REJECT` | OTA log |
| Upload an image with a missing or malformed hardware ID TLV | `REJECT` | OTA log |
| Upload an encrypted image with a wrong KEK or corrupt ciphertext | `REJECT` | OTA log |
| Sign with the wrong key | `REJECT` | OTA log |
| Clear audit counters from NS | `DENY` | Event log |
| Request a token with a wrong nonce | Verification fails | Attestation log |
| Present a token signed by the wrong IAK | Verification fails | Attestation log |
| Present a token with wrong S/NS measurements | Verification fails; gate blocks | Attestation log |
| Bypass the attestation gate | `DENY` / blocked | Event log |
| Call the host API from another machine | Blocked by localhost binding | Host log |

B07 (attack suite) automates the rows above as A01–A20 in
`tests/qemu/run_b07.py` and `make attack`, recording expected/observed results,
origin and evidence under `artifacts/attack/`. The host-side attacks (wrong IAK,
wrong nonce, wrong measurement, gate bypass) are also runnable from the
dashboard attack console against a live session.

## 9. What this model does not cover

- Physical attacks, side-channel, fault injection and tamper.
- eFUSE/OTP, lifecycle, RDP and debug authentication.
- Real CAN/Ethernet/radio and bus-level attacks.
- Production PKI, HSM, key rotation and revocation.
- Certification (UN R155, ISO/SAE 21434, ISO 26262).
- Vendor-specific implementations.

## 10. Revision

| Date | Change |
| :--- | :--- |
| 2026-11-27 | Initial model, aligned with ADR-002, ADR-004, ADR-005, ADR-006 and PDR-005. |
| 2026-11-27 | L2 target (ARoT/PRoT); L1 fallback if B02 blocks. |
| 2026-11-27 | Separate S/NS images, hardware ID TLV, NS image encryption and two image keys (ADR-005). |
| 2026-11-27 | Custom IAK and Measured Boot claims (ADR-006). |
| 2026-11-27 | Challenge-response stage 2: one-time + replace, no wall-clock timeout (ADR-009). |
| 2026-11-28 | B14: the measurement is MCUboot's image hash (`SW_COMPONENTS`), pinned by a build-time manifest; the tf-m-extras partition is not needed. |
| 2026-11-30 | B07: attack suite automates the attack-to-test map (A01–A20) with evidence and event-log records; no new threat, no new mitigation. |
| 2026-11-30 | B08: public documentation accuracy pass; no new threat or mitigation. |
| 2026-11-30 | v1.0.0 public release; no new threat or mitigation. |

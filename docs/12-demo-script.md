# 12 — Demo script

> Public document. A five-minute walkthrough from a clean clone.
> `make demo`, `make run` and `make test` are available; the script defines the flow and the expected evidence.

## 1. Purpose

Show, in five minutes, that the non-secure side can be treated as compromised while keys, policy and decisions remain in the secure world. Every claim in the narration must be backed by a visible result or a log line.

## 2. Preconditions

- A clean clone with Docker installed.
- `make demo` starts QEMU, the host bridge and the dashboard.
- The host has the demo command-signing key; the device has the public key.
- The OTA test images are pre-built and signed.
- The attestation verifier has the IAK public key.

## 3. Script

| Time | Action | Expected result | Narration |
| ---: | :--- | :--- | :--- |
| 0:00 | Title | — | “TrustECU: a trusted vehicle gateway on QEMU AN521.” |
| 0:11 | Why it matters | The non-secure side is the largest attack surface | “The gateway is reachable from outside the car; the non-secure software must be treated as untrusted.” |
| 0:24 | Boot | `BL2 → TF-M → NS` in the event log; all checks OK | “BL2 verifies the signed image, TF-M initializes the secure services, then the gateway starts.” |
| 0:45 | `auth 0x29` | Token verified; gate opens; instance ID, boot seed and S/NS measurements shown | “First the host attests the device; then `auth` proves ownership of the command key with a one-shot signed command.” |
| 0:52 | Attestation claims | Nonce, boot seed, implementation and instance IDs, measured S/NS images | “The token is signed by the per-device IAK and bound to a fresh nonce.” |
| 1:08 | `challenge 0x05/0x06` | Fresh 32-byte challenge; proof accepted | “`0x05` returns a one-time challenge; `0x06` signs `challenge \|\| cmd \|\| counter \|\| payload`. The challenge is consumed and replaced.” |
| 1:24 | `calibrate 0x31` | `VEHICLE_OK` + calibration CMAC; latency shown | “The secure partition runs the calibration; the caller receives only the CMAC.” |
| 1:39 | `replay` | `REPLAY` | “The counter is monotonic and persistent; replaying a valid command does not work.” |
| 1:52 | `forge signature` | `BAD_SIGNATURE` | “Without the private key, the non-secure side cannot forge an authorization.” |
| 2:06 | `reuse challenge` | `REPLAY` | “A consumed challenge cannot be reused.” |
| 2:16 | Batch report: A04 | `SecureFault`, no leak | “The non-secure world cannot read keys or policy.” |
| 2:42 | `update NS` | Trial boot; health check; `psa_fwu_accept`; NS slot confirmed; S intact | “The NS image is signed, encrypted in staging, verified and decrypted by MCUboot, and accepted after the health check.” |
| 3:00 | Batch report | A06 corrupt, A07 downgrade, A09/A10/A11 hardware ID TLV, A13/A14 KEK/ciphertext all `REJECT` | “A modified, downgraded, wrong-hardware or wrongly encrypted image does not pass verification.” |
| 3:13 | A06 focus | Corrupt signed header rejected; previous image intact | “A06 flips one byte in the signed image header. BL2 rejects it; the previous image stays.” |
| 3:24 | Event log | Every decision recorded | “The event log is evidence; the secure counters are the trusted audit.” |
| 3:34 | Close | — | “The non-secure side may be compromised; the keys and the policy are not.” |

The recorded demo video runs 3 min 52 s.

## 4. Attack console

The dashboard exposes the live attacks as buttons (replay, forge, challenge reuse, wrong IAK/nonce/measurement, gate bypass, audit clear); the batch attacks (secure read, ARoT→PRoT, OTA corrupt/downgrade/wrong key/HW ID/TLV/KEK/ciphertext) run with `make attack` and their last result is shown in the "Batch report" panel. Full matrix: `tests/qemu/run_b07.py` (A01–A20).

| Attack | Expected | What it proves |
| :--- | :--- | :--- |
| Replay | `REPLAY` | The counter is enforced in secure |
| Forged signature | `BAD_SIGNATURE` | The private key is required |
| Calibration without a valid command | `DENY` / no CMAC | The key stays in secure |
| Reuse a consumed challenge | `REPLAY` | One-time + replace |
| Secure read | fault, no leak | The NS/S boundary is real |
| Corrupt OTA | `REJECT` | Image integrity is verified |
| Downgrade | `REJECT` | The security counter is enforced |
| Wrong signing key | `REJECT` | The trust anchor is fixed |
| Image for another hardware ID | `REJECT` | BL2 checks the hardware ID TLV (B11) |
| Missing or malformed hardware ID TLV | `REJECT` | The TLV check is fail-closed (B11) |
| Wrong KEK or corrupt ciphertext | `REJECT` | BL2 cannot decrypt the NS image (B12) |
| Token signed by the wrong IAK | Verification fails | The IAK is per device (B13) |
| Token with a wrong nonce | Verification fails | Freshness is enforced |
| Token with wrong S/NS measurements | Verification fails; gate blocks | Measured boot detects the change (B14) |
| Bypass the attestation gate | `ATTESTATION_REQUIRED` | The gate is fail-closed (host-side, ADR-010) |
| Clear audit from NS | `NOT_PERMITTED` | The audit counters are secure |

## 5. Fallbacks

- If QEMU fails, play the recorded video and explain that the repository is reproducible.
- If the dashboard fails, use the CLI; the device flow is the same.
- If the OTA demo fails, show the boot log and the signed image verification; do not improvise a claim.
- If attestation fails, show the token and the verifier error; explain the configuration rather than hiding it.

## 6. What not to claim

- Do not claim ISO 14229 conformance; `0x29` is a proof-of-ownership subset.
- Do not claim that the measurement is a raw `.bin` hash; it is MCUboot's `IMAGE_TLV_SHA256`.
- Do not claim a hardware NV counter; anti-rollback is relative to the signed security counter.
- Do not claim automatic rollback of an unaccepted trial image on QEMU AN521 with NS encryption.
- Do not claim hardware, silicon, eFUSE, lifecycle or debug authentication.
- Do not claim that any vendor uses TF-M.
- Do not claim that the vehicle-state policy is a security boundary; it is advisory.

## 7. Recording runbook

The video is recorded from a clean clone of the v1.0.0 release snapshot, after `make attack`
has produced `artifacts/attack/report.jsonl`. It is a real screen capture of the
dashboard and the QEMU device, with burned-in English subtitles. No voice is
recorded by default.

1. Install the recording tools without root:
   ```bash
   python3 -m venv /tmp/opencode/video-venv
   /tmp/opencode/video-venv/bin/pip install playwright==1.55.0 imageio-ffmpeg==0.6.0
   PLAYWRIGHT_BROWSERS_PATH=/tmp/opencode/pw-browsers \
     /tmp/opencode/video-venv/bin/playwright install chromium
   ```
2. Start the demo:
   ```bash
   make demo
   ```
3. Run the recorder:
   ```bash
   /tmp/opencode/video-venv/bin/python tools/demo-video/record_demo.py \
     --url http://127.0.0.1:8000 \
     --out artifacts/demo/trustecu-demo.mp4
   ```
4. Verify:
   ```bash
   ffmpeg -i artifacts/demo/trustecu-demo.mp4 2>&1 | grep Duration
   sha256sum artifacts/demo/trustecu-demo.mp4
   ```
5. Review extracted frames at 0:00, 0:30, 1:00, 1:45, 2:25, 2:45, 3:45 and 4:20.
6. Record in `docs/07-status.md`: commit SHA, image digest, date, duration,
   SHA-256, tool versions.

The recorder clicks the real dashboard buttons and reads the real event log. It
does not fabricate results. The batch report panel must be expanded before the
batch scene. If `make attack` has not been run, the panel is empty and the take
is invalid.

## 8. Evidence to keep

- `artifacts/boot.log` (BL2, TF-M and NS markers)
- `artifacts/attestation.txt` (verified claims: boot seed, instance ID,
  implementation ID, lifecycle and components)
- Attack transcript (`artifacts/attack/summary.md` and `report.jsonl`)
- `artifacts/demo/trustecu-demo.mp4` (release asset:
  https://github.com/Feyk1/TrustECU/releases/tag/v1.0.0)
- `artifacts/demo/trustecu-demo-backup.mp4` (rehearsal backup take)
- The exact commit and Docker image digest used for the recording

## 9. Likely questions

**Why QEMU instead of hardware?**
QEMU AN521 is a TF-M reference platform, so the secure boot, isolation and
update flows can be reproduced without a board. Real silicon, eFUSE/OTP,
lifecycle and debug authentication are out of scope.

**Is this production-ready?**
No. It is a technical demonstration. The keys are generated test keys, the IAK
is provisioned into emulated OTP, and there is no certification (ISO 14229,
UN R155, ISO/SAE 21434, ISO 26262).

**Does an unconfirmed OTA image always roll back?**
On QEMU AN521 with NS image encryption, MCUboot preserves the factory image's
confirmed trailer across the swap, so automatic revert is not guaranteed. The
downgrade and corrupt-image paths still reject the candidate. This is documented
in Status.

**Why is the host trusted?**
In the demo the host signs commands and serves images, so it is part of the
demo TCB. Production would use an HSM and a constrained signing service.

**Why is there no hardware NV counter?**
QEMU does not model one. Anti-rollback is relative to the signed security
counter of the running image.

**What does measured boot actually measure?**
MCUboot's `IMAGE_TLV_SHA256` for the SPE and NSPE images, carried as
`SW_COMPONENTS` and compared with a manifest generated from the exact deployed
image. It detects a different signed image, not a tamper that MCUboot already
rejects by signature.

**Why a challenge-response flow if the counter already blocks replay?**
The counter blocks cross-reboot replay. The `0x29` challenge adds freshness and
closer UDS fidelity: 32-byte secure nonce, one-time + replace, no wall-clock
timeout because QEMU has no reliable timer.

**What happens if attestation fails?**
The host-side gate stays closed: OTA and sensitive commands are not signed. The
recovery path is to re-attest with a fresh nonce, reset the device and re-attest,
or reflash a signed image and re-attest. There is no bypass flag.

**Why isolation level 2?**
It isolates the custom `vehicle_policy` partition (ARoT) from the PRoT services.
The PRoT services are not isolated from each other; that would require level 3,
which is out of scope.

**Is `0x29` conformant to ISO 14229?**
No. It is a proof-of-ownership subset inspired by `0x05`/`0x06`; there is no
X.509 certificate exchange or PKI lifecycle.

**How was the video recorded?**
From a clean clone, with Playwright driving the real dashboard and QEMU device.
The batch report comes from `make attack`; no result is fabricated. The video
has English subtitles and no voice track.

**Where is the test evidence?**
`make test` runs the host tests and the QEMU end-to-end suites; `make attack`
runs the B07 attack matrix. The latest results are in
[Status](07-status.md); the private development repository keeps the per-block log.

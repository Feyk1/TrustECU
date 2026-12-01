# Status and test evidence

> Public document. What is implemented, what is tested today and what remains.
> Last verified: 2026-11-30 (v1.0.0).

TrustECU is built block by block. This page is the honest snapshot of the
repository: the same tests that back the claims below run in `make test` and in
CI.

## Implemented

| Block | Scope | Evidence |
| :--- | :--- | :--- |
| B00 | Repository, documentation, ADRs, license | Build and gate scripts in place |
| B01 | TF-M v2.3.1-LTS, BL2 and multi-image FWU on QEMU AN521 | Boot log: `BL2 → TF-M → NS`; flash persistence across reset |
| B02 | `vehicle_policy` secure partition, signed commands, counter, isolation level 2 | `vehicle_execute`, policy and CMAC; ARoT → PRoT read raises a Data Abort |
| B03 | Non-secure gateway, UART JSON transport, UDS handlers, host bridge and CLI | `tests/qemu/run_b03.py` |
| B05 | Secure A/B update with separate S and NS images, trial, accept, rollback and anti-rollback | `tests/qemu/run_b05.py` (full matrix) |
| B06 | Attestation token, `check_iat` verification and fail-closed host gate | `tests/qemu/run_b06.py` |
| B14 | Measured boot: secure and non-secure measurements in the token | `tests/qemu/run_b14.py` |
| B04 | Dashboard: state, signed commands, OTA, attestation claims, event log and attack console | Host dashboard tests; `make demo` |
| B10 | UDS `0x29` challenge-response (`0x05` challenge, `0x06` proof) | `tests/qemu/run_b10.py` |
| B11 | Hardware ID TLV: BL2 rejects an image for another board (custom `0x00A4` TLV, checked pre-swap, fail-closed) | `tests/qemu/run_b11.py` |
| B12 | Non-secure image encryption with a KEK; BL2 decrypts before boot | `tests/qemu/run_b12.py` |
| B13 | Per-device custom IAK instead of the TF-M dummy IAK; public key registered with the verifier | `tests/qemu/run_b13.py` |
| B07 | Attack suite + audit: 20 attacks (replay, forgery, secure reads, OTA/TLV/KEK/ciphertext, attestation negatives, gate bypass, audit clear from NS) with evidence and event log | `tests/qemu/run_b07.py`, `make attack` |
| B08 | Public documentation, CI, clean-clone verification and demo video | CI (docs + build/test/attack); `artifacts/demo/trustecu-demo.mp4`; Pages site |
| B09 | Demo rehearsal, backup video and evidence | Three rehearsals (3:47), `artifacts/boot.log`, `artifacts/attestation.txt`, `trustecu-demo-backup.mp4` |

The one-shot signed command (`0x29` sub `0x01`) remains as the compile-time
fallback. The challenge-response path adds a 32-byte secure nonce, one-time and
replace semantics, and a `TRUSTECU-CMD-v2` signature over
`challenge || cmd || counter || payload`.

## Test suites

Everything runs inside the pinned Docker image, so the versions are fixed.

| Command | Covers |
| :--- | :--- |
| `make test` | Host unit tests, then the QEMU end-to-end suites and the isolation test |
| `tests/qemu/run_b03.py` | Boot, UDS reads, session gate, signed authentication and calibration |
| `tests/qemu/run_b06.py` | Token, nonce, boot seed, instance ID and the attestation gate |
| `tests/qemu/run_b14.py` | Measured boot match and fabricated-measurement rejection |
| `tests/qemu/run_b05.py` | NS/S/both updates, rollback, corrupt image, downgrade, reset during write and unmet dependency |
| `tests/qemu/run_b10.py` | Fresh challenge, reuse, replacement, wrong signature, command/payload binding and the one-shot fallback |
| `tests/qemu/run_b11.py` | Hardware ID TLV: correct accepted; wrong, absent, duplicated, truncated, oversized and crossed IDs rejected with the previous image intact |
| `tests/qemu/run_b12.py` | NS image encryption: encrypted trial/accept, wrong KEK, corrupt ciphertext, downgrade, rollback, staging has no plaintext |
| `tests/qemu/run_b13.py` | Custom IAK: custom token OK, dummy-signed token rejected, wrong and rotated public keys rejected |
| `tests/qemu/run_b07.py` | Attack suite: 20 attacks, each must fail with the expected result and be recorded |
| `tests/qemu/run_secure_read.py` | Non-secure read of a secure address faults without leaking a value |
| `tests/qemu/run_isolation.py` | Non-secure → secure memory read is blocked without leaking a value |
| `./scripts/check.sh` | Markdown, links, YAML and shell hygiene |

Last verified results:

| Suite | Result |
| :--- | :--- |
| Host unit tests | 98 passed |
| B03, B06, B14, B13, B05, B11, B10, B12 end-to-end | Passed |
| B07 attack suite (`make attack`) | Passed (21/21 checks, 20 attack IDs + A12 length subcase, evidence in `artifacts/attack/`) |
| ARoT → PRoT isolation | Passed |
| Documentation gate | Green |

The private development repository records the exact command and result of
every block.

## Release status

**v1.0.0 is the public release.** No required implementation work remains.
Optional enhancements are tracked in the private development repository.

The dashboard IAK panel reports the registered custom per-device key; the
encryption and hardware-ID panels reflect the B11/B12 state. The attack console
runs the host-side attacks live and shows the latest `make attack` report.

## Demo video

- File: `artifacts/demo/trustecu-demo.mp4` (built locally; distributed as a
  GitHub Release asset, not committed).
- Distribution: public GitHub Release asset. Do not commit the MP4 to the
  repository and do not serve it from GitHub Pages (Pages is for the static docs
  site, not large media).
- Duration: 3 min 52 s.
- Commit: the v1.0.0 release snapshot.
- Toolchain image: `trustecu/toolchain:1.0`,
  `sha256:bed9e0e9ad5873199ef0d719154e9644feb6de7d6102cce1dec27b12626b3e74`.
- SHA-256: `a4be7eefd2db08fde152edf4928fdb627fe744beba5fdbe78fef28c569dd4077`.
- Subtitles: `artifacts/demo/trustecu-demo.srt` (English, burned in).
- Recorder: Playwright 1.55.0, Chromium headless 140.0.7339.16,
  imageio-ffmpeg 0.6.0 (ffmpeg 7.0.2-static), Python 3.12.3.
- Content: real dashboard and real QEMU device; no fabricated results. Batch
  report populated by `make attack`. No audio; subtitles only.
- Claims: no automatic rollback, no live corrupt/downgrade upload, no hardware,
  no certification, no vendor claim.

## Known limitations

- The target is QEMU `mps2-an521`. There is no real silicon, eFUSE/OTP, lifecycle
  or debug authentication, and physical, side-channel and fault attacks are out
  of scope.
- The challenge is one-time and replaced on each request, with no wall-clock
  expiry: QEMU has no reliable timer for this flow. The persistent counter still
  blocks cross-reboot replay.
- The attestation IAK is a generated test key provisioned into emulated OTP (B13, ADR-014); production would provision it in hardware OTP/HSM.
- **Rollback with NS encryption on AN521 is limited:** MCUboot preserves the
  factory image's confirmed trailer across an encrypted swap on this platform, so
  an unaccepted trial image is not automatically reverted. The downgrade and
  corrupt-image paths still exercise BL2 rejection. Production silicon with a
  working trailer erase would restore the revert behaviour.
- **Builds are not bit-for-bit reproducible:** the build generates test keys (KEK,
  command keys, IAK) and the base image/apt archive is mutable. The build and demo
  are reproducible from a clean clone with pinned dependencies; `docker/VERSIONS.md`
  records the resolved versions.
- The project is a technical demonstration, not a certified or production
  component (ISO 14229, UN R155, ISO/SAE 21434 and ISO 26262 are out of scope).

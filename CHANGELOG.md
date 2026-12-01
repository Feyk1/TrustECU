# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

No unreleased changes.

## [1.0.0] - 2026-11-30

### Added

- Initial definition: brief, architecture, block plan, threat model, demo script
  and technical review.
- 8 architecture ADRs in `docs/adr/` and 5 PDRs in
  `docs/14-project-decisions.md`.
- ADR-003: `vehicle_policy` API with secure execution, CMAC calibration and
  persistent counter.
- ADR-004: one-shot authentication in v1; ADR-009 defines the committed
  challenge-response for stage 2 (B10).
- ADR-005: OTA with separate S/NS images, two keys, hardware ID TLV in BL2 and
  NS encryption; B11/B12.
- ADR-006: custom IAK and measured boot for attestation; B13/B14 and a
  fail-closed gate.
- ADR-007: host FastAPI + static assets, server-side signing, no keys in the
  browser, localhost only; B04, 9 h.
- ADR-008: test key inventory, BL2 as the practical root and QEMU limits.
- ADR-009: stage 2 challenge-response with one-time + replace; B10.
- B06: base attestation with the dummy IAK, nonce, `check_iat` and a
  fail-closed gate (ADR-010).
- B14: measured boot - SPE/NSPE hashes fixed by a build-generated manifest and
  verified in the attestation gate (fail-closed).
- B05: OTA of separate images with PSA FWU - signing/packaging
  (`sign-image.sh`), NS client (`type:"ota"`), host bridge/CLI
  (`ota status|update|rollback`) with gate and a synchronized measurement
  manifest, and the `run_b05.py` end-to-end suite (trial, accept, rollback).
- QEMU boot through gdbstub (`scripts/qemu_load.py`) so primary slots persist
  across `system_reset` (OTA cannot depend on `-device loader`, which is a ROM
  blob).
- B04: FastAPI + static dashboard + WebSocket over the host bridge - state,
  server-side signed commands, S/NS OTA, attestation (claims/measurements),
  event log and attack console; `make demo` on `127.0.0.1`, no keys in the
  browser.
- B10: UDS 0x29 challenge-response (`0x05` challenge + `0x06` proof) on top of
  one-shot authentication - 32-byte secure nonce, one-time + replace without a
  clock timeout, `TRUSTECU-CMD-v2` domain; one-shot remains as a fallback
  (ADR-011).
- B11: hardware ID TLV in BL2 - a custom `0x00A4` TLV in the protected area of
  each image, verified in `bootutil_img_validate` before the swap and
  fail-closed (absent/duplicate/truncated/oversized/wrong ID keeps the previous
  image); single source in `scripts/trustecu_hw_id.conf` and ADR-012.
- B12: NS image encryption - AES-256-CTR payload, key wrapped with AES-256-KW
  (RFC 3394) under the test KEK; BL2 decrypts before boot (hash/signature over
  plaintext) and block by block during the swap; revert re-encrypts to staging;
  fail-closed for a wrong KEK, corrupt ciphertext and downgrade; factory model
  uses `--clear`; ADR-013. Verified by `tests/qemu/run_b12.py`.
- B13: per-device custom IAK - the dummy IAK is replaced by a key generated at
  build time (`scripts/gen_iak.py`) and provisioned into emulated OTP through
  `platform/ext/common/provisioning.c` (ADR-014); only its public key is
  registered with the verifier (`iak-device-pub.pem`); a token signed with the
  dummy IAK or verified against an unregistered public key is rejected
  (fail-closed); the private key never leaves secure and is never committed.
  Verified by `tests/qemu/run_b13.py`.
- B07: attack suite + audit - `make attack` runs 20 attacks (replay, forged
  signature, secure read, ARoT to PRoT, corrupt/downgrade/wrong-key OTA, HW
  ID/TLV, ciphertext, KEK, wrong IAK/nonce/measurement/boot seed tokens, gate
  bypass, audit clear from NS) and leaves evidence in `artifacts/attack/`
  (JSONL report, summary, per-attack logs) plus `attack.*` entries in
  `artifacts/event.log` with origin/expected/observed. Dashboard with a live
  attack console and a batch report panel. Verified by `tests/qemu/run_b07.py`
  and `tests/qemu/run_secure_read.py`. No new ADR (verification of already
  decided controls).
- B08: public documentation accuracy pass, a "why it matters" explainer with
  diagrams, CI hardening, clean-clone verification and a recorded demo video.
- B09: three timed rehearsals (about 3:52), a backup video, a boot log with the full
  BL2/TF-M/NS chain, and the verified attestation claims saved as artifacts.
- Repository bootstrap from the process template.
- Apache-2.0 license.

### Changed

- Pin TF-M to v2.3.1-LTS.
- OTA uses `SWAP_USING_MOVE` to support trial and rollback.
- Attestation is bound by boot seed, not by image hash alone.
- Dashboard: responsive three-column layout on wide screens, improved spacing,
  visual hierarchy, hover/focus states and a full-width event log.

### Security

- Explicit declaration of non-conformance (ISO 14229, UN R155, ISO/SAE 21434,
  ISO 26262) and of the QEMU limits.

### Fixed

- Live attack console helper name (`outcome`) and a regression test.
- OTA demo package is re-signed from the current build, so the pinned
  measurements match after a rebuild.
- Dashboard session access is serialized while OTA or an attack is running, so
  the 2-second state refresh cannot steal an OTA response.
- OTA requests use a longer timeout for flash writes and installs.

## [0.1.0] - 2026-11-27

### Added

- Initial project structure and planning documentation.
- Agent template, skills and quality gate.

# TrustECU — Trusted Vehicle Gateway

TrustECU is a simulated automotive gateway on QEMU `mps2-an521` (Arm Cortex-M33) that demonstrates a TrustZone-M / Trusted Firmware-M (TF-M) security architecture: secure boot with MCUboot, signed command authorization inside the secure world, secure A/B firmware update and device attestation.

!!! note "Status"
    Boot, signed command authorization, the OTA flow, measured boot, the dashboard, the challenge-response flow, the hardware ID TLV, NS image encryption, the custom IAK, the attack suite, the public documentation, CI and the demo video are complete.

## Try it

```bash
make deps           # fetch and pin TF-M and its dependencies
make docker-image   # build the pinned toolchain image
make build          # cross-build BL2, TF-M and the non-secure gateway
make demo           # QEMU + host bridge + dashboard on http://127.0.0.1:8000
make test           # host unit tests + QEMU end-to-end suites + isolation
```

Build and test commands run inside the pinned Docker image; prefix with
`sg docker -c '...'` if the calling user is in the `docker` group.

## Start here

- [Why it matters](15-why-it-matters.md) — a short, visual explanation of the problem and the boundary.
- [Architecture](01-architecture.md) — components, boot flow, the secure/non-secure boundary, and the OTA and challenge contracts.
- [Status](07-status.md) — implemented blocks, test suites and last verified results.
- [Threat model](11-threat-model.md) — assets, actors, threats and residual risk.
- [Demo script](12-demo-script.md) — the five-minute walkthrough.
- [Decisions](04-decisions.md) — ADR process and index.

## What it demonstrates

- **Secure boot:** MCUboot verifies a signed image (signature, hash, version and security counter) before execution.
- **Signed command authorization:** `vehicle_policy` verifies an ECDSA P-256 signature and a monotonic counter in the secure world and executes the sensitive operation; the caller receives only the result (a CMAC), never a key.
- **Challenge-response:** UDS `0x29` `0x05` returns a 32-byte secure challenge; `0x06` sends a proof over `challenge || cmd || counter || payload` (domain `TRUSTECU-CMD-v2`). One-time + replace; the persistent counter still blocks cross-reboot replay, and the one-shot `0x01` path remains as a fallback.
- **Secure A/B update:** PSA FWU and MCUboot install separate secure and non-secure images, each signed with its own key. The new image boots in trial and is confirmed explicitly; a security-counter downgrade is rejected. On QEMU AN521 with NS encryption, automatic revert of an unconfirmed trial is not guaranteed (see Status).
- **Attestation and measured boot:** the device produces a signed EAT/COSE token verified by the host with `check_iat` against a fresh nonce, the boot seed and the measured secure/non-secure images. A fail-closed gate holds back sensitive commands and OTA until it verifies.
- **Dashboard:** a local FastAPI + WebSocket UI shows the device state, signed commands, the OTA components, attestation claims and measurements, the live event log and an attack console. Signing and key custody stay server-side; the browser never receives private keys.
- **Isolation:** the non-secure side cannot read secure memory; at isolation level 2 the custom policy partition is also isolated from the PSA Root of Trust services.

## Scope and non-goals

The project runs on QEMU. It does not target production hardware and does not claim any vendor's proprietary ECU. Physical attacks, eFUSE/OTP, lifecycle, real CAN/Ethernet, production PKI/HSM and certification (ISO 14229, UN R155, ISO/SAE 21434, ISO 26262) are out of scope.

## License

Apache-2.0. See the repository `LICENSE`.

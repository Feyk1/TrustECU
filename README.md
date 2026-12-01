# TrustECU — Trusted Vehicle Gateway

TrustECU is a simulated automotive gateway running on QEMU `mps2-an521` (Arm Cortex-M33). It demonstrates a TrustZone-M / Trusted Firmware-M (TF-M) security architecture: secure boot with MCUboot, signed command authorization inside the secure world, secure A/B firmware update, and device attestation.

The project is a reference implementation and a technical demonstration. It runs on QEMU. It does not target production hardware and does not claim to reproduce any vendor's proprietary ECU.

**Documentation site:** https://feyk1.github.io/TrustECU/

## Why this design

A vehicle gateway is exposed to diagnostics tooling, telemetry and over-the-air updates. The non-secure application is the largest attack surface, so it must be treated as untrusted. Keys, policy, replay counters and the authorization decision live in the secure world. A compromised non-secure side can ask, but it cannot read keys, forge commands or bypass the policy.

The demo makes that boundary observable: a signed command is allowed, replay and forgery are denied, a tampered or downgraded image is rejected, and an attestation token is verified.

## Status

| Area | Status |
| :--- | :--- |
| Definition, ADRs and block plan | Complete |
| Repository bootstrap (B00) | Complete |
| Platform spike: TF-M v2.3.1-LTS on QEMU AN521 (B01) | Complete |
| `vehicle_policy` partition and signed commands (B02) | Complete |
| Non-secure gateway and host bridge (B03) | Complete |
| Attestation base: token, `check_iat` and fail-closed gate (B06) | Complete |
| OTA with separate S/NS images: trial, accept, rollback (B05) | Complete |
| Measured boot: secure and non-secure measurements (B14) | Complete |
| Dashboard: state, commands, OTA, attestation and event log (B04) | Complete |
| UDS `0x29` challenge-response: `0x05` challenge and `0x06` proof (B10) | Complete |
| Hardware ID TLV: BL2 rejects an image for another board (B11) | Complete |
| NS image encryption with a KEK; BL2 decrypts (B12) | Complete |
| Attack suite and audit (B07) | Complete |
| Custom IAK per device (B13) | Complete |
| Public docs, CI, clean clone and demo video (B08) | Complete |
| Demo rehearsal and backup video (B09) | Complete |

> `make build`, `make boot`, `make run`, `make demo`, `make test` and `make attack` build and exercise the QEMU image today. Boot, signed command authorization, the OTA flow, measured boot, the dashboard, the challenge-response flow, the hardware ID TLV, NS image encryption, the custom IAK, the attack suite, the public documentation, CI and the demo video are complete. See [`docs/07-status.md`](docs/07-status.md) for the test evidence.

## Architecture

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

  HOST <-->|UART JSON| GW
  GW -->|PSA IPC| SPM
  SPM --> CRYPTO
  SPM --> ITS
  SPM --> ATTEST
  SPM --> FWU
  SPM --> POLICY
  BL2 --> SEC
  BL2 --> NS
```

The secure world is deliberately small: it holds keys, the authorization policy, the replay counter and the verification logic. The non-secure world parses untrusted input, routes commands, downloads images and reports telemetry.

## Security properties demonstrated

- **Secure boot.** MCUboot verifies the signed image (ECDSA P-256) before execution. A modified image does not boot.
- **Signed command authorization.** A sensitive UDS command is executed only if `vehicle_policy` verifies an ECDSA signature, accepts a monotonic counter and applies the policy. The sensitive operation runs inside the secure partition; the caller receives only the result. Replay and forgery are rejected with a reason. The UDS `0x29` challenge-response adds a 32-byte secure nonce (one-time and replace) and a `TRUSTECU-CMD-v2` signature over `challenge || cmd || counter || payload`; the one-shot path remains as a fallback.
- **Secure update.** FWU and MCUboot install separate secure and non-secure images, each signed with its own key. A hardware ID TLV binds the image to the board; the non-secure image is encrypted in staging. The image boots in trial and is confirmed explicitly after a health check. A downgrade is rejected by the security counter. On QEMU AN521 with NS image encryption, MCUboot preserves the factory image's confirmed trailer across the swap, so automatic revert of an unaccepted trial image is not guaranteed; the limitation is documented in `docs/07-status.md`.
- **Attestation.** The device produces a signed token (EAT/COSE) that the host verifies with `check_iat` against the expected nonce, boot seed, identity claims and the measured secure/non-secure images. A fail-closed gate holds back OTA and sensitive commands until the token verifies. The IAK is a generated test key provisioned into emulated OTP (ADR-014); production would provision it in hardware OTP/HSM.
- **Isolation.** The non-secure side cannot read secure memory; an attempted read raises a SecureFault. At isolation level 2, the custom `vehicle_policy` partition is also isolated from the PSA Root of Trust services.

## Scope and non-goals

**In scope:** QEMU AN521, TF-M, MCUboot, a custom secure partition, a non-secure bare-metal gateway, a host bridge and dashboard, and a reproducible local demo.

**Out of scope:** real hardware and silicon; eFUSE/OTP, lifecycle, RDP and debug authentication; physical attacks, side-channel and fault injection; real CAN/Ethernet/radio; production PKI, HSM or key provisioning; ISO 14229 conformance; UN R155, ISO/SAE 21434 or ISO 26262 certification; compatibility with any vendor's proprietary ECU or software.

## Documentation

Public documents:

- [`docs/15-why-it-matters.md`](docs/15-why-it-matters.md) — a short, visual explanation of the problem and the boundary.
- [`docs/01-architecture.md`](docs/01-architecture.md) — components, boot flow, secure/non-secure boundary.
- [`docs/07-status.md`](docs/07-status.md) — implemented blocks, test suites and last verified results.
- [`docs/11-threat-model.md`](docs/11-threat-model.md) — assets, actors, threats, mitigations and residual risk.
- [`docs/12-demo-script.md`](docs/12-demo-script.md) — five-minute demo script and expected results.
- [`docs/04-decisions.md`](docs/04-decisions.md) and [`docs/adr/`](docs/adr/) — architecture decisions.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CHANGELOG.md`](CHANGELOG.md).

The demo video is distributed as a GitHub Release asset. Its checksum and
metadata are in [`docs/07-status.md`](docs/07-status.md). The release is
available at
https://github.com/Feyk1/TrustECU/releases/tag/v1.0.0.

Internal working documents are kept in the private development repository and are
not part of the public reading path.

## Documentation site

The public documentation is available at
**https://feyk1.github.io/TrustECU/**. It can also be rendered locally with
MkDocs:

```bash
python3 -m pip install -r docs/requirements.txt
./scripts/docs.sh serve --dev-addr 127.0.0.1:8001   # local preview at http://127.0.0.1:8001
./scripts/docs.sh build   # static site in site/
```

Internal documents are excluded from the site by `mkdocs.yml`.

## Build

The toolchain is pinned in Docker (`trustecu/toolchain:1.0`): TF-M v2.3.1-LTS, MCUboot, QEMU, CMake/Ninja, an Arm GNU toolchain and the `check_iat` verifier. The main commands are:

```bash
make build    # cross-build BL2, TF-M and the non-secure application
make boot     # run QEMU and print the boot log
make test     # host tests + all QEMU end-to-end suites + isolation
make run ARGS="state"       # read the audit counters
make run ARGS="attest"      # request and verify an attestation token
make run ARGS="calibrate"   # signed command (attests first, then executes)
make run ARGS="replay"      # show a replayed command is rejected
make demo     # local demo: QEMU + bridge + dashboard on http://127.0.0.1:8000
```

Build and test commands run inside Docker; on hosts where the calling user is
in the `docker` group, prefix with `sg docker -c '...'`.

## License

Apache-2.0. See [`LICENSE`](LICENSE).

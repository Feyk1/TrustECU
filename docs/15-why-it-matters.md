# 15 — Why it matters

> Public document. A short, visual explanation of the problem TrustECU addresses,
> the one idea behind it, and what the demo proves and does not prove.
> Last verified: 2026-11-30 (v1.0.0).

## The problem in one paragraph

A modern vehicle is a network of computers. The gateway that connects
diagnostics, telemetry and over-the-air updates to the rest of the vehicle is
reachable from outside the car. If an attacker reaches it, the worst case is not
a stolen record: it is a changed calibration, a disabled safety function, or
malicious firmware. The non-secure software that parses all of that untrusted
input is the largest attack surface in the system. This project shows what
happens when that software is treated as untrusted by construction.

## The one idea

**The non-secure world asks. The secure world decides.**

Keys, the authorization policy, the replay counter and the verification logic
live in the secure world. The non-secure world parses untrusted input, routes
commands, downloads images and reports telemetry. It can ask the secure world to
do something, but it cannot read a key, forge a command or change the policy.

![Secure world versus non-secure world](assets/secure-vs-nonsecure.svg)

A useful analogy is a bank: the lobby (non-secure) is open to customers, but
the vault (secure) only opens after the guard (the policy) checks identity,
signature and the ledger. The customer can ask for a withdrawal; the customer
cannot touch the cash.

## What happens if the non-secure side is compromised

A compromised non-secure gateway can still:

- ask for a sensitive command to be executed;
- replay a previously valid command;
- try to read secure memory;
- try to install a firmware update.

It cannot:

- read or export the command-signing key, the calibration key, the IAK or the
  image-encryption key;
- forge a signature without the private key;
- move the monotonic counter backwards;
- bypass the policy;
- read secure memory without raising a `SecureFault`.

That is the boundary the demo makes observable.

## Secure boot

Before any code runs, BL2 (MCUboot) verifies the image: ECDSA P-256 signature,
SHA-256 hash, version and security counter. A modified image does not boot. The
secure and non-secure images are signed with separate keys, so compromising one
signing key does not compromise the other.

```mermaid
flowchart TD
  A[Power on / reset] --> B[BL2 / MCUboot]
  B --> C{Verify signature, hash, version, counter}
  C -- fail --> D[Do not boot]
  C -- ok --> E{Pending candidate?}
  E -- yes --> F[Swap and boot in trial]
  E -- no --> G[Boot current image]
  F --> H{Confirmed?}
  H -- no --> I[Roll back on next boot]
  H -- yes --> G
  G --> J["TF-M secure world starts"]
  J --> K[Non-secure gateway starts]
```

## A signed command

The non-secure side parses a UDS command and forwards it. The secure partition
verifies the ECDSA signature, checks the monotonic counter and applies the
policy. The sensitive operation runs inside the secure partition; the caller
receives only the result, for example a CMAC. Replay and forgery are rejected
with a reason.

![How a signed command is authorized](assets/command-flow.svg)

The UDS `0x29` flow adds a 32-byte secure challenge: one-time use, replaced on
the next request, with no wall-clock timeout because QEMU has no reliable timer.
The persistent counter is still the cross-reboot anti-replay mechanism.

## Secure update

FWU and MCUboot install separate secure and non-secure images. Each image is
signed with its own key. A hardware ID TLV binds the image to the board. The
non-secure image is encrypted in staging and decrypted by BL2. The new image
boots in trial and is confirmed explicitly after a health check. A downgrade is
rejected by the security counter.

```mermaid
sequenceDiagram
  participant Host
  participant NS as "Non-secure client"
  participant BL2
  participant FWU as "TF-M FWU"
  Host->>NS: signed + encrypted image
  NS->>FWU: psa_fwu_write (staging)
  NS->>FWU: psa_fwu_install
  NS->>BL2: reset
  Note over BL2: verify signature, hash, version, counter, hardware ID TLV, decrypt NS
  BL2->>NS: trial boot
  NS->>FWU: health check
  NS->>FWU: psa_fwu_accept
  NS->>BL2: reset
  BL2->>NS: confirmed image (READY)
```

On QEMU AN521 with NS image encryption, MCUboot preserves the factory image's
confirmed trailer across the swap, so automatic revert of an unaccepted trial
image is not guaranteed. Downgrade and corrupt-image rejection still exercise
BL2. See [Status](07-status.md) for the known limitation.

## Attestation

The device produces a signed token (EAT/COSE) that the host verifies against a
fresh nonce, the boot seed, the implementation and instance IDs, the security
lifecycle and the measured secure/non-secure images. A fail-closed gate holds
back OTA and sensitive commands until the token verifies. The token is signed
with the IAK, a generated test key provisioned into emulated OTP; production
would use hardware OTP/HSM.

```mermaid
sequenceDiagram
  participant Verifier as Host verifier
  participant NS as "Non-secure gateway"
  participant TF as "TF-M"
  Verifier->>NS: nonce
  NS->>TF: psa_initial_attest_get_token
  TF-->>NS: signed token
  NS-->>Verifier: token
  Verifier->>Verifier: check signature, claims, nonce, boot seed, measurements
  Verifier->>NS: gate open or closed (fail-closed)
```

## What the demo proves

- The non-secure side cannot read secure memory (SecureFault).
- A replayed command is rejected.
- A forged signature is rejected.
- A corrupt or downgraded image is rejected.
- An image for another hardware ID, or with a missing or malformed hardware ID
  TLV, is rejected.
- An encrypted image with a wrong KEK or corrupt ciphertext is rejected.
- A token signed by the wrong IAK, with a wrong nonce, wrong boot seed or wrong
  measurements, is rejected and blocks the gate.
- Clearing audit counters from the non-secure side is not permitted.

## What the demo does not prove

- It does not run on real silicon: no eFUSE/OTP, lifecycle, RDP or debug
  authentication.
- It does not protect against physical, side-channel or fault attacks.
- It does not use a hardware NV counter; anti-rollback is relative to the
  signed security counter.
- It does not certify anything: ISO 14229, UN R155, ISO/SAE 21434 and ISO 26262
  are out of scope.
- It does not prove that any vendor uses TF-M.
- The vehicle-state policy is advisory, not a security boundary.

## Why this is worth building

TrustZone-M and TF-M are the standard building blocks for a secure processing
environment on Cortex-M. The point of this project is not to claim a production
ECU. It is to make the security boundary observable on a laptop: a signed
command is allowed, replay and forgery are denied, a tampered image does not
boot, and an attestation token is verified. Every claim above is backed by a
test in `make test` and `make attack`, and every limitation is written down.

## Glossary

- **NS / non-secure world**: the application side. Largest attack surface.
- **S / secure world**: holds keys, policy, counters and verification (TF-M).
- **BL2 / MCUboot**: the bootloader that verifies and boots images.
- **TF-M**: Trusted Firmware-M; provides SPM, Crypto, ITS, attestation and FWU.
- **IAK**: Initial Attestation Key; signs the attestation token.
- **KEK**: Key Encryption Key; wraps the NS image encryption key.
- **TLV**: Type-Length-Value; the hardware ID is carried as a custom TLV.
- **Nonce**: a fresh random value used once to prevent replay.
- **Trial / accept / rollback**: OTA states; a new image is confirmed only after
  a health check.
- **Fail-closed**: if attestation is invalid, OTA and sensitive commands are
  blocked.

## Related documents

- [Architecture](01-architecture.md) — components, boot flow, contracts.
- [Status](07-status.md) — implemented blocks and test evidence.
- [Threat model](11-threat-model.md) — assets, threats, residual risk.
- [Demo script](12-demo-script.md) — five-minute walkthrough.
- [Decisions](04-decisions.md) and [ADRs](adr/README.md).

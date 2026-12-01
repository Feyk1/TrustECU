# ADR-007 — Host tooling: FastAPI, static dashboard and serial bridge

- **Date:** 2026-11-27
- **Status:** Accepted
- **Decision makers:** Francisco Torres
- **Project context:** The demo needs to sign commands, serve OTA images, verify attestation and show the device state without building a product frontend.

## Context

The host side must bridge QEMU's UART to a browser, sign commands with a demo key, serve signed OTA images, verify attestation tokens and display the device state. The project now has separate secure/non-secure images, two image keys, a KEK, a custom IAK and measured claims. That makes key custody and the dashboard scope more important than in a simple CLI demo.

A CLI is enough for the MVP, but a dashboard makes the security boundary visible: boot chain, command decision, OTA components, hardware ID result, attestation claims and event log. A full React frontend would consume time that belongs to the firmware.

## Decision

We will build a **Python bridge + FastAPI + static HTML/JS dashboard over WebSocket**, with a **CLI first**. The bridge/CLI is the only component that signs commands and serves signed images; the **browser never receives private keys**. Image signing and encryption happen in scripts/CLI, not in the dashboard. Attestation verification runs server-side.

The dashboard is a presentation layer. It shows the boot chain, the S/NS OTA components, the hardware ID result, the attestation claims (including measurements), the event log and the attack console. It binds to `127.0.0.1` by default and is not hardened for public exposure.

## Alternatives considered

### Alternative A — CLI and logs only

**Advantages:**
- Fastest path.
- Easy to script and test.

**Drawbacks:**
- Less compelling for a five-minute demo.
- Harder to show concurrent state (boot, OTA, attestation).

**Discarded because:** the CLI remains the fallback, but the dashboard is the target.

### Alternative B — React or a full SPA

**Advantages:**
- Richer UI.
- Reusable components.

**Drawbacks:**
- Build tooling, state management and styling consume time.
- The UI is not the differentiator.

**Discarded because:** static HTML/JS is enough.

### Alternative C — Full backend with database and auth

**Advantages:**
- Closer to a product.

**Drawbacks:**
- Out of scope; adds users, persistence and operations.

**Discarded because:** it distracts from the firmware and security story.

### Alternative D — Dashboard signs commands in the browser

**Advantages:**
- Fewer server-side endpoints.
- The command path is visible in the frontend.

**Drawbacks:**
- The private command key would reach the browser.
- The browser becomes part of the TCB and the key is exposed to XSS/devtools.
- It contradicts the “browser is not trusted” model.

**Discarded because:** signing stays in the bridge/CLI.

## Consequences

### Positive

- Fast to build and easy to run locally.
- WebSocket gives a live event log.
- The CLI keeps the demo testable without a browser.
- The browser never holds private keys.
- One place for signing and attestation verification.

### Negative

- The host signer is part of the demo TCB; if it is compromised, commands and images can be signed with test keys.
- The dashboard is not hardened for public exposure.
- A Python service adds one more process to the demo.
- The dashboard must show more state (S/NS, HW ID, encryption, IAK, measurements), so B04 grows.

### Neutral

- The static frontend can later be replaced without changing the device contract.
- The API contract is stable across the CLI and the dashboard.

## Complexity and review

| Change | Complexity | Review | Model |
| :--- | :--- | :--- | :--- |
| Bridge signing and key custody | Medium-high | Key handling, process isolation, no browser keys; human | Advanced |
| Host API and event stream | Medium | Contract, error paths, localhost binding; human | Advanced |
| Dashboard state and panels | Medium | S/NS slots, HW ID, attestation, log; visual review | Standard |
| Attestation verifier integration | Medium | IAK public key, expected measurements, gate; human | Advanced |

**Handoff rule:** B03 (bridge/signing) and the verifier integration are security-sensitive; use the most capable model and review the key handling by hand. The dashboard presentation can use a standard model.

## Implementation notes

### API

| Endpoint | Function |
| :--- | :--- |
| `GET /api/state` | Boot, S/NS slots, hardware ID, attestation, counters |
| `POST /api/command` | Sign and send a command (server-side key) |
| `POST /api/ota` | Serve or upload a pre-signed S/NS image |
| `POST /api/attest` | Request and verify the token |
| `POST /api/reset` | Reset the ECU |
| `WS /api/ws` | Live events and logs |

### Key custody

- The bridge/CLI holds the demo command key and the image-signing keys.
- Image signing and encryption happen in scripts/CLI; the dashboard only serves the artifacts.
- The browser never receives private keys or ITS content.
- The IAK public key and expected measurements live in the verifier configuration.
- Production would move the private keys to an HSM and the verifier to the backend.

### Dashboard

- Header: boot chain, active S/NS versions, hardware ID, attestation status.
- Command panel: signed command, reason, latency, flow.
- OTA panel: two components, version, security counter, state, HW ID result, encryption status.
- Attestation panel: instance ID, implementation ID, boot seed, nonce, S/NS measurements, lifecycle, gate status.
- Event log: source (`BL2`, `TFM`, `NS`, `HOST`), result, detail; label trust.
- Attack console: replay, forgery, secure read, corrupt OTA, downgrade, wrong HW ID, malformed TLV, wrong KEK, wrong IAK, wrong nonce, wrong measurements, gate bypass.

### Exposure

- Bind to `127.0.0.1` by default.
- Do not expose the QEMU monitor or a shell.
- A public deployment needs authentication, rate limiting and a sandbox; it is not v1.

## References

- PDR-002, ADR-003, ADR-005, ADR-006 and ADR-008.
- The host/dashboard design in the project definition.

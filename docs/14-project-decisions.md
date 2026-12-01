# 14 — Project decisions

> Public document. Records decisions that are important but **not architectural**.
> Architecture decisions live in [`docs/adr/`](adr/README.md); these are **PDRs** (Project Decision Records).

## Why PDRs

An **ADR** is for a decision that changes the architecture: structure, quality attributes, dependencies, interfaces or construction techniques. A **PDR** records a product, process, legal or scope decision that matters but does not change the architecture. Keeping them separate keeps the ADR index focused and avoids using architecture records for branding, delivery or licensing.

PDRs use the same discipline as ADRs (context, alternatives, consequences) with a lighter format. They are numbered sequentially and never renumbered.

## Index

| PDR | Decision | Status | Date |
| :--- | :--- | :--- | :--- |
| [PDR-001](#pdr-001-name-and-identity) | Name and identity: TrustECU | Accepted | 2026-11-27 |
| [PDR-002](#pdr-002-demo-delivery) | Demo delivery: local `make demo` plus video | Accepted | 2026-11-27 |
| [PDR-003](#pdr-003-documentation-language) | Documentation language: public English, internal Spanish | Accepted | 2026-11-27 |
| [PDR-004](#pdr-004-license) | License: Apache-2.0 | Accepted | 2026-11-27 |
| [PDR-005](#pdr-005-non-conformance-and-exclusions) | Declared non-conformance and exclusions | Accepted | 2026-11-27 |

## PDR-001: Name and identity

- **Status:** Accepted
- **Date:** 2026-11-27
- **Decision makers:** Francisco Torres

### Context

The project needs a name that is short, pronounceable, searchable and connected to its domain. It must not collide with a well-known project and must work as a repository, package and demo title. The subtitle should describe the scope without turning the name into a sentence.

### Decision

We will name the project **TrustECU** and the repository **`trustecu`**. The subtitle is **Trusted Vehicle Gateway**.

### Alternatives considered

- **`trusted-vehicle-gateway`** — descriptive, but long and generic.
- **`trustgate`** — short, but many existing repositories use it.
- **`zonegate` / `tzgate`** — short, but jargon and ambiguous.
- **`vaultecu`, `trustaxle`, `gaterot`** — available, but less direct.

`TrustECU` communicates the idea with fewer explanations: trust (TrustZone/TF-M) plus ECU.

### Consequences

- **Positive:** short, unique, easy to pronounce; works as repository, package and demo title.
- **Negative:** name and trademark availability are not guaranteed; a name search is not a trademark search.
- **Neutral:** the subtitle carries the descriptive burden.

### References

- Original decision D-012 in the project definition.
- GitHub repository search, 2026-11-27.

## PDR-002: Demo delivery

- **Status:** Accepted
- **Date:** 2026-11-27
- **Decision makers:** Francisco Torres

### Context

A public, always-on demo adds operational work: one QEMU per session, a serial bridge, reset, rate limiting, isolation and a watchdog. A local demo plus a recorded video is more reliable and keeps the scope on the security properties. A public instance is still valuable as an extension.

### Decision

We will deliver a **local `make demo`** (QEMU + bridge + dashboard + attack scripts) and a **3–5 minute video**. A public instance is a stretch goal, not a v1 requirement.

### Alternatives considered

- **Public single instance** — a shareable URL, but operations and a single point of failure.
- **Public ephemeral instance** — isolated sessions, but three to five extra days.
- **Video only** — reliable, but not interactive and weaker reproducibility.

### Consequences

- **Positive:** reliable demo in a controlled environment; the video is the fallback.
- **Negative:** no public URL in v1; the viewer needs Docker to run it locally.
- **Neutral:** a public instance can be added later without changing the firmware.

### References

- ADR-007 (host tooling) and ADR-008 (provisioning and limits).

## PDR-003: Documentation language

- **Status:** Accepted
- **Date:** 2026-11-27
- **Decision makers:** Francisco Torres

### Context

The project has two audiences. Public readers need a clear English entry point: README, architecture, threat model, ADRs, PDRs, demo script and changelog. The maintainer needs a working language for the brief, the plan, the progress log and the agent instructions. Mixing both in the same document produces half-translated pages and inconsistent terminology.

### Decision

We will write **public documentation in English** and **internal documentation in Spanish**. Code, comments, commit messages, branch names and tags are in English. The public/internal split is documented in the private development repository.

The private development repository keeps internal documents in Spanish
(`AGENTS.md`, the project brief, the block plan, the progress log, the
engineering handbook, the agent workflow, the parallel-execution notes, the
technical review, the docs index and the templates); they are not part of the
public tree.

### Alternatives considered

- **Everything in Spanish** — less work, but smaller public reach.
- **Everything in English** — maximum consistency, but more friction for daily planning.

### Consequences

- **Positive:** public documents are coherent and reviewable by a global audience; internal documents stay fast.
- **Negative:** public documents must be translated and kept in sync.
- **Neutral:** ADRs and PDRs are public and in English, even when the discussion happens in Spanish.

### References

- the internal docs map (private development repository).

## PDR-004: License

- **Status:** Accepted
- **Date:** 2026-11-27
- **Decision makers:** Francisco Torres

### Context

The repository will be public. The license must allow reuse, modification and commercial use, and it should include a patent grant, because the project touches security and embedded techniques. It must be compatible with the dependencies: TF-M (BSD-3-Clause), MCUboot (Apache-2.0), QEMU (GPL-2.0, used as a tool) and Python libraries.

### Decision

We will license the project under **Apache-2.0**. Source files will carry an SPDX identifier where practical, and the repository will include the full `LICENSE` text and a notice for third-party components.

### Alternatives considered

- **MIT** — shorter and simpler, but no explicit patent grant.
- **GPL-3.0** — strong copyleft, but can discourage reuse in products.
- **No license** — the code is not legally reusable and it contradicts the goal of a public reference implementation.

### Consequences

- **Positive:** permissive reuse, including commercial use; explicit patent grant; compatible with the main dependencies.
- **Negative:** notice and attribution obligations; the license does not guarantee trademark rights.
- **Neutral:** the project can still be forked and redistributed.

### References

- Apache License 2.0.
- TF-M (BSD-3-Clause) and MCUboot (Apache-2.0) licenses.

## PDR-005: Non-conformance and exclusions

- **Status:** Accepted
- **Date:** 2026-11-27
- **Decision makers:** Francisco Torres

### Context

Security projects attract overclaiming. This project uses UDS `0x29` as a framing for an ECDSA proof of ownership, runs on QEMU and does not implement a production PKI, a hardware root of trust or a certified process. It must say so explicitly, or the demo becomes misleading.

The relevant standards are ISO 14229-1 (UDS), UN R155 (vehicle cybersecurity management), ISO/SAE 21434 (cybersecurity engineering) and ISO 26262 (functional safety). None of them is satisfied by this repository.

### Decision

We will declare **non-conformance and exclusions** in the README, the architecture document and the threat model:

- UDS `0x29` is a **subset inspired by** the proof-of-ownership flow, not an ISO 14229-1 conformant implementation.
- No UN R155, ISO/SAE 21434 or ISO 26262 certification.
- No physical, side-channel or fault-injection resistance.
- No real CAN/Ethernet/radio.
- No production PKI, HSM or key provisioning.
- No compatibility with any vendor's proprietary ECU or software.
- QEMU is not a hardware fidelity claim; BL1, eFUSE, lifecycle and debug authentication are absent.

### Alternatives considered

- **Claim conformance** — stronger marketing, but false and easy to disprove.
- **Stay vague** — avoids uncomfortable details, but the reader assumes more than the project does.
- **Certify the project** — a real compliance story, but out of scope.

### Consequences

- **Positive:** credible, defensible claims; the reviewer can focus on what is actually demonstrated.
- **Negative:** some readers may see the project as less ambitious; the limits must be repeated in several places.
- **Neutral:** the project can grow into some of these areas later.

### References

- ISO 14229-1:2020.
- UN R155 and ISO/SAE 21434 (scope references only).
- ADR-004, ADR-005, ADR-006 and ADR-008.

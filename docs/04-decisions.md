# 04 — Decisions

> Public document. Architecture decisions are recorded as **ADRs** in `docs/adr/`.
> Product, process, legal and scope decisions are recorded as **PDRs** in [`docs/14-project-decisions.md`](14-project-decisions.md).

## 1. ADR or PDR?

| Question | ADR | PDR |
| :--- | :---: | :---: |
| Does it change the architecture (structure, quality attributes, dependencies, interfaces, construction techniques)? | Yes | No |
| Is it expensive or impossible to reverse? | Usually | Sometimes |
| Does it affect several components or a public contract? | Usually | Rarely |
| Is it product, branding, delivery, legal, documentation or scope? | No | Yes |
| Example | Secure environment, OTA, API | Name, license, demo delivery |

An ADR is not a general decision log. A name, a license or a demo format can be important, but they are not architecture. Mixing them dilutes the ADR index and invites the question “why is this an ADR?”.

## 2. ADR process

An ADR captures the context, the decision, the alternatives and the consequences. It is the memory of **why** the system is the way it is, not a design tutorial.

Write an ADR when the decision:

- changes the structure, quality attributes, dependencies or interfaces;
- introduces a critical dependency or a security property;
- resolves a trade-off that someone will question later.

Do not write an ADR for local, reversible implementation details, style rules, routine tasks or product/process decisions.

### Lifecycle

| Status | Meaning |
| :--- | :--- |
| **Proposed** | Discussed and drafted; not yet accepted. |
| **Accepted** | Decided and implemented (or in implementation). |
| **Deprecated** | No longer recommended, not yet replaced. |
| **Superseded by ADR-NNN** | Replaced by a newer ADR. |

Rules:

- An accepted ADR is not rewritten; create a new one and mark the old one as superseded.
- Numbers are sequential and never reused.
- The date is the decision date, not the last edit.
- The index is updated in the same commit.

## 3. ADR index

| ADR | Decision | Status | Date |
| :--- | :--- | :--- | :--- |
| [ADR-001](adr/adr-001-platform-qemu-an521.md) | Target platform: QEMU AN521 with TF-M v2.3.1-LTS | Accepted | 2026-11-27 |
| [ADR-002](adr/adr-002-secure-environment.md) | Secure environment: TF-M, bare-metal NS, isolation L2 with L1 fallback | Accepted | 2026-11-27 |
| [ADR-003](adr/adr-003-vehicle-policy-api.md) | `vehicle_policy` API and secure execution | Accepted | 2026-11-27 |
| [ADR-004](adr/adr-004-command-authentication.md) | Command authentication: ECDSA mapped to UDS 0x29 | Accepted | 2026-11-27 |
| [ADR-005](adr/adr-005-ota-fwu.md) | OTA: PSA FWU 1.0 with separate images, HW ID and NS encryption | Accepted | 2026-11-27 |
| [ADR-006](adr/adr-006-attestation.md) | Attestation: custom IAK and measured boot claims | Accepted | 2026-11-27 |
| [ADR-007](adr/adr-007-host-dashboard.md) | Host tooling: FastAPI, static dashboard and bridge | Accepted | 2026-11-27 |
| [ADR-008](adr/adr-008-provisioning-and-limits.md) | Key provisioning and simulation limits | Accepted | 2026-11-27 |
| [ADR-009](adr/adr-009-challenge-response.md) | UDS 0x29 challenge-response extension | Accepted | 2026-11-27 |
| [ADR-010](adr/adr-010-attestation-gate.md) | Attestation gate: host-side, fail-closed | Accepted | 2026-11-27 |
| [ADR-011](adr/adr-011-challenge-response-api.md) | Challenge-response API (B10) | Accepted | 2026-11-28 |
| [ADR-012](adr/adr-012-hardware-id-tlv.md) | Hardware ID TLV (B11) | Accepted | 2026-11-29 |
| [ADR-013](adr/adr-013-ns-image-encryption.md) | Non-secure image encryption (B12) | Accepted | 2026-11-29 |
| [ADR-014](adr/adr-014-custom-iak-provisioning.md) | Custom IAK provisioning (B13) | Accepted | 2026-11-30 |

## 4. PDR index

| PDR | Decision | Status | Date |
| :--- | :--- | :--- | :--- |
| [PDR-001](14-project-decisions.md#pdr-001-name-and-identity) | Name and identity: TrustECU | Accepted | 2026-11-27 |
| [PDR-002](14-project-decisions.md#pdr-002-demo-delivery) | Demo delivery: local `make demo` plus video | Accepted | 2026-11-27 |
| [PDR-003](14-project-decisions.md#pdr-003-documentation-language) | Documentation language: public English, internal Spanish | Accepted | 2026-11-27 |
| [PDR-004](14-project-decisions.md#pdr-004-license) | License: Apache-2.0 | Accepted | 2026-11-27 |
| [PDR-005](14-project-decisions.md#pdr-005-non-conformance-and-exclusions) | Declared non-conformance and exclusions | Accepted | 2026-11-27 |

PDRs use the same discipline as ADRs (context, alternatives, consequences) with a lighter format. They are not architecture decisions and are not counted as ADRs.

## 5. Decision log mapping

Some paths below point to internal documents kept in the private development
repository; they are recorded here for traceability and are not part of the
public tree.

| Original ID | Decision | Where it lives |
| :--- | :--- | :--- |
| D-001 | Scope | `docs/00-project-brief.md`, `docs/02-plan.md` |
| D-002 | Story and client | `README.md`, `docs/00-project-brief.md` |
| D-003 | Platform | ADR-001 |
| D-004 | Non-secure runtime | ADR-002 |
| D-005 | Isolation level | ADR-002 |
| D-006 | `vehicle_policy` API | ADR-003 |
| D-007 | UDS authentication | ADR-004 |
| D-008 | OTA mechanism | ADR-005 |
| D-009 | Attestation | ADR-006 |
| D-010 | Dashboard | ADR-007 |
| D-011 | Live demo | PDR-002 |
| D-012 | Name and repository | PDR-001 |
| D-013 | Hardware | ADR-001, ADR-008 |
| D-014 | Documentation set | `docs/README.md`, `docs/02-plan.md` |
| D-015 | Time and capacity | `docs/02-plan.md` |
| D-016 | Exclusions | PDR-005 |
| D-017 | Documentation language | PDR-003 |
| D-018 | License | PDR-004 |

## 6. ADR template

Copy `docs/adr/000-template.md` or use:

```markdown
# ADR-NNN — Title

- **Date:** YYYY-MM-DD
- **Status:** Proposed
- **Decision makers:** ...
- **Project context:** ...

## Context

## Decision

## Alternatives considered

### Alternative A — ...

**Advantages:**
- ...

**Drawbacks:**
- ...

**Discarded because:** ...

## Consequences

### Positive
### Negative
### Neutral

## Implementation notes

## References
```

## 7. Review checklist

- [ ] The context explains the force, not the solution.
- [ ] The decision is one or two clear paragraphs.
- [ ] There is at least one real alternative with advantages and drawbacks.
- [ ] Negative consequences are written, not hidden.
- [ ] The implementation is viable with the current constraints.
- [ ] The status and date are correct.
- [ ] The index is updated.
- [ ] The human accepted the decision (do not self-accept).

## 8. Relationship with other documents

| Document | Relationship |
| :--- | :--- |
| `docs/01-architecture.md` | Summarizes the architecture decisions and links to the ADRs. |
| `docs/02-plan.md` | Blocks implement or validate decisions. |
| `docs/03-progress-log.md` | Records when a decision was taken and why. |
| `docs/14-project-decisions.md` | Records product, process, legal and scope decisions. |
| `CHANGELOG.md` | Only if the decision changes visible behavior. |

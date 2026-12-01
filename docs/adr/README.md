# Architecture Decision Records

This directory contains the project's Architecture Decision Records (ADRs).

- Process and conventions: [`docs/04-decisions.md`](../04-decisions.md)
- Product, process, legal and scope decisions: [`docs/14-project-decisions.md`](../14-project-decisions.md)
- Template: `000-template.md` (internal, not published)

## Index

| ADR | Decision | Status | Date |
| :--- | :--- | :--- | :--- |
| [ADR-001](adr-001-platform-qemu-an521.md) | Target platform: QEMU AN521 with TF-M v2.3.1-LTS | Accepted | 2026-11-27 |
| [ADR-002](adr-002-secure-environment.md) | Secure environment: TF-M, bare-metal NS, isolation L2 with L1 fallback | Accepted | 2026-11-27 |
| [ADR-003](adr-003-vehicle-policy-api.md) | `vehicle_policy` API and secure execution | Accepted | 2026-11-27 |
| [ADR-004](adr-004-command-authentication.md) | Command authentication: ECDSA mapped to UDS 0x29 | Accepted | 2026-11-27 |
| [ADR-005](adr-005-ota-fwu.md) | OTA: PSA FWU 1.0 with separate images, HW ID and NS encryption | Accepted | 2026-11-27 |
| [ADR-006](adr-006-attestation.md) | Attestation: custom IAK and measured boot claims | Accepted | 2026-11-27 |
| [ADR-007](adr-007-host-dashboard.md) | Host tooling: FastAPI, static dashboard and bridge | Accepted | 2026-11-27 |
| [ADR-008](adr-008-provisioning-and-limits.md) | Key provisioning and simulation limits | Accepted | 2026-11-27 |
| [ADR-009](adr-009-challenge-response.md) | UDS 0x29 challenge-response extension | Accepted | 2026-11-27 |
| [ADR-010](adr-010-attestation-gate.md) | Attestation gate: host-side, fail-closed | Accepted | 2026-11-27 |
| [ADR-011](adr-011-challenge-response-api.md) | Challenge-response API (B10) | Accepted | 2026-11-28 |
| [ADR-012](adr-012-hardware-id-tlv.md) | Hardware ID TLV (B11) | Accepted | 2026-11-29 |
| [ADR-013](adr-013-ns-image-encryption.md) | Non-secure image encryption (B12) | Accepted | 2026-11-29 |
| [ADR-014](adr-014-custom-iak-provisioning.md) | Custom IAK provisioning (B13) | Accepted | 2026-11-30 |

> Add one row per ADR. Do not renumber. Superseded ADRs stay in the table.
> A decision that is not architectural belongs in `docs/14-project-decisions.md`, not here.

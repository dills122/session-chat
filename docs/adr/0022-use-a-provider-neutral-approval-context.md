# ADR 0022: Use a provider-neutral, non-authorizing approval context

Status: accepted; Phase 1 approval seam implemented

Date: 2026-08-20

Numbering note: this record was originally introduced as a second ADR 0015 and
was renumbered to ADR 0022 without changing the accepted decision.

## Context

Headless clients and UI need common approval presentation across capabilities,
GitHub, credentials and future providers. Importing provider proof or MLS types
collapses admission boundaries. Erased, detachable or reconstructible proofs
risk authorizing substituted KeyPackages contrary to ADR 0009.

## Decision

Keep `session-admission` implementation-free with three public contracts.

- Structurally validated, display-only `ApprovalContext` with verified method,
  invitation ID, join-request ID, canonical KeyPackage reference and request
  expiry. Redact IDs and reference from `Debug`. No proof or bearer authority.
- `ApprovalDecision` input with explicit `Approve` and `Reject`.
- Object-safe `PendingAdmission` returning that context.

Neither context copies nor decisions authorize membership.
`admission-capability` implements observation and consumes the original pending
value with exact verified KeyPackage, replay and invitation reservations and
proof provenance. Keep verified, approved, prepared and committed values
concrete and linear.

Forbid network-loaded plugins, generic parsed-package extraction and universal
membership factories. Independently specify and test future providers' binding
and one-shot ownership before integration.

## Consequences and limits

`sessionctl` and UI share bounded presentation without equating evidence.
Providers retain verification, replay, release, approval consumption and
membership preparation. Only secret capability is implemented. Require reviewed
providers and evidence before adding variants.

Headless SQLCipher reloads approval/replay without durable provider proof or
live membership authority. Phase 1 left human UX and policy evaluation open.
[ADR 0038](0038-interactive-fast-terminal.md) subsequently added terminal
approval.

## Alternatives considered

### Return a normalized cloneable `VerifiedAdmission`

Rejected. Normalization loses exact provider ownership and reservation
authority.

### Put provider-specific proof details in the UI contract

Rejected. Coupling risks leaking proofs or tokens through display, logging and
telemetry.

### Define a universal membership factory now

Deferred. One implementation cannot establish common provider or persistence
semantics.

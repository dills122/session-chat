# ADR 0016: Use a session-scoped sealed-vault contract

Status: accepted; deterministic lifecycle, unlock orchestration, and opaque-inbox conformance implemented

Date: 2026-08-20

## Context

Client-owned invitation, mailbox, MLS and session secrets need protection during
lock and delayed platform events. Vault research favored sealing per session
over whole-store wrapping or portable recovery to narrow exposure while
accepting bounded opaque traffic. One macOS SQLCipher spike suggested
transaction feasibility only.

## Decision

Model one exact session through generation-bound linear transitions.

```text
Sealed -> Unlocking -> Open(session) -> Relocking -> Sealed
```

- Stale unlock/relock completions leave current state unchanged. Explicit lock,
  idle timeout, screen lock, sleep, logout or exit immediately restore `Sealed`
  and drop unsealed test keys.
- While sealed or transitioning, deny decryption, signing, admission,
  receive-capability reads, acknowledgement, rotation and MLS mutation before
  execution.
- Every state accepts only pre-bounded canonical `OpaqueEnvelope` inbox appends
  within count, byte and lifetime limits. Import requires exact open session and
  vault generation. Completion removes only that insertion generation without
  remote acknowledgement rights.
- UI has no vault/membership authority. Expose narrow commands without generic
  keys or database access.

In deterministic `session-storage`, ADR 0020 binds one non-cloneable request to
vault, session, generation and minimum policy. Lifecycle independently accepts
or discards bounded provider results. Clock and protector are test-only. No
durable user data, network or UI.

## Required future gates

Before any user-facing or durability claim:

- select and review an encrypted transactional store through a separate ADR;
- prove inviter-local MLS/invitation/replay/approval/Welcome-outbox atomicity
  through the actual MLS persistence call;
- separately prove joiner-local joined-state persistence and one-time
  KeyPackage deletion;
- measure platform-specific device binding, user presence, screen-lock,
  biometric-change, backup, and unlock-sharing behavior;
- test close, crash, disk-full, truncation, migration, rekey, backup, and
  deletion behavior; and
- select or explicitly defer a monotonic rollback anchor. Encryption at rest
  alone is not rollback resistance.

## Consequences

Use a testable capability matrix beyond `is_locked`. Opaque receipt leaves MLS
and mailbox rights sealed. Persist additional lifecycle/key metadata
transactionally. Without proven fresh user presence, expose weaker named
protection or fail closed. Portable recovery introduces offline guessing and
device continuity risks.

## Alternatives considered

### Whole-store device wrapping

Fallback if scoping defeats atomicity or narrow UI access. Opening exposes all
sessions.

### Portable passphrase recovery

Deferred pending single-device evidence and separate recovery/continuity
decision.

### Select SQLCipher in this decision

Rejected pending cross-platform builds, dependency review, lifecycle faults,
real MLS integration and platform-vault tests.

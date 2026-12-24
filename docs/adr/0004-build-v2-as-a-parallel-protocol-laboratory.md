# ADR 0004: Build v2 as a parallel capability-first protocol laboratory

Status: accepted for Phase 1 scope; source-tree coexistence superseded by ADR 0006; persistence acceptance split by ADR 0029

Date: 2026-08-16

## Context

Layer separation, threat modeling, GitHub/capability/credential designs and the
sealed invitation-provider spike made a direct test worthwhile. Can two people
establish disposable end-to-end encryption independently of GitHub, mailbox
services, GUIs and production networks? More research would delay evidence.
Rewriting Angular/NestJS in place would inherit JWT, Socket.IO, Redis and wire
assumptions.

## Decision

Start a capability-only, two-person, headless Rust laboratory in memory without
external services. The original plan prohibited moving or removing legacy code
until encrypted end-to-end success. ADR 0006 superseded
coexistence and timing. Scope and acceptance still apply with [ADR
0029](0029-split-phase-one-crash-atomicity-from-rollback-resistance.md).

Prerequisites for implementation (separate actions from this decision) were to
land the reviewed design and spike, tag the last unchanged legacy baseline
`legacy-v1` or equivalent, and branch off `master` for v2.

## Initial workspace

Introduce crates incrementally. Each commit must run and preserve ownership.

- `crates/session-protocol` owns canonical versioned wire objects and limits.
- `crates/session-core` owns invitation, join, approval, membership and session
  state machines.
- `crates/session-crypto-mls` adapts MLS and protected persistence.
- `crates/session-admission` defines proof verification and session-key binding.
- `crates/admission-capability` admits via single-use secret capability.
- `crates/session-transport` delivers only opaque envelopes.
- `crates/transport-memory` tests deterministic loss, duplication, reordering
  and replay.
- `apps/sessionctl` runs complete headless flows offline.

## First complete flow

1. Alice creates a bounded, expiring, single-use capability invitation.
2. Bob opens it, generates a fresh session member key and sends an encrypted
   join proof bound to both.
3. Alice validates and explicitly approves Bob, creates or advances the MLS
   group and sends Welcome.
4. Both exchange encrypted application messages over memory transport.
5. Alice removes Bob and advances the epoch. Bob cannot decrypt new messages.

## Milestone acceptance evidence

The [closeout ledger](../evidence/phase1-closeout.md) must map every criterion
to passing evidence or a superseding ADR. ADR 0029 requires application-crash
atomicity now and stale-snapshot resistance later.

<!-- phase1-acceptance-criteria:start -->
- `P1-INVITATION-PUBLIC-SECRECY` — A copied public invitation does not disclose or derive a session/group key.
- `P1-INVITATION-FAIL-CLOSED` — Invalid, expired, consumed, and replayed invitations fail closed.
- `P1-JOIN-PROOF-BINDING` — A join proof cannot be rebound to another invitation or proposed member key.
- `P1-TRANSPORT-OPAQUE` — Transport code sees opaque, bounded envelopes rather than plaintext messages.
- `P1-MLS-CONVERGENCE` — Two independent clients converge on the expected MLS group and epoch state.
- `P1-CAPTURE-SECRECY` — Captured envelopes contain no plaintext, raw bearer capability, or group key material.
- `P1-DELIVERY-ADVERSE` — Duplicate and reordered delivery is safe and deterministic.
- `P1-MLS-PAST-SECRECY` — A newly admitted member cannot decrypt application messages from an earlier epoch.
- `P1-MLS-FUTURE-SECRECY` — A removed member cannot decrypt application messages from a later epoch.
- `P1-STATE-CRASH-ATOMICITY` — Serialized state restores after application crashes without accepting a partially committed protocol transition.
- `P1-STATE-STALE-SNAPSHOT` — Restored state rejects a valid but older snapshot through a rollback anchor.
- `P1-DIAGNOSTIC-SECRECY` — Logs and errors contain no plaintext, secret capability, or key material.
<!-- phase1-acceptance-criteria:end -->

Where feasible, parsers and state machines should add property tests or fuzz
targets in addition to example-based tests.

## Research allowed inside the slice

Research only milestone blockers.

1. Choose reviewed MLS, provider, suite and persistence, avoiding unreleased
   APIs, experimental extensions and sensitive debug output.
2. Require deterministic versioned canonical invitation and envelope encodings
   rejecting ambiguity and alternate representations.
3. Choose maintained RFC 9180 HPKE for pre-membership objects. Forbid custom
   constructions.

Record consequential choices, exact versions, features, trust assumptions and
upgrade/removal conditions in ADRs. Keep other research in
`docs/RESEARCH_BACKLOG.md`.

## Excluded from Phase 1

Design interfaces for later integration. Exclude GitHub and identity bridges,
SSI, DIDs, verifiable credentials, wallets, OpenID4VP, deployed sealed
invitation providers, Iroh, relays, Docker deployment, Katzenpost and production
mixnets, Tauri or Angular v2, attachments, large groups, multi-device state and
recovery.

## Integration order after the milestone

The original sequence added one variable at a time after the memory slice.
See the [roadmap](../ROADMAP_V2.md) for current priorities.

1. GitHub admission through the same admission interface
2. sealed first-contact mailbox and invitation-provider integration
3. fast direct/relay transport
4. desktop UI around the proven core
5. private mixnet transport with fail-closed behavior
6. credential/SSI admission at an interoperable presentation boundary

Each step must retain capability admission and deterministic memory-transport
tests as the control path.

## Consequences

This small implementation tests key invariants while retaining legacy UX and
migration references outside v2 security. The original plan tolerated
duplication until encrypted two-person success and passing negative tests
justified cleanup. See ADR 0006 for revised timing.

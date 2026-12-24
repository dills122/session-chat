# Local transport baseline evidence

Date: 2026-08-20

Repository baseline: `8b2860453d997de73806659a69c023de7abb04cb`

Status: historical baseline for transport stabilization Tasks 1 and 2.
Gaps indicate missing evidence, without implying failure. See the
[Phase 1 matrix](phase1-closeout.md) and [current transport scope](../TRANSPORTS.md).

## Scope

Historical behavior in `session-protocol`, `session-transport` and
`session-inviter-transaction` before generalization. Preserve local Welcome
guarantees without inferring durability, networking, anonymity or production
readiness.

## Implemented evidence

- `OpaqueEnvelope` required deterministic CBOR, 64 KiB outer and 60 KiB
  ciphertext limits. Transport re-encoded for idempotency.
- ADR 0014's `LocalWelcomeDepositEndpoint` carried only local instance, mailbox,
  deposit capability, profile and expiry. `LocalWelcomeReceiveCapability`
  omitted `Clone`, `Debug` and `Display`.
  `LocalWelcomeAcknowledgementCapability` remained distinct from receive and
  `DeliveryId`. Zeroize owned secrets and retain only domain-separated
  commitments.
- Identical envelope ID and canonical bytes returned original `DeliveryId` even
  after acknowledgement. Coarsely reject competing deposits. Repeated
  exact-authority acknowledgement never restored ciphertext. Before mutation
  bound mailbox count/lifetime, envelope lifetime, size and depth (one).
- Inviter memory modeled atomic invitation consumption, replay, approval, MLS
  snapshot and Welcome outbox plus pending work, bounded attempts, lease expiry,
  exact completion and ambiguous-commit recovery. No disk, rollback or live
  transport evidence.

## Explicit gaps for the generalized contract

The baseline left these needs open.

- Closed `TransportProfileId` separate from local `AdapterId`, reusable
  `CanonicalEnvelope`, bounded operations, retry advice, normalized errors and
  diagnostics.
- Common deposit/poll/acknowledge trait, neutral capability representation and
  issuance, queues, pagination, cursors, waits and acknowledgement batches.
- Manifests, profile binding, scoped network authority, adverse scheduling,
  shared conformance, coordinator/outbox port integration and durable or network
  evidence.

## Retained tests

`crates/session-transport/tests/local_welcome_mailbox.rs` covers separate
rights, exact retries before/after acknowledgement, conflicts without
replacement, foreign/expired rejection and pre-mutation bounds.

`crates/session-inviter-transaction/tests/conformance.rs` verifies reservation
alone after pre-commit faults, exact recovery after lost response, membership
despite delivery failure or lease expiry and rejection of conflicting retries,
stale generations and capacity/attempt overflow.

## Next implementation gate

Introduce bounded non-network values first without changing local API. Require
compilation and negative tests before stabilizing capability representation and
dispatch.

## First follow-up increment

`crates/session-transport/src/contract.rs` closed only profile/adapter ID,
canonical-envelope, operation-budget, retry-advice and context-free error gaps.
Seven focused tests plus compile-fail `CanonicalEnvelope` Debug evidence
complemented five unchanged passing mailbox tests. See [ADR
0015](../adr/0015-bind-transport-adapters-to-versioned-profiles.md) for
subsequent increments.

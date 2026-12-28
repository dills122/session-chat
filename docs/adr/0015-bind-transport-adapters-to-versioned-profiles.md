# ADR 0015: Bind transport adapters to versioned profiles

Status: accepted; generalized dispatch/lifecycle, memory conformance, and first LocalV1 binding slice implemented; exception for
public cards proposed in [ADR 0044](0044-require-tor-and-separate-mailboxes-per-direction.md), not in force

Date: 2026-08-20

## Context

ADRs 0001 and 0010 separate opaque delivery and mailbox rights. The illustrative
`EnvelopeTransport` and local Welcome adapter leave retries, capability
evaluation and downgrade prevention open across direct, onion, mixnet,
asynchronous and disruption-tolerant networks. Iroh, Tor/Arti, SimpleX SMP,
Katzenpost, Nym, Veilid and Reticulum offer different properties. Adapter names
cannot define privacy. Fallback during disruption can expose peers and
relationships.

## Decision

Version envelope delivery in `session-transport` per
[`docs/specs/TRANSPORT_ABSTRACTION_V1.md`](../specs/TRANSPORT_ABSTRACTION_V1.md).
Expose only canonical bounded envelopes and right-specific capabilities to core.

- `TransportProfileId` names reviewed semantics and egress. `AdapterId`
  identifies local implementation. Before I/O the binder validates and records
  the selected adapter/configuration for one locally authorized profile.
- The owner-local transaction store owns durable outbox, idempotency keys,
  leases and commit recovery. Coordinator executes leases, enforcing expiry,
  polling, acknowledgement scheduling and total retry policy.
- Separate receive-state ownership atomically commits canonical retention or
  deduplication, bound cursor progress and exact acknowledgement intents.
  Adapters perform bounded operations under explicit network/mailbox authority
  without commit rights.

Assume unordered duplicates, loss, omission, arbitrary delay, expiry and
unavailability even on stronger adapters. Bound attempts while eligible. Never
assume eventual delivery. Adapters cannot choose or negotiate alternate
profiles. Forbid fallback lists. Multipath requires separately named/versioned
profiles, compliant paths and tested correlation/failure behavior.

Production requires a profile-scoped network broker or isolated process/OS
egress boundary. Declarations cannot prove privacy. Private profiles need packet
captures and egress-denial evidence.

Use static dispatch with three associated authority types and standard futures
for runtime-independent deterministic mocks. Later select reviewed providers via
closed local enum. `DispatchControl` separates monotonic deadlines, fallible
Unix wall time and cooperative cancellation. Report `Cancelled` before entry or
after provider boundaries when cancelled. Dropping pending futures must stop
further adapter-owned local work. Remote deposits may already have committed.
Preserve exact retry identity and owner-store recovery.

Require separate acknowledgement authority over bounded exact ID sets. Keep
private receipt handles there or in protected adapter state. Neither cursors nor
IDs authorize deletion or rotation. Reusable issuance returns four distinct
rights bound to one generation. Require separate rotation authority, exact
predecessor and idempotent rotation ID. Exclude stale/competing state from
successors.

Fresh generations start cursorless. Persisted continuation requires exact
profile, configuration fingerprint, continuity ID, generation, receive-scope
fingerprint, cursor schema, provider-state epoch, owner revision, checkpoint
position, cursor bytes and expiry. Later loss/invalidation requires
owner-committed compare-and-swap resynchronization before cursorless polling.

Before use, reusable providers declare one nonlocal profile, cursor
persistence/schema, unique generations, compare-and-swap rotation, maximum
routine drain, exact-set acknowledgement and external atomic receive ownership
without secrets. Validate issuance request and returned schema against
declaration, rejecting expired requests at observed wall time. Check rotation
predecessor profile/schema and bounded drain against expected declaration and
explicit wall time. LocalV1 lacks cursors and rotation. Reject its lifecycle
declarations, issue requests and cursor bindings. Declarations cannot enable
nonlocal binding.

## Alternatives considered

### One trait implemented directly by every network library

Rejected. Adapter-specific retries, fallback, errors, cursors and background
networking obstruct consistent budgets and policy.

### Use adapter names as transport profiles

Rejected. Deployments, observers, operators, egress and guarantees vary by
configuration. Profiles may admit multiple adapters.

### Capability flags and runtime permission enums

Rejected under ADR 0010. Manifests describe operations without granting typed
deposit, receive, acknowledgement or rotation rights.

### Automatic ordered fallback

Rejected under ADR 0003. Disruption may expose metadata. Changing profiles
requires separate explicit user approval.

### Expose path and mailbox subtraits to the protocol core

Rejected. Routing and queues may integrate or require separate
store-and-forward. Compose internally behind one envelope contract.

## Consequences

Retain local Welcome evidence. Require generalized memory conformance before
production adapters. The security-sensitive coordinator must never duplicate
durable outbox ownership. Enforce versioned vendor-independent profile policy
and stable redacted errors/observations. Private isolation exceeds Rust typing.
Stronger delivery remains optional. Require manifest, threat-model mapping,
conformance evidence, applicable capture expectations and profile decision per
candidate.

## Adoption gate

Generalize incrementally alongside the local API. Retained values bound
profiles, adapters, canonical envelopes, operations, cursors, polls, deposit
requests, acknowledgement batches and identifier-minimal receipts. Apply these
v1 limits.

- 256 cursor bytes, 64 envelopes and 4 MiB canonical bytes per poll, 60 seconds
  requested wait and 64 delivery IDs per acknowledgement.
- Reject oversized canonical deposits against total operation budget before
  dispatch. Validate batches against requests, rejecting duplicate IDs, excess
  items or aggregate bytes and locally expired envelopes.

Four-right issuance, compare-and-swap rotation and complete cursor binding
support atomic receive commits before acknowledgement scheduling. Poll and batch
carry exact mailbox binding, owner revision, position kind and cursor bytes.
Opaque owner evidence prevents construction and token splicing. Explicit wall
time gates issuance, commit, load, immediate lease and recovery. Reload only
latest matching checkpoints for pagination/restart, including cursorless
successor revisions. Recover only matching committed acknowledgement intents.
Issuance stays provider-specific and statically distinct.

`EnvelopeDelivery` wraps associated material by right with standard futures and
clock/cancellation checkpoints. Wrappers prevent direct substitution despite
inner aliases. Adapters must prevent derivation across rights, validate exact
scope and document cloning/serialization per right. Permit controlled deposit
transfer. Default receive and acknowledgement to non-cloneable.

Memory uses three private types while preserving compatibility tests. Direct
receive and cursorless poll retain live deliveries until exact acknowledgement.
Only expiry removes deliveries during receive. The connected oracle repeats polling before
acknowledgement and checks absence before and after acknowledgement retry.
Memory rejects supplied cursors and omits reusable lifecycle. Require positive,
restart, resynchronization, binding-mismatch, rotation and stale-state fixtures
for the P1-5 deterministic provider. Gate network adapters on provider-wide
adverse controls and conformance.

`RetryAdvice::Never` ends the current attempt budget without establishing
noncommit. Only the coordinator may reconcile ambiguous deposits under fresh
budget, identical idempotency identity and continuing owner eligibility. Forbid
competing operations.

The first binder accepts exactly LocalV1 without networking, fallback lists or
background work. Require coordinator retries. Record only non-secret
adapter/version, configuration fingerprint, enforcement and selection time.
Reserved v1 IDs neither authenticate negotiation nor prove compliance. Require
future wire schema for negotiation and network spike evidence for
broker/isolation choices.

## Sources reviewed

- [Retained technology landscape](../research/TRANSPORT_SECURITY_LANDSCAPE_2026-08-20.md)
- [RFC 9458: Oblivious HTTP](https://www.rfc-editor.org/rfc/rfc9458)
- [Tor onion-service overview](https://community.torproject.org/onion-services/overview/)
- [SimpleX Messaging Protocol](https://github.com/simplex-chat/simplexmq/blob/stable/protocol/simplex-messaging.md)
- [Rust trait dyn compatibility](https://doc.rust-lang.org/1.97.1/reference/items/traits.html#dyn-compatibility)
- [Rust `Future` contract](https://doc.rust-lang.org/1.97.1/std/future/trait.Future.html)
- [Rust `Instant` contract](https://doc.rust-lang.org/1.97.1/std/time/struct.Instant.html)
- [Rust async cancellation guidance](https://rust-lang.github.io/async-book/part-guide/more-async-await.html#cancellation)
- [Google AIP-158 pagination](https://google.aip.dev/158)
- [Amazon SQS message and receipt identifiers](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-queue-message-identifiers.html)
- [Katzenpost specifications](https://katzenpost.network/docs/specs/)
- [Nym network overview](https://nym.com/network)

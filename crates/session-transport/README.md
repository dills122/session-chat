# Session Chat transport

`session-transport` implements ADR 0010's first right-specific delivery adapter:
a bounded, single-process local Welcome mailbox for Phase 1 protocol tests.

It also contains the first additive ADR 0015 contract values. The closed
`TransportProfileId` set fails on unknown versions; `AdapterId` accepts only a
bounded local diagnostic grammar; `CanonicalEnvelope` owns one exact validated
protocol encoding without ordinary debug or clone output; and
`OperationBudget`, `RetryAdvice`, and `TransportFailure` expose finite work and
context-free failure semantics. The next additive values bound opaque cursors,
poll count/bytes/wait, acknowledgement batches, and deposit bytes against one
operation budget. Request and receipt types omit ordinary diagnostics when they
own ciphertext or full identifiers. `ReceiveBatch` validates item count,
aggregate canonical bytes, and local post-receive expiry against its exact poll
request before the result crosses the contract. The narrow provider-neutral
`EnvelopeTransport` compatibility trait and the generalized `EnvelopeDelivery`
dispatch trait both keep deposit, receive, and acknowledgement operations
distinct instead of erasing them into generic credentials. The generalized
trait adds provider-neutral outer right wrappers, so an already-issued wrapper
cannot directly occupy another operation position even if inner provider types
alias. This positional check is not an issuance proof: each adapter must still
ensure one right cannot derive another, validate exact scope, and review
cloning/serialization policy per right. Transferable deposit endpoints remain
allowed; receive and acknowledgement authority should be non-cloneable by
default.

The provider-neutral lifecycle increment adds bounded mailbox issuance and
compare-and-swap rotation with a fourth, rotation-only right. Every reusable
mailbox cursor is bound to the selected profile/configuration, continuity ID,
monotonic generation, receive-scope fingerprint, cursor schema, provider-state
epoch, and expiry. Exact rotation retries retain one rotation ID; stale,
competing, scope-substituted, or generation-exhausted results fail closed. A
separate `ReceiveStateOwnerPort` owns compare-and-swap cursor advancement,
canonical envelope retention or deduplication, and exact acknowledgement
intents in one atomic transition. A reusable poll request carries the exact
mailbox binding, owner revision, cursorless-state kind, and exact cursor bytes
into its validated receive batch, so a page cannot advance a foreign or
colliding checkpoint. Duplicate delivery IDs fail at batch construction. The
owner reloads every latest committed
checkpoint for next-page or restart resume, including a successor revision with
no continuation cursor. Explicit resynchronization is a separate owner CAS
transition persisted before polling from none. Its associated committed-page type is owner-opaque:
callers can inspect the bounded result but cannot construct, disassemble, or
splice commit evidence. Explicit wall time gates poll construction, commit,
immediate leasing, checkpoint load, and acknowledgement recovery. The adapter
cannot commit this state. A closed lifecycle-case vocabulary freezes the positive and
stale-state fixtures that the P1-5 deterministic provider must implement. Each
reusable provider must also expose a non-secret declaration fixing its cursor
schema/persistence, non-reused generations, rotation and maximum routine drain,
exact-set acknowledgement scope, and external receive-state ownership.
Issuance and rotation receive the expected declaration and validate its
nonlocal profile, cursor schema, drain policy, and observed wall-time validity. LocalV1 declarations, issue
requests, and cursor bindings fail closed.

The dispatch boundary returns runtime-neutral
standard-library futures and receives explicit monotonic-deadline,
fallible-wall-clock, and cooperative-cancellation observations. Reviewed
adapters are selected at composition time; neither trait loads code or grants
ambient authority.

The additive `EnvelopeDeposit` surface gives the LocalV1 Welcome coordinator
only sender-side deposit authority. `WelcomeDeliveryCoordinator` consumes one
lease from an owner-store port, rebuilds exact canonical envelope and endpoint
values, creates a one-attempt finite budget, and reports only adapter acceptance
or failure back to that same owner. The encoded endpoint is zeroized and never
implements ordinary diagnostics. The real local mailbox implements this narrow
surface. The optional standard-library blocking supervisor provides a
cross-platform headless/worker-thread baseline that waits on proper future
wakes, external cancellation, or a monotonic deadline and drops unfinished
adapter work. UI runtimes may supply a non-blocking equivalent without changing
the coordinator contract. The LocalV1 profile binder, non-secret binding
record, and in-memory owner-store integration exist; durable storage, headless
product-flow adoption, and network adapters remain later work.

`RetryAdvice::Never` ends attempts under the current operation budget. If a
deposit may already have committed, a coordinator may reconcile only the exact
same idempotency identity under a fresh budget while owner-local state still
marks that operation eligible; it must not create a competing operation.

`LocalMemoryWelcomeTransport` creates fresh mailbox identifiers and independent
deposit, receive, and acknowledgement authorities with AWS-LC's CSPRNG. Only
the existing `LocalWelcomeDepositEndpoint` is sender-facing. Joiner-retained
receive and acknowledgement types do not implement `Clone`, `Debug`, or
`Display`, and temporary secret copies are zeroized. The adapter stores only
domain-separated SHA-256 capability commitments. The local capability types
now live behind private fields and crate-only constructors in `capability.rs`;
compile-fail tests reject cross-right substitution, while a seeded diagnostic
fixture proves coarse errors omit both authority and ciphertext bytes. The
generalized lifecycle tests also reject rotation-right substitution and prove
coarse failures omit seeded configuration, continuity, receive-scope, and
rotation-authority bytes.

Each mailbox accepts at most one bounded `OpaqueEnvelope`. The same envelope ID
and canonical bytes are an idempotent retry. Any changed or different second
envelope is rejected without replacement. Acknowledgement deletes the retained
ciphertext but keeps a bounded envelope commitment so later exact retries return
the original `DeliveryId` without resurrecting the delivery. The delivery ID is
untrusted and never authorizes acknowledgement by itself.

Mailbox count, lifetime, envelope lifetime, protocol byte size, and retained
queue depth are bounded. Authority, mailbox, expiry, collision, and full-mailbox
failures use coarse secret-free errors.

This is not a network transport, durable mailbox, crash-safe outbox, anonymous
profile, or production privacy claim. The local Phase 1 profile deliberately
has no rotation operation, and no reusable lifecycle provider is implemented
in this crate.

`decide_route_v1` applies the [route rules](../../docs/plans/POLICY_BEFORE_CONTACT.md)
above an adapter. It intersects local policy with a realm result, an invitation
restriction and one provider manifest, performs no I/O and offers no alternative
after a refusal. Only profiles with a binder above can be permitted, so a
required Private profile always refuses. It does not verify a realm.

`run_once_on_route` repeats that decision before each delivery attempt and
requires the originally bound route. The adapter and resolver report their own
route through `ConfiguredRouteV1`, since a caller's description cannot show where
they will connect. A refusal leases nothing, so it spends no attempt. Permission
covers one transaction, which `ExactWelcomeOutboxPort` leases by ID without
changing any other. The adapter must connect inside `deposit`. `run_once` checks
no route policy, takes the first eligible transaction and is for adapters that
stay on this machine.

## Verification

```sh
cargo test -p session-transport --all-features --locked --offline
cargo clippy -p session-transport --all-targets --all-features --locked --offline -- -D warnings
```

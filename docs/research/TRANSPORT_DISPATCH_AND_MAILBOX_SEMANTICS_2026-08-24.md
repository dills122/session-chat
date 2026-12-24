# Transport dispatch and mailbox semantics decision research

Status: historical Phase 1 decision. The remaining work list reflects this
increment only. See `crates/session-transport/README.md` for later contracts.

Date: 2026-08-24

## Question

Which runtime-neutral dispatch, acknowledgement, cursor and rotation rules
must precede network providers?

## Local constraints

At review, Rust 1.97.1 edition 2024 `session-transport` had no channels,
executor or async runtime. `EnvelopeTransport` and deterministic memory
already separated three provider rights. Select reviewed compiled providers
only. Keep outbox truth, idempotency, leases and ambiguous recovery owner-local.

## Dispatch decision

Use static `EnvelopeDelivery` with explicit `std::future::Future + Send`,
`&mut self` for one operation at a time and provider-owned associated
material inside `DepositRight`, `ReceiveRight` and `AcknowledgementRight`.
This supports generic fakes, memory and eventual closed enum selection
without new dependencies or dyn compatibility. Keep `Send` explicit.

Boxed futures allocate per call without resolving heterogeneous rights.
Actors add bounded channels, identities, lifecycle, shutdown, cancellation
acknowledgement and executor/process decisions. Neither cost was justified.

Reviewers compiled a counterexample aliasing all three associated types.
Outer wrappers prevent direct positional substitution. Public construction
cannot stop derivation from underlying material. Require conformance checks
for non-derivation, exact scope and right-specific cloning/serialization.
Allow controlled deposit transfer. Default to non-cloneable receive and
acknowledgement. Memory's distinct private types and domain-separated
commitments demonstrate only that provider.

Never detach adapter work. Dropping futures stops local progress and runs
destructors without disproving remote commit. `RetryAdvice::Never` ends
only the current budget. After ambiguous deposit (including cancellation,
deadline or clock failure after commit), reconcile only the exact idempotency
identity with fresh budget and continued owner eligibility.

## Clock and cancellation decision

`DispatchControl` separates live monotonic `Instant` deadline, fallible Unix
`SystemTime` for expiry/rights and cooperative cancellation. Never persist
`Instant` or substitute zero on clock failure. Trusted or maximum-seen time
against rollback remains coordinator/storage work.

Boolean probes cannot wake pending futures. Race timer/cancellation against
the future and drop unfinished work. Check before provider entry and after
every await or provider boundary. Return `Cancelled` when observed. Caller
drop yields no adapter result.

## Mailbox authority decision

Bounded opaque cursors and `DeliveryId` grant no acknowledgement, deletion
or rotation. Require typed acknowledgement authority scoped by operation,
mailbox generation, expiry and provider policy. Keep optional batch/attempt
conditions inside rights or protected adapter state.

Accept exact bounded distinct ID sets only. Forbid cumulative, range, prefix
and cursor deletion. Use identifier-free accepted receipts to avoid revealing
unknown, expired, previously acknowledged or newly acknowledged IDs.

## Cursor decision

`None` selects earliest eligible work in the authorized generation. Replay
may overlap. Corrupt, expired, wrong-mailbox, wrong-binding or wrong-generation
hints yield `InvalidCursor` without durable regression. Only the coordinator
with durable dedup may explicitly reset to `None`. Resume after restart only
with matching schema, adapter binding, generation and provider persistence
contract. Rotation invalidates predecessor cursors in successors. Memory
rejects supplied cursors and proves no restart behavior.

## Rotation decision

Require increasing unreused generations and fresh independent deposit,
receive, acknowledgement and rotation rights. Compare-and-swap predecessor
generation while consuming or transactionally replacing one-shot rotation
authority. Exact retry returns identical successor. Reject stale or competing
requests. Bound routine drains explicitly. Forbid compromise overlap.
Authenticate active changes through session members. DNS, realm redirects
and host migration cannot grant continuity.

## Protocol and platform evidence

| Source | Relevant evidence | Session Chat use |
| --- | --- | --- |
| [Rust trait dyn compatibility](https://doc.rust-lang.org/1.97.1/reference/items/traits.html#dyn-compatibility) | Opaque-return and async trait methods are not dyn-compatible | Prefer static RPITIT until dynamic dispatch has direct evidence |
| [Rust `Future`](https://doc.rust-lang.org/1.97.1/std/future/trait.Future.html) | Futures are polled; separately spawned work can proceed independently | Do not detach adapter-owned work from one operation future |
| [Rust `Instant`](https://doc.rust-lang.org/1.97.1/std/time/struct.Instant.html) | Monotonic but not steady; opaque and platform-dependent | Use only for live deadlines, never persistence |
| [Rust `SystemTime`](https://doc.rust-lang.org/1.97.1/std/time/struct.SystemTime.html) | Not monotonic; duration conversion can fail | Make wall time fallible and fail closed |
| [Rust async cancellation guidance](https://rust-lang.github.io/async-book/part-guide/more-async-await.html#cancellation) | Drop cancellation and cooperative-token limits | Test pending drop and explicit checkpoints without claiming remote rollback |
| [Google AIP-158](https://google.aip.dev/158) | Page tokens are continuation, not authorization, and may expire | Keep cursors non-authorizing and safely invalidatable |
| [Amazon SQS identifiers](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-queue-message-identifiers.html) | Message ID differs from the latest receipt handle needed for deletion | Keep logical delivery ID separate from provider-private destructive condition |
| [Azure Delete Message](https://learn.microsoft.com/en-us/rest/api/storageservices/delete-message2) | Deletion requires message ID, latest pop receipt, and authorized request | Retain provider attempt state inside acknowledgement authority/storage |
| [Google Pub/Sub acknowledge](https://docs.cloud.google.com/pubsub/docs/reference/rest/v1/projects.subscriptions/acknowledge) | Ack IDs are subscription-scoped and separately authorized | Do not treat an adapter receipt as portable authority |
| [RabbitMQ acknowledgements](https://www.rabbitmq.com/docs/confirms) | Cumulative acknowledgement can delete a range through one delivery tag | Reject cumulative semantics in the unordered portable profile |
| [SimpleX SMP](https://github.com/simplex-chat/simplexmq/blob/stable/protocol/simplex-messaging.md) | Recipient queue key remains authority while message ID selects an ACK target | Useful separation prior art, but its broader recipient authority is not copied |
| [IMAP UIDVALIDITY](https://www.rfc-editor.org/rfc/rfc9051.html#section-2.3.1.1) | Mailbox generation invalidates stale identifier assumptions | Bind cursors and provider receipt state to continuity generation |

## Evidence retained in this increment

- generalized wrong-right compile failures, including cursor and delivery-ID
  substitution;
- pre-entry cancellation/deadline and wall-clock failure with zero mutation;
- post-provider cancellation and deadline rejection before local commit;
- pending-future drop cleanup;
- deterministic memory adoption with exact canonical bytes and normalized
  idempotency conflict;
- distinct exact-set idempotent acknowledgement;
- explicit cursor rejection and poll-page no-dequeue behavior; and
- fixed memory-policy and live-byte ceilings plus seeded diagnostic redaction.

## Remaining research and implementation

- durable cursor, receive-deduplication, and provider-private receipt ownership;
- a one-shot rotation/lifecycle Rust contract and crash/ABA model;
- a runtime-specific coordinator that supplies wakeups without entering the
  provider-neutral crate;
- an adverse trace for corruption, replay, acknowledgement loss, invalidation,
  outage, cancellation, and deadlines; and
- the shared adapter conformance harness before any real network adapter.

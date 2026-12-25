# Session Chat transport conformance

`transport-conformance` is a publish-disabled, offline test-support crate for
the provider-neutral transport contract. It is not linked into a client or
network service and grants no transport authority.

The first retained increment defines a strict canonical adverse-trace v1
format. The parser accepts only LF-delimited lowercase ASCII with closed record
and action tokens, numeric aliases instead of provider identifiers, relative
time, bounded fixture sizes, scripted checkpoints, and normalized expected
events. It rejects unknown versions and records, noncanonical encodings,
duplicate or forward-referenced aliases, oversized files and lines, more than
256 steps, and more than eight checkpoints per operation. Parser errors expose
only a category and line number and never echo the rejected input.

The trace never stores plaintext, ciphertext, canonical envelope bytes, raw
mailbox/delivery/envelope/cursor identifiers, routes, capabilities, provider
errors, admission data, or stable identities. Envelope and cursor fixtures are
described by bounded numeric aliases and sizes. The runner generates their
test-only bytes in memory and compares received canonical bytes exactly before
normalizing randomized provider values back to aliases.

The first runner increment adds a provider-specific bridge that retains all
rights behind mailbox aliases, checked virtual clocks, a bounded waitable-waker
driver, canonical normalized reports, end-state quiescence, and two fresh
memory-adapter replays. Its runner test suite covers hold/release, deposit, poll,
acknowledgement, cancellation, deadline, wall-clock failure, exact-retry receipt
identity, mailbox/envelope-bound poll normalization, exact canonical bytes, and
adapter-reported leftover-work rejection. The driver allows a wake
to arrive for up to one second after a pending poll, including before a
`poll-once-drop` future is dropped; a non-waking future fails closed. Exact retry
delays use bounded `after-ns:<nanoseconds>` tokens so every valid transport
duration remains distinguishable. This first runner accepts only `LocalV1`; it
cannot mint evidence for an unbound Fast or Private profile.

The composed LocalV1 verdict fixture additionally covers duplicate delivery,
stale replay, one-shot corruption, before/after-commit acknowledgement loss,
outage recovery, invalid cursors, and expiry. Deliberately defective bridges
prove detection of changed exact-retry receipts, cross-mailbox receive batches,
ignored deadline checkpoints, leaked drop work, and seeded provider failures.
One bounded queue-saturation fixture fills the memory profile's eight-envelope
mailbox, normalizes the rejected ninth envelope as `queue-full`, drains and
acknowledges the accepted set, replays identically on two fresh adapters, and
rejects a deliberately over-accepting bridge. A separate retained trace holds
delivery across multiple bounded virtual-clock advances, proves it remains
invisible before release, and completes without wall-clock sleeps. The
exhaustive authority/resource matrix, remaining lifecycle cases, and
profile-specific evidence remain open.
Passing the parser or this first memory trace does not establish complete
adapter conformance, network privacy, durability, or production readiness.

The crate also contains a deterministic FastV1 provider for contract testing.
It issues four distinct opaque rights for a fresh generation, performs
compare-and-swap routine or compromise rotation, reproduces an exact rotation
retry, and rejects foreign rights, competing stale predecessors, and declaration
substitution. Through the shared dispatch boundary it performs bounded canonical
deposit, cursor-bearing poll, exact acknowledgement, cursor rejection, and
idempotency-conflict handling. Its predictable authority bytes and lack of
network I/O make it conformance support only, never a selectable product adapter.

Its companion in-memory receive-state owner atomically retains exact canonical
pages, cursor progress, duplicate outcomes, and acknowledgement intent. Restart
tests recover cursor and acknowledgement work, preserve ambiguous release,
terminalize acceptance, persist cursorless successors and explicit
resynchronization, and reject stale checkpoints, foreign bindings, and expired
operations. This is a bounded conformance model, not durable product storage.
The LocalV1 resource matrix also proves that a delivery ID presented under a
different mailbox's valid acknowledgement right is an identifier-free no-op:
it cannot consume the original mailbox's retained delivery, which remains
available to its own right.
The closed evidence matrix maps all required lifecycle cases to the retained
provider, owner, common-contract, or compile-fail test that exercises them.
The connected-delivery case polls the same canonical delivery twice before
acknowledgement, requires absence immediately after exact acknowledgement, then
retries that acknowledgement and requires absence again. A destructive-poll,
no-op-ack adapter is retained as a negative oracle fixture.

## Generated LocalV1 histories

The [memory model](tests/memory/model.rs) deposits the same two envelopes
into two mailboxes, including duplicate delivery. It tracks visible aliases
and live attempt counts independently of the adapter. Each action generates
expected events for the existing trace parser and double replay runner.
Polling both mailboxes after every action checks the effect of mixed-scope
acknowledgements, stale copies, exact retries and conflicting bytes. Cleanup
requires two empty polls and a quiescent adapter.

Run the fixed suite locally with the same workspace features as CI.

```sh
cargo test --workspace --all-features --locked --offline --test memory model:: -- --nocapture
```

The default run uses 64 histories of up to 24 actions, seed 659918 and at
most 128 shrink iterations. All aliases are established during setup, so
Proptest can remove actions without breaking later references. A separate
case drives one live delivery to its eight-attempt limit and checks that
acknowledgement followed by an exact retry cannot restore it.

Scheduled and manual Linux runs use the workflow run ID as a decimal seed
for 512 histories of up to 48 actions. Both extended suites reuse the
workspace feature selection to avoid rebuilding test binaries. To replay
a run, substitute its seed at the same revision.

```sh
TRANSPORT_MODEL_SEED=20261225 cargo test --workspace --all-features --locked --offline --test memory -- --ignored --exact model::extended_histories --nocapture
```

Keep a failing symbolic history as a named regression. A trial with a
test adapter that swapped acknowledgement loss before and after commit
shrunk to `Ack(1, {1}, Before)`. The common trace retried immediately and
accepted the swap. The new check detects it at the intervening poll, where
only loss before commit should leave delivery 1 visible. This evidence
applies to the offline memory adapter with a fixed clock. It does not
exercise concurrent dispatch or a network provider.

On macOS arm64 with Rust 1.97.1, five local debug runs of the fixed suite
took 0.10–0.15 s each (median 0.10 s). Seed 659918 exercised 64 losses
before commit and 63 after commit against visible deliveries, 145 mixed
acknowledgements with a visible local target, 51 replays of removed items,
61 retries after acknowledgement and 92 conflicts. These counts overlap.
The longer run with seed 20261225 took 1.08 s after the workspace build.
These are test execution times only. Measure hosted build and coverage
costs separately.

## Verification

```sh
cargo test -p transport-conformance --all-features --locked --offline
cargo clippy -p transport-conformance --all-targets --all-features --locked --offline -- -D warnings
```

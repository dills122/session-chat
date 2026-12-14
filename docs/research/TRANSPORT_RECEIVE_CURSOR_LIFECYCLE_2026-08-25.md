# Transport receive cursor and mailbox lifecycle research

Status: historical recommendation from 2026-08-25

At `4a1934c`, `session-transport` defines `ReceiveStateOwnerPort` and
lifecycle contracts. `transport-conformance` exercises in-memory recovery.
These do not establish durable storage or rollback protection.

## Recommendation

A provider cursor is an opaque hint. It grants no rights, never enters
protocol parsing and cannot replace or regress owner checkpoints. Bind to
exact profile, configuration/binding fingerprint, mailbox continuity ID,
non-reused generation, receive scope, cursor schema, provider-state epoch
and expiry. Expect overlap and replay.

Protect routes, capabilities, receipt handles, offsets/revisions, retention
and epoch inside provider state.

This follows established opaque-continuation behavior: [Google AIP-158](https://google.aip.dev/158)
requires request-bound opaque tokens and independent authorization;
[IMAP UIDVALIDITY](https://www.rfc-editor.org/rfc/rfc9051.html#section-2.3.1.1)
binds stable message identity to a mailbox generation; and
[Microsoft Graph delta](https://learn.microsoft.com/en-gb/graph/delta-query-overview)
uses opaque snapshot state that can require explicit resynchronization.

## Crash ordering

1. Validate separate receive authority and exact cursor binding.
2. Obtain one bounded provider page.
3. Atomically store envelopes, dedup outcomes, exact acknowledgement intents,
   and a compare-and-swap cursor advance.
4. Acknowledge only after the owner transaction commits.

Before commit, replay from the prior cursor is safe through durable dedup. After
commit but before acknowledgement, durable exact intents recover. Ambiguous
acknowledgement retries use only the same bounded ID set while the generation
remains eligible. `cursor=None` is valid only for a new generation or explicit
bounded resynchronization; `InvalidCursor` never silently falls back to it.

## Rotation

Use a compare-and-swap lifecycle:

```text
Active(g) -> Preparing(g+1) -> Draining(g,g+1) -> Active(g+1) -> Retired(g)
```

The transition consumes one rotation right, compares the exact predecessor,
uses a unique rotation ID, issues fresh independent rights, and never reuses a
generation. Routine rotation may drain the predecessor under a bound;
compromise rotation immediately retires it and accepts possible loss.

## Explicit limitations

At review, memory rejected every cursor. Durable receive store, binder,
lifecycle trait, provider epoch, rollback-resistant anchor, network provider
and acknowledgement-handle policy were absent. Database copies require
provider or external monotonic evidence for rollback detection.

Task 7 proposed manifest declarations for cursor schema, persistence/epoch,
generation, rotation/drain and acknowledgement scope. Task 8 proposed
separate receive ownership excluding sender-side Welcome outbox state.

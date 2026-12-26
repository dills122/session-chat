# Session Chat admission contract

`session-admission` defines the provider-neutral approval seam used by the
headless composition root and later user interfaces.

`ApprovalContext` contains only the verified method, invitation ID, request ID,
canonical MLS KeyPackage reference, and request expiration needed to present
one decision. It contains no proof, bearer capability, parsed KeyPackage,
reservation token, or membership authority. Its identifiers and KeyPackage
reference are redacted from `Debug` output.

One reservation has one live review, held in two halves:

- The provider keeps a `ReviewBinding` inside its pending value.
- The reviewer takes the matching `ApprovalReview` once. `approve` or `reject`
  consumes it and returns one `ReviewedDecision`.

`ReviewBinding::accepts` compares the live instance, never the bytes. A copied
or equal context, a bare `ApprovalDecision` or an earlier review is refused.
The review and its answer cannot be cloned, serialized or built from parts.
A prompt or headless policy must receive the review and return its answer.
Losing the review leaves only the provider's cancellation.

`PendingAdmission` is object-safe. It exposes the display context and that one
review. The concrete admission provider continues to own its non-cloneable
verified evidence and exact parsed KeyPackage until its approved value is
consumed by membership preparation. An answer grants nothing by itself.

The binding lasts for one running process. It cannot show that a person looked
at or compared anything. See the
[ADR 0022 amendment](../../docs/adr/0022-use-a-provider-neutral-approval-context.md#amendment-bind-one-answer-to-one-live-review).

This crate matches an answer to its review and does nothing else with it. It
does not verify an admission proof, implement approval policy, authorize MLS
membership, dynamically load providers, or provide durable approval state.

## Verification

```sh
cargo test -p session-admission --all-features --locked --offline
cargo clippy -p session-admission --all-targets --all-features --locked --offline -- -D warnings
```

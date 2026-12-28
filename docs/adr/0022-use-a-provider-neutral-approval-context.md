# ADR 0022: Use a provider-neutral, non-authorizing approval context

Status: accepted; Phase 1 approval seam implemented; amended to
[bind one answer to one live review](#amendment-bind-one-answer-to-one-live-review); exception for
public cards proposed in [ADR 0043](0043-admit-a-guest-through-a-public-card.md), not in force

Date: 2026-08-20

Numbering note: this record was originally introduced as a second ADR 0015 and
was renumbered to ADR 0022 without changing the accepted decision.

## Context

Headless clients and UI need common approval presentation across capabilities,
GitHub, credentials and future providers. Importing provider proof or MLS types
collapses admission boundaries. Erased, detachable or reconstructible proofs
risk authorizing substituted KeyPackages contrary to ADR 0009.

## Decision

Keep provider and policy code out of `session-admission`. It has three public
contracts, and the amendment below adds one matching rule.

- Structurally validated, display-only `ApprovalContext` with verified method,
  invitation ID, join-request ID, canonical KeyPackage reference and request
  expiry. Redact IDs and reference from `Debug`. No proof or bearer authority.
- `ApprovalDecision` with explicit `Approve` and `Reject`. The amendment below
  makes it a description of an answer. It is no longer an input.
- Object-safe `PendingAdmission` returning that context and, once, its live
  review.

Neither context copies nor decisions authorize membership.
`admission-capability` implements observation and consumes the original pending
value with exact verified KeyPackage, replay and invitation reservations and
proof provenance. Keep verified, approved, prepared and committed values
concrete and linear.

Forbid network-loaded plugins, generic parsed-package extraction and universal
membership factories. Independently specify and test future providers' binding
and one-shot ownership before integration.

### Amendment: bind one answer to one live review

Date: 2026-12-26

A context names a request, but a bare decision names nothing. With two requests
pending, a swapped, late or repeated answer could approve a request the
reviewer never saw. Comparing contexts is not enough. A request that is
cancelled and submitted again has an equal context, so an old answer would
still match.

**Rule.** A pending request accepts one answer, and only from the live review
that was opened for that reservation.

- The provider keeps a `ReviewBinding` inside its pending value. The reviewer
  takes the matching `ApprovalReview` once. It is never issued again.
- `ApprovalReview` shows the context. `approve` or `reject` consumes it and
  returns one `ReviewedDecision`. The provider consumes that answer.
- The provider compares the live instance, not the bytes. A copied context, an
  equal context, a comparison code, an identifier, a bare decision or an
  earlier review cannot stand in for it.
- Neither the review nor the answer can be cloned, serialized, stored or built
  from its parts. Both end with the process.
- The reviewer makes the answer. An interactive prompt or a headless policy
  receives the review and returns its answer. Composition code must not turn a
  separate decision into an answer afterwards.

| Event | Required result |
| --- | --- |
| Answer from another review, approve or decline | `Misdirected`. The pending value and the answer come back. Neither request, its reservations, its review or the group changes. Nothing is recorded and no provider is contacted. The same answer still works for its own request. |
| Review lost or never answered | Cancel only. Then a fresh request. |
| Cancel | Releases the replay and invitation reservations. Needs no answer and never grants. |
| Old answer after cancel, decline or an identical new submission | Matches nothing |
| Restart | Every review and answer is gone. [ADR 0023](0023-use-restartable-durable-capability-authorization-shadows.md) abandons the pending row. |
| Approval at or after a deadline | Refused, and the reservations are released |
| Cancel, matching answer or approved Add given to a foreign verifier | Refused. The invitation is released and the owner's replay entry stays, as before this amendment. If the foreign verifier holds an entry for the same request, that stays too. |

A matching answer replaces no other check. Time, policy, replay, reservation,
vault and exact KeyPackage checks still run when they ran before.

A replay reservation belongs to the verifier that made it. Its entry is matched
by live instance, like a review. Two verifiers can each hold the same request,
so equal fields and counters do not show whose entry it is.

**Which pairing is enforced where**

- **Provider, in memory.** One answer belongs to one live review, and that
  review to one pending value with its exact KeyPackage and reservations.
- **`sessionctl`, in memory.** One `HeldRequest` owns the pending value and the
  durable row's open handle. It reserves the row itself, so no code attaches a
  row later, and keeps both until approval is recorded. Before it uses an
  answer, it compares invitation ID and generation, request ID and KeyPackage
  reference. A difference changes nothing. Equal values do not show that two
  attempts are the same. The single owner does that.
- **Store, on disk.** A handle works only in the open store that made it. One
  invitation generation has at most one waiting row, and a request already seen
  there is refused. At commit the store compares the row with the exact MLS Add.
  It also [derives the approval record](0023-use-restartable-durable-capability-authorization-shadows.md#amendment-derive-the-approval-record-at-commit)
  from that row and refuses any other bytes. It does not know about reviews.

This covers secret-capability admission only. It adds no method, wire value or
schema change, and the stored approval record keeps its exact bytes. Another
provider needs its own reviewed evidence before it may be approved.

**Limits.** The binding holds inside one running process. It cannot show that a
person looked at the request, compared a code or chose the right review. It
gives no identity, no authority that outlives the process and no protection
from a compromised process. A policy, route or vault change is not noticed by
the review itself. The owner of that change must cancel. The store's check of
the approval record shows that a commit agrees with its row. It does not show
which review was answered.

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

### Match an answer by its context

Rejected in the amendment. An identical request submitted again has an equal
context, so a stale answer would be accepted.

### Give each review a random ticket or a signed approval

Rejected in the amendment. A reviewer in the same process can hold the live
review itself. A ticket would need a bounded table and expiry. A signature
would add keys without showing what a person saw. Reconsider a ticket only if
the reviewer moves to another process.

### Store the review so approval survives restart

Rejected in the amendment. ADR 0023 abandons work before membership at restart.

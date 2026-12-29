# ADR 0008: Use an inviter-owned transactional invitation lifecycle

Status: accepted for the Phase 1 state-machine contract; restart behavior
extended by ADR 0023; exception for
public cards proposed in [ADR 0043](0043-admit-a-guest-through-a-public-card.md), not in force

Date: 2026-08-16

## Context

Signatures and time establish neither local issuance, proof, approval nor
membership. Combining validation and consumption in `InvitationRegistry::accept`
let premature or invalid requests burn invitations and arbitrary self-signed
input occupy replay state.

## Decision

Only local issuance creates state. Validation remains read-only and retryable.

```text
local issue
    |
    v
Available --validated admission request--> Reserved(join_request_id)
    ^                                           |
    |                                           | reject or pre-commit failure
    +-------------------------------------------+
                                                |
                                                | approval + durable MLS Commit
                                                v
                                            Consumed
```

Recheck expiry every transition. Expiration or revocation terminates `Available`
or `Reserved`. Only the exact locally issued descriptor instance and nonzero
request ID own a reservation. Another request or stale token after
expiry/reissue cannot replace, release or consume it.

Before reserving, verify signature, time, mode, local descriptor binding,
request replay ID and expiry, capability or external proof, ADR 0009 KeyPackage
and binding, resource policy and protocol version. Decide manually while
reserved.

Rejection or known pre-commit failure releases the reservation. Approval
atomically persists MLS Add/Commit, `Consumed`, replay, approval/result, encrypted
Welcome, durable outbox job and idempotency key. Deliver afterward with
independent retries. Recover ambiguous outcomes from durable state. Never repeat
Add/Commit. Only proven noncommit permits `Available`. After commit resume only
outbox work, retaining `Consumed` even on delivery failure.

Under ADR 0023, losing a pending or approved live provider KeyPackage terminally
abandons authorization. Keep replay through generation expiry. Return to
`Available` only after reloading the exact canonical signed descriptor and
matching invitation HPKE private key durably committed before publication.
Missing or malformed opening state permanently disables that generation. Never
regenerate its authority.

Phase 1 models caller preconditions via `reserve_after_admission` and
`consume_after_membership` pending complete orchestration. Memory proves no
durability, process concurrency or rollback resistance.

## Alternatives considered

### Consume when a descriptor is opened

Rejected. Mere validation permits denial of service.

### Consume after proof validation but before approval

Rejected. Rejection or crash could consume without membership.

### Consume after Welcome acknowledgement

Rejected. Membership already changed. Retry lost acknowledgements idempotently
without readmission.

## Consequences

Only local issuance uses registry capacity. Parsing cannot change replay state.
Persist invitation and MLS together. Define reservation timeout/recovery and
idempotent IDs. Multi-use needs explicit counters and policy.

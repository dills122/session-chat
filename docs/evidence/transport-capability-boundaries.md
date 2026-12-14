# Local transport capability-boundary evidence

Status: historical local and deterministic-memory evidence. See the
[Phase 1 matrix](phase1-closeout.md) and [Fast adapter evidence](transport-iroh-fast.md)
for later conformance work.

Date: 2026-08-20

## Scope

Map ADR 0010 to the local Welcome adapter beside narrow `EnvelopeTransport` and
deterministic memory's generalized `EnvelopeDelivery`. No rotation or real
mailbox conformance claim.

## Ownership and exposure matrix

The adapter issues distinct rights. Each omits `Clone`, `Debug` and `Display`,
zeroizes secret bytes on drop and retains only a domain-separated digest in the
adapter.

| Value | Permitted use | Exposure |
| --- | --- | --- |
| `LocalWelcomeDepositEndpoint` | Transfer deliberately to approved sender | Reviewed canonical encoding inside protected join, embedded `DepositCapability` |
| `LocalWelcomeReceiveCapability` | Joiner lends only to `receive` | No serialization |
| `LocalWelcomeAcknowledgementCapability` | Joiner lends only to `acknowledge` | No serialization |

Private constructors and raw accessors in `session-transport` prevent public
assembly of receive or acknowledgement rights. Copyable diagnostic `DeliveryId` selects one received
item without acknowledgement authority or general wire format. Reusable
providers must define rotation issuance, scope, revocation, replacement and
destruction.

## Retained tests

- `crates/session-transport/src/capability.rs` compile failures reject cloning,
  formatting, wrong-right substitution and acknowledgement by ID.
- `crates/session-transport/tests/redaction.rs` verifies exact coarse
  Display/Debug rejection without seeded ASCII authority or ciphertext from
  structurally valid foreign deposits.
- Unchanged `local_welcome_mailbox.rs` covers generated rights, foreign/expired
  rejection, exact retry, deposit conflicts, expiration, deletion and capacity.
- `crates/session-transport/src/dispatch.rs` compile failures cover wrong
  rights, aliased inner types, ID and cursor substitution. Outer wrappers
  prevent direct substitution. Providers must separately prevent cloning,
  forging or reminting across rights, validate scope and review duplication.
  Permit controlled deposit transfer. Default receive and acknowledgement to
  non-cloneable. Runtime tests cover fallible clocks, cancellation/deadlines
  including post-provider cancellation and dropped-future cleanup.
- Deterministic memory verifies three non-`Clone`, non-`Debug` rights, exact
  canonical bytes, errors omitting seeded ciphertext/cursors/IDs and
  indistinguishable repeated/unknown exact-set acknowledgements under valid
  authority. Final wall-clock expiry suppresses staged envelopes. Post-commit
  cancellation, deadline and clock failures reconcile exact identity under fresh
  budget without duplicate delivery.

## Verification

```sh
cargo test -p session-transport --all-features --locked --offline
cargo clippy -p session-transport --all-targets --all-features --locked --offline -- -D warnings
cargo fmt --all --check
```

## Explicit gaps

Memory exercised bounded requests, cursors, receipts and batches but rejected
all supplied cursors. Tests excluded reusable lifecycle, persisted continuation,
generalized capability representation/erasure, binder, coordinator, durability
and networking. Types and diagnostics cannot establish isolation, packet
privacy, revocation, crash recovery or production erasure.

# ADR 0041: Cap the total lifetime of a KeyPackage leaf at one hour

Status: accepted for the Phase 1 laboratory; exception for
public cards proposed in [ADR 0045](0045-allow-longer-key-packages-for-public-cards.md), not in force

Date: 2026-12-25

## Context

An MLS LeafNode that comes from a KeyPackage carries `not_before` and
`not_after`. RFC 9420 [section 7.2](https://www.rfc-editor.org/rfc/rfc9420.html#section-7.2)
requires an application to define a maximum total lifetime and refuse anything
longer. We checked only that the leaf was valid *now*
([section 7.3](https://www.rfc-editor.org/rfc/rfc9420.html#section-7.3)).
A package valid for a year was accepted.

Our own clients have always created leaves that last exactly 3,600 seconds.
The gap concerns packages and groups made by other software.

## Decision

**A KeyPackage leaf may last at most 3,600 seconds in total.** The total is
`not_after − not_before`, so time before "now" counts, including any backdating.
Exactly 3,600 is accepted and 3,601 is refused. A range that ends before it
starts is refused.

The `session-crypto-mls` adapter owns the rule. Both sides use the same check:

| Side | When | Leaves checked | On refusal |
| --- | --- | --- | --- |
| Host | `validate_key_package`, before a value that can be added exists | The guest's | `RejectedKeyPackage`. No reservation, prompt, Add or membership. |
| Guest | `join_group`, after the library reads the Welcome and before a group is returned | Every leaf in the joined tree, including the guest's own | `ProtocolRejected`. No group, group-state write or acknowledgement. |

The limit applies to every profile that uses this adapter, including
application 1 with transport 1. It is separate from the constant that sets how
long our own packages last, so changing one does not silently change the other.

These stay as they were:

- Both sides still check that the leaf is valid at the current time, inclusive
  at both ends. Our clients still start a leaf at its creation second.
- Wire bytes, error values, cryptography, dependencies and public functions do
  not change. A peer sees nothing that names this rule.

### What a refusal cannot undo

- **A transient guest has already used its one join attempt.** That happens
  before the Welcome is parsed ([ADR 0033](0033-make-transient-mls-identities-one-shot.md)).
  It needs a new identity. A durable guest keeps its KeyPackage and can still
  join with an acceptable Welcome.
- **The host has already committed** when a guest refuses. The host can show
  two members while the guest never joined. This case existed before.
- The library builds the group in memory before our check. Nothing is stored
  or returned from it.

### Not covered

- **Loading a stored group.** Refusing there could strand a committed
  membership or block recovery of an uncertain commit. Only a peer that did not
  use our clients could have left a longer leaf in such a group.
- **Leaves that carry no lifetime.** A key update replaces a member's leaf
  with a Commit leaf, and an Update leaf has none either. Both are accepted as
  before. A host that updates its key before the Add therefore shows the guest
  no lifetime at all. **This rule does not limit how long a session lasts.**
- **Received commits.** The library checks no lifetime there. An Add would make
  a third member and is already refused.
- **Clock skew and real time.** Both stay open as
  [gap G1](../specs/OPEN_PROTOCOL_PROFILE_V1.md#gaps). A future rule that
  backdates `not_before` must shorten the time after it to stay within 3,600.

## Consequences

- This tightens what we accept. Peers whose leaves last longer in total are now
  refused, even with only seconds left. Our clients can be updated in either
  order.
- One RFC requirement is met at admission and join. That is not evidence of
  interoperability, and it adopts no part of
  [ADR 0040](0040-require-a-complete-profile-for-interoperability.md), which
  stays proposed.
- The [open profile](../specs/OPEN_PROTOCOL_PROFILE_V1.md#mls-settings),
  [protected join](../specs/PROTECTED_CAPABILITY_JOIN_V1.md) and
  [threat model](../THREAT_MODEL.md#mls-and-session-state) state the limit.

## Alternatives considered

- **Limit the time remaining.** A year-long package would pass in its last hour,
  and RFC 9420 asks for the total.
- **Allow extra seconds for skew.** That would settle part of G1 without
  deciding the rest. Any allowance belongs with the clock rule.
- **Check in the shared roster rule.** Loading, applying an Add and processing
  a commit use it too, so a refusal could follow a committed change.
- **Check on the host only.** A guest would still join a group whose creator
  leaf breaks the rule.

## Evidence

[Host and guest tests](../../crates/session-crypto-mls/tests/leaf_lifetime.rs)
use a separate `mls-rs` client to make real leaves of each length, with
effects checked after refusal. An
[admission test](../../crates/admission-capability/tests/capability_admission/leaf_lifetime.rs)
uses two [frozen public packages](../../crates/admission-capability/tests/fixtures/leaf-lifetime/README.md)
to show that a refusal reserves nothing. Every client here uses the same
library, with time supplied by the test.

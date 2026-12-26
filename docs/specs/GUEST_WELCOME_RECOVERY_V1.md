# Proposed spec: guest Welcome recovery v1

Proposal for [#486](https://github.com/dills122/session-chat/issues/486),
checked against source at `4baaf3b`. Not adopted or implemented. It covers
D03 to D09 and P03 in the [scenarios](../plans/FIRST_CONTACT_SCENARIOS.md#delayed-delivery-exercise)
and expands the guest rows S5-G and S6-G in the [policy table](../plans/POLICY_BEFORE_CONTACT.md).
Ticks are synthetic. This adds no wire field, service or trust authority.

**Rule.** Only the guest's durable store may allow a Welcome acknowledgement.
It may do so only after the import commits, for that exact delivery, with the
acknowledgement right issued for that mailbox. Nothing else grants it.

## What exists today

| Component | What it does | What it does not do |
| --- | --- | --- |
| [Terminal guest](../../apps/sessionctl/src/l1_process/roles.rs) | `join_guest` receives the Welcome on the open link, puts it in its own in-memory mailbox, joins in memory and acknowledges that mailbox | Survive a restart. The acknowledgement never reaches the host. |
| [SQLCipher joiner transaction](../../crates/storage-sqlcipher/tests/joiner_transaction.rs) | Commits the group, removes the one-time KeyPackage and records the join together. Repeating the exact transaction is safe. | Record a delivery, Welcome digest, mailbox, right or expiry, or receive a time. The caller must already know the transaction ID. |
| [Joiner crash tests](../../apps/sessionctl/tests/l2_crash_restart_joiner.rs) | Kill the process at each checkpoint and find either the old or the new state | Use a real guest identity. The [fixture](../../apps/sessionctl/src/l2_process/writer.rs) knows the group ID in advance. |
| [Local Welcome mailbox](../../crates/session-transport/tests/local_welcome_mailbox.rs) | Holds one Welcome. Separates deposit, receive and acknowledgement rights. Repeated acknowledgement is safe. | Persist anything |
| [Opaque inbox](../../crates/session-storage/tests/opaque_inbox.rs) | Stores bounded bytes while sealed. Ties import to one vault generation. | Persist anything, or connect to a mailbox |
| [Receive-state owner](../../crates/session-transport/tests/receive_state_contract.rs) | Models pages, cursors and recoverable acknowledgement for a reusable queue | Apply to a Welcome. Its binding rejects LocalV1. |

**The main gap is identity.** A guest learns the group ID from the Welcome.
A durable identity needs that ID when created, so the real guest uses a
transient one ([ADR 0033](../adr/0033-make-transient-mls-identities-one-shot.md)).
Its signing key is lost in a crash before import. After import, the adapter
[refuses to load the group](../../crates/session-crypto-mls/tests/storage_boundary.rs)
for a client with a different identity. Until that changes, a restarted guest
must start over, even when its store shows a completed join.

## Three separate records

| Record | Owner | Permits | Never permits |
| --- | --- | --- | --- |
| Invitation and [inviter transaction](INVITER_JOIN_TRANSACTION_V1.md) | Host store | One Add and delivery of its stored Welcome | Proof that the guest received, imported or read anything |
| Welcome record, proposed here | Guest store | Receiving, importing and acknowledging one Welcome | Another join, reading a message queue or changing the invitation |
| Message checkpoint | Guest receive-state owner | Resuming one reusable mailbox generation | Receiving or acknowledging a Welcome |

No record is evidence for another. Rights are not converted between them.

## Proposed Welcome record

The guest commits this record before it sends its request:

- a random attempt ID, later used as the joiner transaction ID;
- the KeyPackage reference and a recoverable guest identity;
- the selected route, operator, mailbox and expiry;
- the receive and acknowledgement rights, sealed in the vault; and
- the state, plus the delivery ID and SHA-256 digest of the canonical envelope
  once one arrives.

| State | Meaning | Next permitted operation |
| --- | --- | --- |
| Waiting | Request may have been sent. Nothing imported. | Receive from the recorded mailbox |
| Staged | Exact opaque bytes stored. Nothing decrypted. | Import with the vault open |
| Imported | Group stored and KeyPackage removed in one commit | Acknowledge the recorded delivery |
| Settled | The mailbox accepted the acknowledgement | None |
| Refused | The Welcome or its creator failed a check | None. Start over. |
| Expired | Time ran out before import | None. Start over. |
| Reset | Identity or freshness cannot be established | None. Start over. |

The import transaction must write `Imported`, the delivery ID and the digest
together with the existing group and KeyPackage changes. `Refused`, `Expired`
and `Reset` remove the pending identity, KeyPackage and rights. Starting over
means a new identity and request, and a new invitation if the host committed.

Before every operation, use the [policy table's order](../plans/POLICY_BEFORE_CONTACT.md#bounded-retry-and-restart-authority):
known time, local and realm policy, recorded route, open vault, live exact
right, then remaining attempts. Expiry is exclusive. Read time for import after taking the write
lock, as in the [commit rule](../plans/POLICY_BEFORE_CONTACT.md#time-at-durable-commit).
A failed check changes no remote state.

These events are different and must be shown differently:

| Event | Proves |
| --- | --- |
| Staged | This device holds some bytes |
| Imported | This client joined once |
| Acknowledged | The mailbox may delete its copy |
| Ready message | To the host, that the added member can use the group |
| Read by a person | Nothing here proves this |

## Crash and duplicate outcomes

| Interruption | Durable state | Evidence for recovery | Next right | Forbidden |
| --- | --- | --- | --- | --- |
| Crash just before import commits | Waiting or Staged. KeyPackage present, no group. | The store has no join for this attempt ID | Receive the same delivery again, or import the staged bytes | Acknowledgement. A new identity for the old KeyPackage. |
| Crash after import, before acknowledgement | Imported. Group present, KeyPackage gone. | Attempt ID, delivery ID and digest in one record | Acknowledge that delivery only | Import, or a second join |
| Acknowledgement response lost | Imported. Remote result unknown. | Same record and remaining attempts | Repeat the exact acknowledgement until accepted, exhausted or expired | Treating the loss as a failed join. A different delivery ID. |
| Same delivery and bytes again | Unchanged | Digest matches | Whatever the state already allows | Second join, new UI message, claim of receipt |
| Same delivery, changed bytes | Unchanged | Digest differs | None. Stop using this mailbox and report a conflict. | Replacing the first bytes, or acknowledging |
| Different delivery in the same mailbox | Unchanged | Delivery ID differs | None for the second item | Import or acknowledgement of the second item |

## Locks, expiry, operators and restore

- **Lock during receipt.** Start no new receive. Bytes already in flight may
  be staged once in the opaque inbox within limits, or dropped and left in the
  mailbox. Update the Welcome record only after unlock. Do not import or
  acknowledge while sealed.
- **Stale unlock.** Discard it. The vault stays sealed. An import token from an
  earlier vault generation cannot complete.
- **Expiry before import.** End as Expired, including at equality. The host
  stays committed and its invitation stays consumed. The guest knows only that
  it has no usable Welcome.
- **Expiry after import.** Keep the group. Stop acknowledging and let the
  mailbox item expire. Do not renew a right.
- **Foreign operator.** Make no contact with it. Rights for operator A are not
  offered to B. The recorded attempt may continue with A if policy allows.
- **Failed creator check.** Check the [expected creator](../research/RECIPIENT_AUTHENTICATION.md#decisions-to-replay)
  in memory before import. On failure end as Refused with no import,
  acknowledgement or ready message.
- **Restore.** A restored, copied or cloned store has unknown freshness. End as
  Reset, including when it shows Imported. An older copy could import again
  or send with message keys the lost copy already used. Make no contact, import,
  acknowledgement or send from it.

A client may be unable to tell that an older snapshot was restored. This
record cannot detect that, because its own state goes back too. Rollback
protection stays unclaimed under
[ADR 0029](../adr/0029-split-phase-one-crash-atomicity-from-rollback-resistance.md).

## Transition fixtures

Proposed cases for a future deterministic model. Unless stated, the guest uses
operator A and mailbox M, sent its request at 102, and has a recoverable
identity, a saved route, an open vault, live rights and three acknowledgement
attempts. Delivery W is available at 104. Mailbox and rights end at 110.
Counts are totals for the case: receives, joins committed, acknowledgements
attempted, ready messages. Count attempts before they can fail.

| ID | Start and events | Final state | Counts |
| --- | --- | --- | --- |
| W01 | **Control.** Waiting. Restart at 105, receive W, import at 106, acknowledge, ready. | Settled | 1, 1, 1, 1 |
| W02 | Receive W at 105. Crash before import commits at 106. Restart, receive W, import at 107, acknowledge, ready. | Settled | 2, 1, 1, 1 |
| W03 | As W02, but the identity cannot be reloaded | Reset | 1, 0, 0, 0 |
| W04 | Receive W, import at 106, crash. Restart at 107, acknowledge, ready. | Settled | 1, 1, 1, 1 |
| W05 | As W04, but the first acknowledgement response is lost. Repeat it at 108. | Settled | 1, 1, 2, 1 |
| W06 | Imported at 106. Receive W again at 107, then acknowledge, ready. | Settled | 2, 1, 1, 1 |
| W07 | Staged W. W arrives again with changed bytes. | Staged, stopped | 2, 0, 0, 0 |
| W08 | Imported W. W arrives again with changed bytes. | Imported, stopped | 2, 1, 0, 0 |
| W09 | Staged W. Another delivery X arrives. Import W at 106, acknowledge W, ready. | Settled | 2, 1, 1, 1 |
| W10 | Lock at 105 with one receive in flight. W arrives twice. Unlock at 107, import, acknowledge, ready. | Settled | 1, 1, 1, 1 |
| W11 | Lock at 105. An unlock begun at 104 completes at 106. | Waiting, sealed | 0, 0, 0, 0 |
| W12 | Receive W at 108. Import takes the write lock at 109, acknowledge at 109, ready. | Settled | 1, 1, 1, 1 |
| W13 | As W12, but import takes the write lock at 110 | Expired | 1, 0, 0, 0 |
| W14 | Import at 109, first acknowledgement due at 110, no ready attempted | Imported, acknowledgement expired | 1, 1, 0, 0 |
| W15 | Waiting. Restart at 105 with operator B installed. | Waiting, refused | 0, 0, 0, 0 |
| W16 | As W15, then operator A is available again at 106. Receive, import, acknowledge, ready. | Settled | 1, 1, 1, 1 |
| W17 | Waiting. Restart at 105 with no saved route. | Waiting, refused | 0, 0, 0, 0 |
| W18 | Restore an older Waiting copy at 107 after W04 | Reset | 0, 0, 0, 0 after restore |
| W19 | Receive W. The creator check fails in memory. | Refused | 1, 0, 0, 0 |
| W20 | Waiting. Present a message checkpoint instead of the Welcome right. | Waiting, refused | 0, 0, 0, 0 |

W01 must pass before W15, W17 or W20 counts as evidence, because a client that
refuses everything would pass those. W16 shows that a refusal spent nothing.

The reusable queue needs its own control. First resume a checkpoint against
the same mailbox, generation, authority and time, and receive a page that the
provider itself bound to that checkpoint. Then change each of the four alone
and require no read, cursor change, acknowledgement or unbound retry. Current
adapters [reject every bound poll](../adr/0032-reject-unbound-adapter-checkpoints.md),
so their refusals do not show this.

## Evidence available and missing

| Assertion | Status |
| --- | --- |
| Group, KeyPackage removal and join record commit together, or not at all | Exists. Joiner transaction and crash tests. |
| Exact retry is accepted and a changed retry is refused | Exists for the join record. Not for a delivery digest. |
| Rights are separate, expire at equality and fail in another mailbox | Exists for the in-memory LocalV1 mailbox |
| Repeated acknowledgement is safe, and a changed second item is refused | Same scope |
| Stale unlock and stale import tokens fail. A duplicate is staged once. | Exists in the vault model |
| A committed acknowledgement can be recovered after restart | Exists for reusable pages in a model owner |
| W01 to W20 as one flow, with counters and simulated time | Needs a test double |
| Same-scope checkpoint resume | Model owner only. Needs a provider that checks the binding. |
| Acknowledgement of a Welcome at a remote mailbox after restart | Needs a future provider |
| Detection of a restored older store | Needs a freshness source outside the store |

## Decisions needed before adoption

Each needs an accepted ADR and a [threat model](../THREAT_MODEL.md) update in
the same change. None is adopted here, so this proposal adds neither.

1. How a guest gets a durable session identity before it knows the group ID,
   without reuse across sessions. W01 and every case that restarts depend on this.
2. Whether to persist the route, operator and sealed rights. The policy table
   lists the route part as [not adopted](../plans/POLICY_BEFORE_CONTACT.md#boundary-changes-not-adopted).
   Without it, a restarted guest is refused as in W17.
3. Whether the joiner transaction records the delivery and checks time.
   This changes the storage schema and its crash tests.
4. How long final states are kept to recognize duplicates, and how rights and
   identities are erased.

**Recommendation.** Settle the first item before any remote mailbox work. Until
then a restarted guest should start over, as the terminal does today. Do not
replace a refused bound poll with an unbound one.

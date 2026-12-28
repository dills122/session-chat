# Security invariants

Use these stable IDs when changing an authority boundary or adding a regression.
Each rule describes a requirement. The linked examples exercise specific paths.
The [threat model](THREAT_MODEL.md), decisions below and
[claims and evidence ledger](INDEPENDENT_AUDIT_BRIEF.md#claims-and-evidence-ledger)
define the scope of any claim. Track additional cases in [#499](https://github.com/dills122/session-chat/issues/499).

## SEC-001 · Identity belongs to one conversation

The MLS adapter owns this rule. A transient client may create one group or issue
one KeyPackage followed by one Welcome attempt. Failure consumes the attempted
path. A durable credential may continue within its bound group only.
[ADR 0033](adr/0033-make-transient-mls-identities-one-shot.md) ·
[Transient tests](../crates/session-crypto-mls/tests/lifecycle.rs) ·
[Storage boundary](../crates/session-crypto-mls/tests/storage_boundary.rs).
Fresh credentials alone cannot establish unlinkability.

## SEC-002 · Only the approved membership transition admits a peer

Capability admission must bind approval to the exact verified KeyPackage.
Only the MLS transition adds that member. Invitation ownership, a preview or a
matching code alone cannot admit anyone. An approval counts only when it came
from the [live review of that exact pending request](adr/0022-use-a-provider-neutral-approval-context.md#amendment-bind-one-answer-to-one-live-review).
A copied or equal context, a bare decision or an earlier review cannot replace
it. An authorized commit stores only the
[approval record](specs/INVITER_JOIN_TRANSACTION_V1.md#approval-record) that the
store derives from its own authorization row under the write lock. The caller's
bytes and a check at staging are not enough. Check the selected peer, the losing
holder and the final member count.
[ADR 0009](adr/0009-bind-admission-to-the-mls-key-package.md) ·
[Holder tests](../crates/admission-capability/tests/capability_approval/holders.rs) ·
[Two open reviews](../crates/admission-capability/tests/capability_approval/reviews.rs) ·
[Admission histories](../crates/admission-capability/tests/admission_history.rs) ·
[Approval record](../crates/storage-sqlcipher/tests/approval_record.rs) ·
[Alternating admission methods](../apps/sessionctl/tests/admission_sequence_model.rs).
In that model only capability runs can add a member. Account review is simulated.
A mistaken human choice can still admit the wrong person.

## SEC-003 · Authority stays within its scope

Transport must distinguish deposit, receive and acknowledgement. A right from
another owner must leave the intended delivery intact. MLS groups and vaults
must independently check their own context. An open vault grants no access to
a second session. An approval answer for one request must leave every other
pending request unchanged, whether it approves or declines. A replay reservation
works only in the verifier that made it, even if another holds the same request.
[ADR 0010](adr/0010-use-right-specific-mailbox-capabilities.md) ·
[Mailbox tests](../crates/session-transport/tests/local_welcome_mailbox.rs) ·
[Two-owner histories](../crates/session-transport/tests/welcome_mailbox_model.rs) ·
[Right secrets](../crates/session-transport/tests/unit/right_secrets.rs) ·
[Paired durable rows](../apps/sessionctl/tests/unit/held_request.rs) ·
[Two verifiers, one request](../crates/admission-capability/tests/capability_approval/replay_owner.rs) ·
[Two verifiers, generated](../crates/admission-capability/tests/admission_history.rs) ·
[Vault tests](../crates/session-storage/tests/vault_lifecycle.rs).
Local adapters cannot establish the behavior of a hosted provider.

**Proposed for public cards, not in force:** some networks use one key to read and
delete. [ADR 0044](adr/0044-require-tor-and-separate-mailboxes-per-direction.md#existing-rules-this-changes)
would have the adapter declare which rights are really separate. The app would treat
joined rights as one power. The right to deposit must still never allow reading.
Nothing is built, so no test exists.

## SEC-004 · Delivery carries protected content

The client protects application content before handing it to transport.
Keep plaintext, group keys, credentials and bearer material out of envelope
metadata. Review what crosses the boundary as well as what the peer receives.
[ADR 0013](adr/0013-use-a-provider-neutral-message-session-interface.md) ·
[Message tests](../crates/session-crypto-mls/tests/lifecycle.rs) ·
[Envelope fixtures](../crates/session-protocol/tests/opaque_envelope.rs).
Opaque bytes and successful round trips alone cannot prove confidentiality
or hide timing and size.

## SEC-005 · Diagnostics exclude sensitive values

All layers, including sessionctl and evidence tooling, must keep secrets,
plaintext and stable identifiers out of diagnostics. Use synthetic markers and
verify the detector on a deliberately visible sample. Never print a matched value.
[ADR 0030](adr/0030-demote-l2-redaction-until-capture-is-owned.md) ·
[Transport formatting](../crates/session-transport/tests/redaction.rs).
Formatting checks cover only the observed representations and sinks. L2
artifact redaction remains outside the established evidence.

## SEC-006 · Retries cannot silently repeat a completed effect

Admission, storage, transport and messaging must preserve committed results.
A repeat may return the same receipt or be rejected. It must never create a
second membership, revive an acknowledged delivery or repeat an application
event. Resolve uncertain commits with the authoritative owner before retrying.
If a stored result contradicts its authorization row, refuse and change nothing.
Never free the invitation or repeat the Add to resolve it.
[ADR 0008](adr/0008-use-an-inviter-owned-transactional-invitation-lifecycle.md) ·
[Outbox tests](../crates/storage-sqlcipher/tests/durable_outbox.rs) ·
[Commit histories](../crates/storage-sqlcipher/tests/unit/commit_history.rs) ·
[Approval record histories](../crates/storage-sqlcipher/tests/approval_record/histories.rs) ·
[Mailbox tests](../crates/session-transport/tests/local_welcome_mailbox.rs) ·
[Mailbox histories](../crates/session-transport/tests/welcome_mailbox_model.rs).
[ADR 0029](adr/0029-split-phase-one-crash-atomicity-from-rollback-resistance.md)
separates crash recovery from stale snapshot rejection. The latter still needs
independent trusted evidence of the highest accepted generation.

## SEC-007 · Privacy policy cannot silently weaken

The client and transport selector must enforce the chosen profile and operator
before contact, including on retry and restart. If Private is unavailable,
refuse without starting Fast or direct contact.
[ADR 0003](adr/0003-private-transport-fails-closed.md) ·
[Decision table](plans/POLICY_BEFORE_CONTACT.md) ·
[Profile binding](../crates/session-transport/tests/profile_binding.rs) ·
[Route decision](../crates/session-transport/tests/route_policy.rs) ·
[Terminal startup](../apps/sessionctl/src/l1_process/chat/route.rs) ·
[Retry and restart](../apps/sessionctl/tests/route_retry.rs) ·
[Adapter and clock checks](../crates/session-transport/tests/coordinator.rs) ·
[Histories on both clients](../apps/sessionctl/tests/route_history_model.rs).
A rejected unsupported profile gives no evidence of working Private delivery.

## SEC-008 · Resource use stays bounded

Ingress, transport and storage own limits on size, count, lifetime and work.
Exercise the last permitted operation and the first refusal. Check retained
state, then demonstrate when capacity becomes available again.
[ADR 0020](adr/0020-separate-vault-unlock-work-from-lifecycle-acceptance.md) ·
[Unlock work](../crates/session-storage/tests/unlock_orchestration.rs) ·
[Inbox](../crates/session-storage/tests/opaque_inbox.rs) ·
[Route retry budget](../apps/sessionctl/tests/route_history_model.rs) ·
[One transaction per lease](../crates/storage-sqlcipher/tests/durable_outbox.rs).
Local bounds do not establish service availability under load.

## SEC-009 · Expired or revoked authority stays inactive

Invitation, MLS and vault owners must reject expired authority at the deadline
and refuse stale operations after removal or lock. An answer from a cancelled,
declined or restarted review stays inactive, even for an identical new request.
Cancelling a review must stay possible without an answer and must never grant.
Check a fresh authorized operation separately. Terminal cleanup must release owned handoff artifacts.
The MLS adapter also refuses a KeyPackage leaf that lasts more than 3,600
seconds in total, on the host before reservation and on the guest before use.
[ADR 0016](adr/0016-use-a-session-scoped-sealed-vault-contract.md) ·
[ADR 0041](adr/0041-cap-total-leafnode-lifetime.md) ·
[Invitation model](../crates/session-core/tests/invitation_model.rs) ·
[Admission time](../crates/admission-capability/tests/capability_admission/timing.rs) ·
[Leaf lifetime](../crates/session-crypto-mls/tests/leaf_lifetime.rs) ·
[Approval prompt](../apps/sessionctl/tests/unit/approval_history.rs) ·
[Review model](../crates/admission-capability/tests/capability_approval/review_model.rs) ·
[Mailbox deadlines](../crates/session-transport/tests/welcome_mailbox_model.rs) ·
[Commit clock](../crates/storage-sqlcipher/src/commit_clock.rs) ·
[Terminal tests](../apps/sessionctl/tests/terminal_chat.rs).
Closing a local client cannot ensure remote erasure or revoke copies.
These checks use supplied or laboratory time. The durable commit refuses a
regressing elapsed clock and [counts a partial second as a whole one](adr/0023-use-restartable-durable-capability-authorization-shadows.md#amendment-round-elapsed-time-up). Expiry across system sleep or a regressing Unix clock
[remains open](plans/POLICY_BEFORE_CONTACT.md#current-clocks).

**Proposed for public cards, not in force:** [ADR 0045](adr/0045-allow-longer-key-packages-for-public-cards.md)
would allow a KeyPackage leaf of 604,800 seconds in that profile only. Every other
profile keeps 3,600. Under [ADR 0043](adr/0043-admit-a-guest-through-a-public-card.md#repeats-and-restarts)
a waiting message survives a restart and gets a new review. An earlier acceptance
stays inactive. The host's app also saves the last clock value it used, and does
nothing that depends on time while the clock is more than 300 seconds below it.
A card or waiting message that it has seen end stays ended. This does not cover a clock
that is slow but above the last value, or a wrong time that the person confirms. An ended
request that the app has no record of can then pass. Nothing is built, so no test exists.

## SEC-010 · Claims stay within the evidence

Client, release and documentation owners must describe what the observed
result establishes. Distinguish local acceptance, remote processing and human
confirmation. Keep unsupported outcomes explicit.
[ADR 0038](adr/0038-interactive-fast-terminal.md) ·
[Terminal tests](../apps/sessionctl/tests/terminal_chat.rs) ·
[Audit brief](INDEPENDENT_AUDIT_BRIEF.md).
A scripted run cannot establish user intent or production readiness.

## Review procedure

1. Cite the ID, owning component and relevant decision. Describe the initial
   state, allowed result and forbidden side effect.
2. Follow [generated testing guidance](GENERATED_TESTING.md). Observe both
   sides after rejection and after a valid continuation where possible.
3. Record the command, platform, revision and limits of new evidence in the PR.
   Keep minimized synthetic regressions. Update this register and the claims
   ledger if the evidence changes a claim. Update the ADR and threat model
   together for consequential changes. Preserve IDs when retiring rules.

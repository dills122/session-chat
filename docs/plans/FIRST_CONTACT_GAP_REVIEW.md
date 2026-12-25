# First contact · What works and what to build next

The [roadmap](../ROADMAP_V2.md#build-queue) sets priorities.
[Platform milestones](../ROADMAP_V2.md#platform-milestones) track delivery.
Use this review for the [29 scenarios](FIRST_CONTACT_SCENARIOS.md) and
[validation plan](FIRST_CONTACT_VALIDATION.md). The matrix includes RC10
guest review and consent. [Original test counts](#evidence-and-reproduction)
belong to the earlier baseline. No phase gate changes.

**First decision.** A valid holder of a forwarded invitation can ask to join
from a new device. The inviter needs a way to decide whether that holder is
the intended guest. The source may also need to know who controls the host.
Write down those two decisions separately, then test the first against the
current implementation. This needs no new service or client.

**Where the engineering effort belongs.** Keep the existing admission and
transaction machinery. The largest gaps are enforcing policy before contact,
authenticating the recipient across the join, and connecting durable receipt
to mailbox acknowledgement. Start with deterministic tests at these boundaries.
Do not make live identity providers a prerequisite for basic messaging.

## Reading the assessment

Each row has one primary disposition for its specific requirement. The counts
measure coverage by kind. The cases differ in scope and cannot be averaged
into a percentage of product readiness.

| Disposition | Count | Meaning |
| --- | ---: | --- |
| Bounded | 6 | The central behavior has direct evidence in the named terminal, example or transaction scope. Conditions and limitations still apply. |
| Partial | 11 | Relevant pieces work independently. One or more required transitions or negative cases remain unverified together. |
| Open | 8 | The central policy or authority is missing in this path. Adjacent components cannot establish the property. |
| Human | 4 | The decisive fact is external or the requested outcome is outside the product. Keep a refusal path and test its consequences. |

The [terminal client](../../apps/sessionctl/src/l1_process/chat.rs), the
[scripted client](../../apps/sessionctl/README.md#scripted-client), the
[GitHub example](../../apps/sessionctl/examples/github_preview.rs) and the
[SQLCipher laboratory](../evidence/phase1-closeout.md) exercise different
compositions. A passing result in one does not transfer to the others.
All proposed tests below use synthetic material. The numbered work items
are sequenced [after the matrix](#implementation-order).

## A · A private introduction

The guest can cancel at [offline review](../adr/0038-interactive-fast-terminal.md#guest-review-rc10)
before connecting. The terminal can ask for comparison and enforce an explicit host decision.
It cannot see what happened on a separate channel. The scripted runner
supplies approval itself. Never use scripted success as evidence of
intended-person authentication.

| ID | Status | Evidence and limits today | Remaining decision and next test |
| --- | --- | --- | --- |
| A01 | Bounded | [Loopback pair](../../apps/sessionctl/tests/terminal_chat.rs) exchanges text and closes. [Host and guest](../../apps/sessionctl/src/l1_process/chat.rs) exchange an encrypted readiness signal. [Admission](../../crates/session-admission/src/lib.rs#L14) has only secret capability. | **1** Retain this as the positive control. Count identity-provider calls explicitly on both sides once a second method exists. Zero sign-ins says nothing about Fast network exposure or actual human comparison. |
| A02 | Human | The [handoff](../../apps/sessionctl/src/l1_process/chat_invitation.rs#L14) contains the actual secret invitation. Its signed endpoint and local file protections cannot make a public copy safe. | **1** A public-only channel is a reason to stop. Keep secret and future public invitation formats distinct. A supported public export must reject the secret type before sending. External copying remains outside enforcement. |
| A03 | Human | The [two-holder model](../../crates/admission-capability/tests/capability_approval/holders.rs) rejects a copied binding before review. A fresh request from either holder can reach review. Even a mistaken approval admits the selected device. | **1** Only a human can judge whether that device belongs to the intended person. Decline stops the join. No same-run terminal retry is assumed. |
| A04 | Human | [Approval](../../apps/sessionctl/src/l1_process/chat.rs) accepts bare `/approve`. A wrong supplied code is rejected. `/verify` only redisplays facts. [Terminal tests](../../apps/sessionctl/tests/terminal_chat.rs) exercise both `/reject` and `/quit` at review. | **1** Cancel when independent comparison is unavailable. A command cannot show whether two matching values came from independent sources. A stricter policy needs a separately defined evidence source. |
| A05 | Bounded | The [paused-clock matrix](../../apps/sessionctl/src/l1_process/chat.rs#L734) drives the real prompt and a reserved request through queued input, 1 ms before expiry, equality and 1 ms after, with zero or two reviews. Only timely approval produces an in-memory Add and Welcome. [Admission tests](../../crates/admission-capability/tests/capability_approval.rs#L331) also check expiry at decision, prepare and apply. [File validity](../../apps/sessionctl/src/l1_process/network.rs#L230) uses laboratory time. | **1** The clock measures line completion and prompt receipt. OS keystroke buffering and durable outbox recovery remain separate. The [durable commit](../../crates/storage-sqlcipher/src/commit_clock.rs) has its own clock tests. Apply the [clock decisions](POLICY_BEFORE_CONTACT.md#time-that-is-unknown-moves-or-stops) before using real credential expiry. |
| A06 | Bounded | [Repeating menu tests](../../apps/sessionctl/src/l1_process/chat.rs) use independent runs and stop on cleanup failure. [Terminal lifecycle](../adr/0038-interactive-fast-terminal.md) has no resume. MLS removal is a separate [scripted test](../../apps/sessionctl/tests/phase_one.rs). | **1** Reopen a retained copy after close and start a fresh session. Check that the prior conversation cannot resume even if file verification alone succeeds. Do not promise a failed import, peer deletion, transcript erasure or revocation from local close. |

## B · An unnamed source checks a recipient

Two checks are needed at different times. The source needs an independent
reason to contact this endpoint before revealing interest. Later, the actual
creator in authenticated MLS state must match the allowed recipient before
readiness or application traffic. Neither check establishes the other.

| ID | Status | Evidence and limits today | Remaining decision and next test |
| --- | --- | --- | --- |
| B01 | Open | [File verification](../../apps/sessionctl/src/l1_process/chat_invitation.rs#L22) checks invitation and endpoint consistency. [MLS join](../../crates/session-crypto-mls/src/lib.rs#L760) checks membership structure and local identity. Neither establishes a desk role. | **4** Define who can vouch for one desk and how a first-time source obtains that expectation independently. Model a successful endpoint check followed by a matching creator. Require zero source account disclosures. |
| B02 | Open | A [session credential](../../crates/session-crypto-mls/src/lib.rs#L1031) carries an opaque identity. No rule maps a desk to an intended human. | **4** Distinguish a requirement for any authorized member from one named person. The same desk-only evidence must pass the first policy and stop the second before contact. |
| B03 | Open | A known endpoint mismatch [fails locally](../../apps/sessionctl/src/l1_process/chat_invitation.rs#L52). Replacing the entire file can supply a consistent, different endpoint. The [terminal ADR](../adr/0038-interactive-fast-terminal.md) documents this boundary. | **2, 4** Treat invitation-supplied roots as untrusted. With a separately configured issuer and realm, reject self-appointed roots, wrong realm and missing expectation before any lookup or connection. No downgrade to A. |
| B04 | Open | The [directory spike](../../spikes/sealed-invitation-provider/test/provider.test.mjs) exercises chained receive-bundle rotation. It does not attest employment, role revocation or freshness of a restored trust store. | **4, 5** Define the authority for issuer changes, conflicting generations and revocation. Exercise lower generation, same-generation disagreement, revoked role, future status and unavailable clock individually. A required online check unavailable under policy blocks the flow. |
| B05 | Open | [Synthetic account time checks](../../apps/sessionctl/examples/github_preview.rs) use a different proof. Neither those checks nor the 60-second prompt implement status freshness. | **2, 4** With the exercise clock and status at 98, accept age 5 at 103 for freshness alone, refuse age 6 at 104, and refuse exact expiry at 110 even with status from 109. Recheck after waiting and before readiness. These numbers are test data only. |
| B06 | Open | The [inviter creates its MLS client after guest approval](../../apps/sessionctl/src/l1_process/roles.rs#L226). The [issuance signer is discarded](../adr/0023-use-restartable-durable-capability-authorization-shadows.md). [Guest readiness](../../apps/sessionctl/src/l1_process/chat.rs) follows join without an organizational comparison. | **4** Model a changed creator key with the same identity and the converse after inviter commit. Require zero ready frames and zero chat data, preserve consumed inviter state and dispose of refused guest state under an explicit rule. Never reuse a [spent transient identity](../adr/0033-make-transient-mls-identities-one-shot.md). |
| B07 | Open | [MLS update and removal](../../crates/session-crypto-mls/tests/lifecycle.rs) can change group state. Neither observes an external change of duty. | **4** Specify how role changes become known, the maximum tolerated age and the behavior while disconnected. On observed revocation or unacceptable staleness stop further use. Test a change immediately after reply one. No transfer of history or automatic successor. Immediate detection cannot be promised offline. |

For B01–B07, replay the [paper decision table](../research/RECIPIENT_AUTHENTICATION.md#decisions-to-replay),
which compares early and late creator authorization, before selecting a protocol.
It recommends keeping this mode unavailable and changes no status above. Early selection creates key custody for unused
invitations. Late authorization needs a trustworthy link to the fresh member,
possibly another observable contact. Keep both proposals outside live admission
until reviewed. Swapping the inviter and guest can reuse the direction of C
for some cases, but leaves safe first contact and return delivery unresolved.

## C · An inviter targets an account

The [example contract](../adr/0039-preview-github-targeting-offline.md)
intentionally stops at review. The exercise uses subjects 42 and 43. The
example uses two other distinct synthetic numbers. The relevant assertion
is equality against an independently selected subject, regardless of display name.

| ID | Status | Evidence and limits today | Remaining decision and next test |
| --- | --- | --- | --- |
| C01 | Partial | The [offline example](../../apps/sessionctl/examples/github_preview.rs) requires a matching simulated destination and explicit `/share` before proof creation. Refusal stops the example. The [laboratory provider](../../apps/sessionctl/tests/signed_admission_lab.rs) counts zero issuer contacts after a refusal, a changed destination or a change made after consent. Its review type exposes no approval, MLS Add or mailbox path. | **3** Decide how the shared approval contract names a second method. Keep live sign-in separate. |
| C02 | Bounded | [Synthetic tests](../../apps/sessionctl/examples/github_preview.rs) cover subject mismatch, altered claims, wrong issuer, verifier, changed device fields, early and expired proofs, and replay after review. The [laboratory](../../apps/sessionctl/tests/signed_admission_lab.rs) adds simulated restart, serialized simultaneous submissions, competing requests and another proof domain. A failed review leaves the request pending; replay after success does not. All state is in memory. | **3** Carry these controls into a reviewed provider contract with durable replay state, then repeat restart across processes. |
| C03 | Partial | Current capability admission and the [isolated example](../../apps/sessionctl/examples/github_preview.rs) cannot exercise switching live providers. The [mixed-method driver](../../apps/sessionctl/tests/mixed_admission.rs) runs capability → targeted refusal → targeted review → capability with separate counters, an unavailable issuer and a stale selection. Both capability runs join with zero account-provider calls. A [sequence model](../../apps/sessionctl/tests/admission_sequence_model.rs) varies these conditions across consecutive sessions. No shipped selection path exists to test. | **3** Repeat against a reviewed provider contract and its selection path. |
| C04 | Human | The [sealed invitation spike](../RESEARCH_BACKLOG.md#spike-completed-sealed-invitation-post-office) assumes a discoverable recipient. A deposit, a guest response and an official filing receipt have different meanings. | **1** Split the cases. No safe contact route means stop without publication. A filing requirement means direct the person to a designated process. Do not add a public bearer invitation or institutional receipt to satisfy this case. |

## P · Route policy and operator choice

An explicit Fast experiment can use Fast infrastructure. A client with a
Private requirement must make its decision earlier. Keep the rule in
[ADR 0003](../adr/0003-private-transport-fails-closed.md) even if there is
no working route. A change of network path within an allowed profile and a
change of profile or operator have separate meanings.

| ID | Status | Evidence and limits today | Remaining decision and next test |
| --- | --- | --- | --- |
| P01 | Partial | [Manifest checks](../../crates/session-transport/tests/profile_binding.rs#L168) reject unsupported configurations in the LocalV1 slice. With Private required and only Fast present, the [terminal roles](../../apps/sessionctl/src/l1_process/chat/route.rs) refuse separately before endpoint construction. A permitted pair starts once each and chats over loopback. There is no working Private mode. | **2** Apply the [policy](POLICY_BEFORE_CONTACT.md#worked-trace-required-route-unavailable) to other tools that start public endpoints. Lookups inside the Fast library need a network capture. |
| P02 | Partial | [Iroh outage test](../../crates/transport-iroh/tests/conformance.rs#L763) rejects reuse of the failed connection. The [retry traces](../../apps/sessionctl/tests/route_retry.rs) remove the route after a request, change operator, restart, exhaust attempts and reach expiry. Refusals start no connection and keep the earlier attempt visible. A [model](../../apps/sessionctl/tests/route_history_model.rs) checks short histories on both sides. No client uses this gated path yet. No live Private availability test follows from Fast. | **2, 7** Use the gated path when a client gains delivery retry. Decide how a restarted host may regain a route binding. Later measure actual egress during outage. |
| P03 | Partial | [Foreign local rights](../../crates/session-transport/tests/local_welcome_mailbox.rs#L135) and [stale leases](../../crates/storage-sqlcipher/tests/durable_outbox.rs) fail. [Iroh mailbox tests](../../crates/transport-iroh/tests/conformance.rs#L827) exercise a connected experimental service. | **5, 7** Substitute operator B in a fresh session. Vary one service at a time, retain admission policy and issuer scope, and issue fresh rights. B must reject A's deposit, receive, acknowledgement and checkpoint material. Require an independent implementation before claiming interoperability. |

## D · Delayed delivery and recovery

The [approved guest fixture](../../crates/storage-sqlcipher/tests/capability_composition.rs)
connects A01 to D01 and D02 (E2E-TXN-001 and E2E-MSG-002). A known
rollback leaves no lease or delivery. After an uncertain commit the host
resolves the exact authorization and transaction before dispatch. The
simulated mailbox can accept a deposit and lose its reply. After reopening
SQLCipher the retry uses the same canonical envelope and destination. Two
delivery attempts yield one mailbox entry and one membership change. Only
guest import demonstrates a join. Closing the terminal (A06) is separate
from membership removal and durable recovery.

Keep three objects separate. The optional invitation store gets a person to
the request stage. A one-time Welcome admits an approved guest into MLS.
A reusable session queue carries subsequent messages. Their authorities,
lifetimes and acknowledgement semantics differ. The
[proposed Welcome contract](../specs/GUEST_WELCOME_RECOVERY_V1.md) covers D03–D09
for the one-time Welcome. It is not implemented, so the rows below keep their status.

[Commit histories](../../crates/storage-sqlcipher/tests/unit/commit_history.rs) add
expiry between staging and commit, lost replies and a reopened store to D01 and
D02. They run in one process and do not cover system sleep or an older snapshot.

| ID | Status | Evidence and limits today | Remaining decision and next test |
| --- | --- | --- | --- |
| D01 | Bounded | [Inviter transaction](../../crates/storage-sqlcipher/tests/inviter_transaction.rs), [outbox invisibility](../../crates/storage-sqlcipher/tests/durable_outbox.rs#L716) and [fault handling](../../apps/sessionctl/tests/faults.rs) cover failure before commit. [ADR 0031](../adr/0031-separate-transient-and-durable-mls-add-results.md) withholds output until durable success. | **1** Keep as a regression. Verify no transport output on known rollback. On an unknown result, recover the exact transaction first. Never release a reservation merely because the caller saw an error. |
| D02 | Bounded | [Authorization recovery](../../crates/storage-sqlcipher/tests/durable_authorization.rs#L1131), [byte-identical retry](../../crates/storage-sqlcipher/tests/durable_outbox.rs#L648) and [Welcome restart tests](../../apps/sessionctl/tests/l2_outbox_crash_restart.rs#L18) cover the inviter. Adapter acceptance is simulated in the retained crash evidence. | **1, 6** Separate a lost database commit response from a lost deposit response. Require one consumed invitation, one Add, the same Welcome and destination on retry, and no inferred guest receipt. Repeat with a deployed provider later. |
| D03 | Partial | [Vault tests](../../crates/session-storage/tests/vault_lifecycle.rs) deny secret work while sealed. [Unlock orchestration](../../crates/session-storage/tests/unlock_orchestration.rs) rejects stale completion. No joined remote polling and device-lock workflow. | **6** Start with server retention until unlock. Interrupt before poll, during an in-flight request and immediately before import. Reject stale completion. Count zero new protected operations while sealed. Treat a later opaque arrival under D04. |
| D04 | Partial | [Opaque inbox](../../crates/session-storage/tests/opaque_inbox.rs#L128) checks identical retries, conflicting bytes, bounds and generation-specific import. It is a deterministic local model. | **6** Decide whether to retain an already in-flight opaque arrival or leave it for redelivery. If retained, exercise arrival twice, changed bytes, lock, crash and expiry before unlock. No remote acknowledgement from local insertion. Test real retention and capacity limits before claiming durable staging. |
| D05 | Partial | [Joiner transaction](../../crates/storage-sqlcipher/tests/joiner_transaction.rs#L66) and [joiner crash tests](../../apps/sessionctl/tests/l2_crash_restart_joiner.rs#L35) cover atomic group persistence and one-time KeyPackage deletion. The [current guest](../../apps/sessionctl/src/l1_process/roles.rs#L443) uses a transient client and local mailbox. | **6** Keep the proven transaction. Connect a recoverable guest identity and exact import outcome to the delivery owner. Kill before and after import commit. Recover either untouched state or the same joined group with the KeyPackage consumed. Forbid remote acknowledgement before commit. |
| D06 | Partial | [Guest join](../../apps/sessionctl/src/l1_process/roles.rs#L521) immediately acknowledges its local mailbox. [Receive-state tests](../../crates/session-transport/tests/receive_state_contract.rs#L547) model recoverable acknowledgement for committed pages. A reusable page is a different object from a Welcome. | **6** Decide how a Welcome's exact import outcome identifies the delivery and who retains the scoped right to acknowledge it. Crash after import, redeliver the same item, then lose the acknowledgement response. Require one join, one application-visible outcome and bounded exact retry with valid rights. Expired rights must stop. |
| D07 | Partial | [Outbox expiry](../../crates/storage-sqlcipher/tests/durable_outbox.rs#L620) terminalizes work and rejects late results. [Local mailbox expiry](../../crates/session-transport/tests/local_welcome_mailbox.rs#L135) and [inbox pruning](../../crates/session-storage/tests/opaque_inbox.rs#L227) occur separately. | **6** Specify expiry during transport, after deposit and during lock. Test before, at and after each deadline. End remaining work without repeating Add or reviving the invitation. Keep missing readiness distinct from known expiry and decide how long spent-state records survive. |
| D08 | Partial | [Owner tests](../../crates/session-transport/tests/receive_state_contract.rs#L693) reject foreign bindings, stale revisions, generation mismatch and expiry. [Memory](../../crates/transport-memory/tests/generalized_dispatch.rs#L421) and [Iroh](../../crates/transport-iroh/tests/conformance.rs#L987) reject **all** checkpoint-bound polls under [ADR 0032](../adr/0032-reject-unbound-adapter-checkpoints.md). | **5** Require one successful same-scope resume before counting wrong-scope failures as proof. Then change mailbox, generation, authority and time individually. No data read, cursor advance, acknowledgement or unbound retry on refusal. A real provider must verify the binding at its end. |
| D09 | Open | [ADR 0029](../adr/0029-split-phase-one-crash-atomicity-from-rollback-resistance.md) explicitly leaves older consistent snapshots unresolved. The [directory tests](../../spikes/sealed-invitation-provider/test/provider.test.mjs) compare generations against still-available state. | **5, 7** Choose a freshness source outside each restored unit or define when continuity must be reset. Restore guest, inviter and service separately, then restore both record and remembered maximum together. Without an independent reference, leave rollback protection unclaimed and stop continuity-dependent operations. |

## Implementation order

These are dependencies for engineering experiments. They preserve the
[roadmap](../ROADMAP_V2.md). Work items 2–5 specify boundaries that can be
tested with fixtures before implementing the corresponding service.
The live bridge, network privacy experiments and credential issuance stay
in their designated phases.

| Order | Owner and concrete deliverable | Depends on | Exit condition |
| --- | --- | --- | --- |
| 1 · Establish the reference cases | Admission and test maintainers. Extend the [two-holder model](../../crates/admission-capability/tests/capability_approval/holders.rs) and [terminal tests](../../apps/sessionctl/tests/terminal_chat.rs) through late decisions and recovery. Reuse D01 and D02 as regression controls. | Existing laboratory | Valid holder, copied proof, explicit rejection and late decision have distinct expected results. Evidence separates human judgment, commit, delivery and readiness. |
| 2 · Decide before first contact | Core and transport. Apply the [local policy and time decision table](POLICY_BEFORE_CONTACT.md) alongside [transport contracts](../TRANSPORTS.md). List permitted effects before host startup, guest connection, provider use and retry. | 1 for the reference flow | P01 and P02 synthetic traces refuse forbidden effects on either client. A05, B05 and D07 use separate deadlines. Unknown time or unresolved required policy fails closed. |
| 3 · Finish the second admission experiment | Admission. The [test-only signed review](../../apps/sessionctl/tests/signed_admission_lab.rs) exists outside the [provider-neutral boundary](../../crates/session-admission/src/lib.rs). [Alternating runs](../../apps/sessionctl/tests/mixed_admission.rs) cover capability isolation with a simulated provider. Next, review how that boundary names a second method. Keep signed test attestations separate from a live issuer. | 1 and the disclosure rules from 2 | C01–C03 include refusal, wrong target, replay, changed device and capability isolation. Resolve [bridge questions](../RESEARCH_BACKLOG.md#github-identity) before any live integration. |
| 4 · Decide who authenticates the creator | Protocol and identity. Review the two event sequences in the [recipient analysis](../research/RECIPIENT_AUTHENTICATION.md#two-ways-to-authorize-the-creator). Settle issuer scope, trust bootstrap, expected member, revocation, time and local refusal after remote commit. | Can start alongside 3 after 2 | B01–B07 have positive and negative fixtures, including absence of a trusted root. If no defensible binding is available, leave verified-recipient mode unavailable. Independent of Phase 2 guest proof. |
| 5 · Specify mailbox ownership and recovery | Transport and storage. Review the [proposed one-Welcome contract](../specs/GUEST_WELCOME_RECOVERY_V1.md), starting with guest identity. Define provider-issued checkpoint binding for reusable queues separately. Document freshness domains and restore behavior before selecting persistent state. | 1 and 2. Can overlap 3 and 4 | P03 and D08 have a positive control and isolation tests. D09 has an explicit restore decision per owner. The lab may proceed with rollback protection still open, with no deployment claim. |
| 6 · Exercise delayed join end to end | Storage, vault and delivery. Compose the real inviter and joiner transactions with a bounded test mailbox and deterministic lock events. Start with D05–D06, then D03–D04 and D07. | 5 for Welcome ownership. Reusable queue implementation can follow separately. | Interruption at every boundary yields one authoritative result. No duplicate Add, joined state, application event or premature remote acknowledgement. Re-run D01–D02. |
| 7 · Demonstrate deployment properties | Service operators and independent implementers. Run separate operator, mixed implementation, restore and outage tests through the [existing test layers](REAL_WORLD_E2E_TESTING.md#test-layers). | Relevant completed contracts and adapters | Same behavior on supported OS families, measured network effects during failure, verified restore policy and service substitution without changed admission authority. Scope evidence to each actual deployment. |

### First implementation ticket

Can the existing capability flow distinguish valid possession
from authorization to join when the wrong guest arrives first?

[Issue #477](https://github.com/dills122/session-chat/issues/477) now has
[17 controlled histories](../../crates/admission-capability/tests/capability_approval/holders.rs)
for A01, A03 and A04 (E2E-JOIN-001/002). Each uses one fresh invitation,
two independent MLS clients and the real capability verifier. Five reference
histories cover intended approval, copied binding followed by a valid request,
decline, cancellation and mistaken approval. The other twelve vary the first
holder, the order of replay and competition, and the host decision. Successful
histories in that matrix also retry both requests after commit.

The model checks pending ownership, invitation state, replay count, epoch,
membership and Welcome count after each action. Only the approved device can
process the Welcome. A mistaken approval can therefore admit the unintended
holder. Only the test driver knows the intended guest. The
[terminal tests](../../apps/sessionctl/tests/terminal_chat.rs) separately
exercise cancellation and decline at the prompt. These are ordered in-memory
and loopback cases. They provide no evidence of human identity, concurrent
scheduling safety or recovery after a crash.

```sh
cargo test --locked --offline -p admission-capability --test capability_approval --test capability_admission
cargo test --locked --offline -p sessionctl --test terminal_chat
```

Replay the approval boundary in [#478](https://github.com/dills122/session-chat/issues/478)
with `cargo test -p sessionctl --locked --offline --lib approval`. Trace one
accepted guest through commit uncertainty and delivery retry in
[#479](https://github.com/dills122/session-chat/issues/479). Keep eligibility
changes separate from these tests.

### Decisions to record before implementation widens

- **What can each client learn?** Use one expected outcome per actor.
  A guest may know only that readiness failed while the inviter knows it
  committed. No additional failure detail needs to cross the network just
  to make the two records look alike.
- **What authorizes a new operation after restart?** Recovered facts show
  what happened. Fresh action still requires live scoped authority, policy,
  time and vault state. On ambiguous commit, consult the owner before retry.
- **What is safe to postpone?** New clients, public invite publication,
  hosted discovery, wallet integration and a complete Private route can
  wait. Decide the boundaries for policy, freshness and rights now so
  future adapters cannot quietly become trust authorities.

For any consequential change update the applicable shared contract, ADR
and threat model together. Require versioned compatibility fixtures,
negative tests and Linux, macOS and Windows evidence for retained behavior.

## Evidence and reproduction

This section records the original assessment on 2026-12-25 at
`d91d57f` plus local changes. Its committed tree matched `bbfb245`.
See [release status](../ROADMAP_V2.md#terminal-and-release-status) for later builds.

The local review passed **217 Rust tests** in the suites listed here
and **26 Node tests** in the sealed invitation spike. This count excludes
four passing tests from the [invitation model](../evidence/invitation-model-pilot.md),
which was uncommitted at the time. The review used a working tree with changes and supplies no
clean release evidence.
The code index connection was unavailable. Findings use direct source,
test and contract reads. Absence statements are scoped to the paths reviewed.

| Local command group in order below | Passing | Interpretation |
| --- | ---: | --- |
| Admission, vault, transport, scripted flow, preview and storage | 146 | Component and in-process coverage |
| Terminal chat and startup | 26 | Loopback and startup tests |
| Memory delivery and MLS | 41 | Local dispatch, lifecycle and storage boundary |
| Approval deadline and queued-input filters | 2 | Terminal time checks |
| Selected Iroh conformance | 2 | Loopback outage and checkpoint refusal |
| Sealed invitation provider | 26 | Separate Node simulator |

The first combined sandbox run failed 16 terminal loopback cases. The
terminal-only rerun passed outside the sandbox, as did the selected Iroh
loopback tests. The remaining suites ran locally without external services.

```sh
cargo test --locked --offline -p sessionctl --example github_preview --test phase_one --test faults -p storage-sqlcipher --test inviter_transaction --test joiner_transaction --test durable_outbox --test durable_authorization -p session-storage --test opaque_inbox --test vault_lifecycle --test unlock_orchestration -p session-transport --test receive_state_contract --test profile_binding --test local_welcome_mailbox -p admission-capability --test capability_approval --test capability_admission
cargo test -p sessionctl --locked --offline --test terminal_chat --test terminal_startup --quiet
cargo test --locked --offline -p transport-memory --test generalized_dispatch --test deterministic_delivery -p session-crypto-mls --test lifecycle --test storage_boundary
cargo test -p sessionctl --locked --offline --lib approval_is_explicit_and_bound_to_the_request --quiet
cargo test -p sessionctl --locked --offline --lib queued_input_cannot_cross_a_prompt_boundary --quiet
cargo test --locked --offline -p transport-iroh --test conformance -- service_outage_is_retryable_and_poisons_the_connected_adapter connected_mailbox_enforces_queue_cursor_and_acknowledgement_boundaries
node --test spikes/sealed-invitation-provider/test/provider.test.mjs
node scripts/check-repository.mjs
node --test scripts/check-repository.test.mjs scripts/setup-codex-links.test.mjs
git diff --check
```

The [earlier clean-checkout tests](FIRST_CONTACT_VALIDATION.md#checks-on-the-starting-point)
and [retained three-platform crash evidence](../evidence/phase1-closeout.md#exact-portable-completion-evidence)
are historical and excluded from these totals. The full fault-enabled
crash suite was not repeated. No participant study, independent client,
deployed service, live issuer or Private-network assessment was performed.
The matrix is an engineering review, not 29 newly executed end-to-end tests.

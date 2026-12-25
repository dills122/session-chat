# Who should prove their identity first?

Decision brief for the [first-contact validation plan](../plans/FIRST_CONTACT_VALIDATION.md).
2026-12-25 · Proposal for experiments at `d91d57f`. No protocol, profile,
identity provider or security claim changes.

**Start with a private introduction from one reporter to one source.**
Compare that with a source choosing a designated recipient. In both cases
the source wants to check the reporter before disclosing anything sensitive.
Only one case puts the reporter in the guest seat that our admission design
already verifies. This distinction also applies to a maintainer receiving a
vulnerability report or an advocate receiving a check-in.

## The decision depends on three different roles

The **inviter** approves a new member. The **recipient** gets the first
sensitive message. The **verifier** decides whether the other side has
provided the evidence they need. A mailbox is none of these people.

| Trial in priority order | Inviter → guest | What the source can check | What the reporter can check | Cost and reason to stop |
| --- | --- | --- | --- | --- |
| A. Introduced follow-up | Reporter → source | The handoff came through the expected trusted channel. The file binds the invitation to an endpoint. | Possession plus independent comparison of the exact pending guest request, then explicit approval. | One private handoff and one comparison. If the original channel does the job just as well, there is no reason to switch. |
| B. Follow-up with a desk credential | Reporter → source | Independently expected desk, current authorization of this endpoint, then continuity into the actual MLS member. | Same guest requirements as A. No source account or organization membership. | Adds trust provisioning, freshness and a new cross-layer check. A role may authorize a different human. Stop if a named person was required. |
| C. Source selects a recipient | Source → reporter | A targeted guest proof for a preselected account or, later, role and exact proposed device. Source decides. | Only the request context under the chosen policy. No proof of the source's identity. Reporter can refuse. | Could reuse guest admission. Requires a way to reach the reporter and a safe way for the source to host. Fails if even exposing a contact attempt is unacceptable. |
| D. Unsolicited public intake | Unknown sender → organization | Requires a trustworthy public destination from a cold start. | No prior introduction. Must manage unsolicited traffic. | Different product, staffing, retention and abuse model. Defer. Trials A–C do not support this claim. |

B changes just the evidence shown to the source in A. **Keep the same
private invitation and comparison in both.** This isolates whether desk
evidence helps. C changes authority and delivery, so evaluate it separately.
The public collaborator control reverses C's social purpose. A maintainer
invites a contributor and requires evidence about the contributor. Asking
the source to log in would reverse who needs protection.

## Why a green check would be misleading

- [Häring and colleagues, SOUPS 2024](https://www.usenix.org/conference/soups2024/presentation/haring)
  had participants role-play whistleblowers checking journalists. The study
  reported fewer adverse outcomes after interface changes. The small, distinct
  groups do not give us a production error rate. Test with believable wrong
  choices and measure the decision each person makes without coaching.
- [Bluesky's trusted verifiers](https://bsky.social/about/blog/04-21-2025-verification)
  illustrate an organization vouching for a journalist's account with visible
  attribution. Borrow the ability to inspect who vouched for what. An account
  endorsement alone cannot identify this session's device.
- The [SecureDrop directory](https://securedrop.org/directory/) lists active
  installations using inclusion criteria. A listing helps choose a destination.
  It cannot authorize a particular staff member to join an MLS group.
  [ProPublica's tips guidance](https://www.propublica.org/tips/) illustrates
  how long follow-up can take. A disposable session cannot replace a place
  to submit and return to a report.
- [MLS credential validation](https://www.rfc-editor.org/rfc/rfc9420.html#section-5.3.1)
  leaves acceptable member identifiers to the application. As a design analogy,
  [TLS service identity](https://www.rfc-editor.org/rfc/rfc9525.html#section-6.1)
  obtains the expected identity independently of what the remote side presents.
  A file that supplies both the desk and the only reason to trust it fails
  this test even if every signature verifies.

## What the current implementation can establish

| Point | Evidence at this checkout | Missing for B |
| --- | --- | --- |
| Issue and open | [ADR 0038](../adr/0038-interactive-fast-terminal.md) binds the Fast endpoint to the signed invitation. A whole replacement can have internally valid signatures. The invitation signing seed is discarded at issuance. | Independent reason to trust this endpoint for the requested role. There is no retained invitation signer available to sign a later assertion. |
| Decide | [Host process](../../apps/sessionctl/src/l1_process/roles.rs) reserves the exact guest request before the human decision. The displayed comparison is a prefix of the guest KeyPackage reference. | The prefix helps the host identify a request. It neither identifies the newsroom nor records that humans really compared. |
| Add | In the same process the host creates its group and durable MLS client **after** approval. [ADR 0009](../adr/0009-bind-admission-to-the-mls-key-package.md) ties the guest proof to the exact proposed KeyPackage. | The host is the group creator. There is no corresponding guest Add for the creator. We cannot simply reuse the guest's tuple as a host proof. |
| Join | [The MLS adapter](../../crates/session-crypto-mls/src/lib.rs) checks provider results, roster constraints and the joining client's identity. The credential identities are fresh and scoped to the session. | Check the actual other member's credential and leaf signing key against independently authorized evidence for this session. A valid two-member roster does not establish employment. |

The first Fast network action can precede membership. A check at Welcome
alone comes too late to protect the fact of contact. A check at import alone
cannot establish which member will receive plaintext. Both limitations matter
even when the app never asks the source to log in.

## Trial B needs two decisions at different times

**Before any contact from the source.** Use an installed client and synthetic
local expectations. Have the source choose the intended desk or specific
recipient independently. Check realm, issuer scope, role, validity,
acceptable freshness, endpoint and invitation context. Apply local limits on
observers and allowed routes. Do not resolve a name, follow a URL, fetch a
status record or call a bridge to decide whether contacting it is allowed.
A browser visit and the handoff channel may already have exposed interest.
Describe those separately.

**Before accepting the peer for conversation.** In the model, compare the
actual creator credential and leaf signing key from authenticated MLS state
with the expected host authorization across the same invitation, endpoint,
realm, request and group context. Revalidate freshness and local policy.
Withhold readiness, text entry, replies and any success signal until this
decision succeeds. Check again on identity or authorization changes. For
the first trial end the session on change. No automatic transfer to the
next person on duty. This is an evidence requirement, not a specified
wire construction.

If the inviter already committed and the guest refuses, suppress readiness
and conversation locally. Preserve the consumed invitation and exact
transaction outcome at the inviter. The guest cannot undo that transaction.
Design disposal of quarantined guest state and expiry of pending work before
any live implementation. Do not retry a transient join using the same
identity after a failure. See [ADR 0033](../adr/0033-make-transient-mls-identities-one-shot.md).

### How to test the missing trust decision

| Source of expectation | What the model permits | Failure to include |
| --- | --- | --- |
| Direct trusted introduction | A only, with the original channel's limitations. | The introducer can be wrong. An unauthenticated forward has no provenance. |
| Separately provisioned organization policy | Preferred B fixture. A trusted administrator or prior independent enrollment specifies issuer, realm and acceptable role. No global Session Chat authority. | A self-appointed root, wrong realm, revoked role or stale policy stops B. A first-time outsider may have no enrollment path. |
| Independently authenticated directory | Later option for discovering enrolled recipients. Check rotation and rollback separately from issuer authority. | A directory can observe the lookup. A valid lookup alone cannot prove current role or safe routing. |
| First use, previously seen key or shared display name | Display continuity where substantiated. Never satisfy B using this alone. | A convincing first substitution, compromised issuer or legitimate reassignment can all look familiar. |

For the offline exercise, give the facilitator explicit values for policy
generation, status age, allowed age and simulated time. Equality at expiry
is expired. Unknown time, unavailable required evidence, a lower generation
or conflicting current records all block this trial. An offline snapshot
cannot detect a revocation after its issuance. If immediate revocation is
required, offline verification is insufficient. An allowed online status
check can itself reveal interest. No production freshness window selected.
A compromised trusted issuer can authorize the wrong party despite perfect
client checks. See [MLS architecture](https://www.rfc-editor.org/rfc/rfc9750.html#section-8.4.3).

### Choices for a later protocol review

1. **Model early selection of the creator identity first.** It makes the
   expected member available before sharing and avoids relying on another
   issuer round trip at join. It also creates sensitive state for unused
   invitations. Review key lifetime, abandoned invitations, crash recovery,
   provider support and the cost of issuing role evidence per invitation.
2. **Compare late authorization of the fresh creator.** This preserves
   today's creation order. It needs a separately justified authorized party
   at join, replay and expiry rules, and potentially an observable online
   event. The discarded invitation signer cannot do this job.
3. **If neither option is defensible, keep A and evaluate C.** Do not retain
   a signing seed, introduce a reusable MLS identity, embed staff identifiers
   in envelopes or treat the transport connection as the missing authorization.

These options require independent protocol review. Keep issuer policy,
private proofs and role evidence outside transport and ordinary MLS identity
fields. Only display-safe facts reach the view. The proof owner retains any
authority. [ADR 0022](../adr/0022-use-a-provider-neutral-approval-context.md)
is the precedent for this separation.

## Trial C is a different service problem

An enrolled reporter could eventually receive a sealed, targeted invitation.
The source would need independent knowledge of the intended recipient,
an approved route to reach them and a way to return for approval. A public
post could expose the relationship. A directory lookup could disclose the
target. Fast hosting can expose network information before the reporter
responds. A mailbox can delay delivery without solving any of these issues.

Use a synthetic guest account to test the direction now. [ADR 0039](../adr/0039-preview-github-targeting-offline.md)
stops at review. It provides no role verification, live provider or admission.
A real GitHub-targeted invitation is a distinct method. It may link a reporter
to an account and would require its own approved disclosure and network policy.
Keep the provider-free capability path free of GitHub and bridge traffic.
Role credentials remain Phase 6. No public posting of the secret handoff,
unrestricted requests or anonymous hosting claim follows from this experiment.

**Decision to take forward.** If users need a known person, test person-specific
expectations. If a role suffices, show which organization authorized it and
whether reassignment ends the session. If users have no independent way to
establish either expectation, record a discovery problem. Do not solve it by
relabeling a successful connection.

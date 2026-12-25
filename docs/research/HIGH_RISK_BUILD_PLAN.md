# How to evaluate and build a temporary two-person conversation

Proposed work for the [product recommendation](HIGH_RISK_COMMUNICATIONS.md),
2026-12-25. The [roadmap](../ROADMAP_V2.md) and accepted ADRs still govern
implementation. This is a sequence of experiments with decision points.
It does not authorize a production pilot with people in danger.

Start with the [headless platform plan](../plans/FIRST_CONTACT_VALIDATION.md)
and [scenario catalog](../plans/FIRST_CONTACT_SCENARIOS.md#decision-cases). The
[recipient decision brief](RECIPIENT_AUTHENTICATION.md) compares two
ways to put the burden of proof on the intended recipient.

The [roadmap](../ROADMAP_V2.md#build-queue) sets the sequence. The
following research outlines later validation options. Use only after the
relevant protocol decisions and participant safeguards are in place.

## Later usability research

Follow the [participant safeguards](HIGH_RISK_USER_NEEDS.md#safe-discovery-and-a-decision-rule).
Use an invented project and newsroom with preconfigured, offline fixtures.
Counterbalance the order and let participants choose their usual method or
decline. Give no tutorial on what the correct answers should be.

| Task | Host sees | Guest sees | Correct outcome |
| --- | --- | --- | --- |
| Clarify a harmless detail after an introduction | One request and a comparison code | The expected invitation and their own request code | Independently compare, approve, exchange one reply and explain what ends. |
| A forwarded invitation reaches another person first | A valid request with a familiar display name | The intended guest sees a different request or cannot join | Decline. Explain why correct invitation possession did not establish who asked. |
| Public collaboration | The same display name on two synthetic accounts | A request for GitHub account evidence | Only the expected stable account and bound device reach review. The guest can refuse disclosure. |
| Contact a fictional organization | A fresh pseudonymous request | One expected recipient and a lookalike with no acceptable binding | No guest login. Stop before disclosure to the untrusted destination. Show a role proof separately from a named person. |
| The approved peer goes offline and the host locks the device | Pending delivery, then no visible content while locked | No confirmed receipt | Neither person assumes receipt or silently switches to a more revealing route. |
| Close and return tomorrow | Session ended | Session ended | Neither expects an archived report, remote deletion or automatic reconnection. |

Compare fresh installation with installed use, screen reader and keyboard
with pointer input, and direct comparison with in-person QR. Include right-to-left
text and translated warnings. Provide a way to inspect the evidence without
memorizing digits or relying on color. If time runs out, start a fresh request
instead of extending an expired authorization. Use [WCAG 2.2](https://www.w3.org/TR/WCAG22/)
and [RFC 9620](https://www.rfc-editor.org/rfc/rfc9620.html) as review guides.

**Measure independently** how many people complete the task, approve the
wrong party, misinterpret network exposure, need assistance or prefer their
existing channel. Record time to first reply, extra messages and where people
stop. The earlier one-minute target is an installed Fast usability hypothesis.
Exclude deliberate waiting from interaction time and report elapsed time too.
Do not use it as a universal timeout. A single wrong-party approval or
unintended disclosure in a safety-critical task triggers redesign and retest.
Zero observed errors in a small pilot cannot prove safety.

## Implementation boundaries

### 1. Establish the recipient and enforce policy before network activity

Keep the initial preview local. Separate opening, proof gathering, requesting
entry, deciding, committing membership and delivering the Welcome. Define an
explicit boundary before the first lookup, login or peer contact. A browser
landing page may already have disclosed a visit. A Private flow cannot assume
an ordinary HTTPS visit is harmless.

| Workflow | Evidence the guest needs | Evidence the host needs | Unresolved work |
| --- | --- | --- | --- |
| Current invitation | Authenticated confidential handoff, valid signed host binding | Possession and exact proposed device, independent comparison and approval | Harden handoff UX without weakening [ADR 0038](../adr/0038-interactive-fast-terminal.md). |
| Targeted account | Recipient and requested disclosures understood before sign-in | Fresh assertion for expected stable subject, audience, challenge and exact device, then approval | Public descriptor, issuer trust, consent, bridge controls and durable replay. [The demo](../adr/0039-preview-github-targeting-offline.md) covers only synthetic review. |
| Verified destination research | Independent trust in an organization or recipient and its binding to this exact host and request context | Acceptable evidence under a separately specified pseudonymous request policy, exact guest device and approval | Who vouches for the host, how roles expire, continuity, guest abuse limits and refusal. No live route exists. |

For the eventual product, intersect what the invitation permits with each
client's policy, realm constraints and reviewed provider capabilities.
Reject incompatible combinations before using a prohibited path. Clarify
what requires a new session. Do not let a previous account selection or an
invitation change other profiles. Follow [transport selection](../specs/TRANSPORT_ABSTRACTION_V1.md#profile-selection-negotiation-and-change).

### 2. Keep admission authority in the existing Rust core

The [canonical protocol](../ARCHITECTURE_V2.md#protocol-objects) owns version,
suite, size and encoding. Keep the current secret invitation separate from
future public formats. Require negative cross-version and cross-method tests.
Expose only minimal, display-safe facts to the UI. Retain the provider-owned
proof, live reservation and exact verified KeyPackage in one place. A cached
screen, copied decision or account response grants no membership. Preserve
[ADR 0009](../adr/0009-bind-admission-to-the-mls-key-package.md) and
[ADR 0022](../adr/0022-use-a-provider-neutral-approval-context.md).

Retain MLS and HPKE for their established purposes. The [current pins](../../Cargo.toml)
include `mls-rs` 0.56.0 and the [locally patched provider](../adr/0036-update-aws-lc-for-patched-rustls.md).
The [upstream README](https://github.com/awslabs/mls-rs/blob/main/mls-rs/README.md)
distinguishes RFC conformance from a full independent audit. Commission
review of the exact provider, enabled features, admission logic, storage and
update boundaries. Test interoperability with an independent implementation.
No custom primitives or new cryptographic construction is proposed here.

### 3. Separate committed work from delivery and deletion

The [inviter transaction](../specs/INVITER_JOIN_TRANSACTION_V1.md) owns
commit, invitation consumption, replay and exact Welcome outbox state.
Recover ambiguous results from the durable owner. Reconcile duplicate
deliveries and reject stale acknowledgements. The joiner must persist the
group and consume the one-time KeyPackage together. Never reconstruct live
admission from a saved approval. Keep new directional message queues distinct
from the pre-membership Welcome endpoint.

| UI event | What the client may conclude | What remains uncertain |
| --- | --- | --- |
| Approval entered | The user recorded a decision for that request | Membership may still fail. |
| Membership committed | The inviter's transaction committed | The guest may not have received the Welcome. |
| Mailbox accepted | An authorized deposit was accepted | Loss, expiry and delayed retrieval remain possible. |
| Authenticated guest response | The other client used the session | No proof that a particular person read anything. |
| Ended locally | The local conversation ended | Outstanding delivery, provider copies and recipient actions follow separate rules. |

Specify independent limits for invitation, admission, mailbox, inactive
session, local history, replay protection and recovery state. Recheck clock
validity and generation at transitions. Simulate delay beyond each limit.
If a committed Welcome expires undelivered, keep the invitation consumed and
specify how each client ends its remaining state. Do not reuse membership.

[RFC 9750 §8.2.2](https://www.rfc-editor.org/rfc/rfc9750.html#section-8.2.2)
describes the risk of idle clients retaining old secrets. Decide how long a
client can remain offline, how the two-person session terminates on inactivity
and which old keys must disappear. Test independent client and server stale
snapshots, backup restore, failed rekey and interrupted deletion. Keep
[sealed-mode restrictions](../adr/0016-use-a-session-scoped-sealed-vault-contract.md)
during lock and unlock. A retained encrypted database alone cannot prove freshness.

### 4. Prove modularity and privacy with controlled experiments

Begin with one non-replicated mailbox implementation hosting separate
directional queues. Use an independent second implementation as the
interoperability test. Keep the directory optional. Compare the same
synthetic trace across operators and approved profiles. Test the following
before adding complexity.

| Experiment | Observe and compare | Failure that blocks the associated claim |
| --- | --- | --- |
| Operator substitution | Replace only the mailbox for a new session. Reuse identical canonical fixtures, rights, budgets, failure cases and client builds. | A client must change its admission provider, key format or trust root for unrelated roles. |
| Public lookup | Compare direct handoff, authenticated directory and public lookup with a known synthetic subject. Inventory which observers see the same deposit ID. | An operator can reconstruct a mapping described as hidden, even without collusion. |
| Sealed inbox | Deliver while locked, resume after stale unlock, crash before acknowledgement and restart. | Preview, decryption, admission, remote acknowledgement or key rotation while sealed. |
| Overload | Compare fresh, duplicate, expired and excess deposits, including after restore. Measure storage, work, starvation and legitimate delivery. | Unbounded work, cross-queue interference beyond policy, or exposing a permanent identity to obtain basic service. |
| Network policy | Test first launch, invitation, idle, reconnect, issuer outage, update and shutdown. Count forbidden destinations as well as unexpected process traffic. | Any out-of-profile traffic, silent downgrade or unsupported privacy label. |
| Release and restore | Verify software and realm updates separately. Rehearse key rotation, stale metadata, operator loss, backup recovery and explicit trust reset. | An obsolete release or service generation silently regains authority or changes a live session. |

Use [RFC 6973](https://www.rfc-editor.org/rfc/rfc6973.html) to inventory
collection, correlation and retention. For each role distinguish transient
fields, operational logs, backups and combined views with other operators.
Test quota limits before [Privacy Pass](https://www.rfc-editor.org/rfc/rfc9576.html)
experiments. Measure partitioning by issuer and network context. Keep spam
controls independent of content access.

### 5. Require evidence for the actual deployed combination

Prioritize the existing [Fast observer matrix](../evidence/transport-iroh-fast.md#fastv1-observer-matrix).
[Iroh's connection model](https://docs.rs/iroh/1.3.0/iroh/) can involve relay
and direct paths during one exchange. Preserve observations across initial
contact and transitions. Compare Tor and delayed mixnets separately against
their own observer models and operating costs. Do not infer privacy from
packet encryption, provider declarations or an end-of-session route snapshot.

Map results to the [L0–L6 strategy](../plans/REAL_WORLD_E2E_TESTING.md#test-layers).
First protect deterministic contracts and two-client behavior, then test
faults, deployed services, real network paths, hostile platform conditions
and operated releases. Require Linux, macOS and Windows evidence for the
same desktop baseline. Test signed release and update recovery against
[TUF's failure model](https://theupdateframework.io/docs/security/) and use
[independent rebuilds](https://reproducible-builds.org/docs/definition/)
to check artifact correspondence. Keep audits tied to the exact integration.
Publish residual risks, redacted evidence and incident response responsibilities.

## Local observations

At `d91d57f`, on macOS 26.6.2 arm64 with Rust 1.97.1 and Node 22.23.4, the
following commands ran against the local checkout with working-tree changes.
The code index lagged the checkout. Direct source and contract reads were
used for version-sensitive conclusions.

```sh
node --test spikes/sealed-invitation-provider/test/provider.test.mjs
cargo run -p sessionctl --example github_preview --locked --offline
cargo test -p session-storage -p session-transport -p transport-conformance -p session-crypto-mls --locked --offline --quiet
node scripts/check-repository.mjs
node --test scripts/check-repository.test.mjs scripts/setup-codex-links.test.mjs
git diff --check
```

The invitation simulator passed 26 tests. The synthetic preview rejected
the different account, displayed one matching request, rejected repeat review
and ended without granting membership. The four Rust packages passed 229
tests. Repository policy, 119 tooling tests and the tracked whitespace check
passed. A separate check resolved local links and anchors in the five new
research documents and checked whitespace and external URL syntax.
These results exercise existing components only. They establish no
live issuer, hosted operator, platform vault, anonymous route, usability
outcome, independent review or production readiness.

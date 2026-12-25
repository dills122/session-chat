# First-contact platform validation

[Tracked work](../ROADMAP_V2.md#platform-milestones) follows the [roadmap](../ROADMAP_V2.md),
[threat model](../THREAT_MODEL.md) and accepted ADRs.

**Start with the existing headless join and change one assumption at a time.**
Can two independently built clients agree on who may join, what each side
knows, which service may act and what survives interruption? Describe the
answer using protocol events and observable effects. Keep the terminal as
one client. Defer UI work, SDK packaging, language bindings and shell selection.

## First flow to trace

A reporter invites a source after a trusted introduction. Neither needs a
permanent account for this flow. Use the [scripted client](../../apps/sessionctl/README.md#scripted-client)
as the executable baseline. Its approval is simulated. Deliberately separate
the human decision from what the core can establish.

| Step | Owner and input | Observable outcome | What a client cannot infer |
| --- | --- | --- | --- |
| Issue | Inviter creates a fresh, expiring secret invitation | One private handoff available | Who received or copied it |
| Request | Guest chooses to proceed and supplies a protected request for a specific device | Inviter verifies and reserves one exact guest KeyPackage | Possession identifies the intended person |
| Decide | Inviter compares the pending request independently and explicitly accepts or declines | Only the live reservation can proceed on acceptance | A human actually compared codes just because the client submitted approval |
| Commit | Inviter commits membership, consumption, replay state and exact Welcome outbox together | A committed result can release the Welcome | The guest has joined or read anything |
| Join and reply | Guest validates the Welcome and the required peer evidence, then sends an authenticated response | The peer device participated | Employment, real-world identity or a human read receipt |
| End | Local close, remote removal and retention each follow distinct rules | Report only the transition actually observed | Closing a terminal evicted a peer or erased another device |

In [RC10](../ROADMAP_V2.md#terminal-and-release-status), the guest checks
the confidential file offline and chooses `/join` before connecting. Both
people still need an independent comparison before host approval under
[ADR 0038](../adr/0038-interactive-fast-terminal.md). Count these interactions
separately. Offline review cannot establish the host’s identity or enforce
the proposed policy on both clients.

## Cases and evidence

Keep the [29 case IDs](FIRST_CONTACT_SCENARIOS.md) as use-case references.
Use the existing [canonical test catalog](REAL_WORLD_E2E_TESTING.md#canonical-scenario-catalog)
for executable scenarios. The mapping below identifies relevant evidence
and open work. A related test passing does not close an entire use case.

| Cases | Platform question | Existing starting point | Gap to retain |
| --- | --- | --- | --- |
| A01–A06 · trusted introduction | What happens when a valid holder is the wrong person, a decision expires or someone closes? | `E2E-JOIN-001`, `E2E-JOIN-002`, `E2E-MSG-001` and terminal decision rules | Test explicit refusal separately from malformed input. A valid request from a forwarded secret can pass verification. Human comparison stays a separate assumption. |
| B01–B07 · source checks desk | Who authorized the group creator, and is the actual member still the expected recipient? | [Recipient analysis](../research/RECIPIENT_AUTHENTICATION.md) and the existing guest binding as a comparison | No live creator proof. Model independent expectations, freshness and changed keys before contact and before readiness. |
| C01–C04 · source invites reporter or maintainer invites contributor | Can the intended guest prove account control without changing capability admission? | Offline GitHub example and [test-only signed review](../../apps/sessionctl/tests/signed_admission_lab.rs), plus [alternating capability runs](../../apps/sessionctl/tests/mixed_admission.rs) | Synthetic review only. Keep role proof, safe discovery, live delivery and formal intake separate. |
| P01–P03 · restricted route or operator change | Can an operator or client silently change policy or reuse rights? | `E2E-AUTH-001` and planned `E2E-PRIVATE-001` | Test policy decisions offline. Actual network observations and independent service implementations remain necessary. |
| D01–D09 · delayed delivery | Who owns the committed result after lock, crash, duplication, expiry or restore? | `E2E-TXN-001`, `E2E-MSG-002`, `E2E-RETENTION-001` and `E2E-RESTORE-001` | Isolate inviter recovery, guest import, queue acknowledgement and stale restore. Offline tests alone cannot prove a deployed service's behavior. |

For each case record actor, preconditions, attempted action, owning component,
permitted transition, forbidden effects and recovery after interruption.
Label evidence as observed, modeled, human judgment or unresolved. Keep
the same expected results across clients. Local bindings and interoperation
between independent clients are separate decisions. A local API need not
be remotely exposed. Each client still needs review of its key custody,
code delivery, storage and network behavior.

### First use case and its limits

The same invitation can lead to very different outcomes. These distinctions
apply equally to an interactive terminal, a native app or a web client.

| Case | What the platform can check | What remains outside that result |
| --- | --- | --- |
| A01 · intended guest | The accepted request binds to the exact device material added to the group. | The scripted approval does not demonstrate a human check. |
| A02 · public handoff | Classify the invitation as secret and keep it out of public formats and logs. | A client cannot prevent someone from publishing a copy elsewhere. |
| A03 · unintended holder | A valid holder can produce a fresh request. Declining that request must prevent membership. | Rejecting copied proof for a different key does not prevent the holder of a copied secret from requesting with their own key. |
| A04 · no independent channel | A client can decline or cancel. The core can enforce that decision. | Matching digits alone cannot establish channel independence. |
| A05 · late decision | Reject an expired authorization. Test terminal input timing separately from protocol validity. | A prompt timer cannot establish the freshness of a stored invitation. |
| A06 · close | Test local cleanup and MLS removal separately, including rejection after removal. | Local close alone provides no evidence of remote erasure or revocation. |

## Boundaries the tests must make observable

Record the last completed action and count attempted effects per actor,
including rejected provider calls and retries. Reuse existing redacted
evidence. Keep new test observations bounded and free of identifiers,
credentials, protocol bytes and content. The outcomes below describe facts
a client could report. They prescribe no presentation.

| Decision point | Owner and preconditions | Result observable by a client | Effects that remain forbidden |
| --- | --- | --- | --- |
| Before first network use | Each client applies its own policy, realm, allowed profile, provider capability and known invitation constraints. Recheck as new peer information arrives. | No permitted route, local refusal | DNS, previews, issuer or directory contact, relay setup, fallback and background retries outside policy |
| Before evidence disclosure | Local admission policy checks required evidence, intended audience and user consent. B checks independently expected destination before contact. | Required disclosure and the option to decline before sign-in | Automatic account selection, crossing methods or sending private proof to an operator |
| At review | Provider retains fresh proof, one reservation and the exact guest KeyPackage. The UI shows display facts. | Mismatch, stale input or refusal ends this attempt at the appropriate stage. | Approval by copy, stale screen, different key, or decision authority in the UI |
| At inviter commit | Durable owner atomically records MLS state, consumption, replay outcome and exact Welcome outbox. | Committed, guest readiness unknown. Reconcile ambiguous results with storage first. | Early Welcome release, another Add or inferred receipt |
| At guest join | Validate MLS state. B additionally checks the actual creator identity against the independent expectation before readiness. | Recipient check failed after possible earlier contact | Readiness or chat after failed proof, assuming inviter rollback, retrying a used transient identity |
| During delay or lock | Exact vault generation, durable owner and right-specific mailbox authority each govern their own operation. | Locked, waiting, unavailable or ended, according to facts actually known. | Polling with sealed rights, new off-profile traffic, acknowledging an uncommitted import or inferring a human read |

The host can begin network work while waiting for a guest. Put its policy
decision **before starting the endpoint**. Local preview protects only the
client doing that preview. At every later step, a tightened policy, clock
failure, changed member or stale generation overrides an earlier success.
Preserve prior committed state. Do not claim a client can recall information
that has already left it.

### Policy and lifecycle deliverable

The [policy before contact table](POLICY_BEFORE_CONTACT.md) records these
decisions for both clients and maps them to current behavior. The brief below
defines what it must cover.

After the [forwarded invitation test](FIRST_CONTACT_GAP_REVIEW.md#first-implementation-ticket),
write a decision table for each client. Start with its own constraints,
the realm minimum, the invitation restrictions and supported providers.
A combination is eligible only if all applicable constraints allow it.
Unknown required evidence cannot be supplied by the invitation itself.
For every refused action record the first disallowed effect and check it
never occurs, including on restart. This is a test design, not a new API.

Keep the following clocks independent. Use controlled time in fixtures
and exercise just before, exactly at and just after each boundary.

| Limit | What to test |
| --- | --- |
| Host wait and invitation validity | Ending a live wait retires the endpoint. Offline signature verification alone cannot reopen it. |
| Request, proof and decision | A prompt retry cannot extend authorization. Expiry while awaiting approval prevents Add. |
| Recipient evidence | Fresh status at preview may be stale at join. Recheck before readiness. |
| Welcome and mailbox | A committed join can outlive undelivered work. Expiry must neither authorize another Add nor imply receipt. |
| Vault, session and replay | Lock restricts secret operations. Closing a conversation must not erase outstanding recovery or replay obligations prematurely. |

Before implementing new clock rules, use the [time decisions](POLICY_BEFORE_CONTACT.md#time-that-is-unknown-moves-or-stops)
to settle which source of time each owner can trust, how it handles
uncertainty or regression, and which obligations survive restart. The terminal's laboratory clock and exercise
ticks do not determine deployed lifetimes.

### Keep the services independently replaceable

For a fresh session hold the admission fixture and chosen profile constant,
then change only the operator being tested. Record the expected recipient,
rights, observers, counters and failure outcome on both sides. Repeat with
a combined operator to expose what it can correlate.

| Change | Allowed difference | What must stay independent |
| --- | --- | --- |
| Remove the directory | Private handoff still works. No address lookup is offered. | Guest admission and session keys |
| Replace the sealed invitation store | New deposit route, quotas, retention and availability | No authority to assert desk identity, accept a guest or read session content |
| Replace the session mailbox | New scoped deposit, receive and acknowledgement rights and checkpoints | Same admission policy and meaning of user approval. Old rights cannot authorize new queues. |
| Replace the role issuer | Explicit change of the affected local trust policy | No mailbox access, route override, automatic trust migration or effect on provider-free A |
| Remove an allowed transport | Waiting or an explicit refusal if no allowed route remains | No silent downgrade, change of identity requirements or migration of a live session |

Model one operator per service first. Hosting all roles together is an
operator choice with a larger combined view. A user-run server can still
observe access patterns. [Independent hosting research](../research/INDEPENDENT_TRUST_SERVICES.md)
covers observer and retention questions. Live substitution requires
interoperability evidence from distinct implementations.

## Work order

Use the [case-by-case gap review](FIRST_CONTACT_GAP_REVIEW.md) and its
[implementation order](FIRST_CONTACT_GAP_REVIEW.md#implementation-order).
The first ticket checks the decision on a fresh request from a forwarded
invitation. Reuse existing tests and supply human decisions as explicit
inputs. Keep hypothetical policy and service models outside production
authority.

### Delivery constraints

Keep the invitation store, one-Welcome endpoint
and reusable message queues distinct. [ADR 0032](../adr/0032-reject-unbound-adapter-checkpoints.md)
requires Memory and Iroh to reject checkpoint-bound polling. Use a test
double that actually binds the issuing mailbox and generation. Do not
remove the binding to make a test pass. [ADR 0016](../adr/0016-use-a-session-scoped-sealed-vault-contract.md)
allows bounded opaque arrival during lock. It confers no authority to poll,
decrypt, import or acknowledge. [ADR 0020](../adr/0020-separate-vault-unlock-work-from-lifecycle-acceptance.md)
governs stale unlocks and [ADR 0031](../adr/0031-separate-transient-and-durable-mls-add-results.md)
governs durable output. A simulated pass is a prerequisite for integration
design only.

## Exit decision

Advance a flow to implementation planning when its owner, inputs, allowed
effects, refusal and recovery behavior are explicit. Identify which gaps
need a new contract, which need additional tests and which require real
deployment evidence. Leave unsupported assurances unavailable.

The [paired exercise](FIRST_CONTACT_SCENARIOS.md#hand-out-separately)
remains available for later usability research. A headless run cannot
determine whether people would switch channels, understand a warning or
perform an independent comparison. Those questions do not block work on
the platform contracts.

## Roadmap impact and exit criteria

The [engineering queue](../ROADMAP_V2.md#build-queue) orders the work.
All phase gates remain in place. New behavior starts with the shared contract,
applicable ADR and threat-model updates, then versioned compatibility and
refusal fixtures. Preserve the existing canonical test identifiers.

## Checks on the starting point

These results predate RC10. The [current example](../IDENTITY_AND_ADMISSION.md#try-the-offline-preview)
requires an explicit `/share` before generating synthetic proof.

The single-process evidence command passed on the working tree. It
reported two messages, an epoch update, removal and rejection after removal.
The 24 existing headless tests below passed in a clean local clone of
`d91d57f` (7 fault, 13 independent-process and 4 phase-one tests).
Two independent-process evidence tests failed in the modified checkout.
The [controller](../../apps/sessionctl/src/l1_process/controller.rs) explicitly
rejects dirty provenance. Use a clean checkout for that suite. Both clients
use the same implementation, so this result leaves interoperability open.

```sh
cargo run -p sessionctl --locked --offline -- --evidence-v1
cargo test -p sessionctl --test phase_one --test faults --test l1_process --locked --offline --quiet
```

On 2026-12-25 the local checkout passed 60 focused Rust tests and 119
repository tooling tests. The offline preview declined a different subject,
presented one matching review, rejected its replay and granted no membership.
The code index lagged the checkout. Direct source and ADR reads informed
the timing and ownership findings. No human exercise or new scenario suite
has run. The commands below cover the existing baseline and document checks.

```sh
cargo test --locked --offline -p session-crypto-mls --test lifecycle --test storage_boundary -p session-storage --test vault_lifecycle --test opaque_inbox --test unlock_orchestration -p session-transport --test receive_state_contract
cargo run -p sessionctl --example github_preview --locked --offline
node scripts/check-repository.mjs
node --test scripts/check-repository.test.mjs scripts/setup-codex-links.test.mjs
git diff --check
```

# Session Chat 2.0 roadmap

The goal is an open platform for temporary two-person conversations.
Independent clients should be able to follow the same protocol and use
separately operated services. Each phase needs a runnable slice and evidence
for its own claims. The terminal is our first client. A release candidate
is a test build.

<!-- current-claim:fast_v1_delivery=implemented_experimental -->

## Current target

**Prove the platform flows before investing in another client.** Start with
a reporter and a source who already have a trusted introduction. The
[29 scenarios](plans/FIRST_CONTACT_SCENARIOS.md) also cover maintainers,
civil society contacts and self-hosted groups. Use invented data in the
existing headless and terminal tools. The experimental builds are unsuitable
for sensitive conversations. [Public card chat](#public-card-chat) is a separate
program that runs next to this one.

### Build queue

The [coverage review](plans/FIRST_CONTACT_GAP_REVIEW.md) records the evidence
and the next test for every case. This order prioritizes work within the
phase gates below. Research can proceed ahead of a live integration.

| Order | Deliverable | In the source today | Needed to advance |
| --- | --- | --- | --- |
| 1 | [Forwarded invitation test](plans/FIRST_CONTACT_GAP_REVIEW.md#first-implementation-ticket) | Copied proof, a second holder, decline, late approval and commit recovery are tested. | Human comparison stays an assumption. Keep these as regression controls. |
| 2 | [Local policy and lifecycle decision table](plans/POLICY_BEFORE_CONTACT.md) | The terminal decides its route before an endpoint. Retry is gated and [modeled on both sides](../apps/sessionctl/tests/route_history_model.rs), but no client uses that gate. [Commit histories](../crates/storage-sqlcipher/tests/unit/commit_history.rs) cover expiry and reopening. | Decide whether to save a route for restart. System sleep is not covered. |
| 3 | Second admission provider in the laboratory | A [test-only signed review](IDENTITY_AND_ADMISSION.md#run-the-signed-admission-laboratory) checks consent, target, device and replay. [Alternating runs](IDENTITY_AND_ADMISSION.md#alternate-capability-and-targeted-runs) show capability sessions joining through provider failure with no account calls. Targeted runs are simulated and end at review. They do not implement `PendingAdmission`, and nothing live uses them. | [ADR 0022](adr/0022-use-a-provider-neutral-approval-context.md#amendment-bind-one-answer-to-one-live-review) binds one answer to one live review for capability requests. Naming a second method still needs a reviewed change to it and to the approval record. |
| 4 | Recipient authentication research | A [replayable B01–B07 table](research/RECIPIENT_AUTHENTICATION.md#decisions-to-replay) compares early and late creator authorization on paper. It recommends keeping the mode unavailable. | Review the trust decision. Executable fixtures ([#512](https://github.com/dills122/session-chat/issues/512)) are blocked until then. |
| 5 | Mailbox ownership and recovery contracts | A [proposed Welcome contract](specs/GUEST_WELCOME_RECOVERY_V1.md) says who may acknowledge. It is not adopted or implemented. | Decide first how a guest keeps a durable identity before it knows the group ID. Reusable queues need a provider that checks checkpoints. |
| 6 | Delayed join across components | Host commit, guest import and local mailbox are tested separately. | [#513](https://github.com/dills122/session-chat/issues/513) needs the contract from step 5 accepted and a runnable guest import owner. |
| 7 | Independent hosting and client interoperability | [Run the local stream lab](../apps/sessionctl/README.md#headless-local-stream-lab) to exercise one implementation in both roles over anonymous pipes. A [proposed profile](specs/OPEN_PROTOCOL_PROFILE_V1.md) lists what a second one still lacks. | Review [ADR 0040](adr/0040-require-a-complete-profile-for-interoperability.md) with its first [laboratory profile](specs/LOCAL_STREAM_PROFILE_V1.md), then settle the [gaps G1–G6](specs/OPEN_PROTOCOL_PROFILE_V1.md#gaps) for a network. [#514](https://github.com/dills122/session-chat/issues/514) waits for two independent implementations of one versioned profile. [#515](https://github.com/dills122/session-chat/issues/515) waits for a freshness source outside the restored store and belongs to Phase 3. |

**Picking up work.** Steps 3, 4 and 5 each wait for a reviewed decision before
more code: how approval names a second method, who may vouch for the recipient,
and how a guest keeps its identity. They can be reviewed independently. Step 6
depends on 5. Do not start 6 or 7 by weakening their prerequisites.

### Platform milestones

The [gap review](plans/FIRST_CONTACT_GAP_REVIEW.md#implementation-order)
defines the outcomes. GitHub tracks live status, blockers and acceptance
criteria. Milestones organize work across the steps above. They do not
change the protocol phases below.

| Milestone | Work and dependencies |
| --- | --- |
| [1 · Admission and recovery](https://github.com/dills122/session-chat/milestone/1) | Start with two holders of one invitation [#477](https://github.com/dills122/session-chat/issues/477). Then test late approval [#478](https://github.com/dills122/session-chat/issues/478) and uncertain commit recovery [#479](https://github.com/dills122/session-chat/issues/479) in parallel. |
| [2 · Policy before contact](https://github.com/dills122/session-chat/milestone/2) | After milestone 1, write the policy and expiry table [#480](https://github.com/dills122/session-chat/issues/480). Enforce it before contact [#481](https://github.com/dills122/session-chat/issues/481), then on retry and restart [#482](https://github.com/dills122/session-chat/issues/482). The independent commit clock work [#398](https://github.com/dills122/session-chat/issues/398) can start earlier. Coordinate storage fixtures with [#479](https://github.com/dills122/session-chat/issues/479) and expiry semantics with [#480](https://github.com/dills122/session-chat/issues/480). |
| [3 · Independent trust decisions](https://github.com/dills122/session-chat/milestone/3) | After [#480](https://github.com/dills122/session-chat/issues/480), run the synthetic provider [#483](https://github.com/dills122/session-chat/issues/483), recipient research [#485](https://github.com/dills122/session-chat/issues/485) and Welcome ownership [#486](https://github.com/dills122/session-chat/issues/486) in parallel. Welcome recovery also depends on [#479](https://github.com/dills122/session-chat/issues/479). Prove provider isolation [#484](https://github.com/dills122/session-chat/issues/484) after [#481](https://github.com/dills122/session-chat/issues/481) and [#483](https://github.com/dills122/session-chat/issues/483). |

Keep the live bridge in Phase 2, durable services in Phase 3 and Private
route and wallet experiments in Phases 5–6. Public card chat has its own order
and waits for none of these phases.

### Public card chat

**A new program next to RC10.** It changes no RC10 format, code or test. The project
owner approved the [design](plans/PUBLIC_CARD_CHAT.md) on 2026-12-28, but not yet the
[changes since then](plans/PUBLIC_CARD_CHAT.md#changed-since-the-approval). Nothing is
built. Nobody outside the project has reviewed it. Its decisions,
[ADR 0043](adr/0043-admit-a-guest-through-a-public-card.md),
[ADR 0044](adr/0044-require-tor-and-separate-mailboxes-per-direction.md) and
[ADR 0045](adr/0045-allow-longer-key-packages-for-public-cards.md), are proposed and
not in force.

| Part | What | Needs first |
| --- | --- | --- |
| 1. [Decisions and formats](plans/PUBLIC_CARD_FORMATS.md) | ADRs, exact formats, limits, threat model and formal model. Written as proposals. | Owner approval |
| 2. [Throwaway network test](plans/PUBLIC_CARD_NETWORK_TEST.md) | One locked test message over Tor to someone offline, through SimpleX and through Nostr. Never shipped. | Owner approval |
| 3. [Groundwork](plans/PUBLIC_CARD_GROUNDWORK.md) | Crates, the connection interface, mailbox facts and closing, a Tor profile and one shared test set | 2 |
| 4. [SimpleX adapter](plans/PUBLIC_CARD_GROUNDWORK.md) | Our own small client, from the public specification | 3 |
| 5. Nostr adapter | A library for messages, our own connection | 3 |
| 6. Tor path | The one component that opens connections | 3 |
| 7. Host storage | Card keys, waiting messages, records, a passphrase and key destruction | 3 |
| 8. Vouching | Website, full address and test list | 1 reviewed, 6 |
| 9. Joining and chat | Headless, on an in-memory mailbox | 1 reviewed, 3 |
| 10. Putting it together | The new terminal program and the three mailbox pairings | 4 to 9 |

Parts 1 and 2 run at the same time. Parts 4 to 7 only carry or store locked bytes,
so they do not wait for the outside review. **Parts 8 and 9 wait for it.** No vouching
or joining code comes before that review. The [request for it](plans/PUBLIC_CARD_REVIEW_REQUEST.md)
is a draft for the owner to send. The [design](plans/PUBLIC_CARD_CHAT.md#done-when)
says when the program is done.

These stay on the roadmap:

- **Independent clients and self-hosting.** Step 7 of the build queue continues. Anyone
  should be able to write a client for public cards or run a mailbox for them.
- **A mailbox of our own, later.** The [mailbox lessons](MAILBOX_LESSONS.md) decide
  whether it is worth building and what it must do better.
- **A mixnet, later,** as a slower choice than Tor.

### Terminal and release status

[RC10](https://github.com/dills122/session-chat/releases/tag/v0.1.0-rc.10) ships Chat and the Fast adapter for Windows x64, Apple
silicon and Linux x64. [Master CI](https://github.com/dills122/session-chat/actions/runs/51808314897),
[CodeQL](https://github.com/dills122/session-chat/actions/runs/51808314478) and
[packaging](https://github.com/dills122/session-chat/actions/runs/51808314951) passed at
[`4ee0684`](https://github.com/dills122/session-chat/commit/4ee0684d2317d64bf6046472abbc991f8074c7cb).
The host can locate the invitation with `/show`. The guest reviews it
offline before `/join`. The [synthetic GitHub preview](IDENTITY_AND_ADMISSION.md#try-the-offline-preview)
asks for `/share` and runs only from source. It grants no membership.

[RC9](evidence/rc9-mac-droplet.md) remains the latest recorded Mac/Linux
internet run. Its eight passes do not cover RC10. Repeat the
[Droplet checks](../infra/do-smoke/README.md) separately from human testing.
With synthetic data, have a Windows host find a replacement invitation
and a Mac guest cancel once, then join. Compare codes independently before
approval. Check the first reply, long Mac pastes and folder alerts after close.

## Guiding approach

Resolve [bridge trust and OAuth](RESEARCH_BACKLOG.md#github-identity)
before live account admission. Keep capability chat independent. Choose a
desktop shell after usability evidence. Persistent inboxes need key custody,
migration recovery and rollback protection. Keep Private transport and
wallet experiments separate.

[Chat](adr/0038-interactive-fast-terminal.md) uses one live link. The Fast
mailbox is volatile. Track NAT, outages, lifecycle and packet captures under
[Task 10](evidence/transport-iroh-fast.md#open-task-10-evidence).

## Phase 0: freeze the design baseline

Define the product, architecture, identity boundaries, threats, wire sketches,
downgrade policy, research backlog and ADR process. Require a common admission
interface for GitHub, credentials, capabilities and manual review, and a common
envelope interface for Fast and Private. Distinguish verified, trusted,
private, anonymous and ephemeral. Label unknowns.

## Phase 1: protocol laboratory

**Complete** on `5a220bd9376d51b9b3943e997fc5c93ddcfa91ca`.
The [evidence matrix](evidence/phase1-closeout.md) records tests, independent
review and Linux, macOS and Windows passage. Repeat the full gate for each
new behavior or evidence revision. The [closeout plan](plans/PHASE1_PROTOCOL_CLOSEOUT.md)
defines scope under [ADR 0004](adr/0004-build-v2-as-a-parallel-protocol-laboratory.md).
[ADR 0006](adr/0006-retire-v1-from-the-default-branch.md) retires v1.
Never import its JWTs, Redis membership, Socket.IO objects or invitation hashes
as cryptographic state.

- Without GUI or network, authenticate expiring capability invitations
  read-only, protect join requests, bind approval to the exact proposed MLS
  member, reserve only local issuance and consume with successful membership.
  Exchange encrypted text, update epochs, remove and reject subsequent use.
- Test hostile and replayed inputs before mutation, opaque captures,
  deterministic faults and key/state invariants (property or model tests
  where practical). Preserve [coverage gates](CODE_COVERAGE.md).
- Require durable authorization, atomic inviter and joiner recovery, exact
  Welcome retry, shared transport conformance and hostile independent
  processes. The [audit brief](INDEPENDENT_AUDIT_BRIEF.md) scopes SQLCipher,
  provider and key-wrapper evidence. Application kills leave power loss,
  platform custody and rollback open.
- Apply the [transport contract](specs/TRANSPORT_ABSTRACTION_V1.md)
  through local adapters, deterministic faults and shared conformance before
  expanding network providers. Follow the [implementation plan](plans/TRANSPORT_ABSTRACTION_IMPLEMENTATION.md)
  and [E2E strategy](plans/REAL_WORLD_E2E_TESTING.md) for cross-system gates.

## Early product-validation track

Use the [platform validation plan](plans/FIRST_CONTACT_VALIDATION.md) to
test transitions, owner responsibilities and refusal paths without a new UI.
Before desktop selection or Phase 3 completion, check with representative
participants using synthetic fixtures or the existing headless tools. Test
whether they distinguish account control from trust, check devices before
approval and understand failure, metadata and retention. Keep those results
separate from protocol evidence. Select a shell in a dedicated ADR.

## Phase 2: prove identity independence

Build on the isolated synthetic example with provider-level signed test
attestations and negative fixtures for the wrong subject, verifier,
invitation or device. Resolve [OAuth and bridge trust](RESEARCH_BACKLOG.md#github-identity)
before live integration. A minimal GitHub bridge must leave capability
admission working unchanged.

Exit criteria:

- The same invitation/join state machine accepts either configured proof type.
- GitHub attestations bind provider subject, invitation challenge, audience,
  expiration, and the complete ADR 0009 tuple: canonical KeyPackage reference,
  session-scoped credential identity, leaf signature key, MLS version and
  ciphersuite, and join-request identifier.
- Copying a targeted invitation cannot admit another GitHub account.
- Capability admission makes no GitHub or bridge requests. Network metadata may still be visible.
- Raw GitHub tokens never enter rendezvous, peer messages, or logs.

## Phase 3: rendezvous and fast delivery

Implement:

- Optional rotating receive-bundle directory and sealed first-contact mailbox
- Opaque capability-addressed mailboxes
- TTL and bounded storage
- Iroh or an equivalently evaluated direct/relay adapter
- Offline join, Welcome, and message delivery
- Docker Compose realm deployment

Exit criteria:

- Rendezvous and relay compromise does not reveal plaintext or group keys.
- The first-contact directory cannot read invitation traffic, and the sealed
  mailbox does not store external identity fields.
- Directory registrations and signatures bind the lookup address to the full
  rotating receive bundle.
- NAT and offline scenarios have repeatable integration tests.
- Abuse controls bound unauthenticated storage and computation.
- Operational logs remain useful without containing sensitive protocol data.
- Directory generation and previous-bundle digest update through one durable
  compare-and-swap transaction.
- The highest accepted generation survives restart and rejects stale-snapshot rollback.
- Crash recovery is tested before and after every registration write boundary.
- Concurrent competing successors across multiple service instances cannot both commit.
- Rotation history, draining mailboxes, and continuity-reset state recover consistently.

[ADR 0029](adr/0029-split-phase-one-crash-atomicity-from-rollback-resistance.md)
maps the original Phase 1 stale-snapshot criterion here. Phase 1 proves only
application-crash atomic restore; this Phase 3 rollback-resistance gate remains
open.

## Phase 4: desktop client

Create the desktop shell selected by its dedicated ADR around the Rust core.
Tauri is the leading privilege boundary; Angular or another UI framework is not
selected by the retirement history or this roadmap. ADR 0018 requires the
common local-app baseline to be implemented and tested across macOS, Windows,
and Linux together rather than treating ports as later phases.

Initial UX:

- Create a targeted or secret-capability invitation
- Open invitation deep links
- Review exactly what admission evidence was verified
- Compare a device fingerprint
- Approve or reject a request
- Exchange text messages
- Close a session and destroy retained keys according to policy
- Clearly show transport profile and metadata caveats

Exit criteria:

- The same baseline workflow and canonical state pass required build, lint,
  and conformance gates on Linux, macOS, and Windows.
- UI code cannot bypass core admission or MLS state transitions.
- Secrets use a reviewed protector whose measured capabilities satisfy the
  selected mode and are excluded from browser storage; native enhancements do
  not silently define the portable baseline.
- Deep-link parsing is fuzzed and treats links as attacker-controlled.
- Update signing and application provenance have a documented plan.

## Phase 5: private transport experiment

Add a Katzenpost-backed adapter and a deterministic adverse-network simulator.
After the primary Katzenpost integration boundary is understood, run a bounded
Nym comparison through the same canonical envelope workload, simulator trace,
observer matrix, and packet-capture format. This comparison does not add Nym,
its chain, or its credentials to the session security model.

Test:

- Delay
- Loss
- Duplication
- Reordering
- Corrupted envelopes
- Replay across epochs
- Service and route unavailability
- Queue exhaustion
- No-downgrade behavior

Exit criteria for experimental release:

- The client never opens fast paths in Private mode.
- Session behavior remains correct under the mixnet delivery model.
- The UI communicates latency and availability accurately.
- Network captures confirm the expected endpoint behavior.

Production privacy claims require additional evidence about anonymity set,
operator diversity, cover traffic, and real deployment conditions.

An independently scoped Tor/Arti onion-mailbox experiment may evaluate a
separately named low-latency Private Interactive profile. It is not a fallback
from Private Mixnet and does not inherit a mixnet traffic-analysis claim.
[Public card chat](#public-card-chat) does not wait for that experiment. It requires
Tor in a profile of its own, only connects out and hosts no onion address.

## Phase 6: credential admission experiment

Implement a wallet-facing admission adapter, preferably at an interoperable
presentation boundary such as OpenID4VP.

Start with:

- One credential format
- One configured trust model
- Holder binding
- Invitation challenge and verifier audience
- Local verification where possible
- Minimal claim disclosure
- Explicit correlation warnings

Exit criteria:

- An untrusted issuer cannot satisfy a trusted policy.
- A captured presentation cannot join another invitation or bind another key.
- Status and revocation behavior are documented and tested.
- The product does not claim unlinkability beyond demonstrated properties.

## Phase 7: hardening and external review

Before a security-focused public release:

- Protocol and wire-format review
- Dependency and cryptographic implementation review
- Desktop key-storage review
- Identity bridge assessment
- Mailbox abuse and denial-of-service assessment
- Reproducible packet-capture tests
- Fuzzing corpus for all untrusted decoders
- Signed update and release process
- Independent security review
- Published security policy and disclosure process

## Explicitly deferred

- Large groups
- Multi-device synchronization and account recovery
- Attachments
- Mobile background delivery
- Voice and video
- Federation
- Anonymous public rooms
- Post-quantum product claims
- Unlinkable credential claims without mature interoperable support

Deferral prevents these features from silently shaping the first protocol before
the two-person invitation and admission model is proven.

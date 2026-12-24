# Session Chat 2.0 roadmap

Proposed sequence. Each phase needs a runnable slice and evidence for its
own claims. A release candidate is a test build.

<!-- current-claim:fast_v1_delivery=implemented_experimental -->

## Current target

**RC8 should make invitations easier to use and keep chats open after a typing mistake.**
Keep the two-person terminal app and the RC7 invitation format. The
[published RC7 build](https://github.com/dills122/session-chat/releases/tag/v0.1.0-rc.7)
adds one-file joining, a repeating menu, help and an idle warning. All
[six Mac/Linux runs](evidence/rc7-mac-droplet.md) passed. Hosted macOS
Rust and L2 checks were unavailable at publication.

### Build queue

Proposed order for three small PRs. Each should work on Windows, macOS
and Linux with the existing approval flow and focused tests.

1. **Keep chat open after a long paste.** Today an oversized line
   [ends the session](../apps/sessionctl/README.md#interactive-terminal-chat).
   In connected chat, reject lines of 1,025 to 4,096 bytes locally,
   explain the 1,024-byte UTF-8 limit and accept the next message.
   Send nothing from the rejected line, never interpret its tail as a
   command and keep the idle deadline. Stop reading beyond 4,096 bytes
   or on queue overflow. Leave approval input and wire limits unchanged.
2. **Open an invitation directly.** Let a guest run
   `sessionctl-chat open <file>` with a downloaded RC7 file. Reuse the
   menu's bounded offline validation and private copy. Show the Fast
   network notice and require confirmation before connecting. On invalid
   input or cancellation, stay offline and leave the source untouched.
   Keep **J** and the existing direct commands working.
3. **Help the host find a waiting invitation.** Add `/invite` while
   waiting for a guest. Show the current file location and time left
   without creating another copy, restarting the wait or extending the
   five-minute limit. Stop offering it when approval begins. After expiry,
   return menu users to **H** for a fresh session once cleanup succeeds.

Use the [existing terminal driver](../scripts/CHAT_DRIVER.md) and
[Droplet runner](../infra/do-smoke/README.md) for regression checks.
Exercise the new actions directly as well. The current automation only
joins from the menu. Keep [Windows and human checks](evidence/rc7-mac-droplet.md#limits-and-follow-up)
separate. If the Windows retry probe times out again, use the
[stage diagnostics](plans/L2_PROCESS_FAULT_TESTING.md) added in
[#453](https://github.com/dills122/session-chat/pull/453).

## Guiding approach

The next admission milestone is [Phase 2](#phase-2-prove-identity-independence).
Start with offline GitHub proof fixtures while keeping capability chat
independent. Defer live OAuth until bridge trust is specified. Choose a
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

Before desktop selection or Phase 3 completion, test the
[prototype](PRODUCT_V2.md) with representative users. Record whether they
distinguish account control from trust, require approval despite valid proof,
recognize device changes, understand failures and distinguish Fast and Private
metadata exposure. Results inform UX only. Select the shell in a separate ADR.

## Phase 2: prove identity independence

Start with signed test attestations and negative fixtures for the wrong
subject, verifier, invitation or device. Resolve [OAuth and bridge trust](RESEARCH_BACKLOG.md#github-identity)
before live integration. A minimal GitHub bridge must leave capability
admission working unchanged.

Exit criteria:

- The same invitation/join state machine accepts either configured proof type.
- GitHub attestations bind provider subject, invitation challenge, audience,
  expiration, and the complete ADR 0009 tuple: canonical KeyPackage reference,
  session-scoped credential identity, leaf signature key, MLS version and
  ciphersuite, and join-request identifier.
- Copying a targeted invitation cannot admit another GitHub account.
- Anonymous capability mode makes no GitHub or bridge requests.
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

# First contact across roadmap phases and security gates

Review date 2026-12-25 · Repository revision `d91d57f` · Decision owner
Session Chat maintainers

The [engineering queue](../ROADMAP_V2.md#build-queue) supersedes the earlier
idea of beginning with a GitHub usability trial. Start with a private
introduction through the headless tools. Use public collaboration as a
comparison when testing a second admission method. Desktop and browser
options below are research for later decisions.

This review evaluates the [competitor recommendations](FIRST_CONTACT_AND_INVITATIONS.md).
It proposes clarifications and tests. It changes no protocol, release status,
approval policy, delivery commitment or phase exit criterion.

## Findings in priority order

| Priority | Finding | Decision before proceeding |
| --- | --- | --- |
| Blocks public sharing | The existing signed invitation contains the secret needed to make a request. A public QR code or URL would disclose it. | Give public targeting its own versioned contract and negative fixtures. Never encode the current file as a public link. |
| Blocks an assurance claim | A person who gets a forwarded invite can present a valid request for their own device. The host can approve the wrong requester. | Keep the separate check for the terminal. Test skipping comparison only with fixtures. Never turn a failed check into a weaker retry. |
| Blocks live targeting | Proof of the guest account answers only one direction of trust. A convincing replacement link can lead the guest to the wrong host. | Define what the guest can verify about the inviter and realm before disclosing account evidence. Show an unknown inviter honestly or stop where policy requires proof. |
| Blocks a live browser guest | A browser running the conversation would handle plaintext and key operations under a different delivery and update model. The desktop rules assume a privileged local core. | Separate app launch from browser participation. Retain a browser mockup for usability research. Require a separate architecture and security decision for a real web endpoint. |
| Blocks offline and expiry promises | The live wait timer, protocol validity, committed membership, delivery and deletion are different events. An offline guest can miss a deadline after the host approves. | Define visible outcomes when requests expire, a device locks, delivery fails or state is restored. Do not reopen a committed invite or promise erasure on close. |
| Release evidence | The three former RC9 queue items are in source. RC8 evidence predates them. | Keep source status and tested release claims separate. |

## Which path fits which person?

| Starting point | Smallest useful workflow | Remaining trust or setup cost |
| --- | --- | --- |
| Friends already have a trusted private channel | Share one confidential invitation. Compare the pending request independently, then approve. | The separate check still costs time. A temporary session must offer enough value to justify switching. No comparison code needs to travel with the invite. |
| Two people in the same place | Show a private QR on the host device, scan directly, confirm the pending request together. | A screenshot or forwarded QR loses the physical context. Keep an accessible file or text alternative on all desktops. Scanning the invite does not verify the guest. |
| Only a public GitHub handle is known | Target the stable account, publish a future public-safe descriptor, check the account proof, then approve. | Requires an account, honest provider and bridge, and a way to assess the inviter. Public observers can see the post. Anyone may attempt a request. |
| The recipient has already enabled a receiving address | Look up an authenticated rotating bundle and send one sealed invitation through the proposed post office. | Setup and polling move to the recipient. Standard lookup reveals the target. Deposit cannot approve a member or establish receipt. |
| Neither person has a trusted channel, shared context, address or account | Explain that a link alone cannot distinguish their intended friend from another holder. | Either establish a trust signal or accept weaker assurance under a future explicit policy. Do not treat a display name, timing or first arrival as evidence. |

**The post office is particularly valuable for repeat recipients.** It can
remove the external delivery step. It cannot reach an arbitrary first-time
GitHub user who has never registered a receive bundle. A high-entropy receive
code also has to reach the sender somehow. Keep it distinct from the short
code for comparing a pending request. See the
[first-contact proposal](../spikes/SEALED_INVITATION_PROVIDER_PROTOCOL.md)
and [architecture](../ARCHITECTURE_V2.md#optional-first-contact-directory-and-post-office).

## Source and release boundaries

[Menu replacement](../../apps/sessionctl/src/l1_process/chat.rs) landed
in `be5bcca`, [comparison redisplay](../../apps/sessionctl/tests/terminal_chat.rs)
in `18041bb` and the [synthetic example](../../apps/sessionctl/examples/github_preview.rs)
in `2620094`. The [RC8 runs](../evidence/rc8-mac-droplet.md) used
`835e4d4` and a driver. Follow the [release checklist](../ROADMAP_V2.md#terminal-and-release-status).

The [terminal](../adr/0038-interactive-fast-terminal.md#host-approval)
accepts a bare `/approve` and rejects a supplied wrong code. The command
cannot prove a human comparison. The five-minute handoff, 60-second decision
and 30-minute chat have separate limits. [File verification](../../apps/sessionctl/src/l1_process/network.rs)
uses a laboratory clock. A retired copy can pass offline checks while
referring to an endpoint that cannot join the new session.

## Phase-by-phase review

### Phases 0 and 1 · Preserve the foundation

Keep the four responsibilities in [ADR 0001](../adr/0001-separate-security-layers.md)
independent. An invitation carries a way to request access. The admission
provider checks the proposed member. Only a successful MLS change grants
membership. Delivery carries opaque data. A landing page, waiting screen,
directory entry or account login has none of those membership powers.

The [Phase 1 matrix](../evidence/phase1-closeout.md) closes the laboratory
at `5a220bd`. Its simulated approvals, controlled faults and application-kill
tests do not attest to the later terminal, real people, offline services or
stale-device recovery. The [claim ledger](../current-implementation.json)
classifies protected join and durable authorization as laboratory work and
FastV1 as experimental. Keep the scripted tools separate from human admission.

### Later usability research

After the [headless cases](../plans/FIRST_CONTACT_VALIDATION.md), compare
the private handoff, direct QR and a synthetic targeted invitation. If
browser feasibility is studied, keep the same admission rules and use
invented data only.

Measure time from invite receipt to the first reply, extra communications,
abandonment, wrong approvals, incorrect identity assumptions and recovery
after rejection or expiry. Split first-time and returning guests. Ask both
people who was checked, who can see addresses and what closing removes.
A faster path that leads users to approve the wrong device needs redesign.
Record aggregate outcomes only. No usability study has been completed by
this review.

### Phase 2 · Account proof and a public invitation

The [offline preview](../adr/0039-preview-github-targeting-offline.md) checks
synthetic subjects with identical names, request binding, time and one in-memory
review. It has no wire format or restart protection. Before integration:

- Define a signed, bounded public descriptor and encrypted request. Keep the
  [secret PSK contract](../specs/PROTECTED_CAPABILITY_JOIN_V1.md) separate.
  Specify what the public, bridge, guest and inviter can observe. A preview
  must not submit a request, consume an invitation or contact a peer.
- Pin the intended stable subject independently of the incoming proof. Decide
  issuer trust, revocation, minimal scopes, callback handling and proof
  lifetime. [GitHub's authorization guide](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app)
  describes S256 PKCE. Check the selected flow against
  [OAuth security guidance](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1).
  Keep raw provider tokens within the bridge. Capability mode makes no
  provider or bridge requests.
- Bind the [complete ADR 0009 tuple](../adr/0009-bind-admission-to-the-mls-key-package.md)
  to one exact request and member. Keep [approval display data](../adr/0022-use-a-provider-neutral-approval-context.md)
  separate from the provider-owned, one-shot decision. Define a bounded way
  to show account, issuer and proof time without passing tokens or raw proofs
  to the UI. Recheck expiry at commit. Test wrong account, lookalike, wrong
  issuer, substituted device, concurrent copy, replay after restart and denial.
  Do not retry a failed proof as invitation-only.

The [MLS credential model](https://www.rfc-editor.org/rfc/rfc9420.html#section-5.3)
leaves identity validation to the authentication service. A compromised
account or dishonest bridge remains a risk. A public post can be used for
targeted admission only once these controls and abuse limits exist.

### Phase 3 · Deliver the first invitation and subsequent messages

Keep three workstreams independently testable.

1. **Connected Fast.** Complete [Task 10](../evidence/transport-iroh-fast.md#open-task-10-evidence)
   with real NAT and route changes, peer and service outages, capture
   reconciliation, reconnection and mailbox lifecycle. Adapter snapshots
   cannot establish the path taken by Chat. Never use the all-rights Fast
   test file as a user invitation.
2. **Optional post office.** Separate directory lookup and sealed deposit.
   Require independent address attestation over the complete rotating bundle,
   short draining generations, bounded fixed-size knocks, quotas and abuse
   tests. Persist generation and previous digest atomically. Exercise
   competing successors, crash, stale restore and explicit continuity reset.
   OHTTP lookup, Privacy Pass stamps and transparency monitoring remain
   [research options](../RESEARCH_BACKLOG.md#transport-and-rendezvous).
   No general messages before admission.
3. **Rendezvous and self-hosting.** Persist before acknowledgement. Separate
   [deposit, receive, acknowledge and rotation](../adr/0010-use-right-specific-mailbox-capabilities.md).
   Resolve an ambiguous commit from the [durable owner](../adr/0023-use-restartable-durable-capability-authorization-shadows.md).
   Retry only the committed Welcome while eligible. Never repeat Add, restore
   lost live authority, reopen a spent invitation or equate delivery with a
   read receipt. Exercise a pinned Compose realm, TLS, quotas, redaction,
   migration, backups and root loss. A redirect cannot rotate an active
   session endpoint or confer mailbox rights.

**Dependency to make explicit.** Phase 3 needs portable freshness and key
custody work before Phase 4 UI completion. Test directory rollback and client
state rollback independently. A fresh directory cannot prove that an older
local snapshot has not restored a used invitation or past MLS state.
[ADR 0029](../adr/0029-split-phase-one-crash-atomicity-from-rollback-resistance.md)
leaves that gate open. If the optional post office is omitted, record the
disabled feature's scope explicitly. Do not waive the client rollback gate.

### Phase 4 · Deliver one desktop experience

Make **Open invitation** a local preview, followed by **Request to join**.
Show the method, inviter evidence, selected delivery profile and expiry before
network activity. Give the host one pending request, a visible comparison
action and an explicit decision. Allow replacement only while waiting.
Distinguish waiting, approval, delivery pending, connected, expired and ended.
The live terminal waits for an authenticated ready message. An offline UI
needs independent evidence before reporting that a guest can chat.

Use the [three-platform baseline](../adr/0018-require-cross-platform-local-app-baselines.md)
for launch, permissions, accessibility, QR alternatives, vault, packaging and
updates. Select the shell separately. Fuzz links and test previews, history,
clipboard, logging, malformed input, cross-version confusion and redirects.
The [portable wrapper work](../plans/PORTABLE_VAULT_BASELINE_IMPLEMENTATION.md)
excluded SQLCipher integration. Measure unlock cost, OS custody, lock and
relock, migration, rekey, backup and deletion on every supported system.
[Sealed sessions](../adr/0016-use-a-session-scoped-sealed-vault-contract.md)
may accept bounded opaque inbox appends only. Require unlock before decrypting,
admitting, signing, acknowledging, rotating or mutating MLS.

**Browser decision.** A static install page, an OS handoff and a full guest
client are separate proposals. Keep the public site free of invitation secrets.
The [current UI model](../THREAT_MODEL.md#client-ui-and-content-rendering)
requires no remote code and the desktop baseline excludes secrets from browser
storage. A web client needs its own code-delivery, origin, update, key custody,
retention and network-isolation review. Test malicious or stale delivered code,
reloads, multiple tabs, lost state and cleanup. Do not silently fall back to a
web session when app launch fails. Do not assume it can support Private.

### Phases 5 and 6 · Keep network privacy and credentials independent

- **Private delivery.** Keep Katzenpost and the Nym comparison on identical
  padded workloads under loss, delay, corruption, reordering, replay and
  exhaustion. Evaluate Tor/Arti separately for low-latency use. SimpleX SMP
  is a queue experiment. Veilid, Reticulum and local/off-grid work stay
  exploratory. None is an automatic backup route. Follow the
  [transport plan](../plans/TRANSPORT_ABSTRACTION_IMPLEMENTATION.md#phase-e-real-network-experiments).
- **Invitation privacy.** A normal HTTPS click can expose a visit before
  the app knows the requested profile. Test from first contact through
  shutdown, including DNS, redirects, account sign-in, status checks, previews,
  analytics, updates and crash traffic. Require an approved path or show
  unavailable. Starting a different profile is a fresh decision. Capture
  evidence and operator assumptions before making any anonymity claim.
  See [no silent downgrade](../TRANSPORTS.md#no-silent-downgrade).
- **Credentials.** Keep the same approval screen and replace the account
  evidence with the selected claim, issuer, freshness and disclosure cost.
  Start with one format and one trust policy. Require holder, audience,
  challenge and exact member binding. Test untrusted issuer, stale status,
  offline revocation policy and replay. A wallet lookup can correlate sessions.
  Do not promise unlinkability or require a DID for ordinary chat.

### Phase 7 · Decide which claims the evidence supports

The [first user-testable product](../PRODUCT_V2.md#first-user-testable-product-slice)
includes desktop parity, targeted and provider-free admission, Fast text,
offline rendezvous, configurable expiry and self-hosting. A live-only
prototype is a smaller milestone. Keep the security-focused release separate.
Review protocol and wire formats, interoperability, dependencies, identity
bridge, vault, mailbox abuse, packet captures, fuzzing, signed reproducible
updates, rollback and freeze handling, release provenance, independent review,
published limits and a working disclosure process. Scope each claim to the
exact reviewed build and enabled profiles. Apply the
[audit ledger](../INDEPENDENT_AUDIT_BRIEF.md#conditional-target-guarantees)
and [release gates](../SECURE_DEVELOPMENT.md#additional-gates).

**Deferred scope.** Keep larger groups, attachments, voice/video, background
mobile delivery, multi-device sync, account recovery, federation, public
discovery, permanent handles, contact sync and anonymous public rooms outside
this work. A QR prototype does not commit to a mobile client. Keep
post-quantum and unlinkability claims deferred. Operational restore still
requires testing even while account recovery is deferred.

## Acceptance evidence

Use the [case matrix](../plans/FIRST_CONTACT_GAP_REVIEW.md) to select
[canonical scenarios](../plans/REAL_WORLD_E2E_TESTING.md#canonical-scenario-catalog).
Separate local checks from deployed behavior and report where no
independent implementation has exercised the contract.

**Review limits.** The code index lagged the checkout. Direct reads and Git
history resolved the affected paths. On this Mac the focused command
`cargo test -p sessionctl --locked --offline --lib --example github_preview --test terminal_startup --test terminal_chat`
passed 53 library, 4 preview, 9 startup and 17 chat tests with loopback
available. The sandboxed attempt had seven failures involving local endpoints.
This check did not run a public network, a three-OS matrix, an independent
security audit or a release gate. It supplies no new production guarantee.

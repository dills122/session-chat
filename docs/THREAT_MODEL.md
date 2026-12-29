# Session Chat repository threat model

Status: design baseline for the v2 architecture and protocol laboratory

The [Phase 1 closeout evidence matrix](evidence/phase1-closeout.md) is the
current requirement/test/claim index. [ADR 0025](adr/0025-close-phase-one-recovery-and-conformance-evidence.md)
adds checked Welcome application and SQLite commit-window process kills,
fresh complete-state verification, and deterministic lifecycle model fixes.
All findings from the authorized independent-review closeout are remediated,
and the exact Phase 1 revision recorded in the matrix passed the full Linux,
macOS, and Windows public-evidence gate. Each later behavior or evidence
revision must repeat that exact-revision gate.

## Overview

This model covers the [Rust laboratory](ARCHITECTURE_V2.md#current-phase-1-evidence),
online experiments, proposed product and retired v1 trust failures. The
[audit ledger](INDEPENDENT_AUDIT_BRIEF.md#claims-and-evidence-ledger)
distinguishes test results from design requirements.

- A copied capability can race the intended recipient. The signature binds
  bytes. HPKE proves possession for one context. The admission provider
  retains the exact validated KeyPackage, signed invitation provenance and
  reservations. Display context carries no authority. Scripted runs simulate
  approval. Terminal hosts compare codes independently before approving.
- Separate transient state from SQLCipher recovery. Both headless paths
  retain replay and opening context across restart and abandon lost live
  authority. Bounded L2 kill tests leave power loss, platform custody and
  stale snapshots open. The L1 runner keeps bearer material outside its
  forwarding channel and gives only Alice the disposable raw key. A hostile
  controller or same-account process remains a risk.
- Opaque framing alone offers no confidentiality. Local delivery, live Iroh
  chat and the connected FastV1 mailbox have distinct authority and exposure.
  Public network services can observe metadata. No production offline or
  Private transport exists.
- ADR 0012 isolates two-party MLS behind a reduced-feature provider.
  The lack of a full independent mls-rs audit remains a release risk.
- [Public card chat](plans/PUBLIC_CARD_CHAT.md) would let a stranger write to a
  host from a posted card, over Tor. The project owner has approved the design.
  Nothing is built. Nobody outside the project has reviewed it. Its three
  decisions, [ADR 0043](adr/0043-admit-a-guest-through-a-public-card.md),
  [ADR 0044](adr/0044-require-tor-and-separate-mailboxes-per-direction.md) and
  [ADR 0045](adr/0045-allow-longer-key-packages-for-public-cards.md), are proposed
  and not in force. Text marked "public cards" below describes that design only.

### Platform validation priorities

The [first-contact review](plans/FIRST_CONTACT_GAP_REVIEW.md) identifies
where existing controls stop. These are test obligations and open risks.

- **A03–A05.** Separate a copied proof from a fresh request by someone
  holding the same invitation. The latter can reach human review.
  A successful command cannot prove an independent comparison.
- **B01–B07.** A substituted recipient can receive contact metadata even
  if a later check prevents chat. Test an independently expected destination
  before contact and a matching creator before readiness. Role, person
  and account control require different evidence. No such desk verification
  is implemented.
- **C01–C03 and P01–P03.** A previous account choice, directory lookup,
  service outage or retry must not silently disclose identity or relax
  route policy. Count attempted effects on each client, including startup.
- **D01–D09.** A successful deposit does not establish durable import.
  Separate local arrival, import, remote acknowledgement and human receipt.
  Restoring a consistent stale snapshot can also restore a locally stored
  maximum generation. [ADR 0029](adr/0029-split-phase-one-crash-atomicity-from-rollback-resistance.md)
  keeps rollback resistance open.

### Dependency context

ADR 0036 records the TLS and AWS-LC remediation for RUSTSEC-2026-0285.
The fix used `rustls` 0.23.45 for the reported TLS 1.3 encryption-level
crossing. RC5 locks 0.23.49.
`aws-lc-rs` 1.18.1 also replaces the earlier provider version in the MLS, HPKE,
key-wrapper, and FastV1 laboratory graph. The local `mls-rs-crypto-awslc`
package changes only its AWS-LC dependency pins because upstream 0.25.0 still
pins the old pair. This remediation does not make the local provider patch an
upstream-reviewed release or establish production cryptographic assurance.

The retired application sent a `MessageFormat` containing the message body,
room, user ID, timestamp, and token. The backend checks membership and JWT
validity and rebroadcasts that object. Redis stored room membership and
invitation-link state. Its `CryptoService` hashed strings and generated UUIDs;
it did not provide end-to-end encryption. TLS could protect connections from
outside observers, but the backend remained inside the plaintext trust boundary.

The v2 goal is narrower and stronger: admitted clients hold plaintext and
session keys; normal identity, rendezvous, mailbox, and relay infrastructure
handles only the minimum information required for its role.

### Primary assets

- Message and attachment plaintext
- MLS group, epoch, exporter, and application secrets
- Device-root, session-member, invitation, mailbox, and transport private keys
- Admission capabilities and invitation secrets
- OAuth access and refresh tokens
- GitHub attestations and verifiable presentations
- Local encrypted history and metadata
- Membership state and the integrity of add, remove, update, and Commit events
- Identity-to-session-key bindings
- Participant network addresses and communication relationships
- Mailbox capabilities and undisclosed realm endpoints
- Public cards: the address's main key and give-up notice, the card keys and opening
  keys, and first messages that wait for the host
- User expectations about verification, ephemerality, and privacy profiles
- Update-signing and release credentials

### Primary security objectives

1. Only explicitly admitted member devices can derive current session content
   keys.
2. Infrastructure cannot read application content or fabricate authenticated
   member messages.
3. Admission evidence cannot be replayed to another invitation, verifier,
   KeyPackage, credential identity, or MLS leaf signature key.
4. Targeted public invitations do not act as bearer membership credentials.
5. Removed members cannot derive later group epochs; new members cannot decrypt
   earlier application history unless explicitly shared.
6. External identities are not silently conflated with trust, device
   continuity, or global cryptographic identity.
7. Anonymous sessions make no identity-provider calls or other avoidable
   correlating network requests.
8. A private transport profile never silently downgrades to a fast/direct
   profile.
9. Expiration, deletion, and retention behavior match user-visible claims.
10. Untrusted inputs cannot cause unbounded storage, CPU, memory, retry, or
    network amplification.
11. A transport adapter cannot broaden the selected profile's network authority,
    select a weaker path, or turn implementation capabilities into a product
    privacy claim.

## Threat Model, Trust Boundaries, and Assumptions

### Actors

- **Participant**: a person operating one or more client devices. A participant
  may be honest, malicious, compromised, or coerced.
- **Inviter**: a participant who creates an invitation and controls admission
  to the initial session.
- **Joiner**: a party submitting an admission request. Before approval, all
  joiner-controlled data is hostile.
- **Realm operator**: deploys identity, rendezvous, mailbox, relay, and admin
  services. The operator may be honest-but-curious, compromised, or malicious.
- **Identity provider**: GitHub or another system that authenticates an
  external account.
- **Identity bridge**: converts provider authorization into a short-lived,
  invitation-bound attestation.
- **Credential issuer/wallet/status provider**: creates, holds, presents, or
  reports status for verifiable credentials.
- **Transport operator**: runs relays, gateways, mixes, service nodes, or PKI
  components.
- **Card website** (public cards): serves a host's card. It may be honest, hacked
  or hostile, and it can give one visitor a different card.
- **Card mailbox operator** (public cards): holds locked first messages for one
  card. Anyone can write to that mailbox.
- **Chat mailbox operator** (public cards): holds locked messages for one person
  in one chat. Each person has their own mailbox, and one operator may run both.
- **Tor network** (public cards): carries every connection of both people through
  relays that other people run.
- **List publisher** (public cards): signs a list that says which main key
  belongs to which address, and which card keys are cancelled. It may be wrong or hacked.
- **Network attacker**: observes, delays, drops, reorders, duplicates, injects,
  or redirects traffic within their position.
- **Software supply-chain attacker**: compromises dependencies, build systems,
  update infrastructure, developer credentials, or release artifacts.

### Trust boundary: local UI to protocol core

Deep links, clipboard data, rendered messages, user-entered text, and webview
content cross from attacker-influenced UI inputs into the privileged Rust
protocol and storage core. The core must validate all objects independently;
the UI is not an admission or cryptographic authority.

Assumptions:

- The application shell can constrain webview privileges and expose a narrow
  command surface.
- Cryptographic decisions remain in reviewed core code.
- XSS or compromised UI dependencies can still request privileged operations,
  display deceptive evidence, or exfiltrate plaintext available to the UI;
  interface authorization and output minimization remain necessary.

### Trust boundary: client to identity provider and bridge

OAuth callbacks, authorization codes, provider responses, bridge attestations,
organization claims, and error messages cross this boundary.

Assumptions:

- TLS and provider application configuration are correct.
- The bridge is trusted to attest provider bindings honestly but is not trusted
  with message content.
- A compromised provider account can produce a technically valid account
  proof; Session Chat cannot prove the real-world person remains in control.
- A malicious bridge can issue a false external-identity binding unless clients
  have transparency, multi-attestation, or another detection mechanism. This is
  an explicit authentication-service risk.

### Trust boundary: wallet and credential ecosystem

Credential presentations, issuer metadata, DID documents, resolution results,
status information, redirects, and wallet responses are attacker-controlled
until verified.

Assumptions:

- Realm policy identifies trusted issuers, credential types, securing
  mechanisms, and claim constraints.
- Control of an arbitrary DID is not equivalent to a trusted semantic claim.
- Online issuer, resolution, or status calls can create availability and
  correlation risks even when the presentation verifies cryptographically.

### Trust boundary: client to rendezvous/mailbox

Invitation mailboxes receive unauthenticated or capability-authorized encrypted
objects. The service controls delivery order, availability, retention, and
observable metadata, but must not control plaintext membership or group keys.

Assumptions:

- A malicious service can drop, delay, replay, reorder, duplicate, or withhold
  envelopes.
- It can observe mailbox access, timing, sizes, and network endpoints according
  to the selected transport.
- It cannot forge valid inviter, joiner, or MLS signatures or decrypt properly
  constructed envelopes without endpoint key compromise.

### Trust boundary: client to first-contact directory and invitation mailbox

An optional invitation directory maps a verified address or unguessable receive
code to a signed, rotating receive bundle. A separate first-contact mailbox
stores fixed-size invitation ciphertexts under random mailbox identifiers.

Assumptions:

- A normal directory learns the target address and lookup timing.
- An OHTTP relay can learn the requester network address while the gateway
  learns the target lookup; the privacy improvement depends on separation and
  non-collusion.
- The mailbox can observe deposits and polls but must not receive the directory
  identity or read capability.
- Directory signatures prevent undetected field substitution but do not stop a
  malicious authorized directory from equivocation or denial of service. An
  independent address-attestor signature over the complete receive bundle is
  required to prevent directory-only receive-key substitution.
- A public receive bundle is a deposit capability and creates spam and resource
  exhaustion pressure even though the invitation remains encrypted.

### Trust boundary: client to fast transport

Direct peers can learn each other's network addresses. Relays can observe
source and destination addresses, timing, and volume. Neither receives MLS
secrets by design.

Assumptions:

- Content encryption does not imply anonymity.
- NAT traversal and discovery services may add further metadata observers.
- A relay may drop, replay, or delay traffic.
- The explicitly selected Iroh Fast experiment authenticates endpoint public
  keys at QUIC setup, but that identity does not authorize Session Chat
  admission or MLS membership. Direct paths expose peer addresses; the N0
  relay, address-lookup, and DNS services can observe endpoint, timing, size,
  and lookup metadata. Its first bounded online link is not an offline mailbox
  and uses ephemeral endpoint keys.
- The experiment accepts only the host's canonical lowercase hexadecimal
  endpoint text. Each timed operation rejects zero or greater-than-five-minute
  bounds and uses one checked absolute deadline. Caller frame bounds cannot
  exceed 256 KiB; failed, timed-out, or cancelled partial frame I/O poisons the
  ordered link. The delivery client also marks the whole request/response
  exchange incomplete before send and rejects reuse after any error or dropped
  future until a complete response has been decoded; unread responses cannot be
  attributed to a later operation. Graceful close requires both acknowledged outbound bytes and a
  clean inbound finish; a reset or connection error cannot be reported as
  receipt.
- The first connected `EnvelopeDelivery` slice authenticates one exact server
  endpoint and uses independent random deposit, receive, and acknowledgement
  capabilities. The volatile service stores domain-separated digests rather
  than raw capabilities; a capability cannot be substituted for another
  operation. Its versioned CBOR request/response frames reject malformed,
  trailing, noncanonical, wrong-version, and oversized input before use.
- The two-computer adapter harness transfers a short-lived canonical all-rights
  mailbox bundle outside Iroh. Its version-two schema binds the requested
  `auto` or `relay-only` path policy and rejects a joiner mode mismatch before
  public network work. Anyone who obtains that file can deposit, read, and
  acknowledge the test mailbox until expiry, so it must use an authenticated
  confidential handoff and must never become a product sender-facing format.
  Its parser rejects special files, malformed or noncanonical bytes, excessive
  size, and expiry before public network work. Cleanup compares the retained
  file identity and leaves a replacement already present at comparison time
  untouched. The portable compare-then-remove sequence has a residual
  concurrent pathname-swap race and remains laboratory behavior.
- [Offline import](adr/0037-import-fast-handoffs-offline.md) accepts a
  deliberately selected download with inherited permissions. It bounds the
  regular file, verifies the invitation signature and scripted validity or
  checks the mailbox format, live expiry and requested path mode, and publishes
  exactly those bytes to a new protected file. The original may already have
  been read or replaced. A valid file alone cannot identify its sender or
  prove it came from the current host. Use a trusted local parent directory
  and an authenticated confidential transfer. Remove both copies after use.
- The chat menu's explicit **Import and join** action accepts one selected
  source at a time. It does not search Downloads. The [RC7 wrapper](adr/0038-interactive-fast-terminal.md#single-file-handoff-rc7)
  binds the host endpoint to the signed invitation. Import and protected
  join verify both signatures and reject an explicit ID mismatch before
  network use. A complete replacement can still be self-signed. Legacy
  raw files rely on a separately authenticated host ID. Both flows need
  a confidential, authenticated transfer, code comparison and approval.
  [Guest review](adr/0038-interactive-fast-terminal.md#guest-review-rc10)
  warns that the sender is unverified and Fast can expose addresses and
  timing. Only a fresh `/join` after the check allows contact with N0 or
  the host. Cancellation removes the temporary copy and leaves the download
  intact. Abnormal exit may leave temporary data.
- [Direct open](adr/0038-interactive-fast-terminal.md#direct-open-rc8)
  requires the signed host binding, a trusted terminal and explicit
  `/join` confirmation before contacting N0 or the host. A valid signature
  cannot establish sender identity. Shell history and process arguments
  can expose the download path. Use the menu to avoid that exposure.
- Both Fast join commands parse only from one validated handle. Unix retains
  `O_NOFOLLOW` plus device/inode comparison. Windows opens once with
  no-reparse semantics, rejects directory or reparse handles, obtains stable
  volume/file-index identity from that handle, and requires its effective DACL
  to be protected with exactly full-control Owner Rights and Local System allow
  entries. A same-length pathname replacement with inherited or foreign access
  therefore fails before decode or public network work.
- Handoff creation requests owner-only mode at creation on every supported
  family. Windows supplies a protected Owner Rights/Local System DACL during
  exclusive temporary-file creation, reads back and verifies the effective
  descriptor before writing any mailbox or invitation capability bytes, and verifies the
  published hard link still names the retained object. Native calls and unsafe
  blocks are isolated behind the safe `session-native-fs` contract. These
  controls do not resist same-principal process or memory compromise.
- Address-free path evidence distinguishes Iroh's selected direct and relay
  paths without logging socket or relay addresses. Relay-only evidence removes
  direct IP transports but still contacts address lookup, DNS, and relay
  infrastructure.
- Both harness roles render the complete Fast observer, online-only,
  non-anonymous, and no-offline-delivery disclosure before binding a public
  endpoint. Public N0 constructor checks remain ignored operator tests because
  endpoint creation itself can initiate lookup, DNS, relay, and discovery work.
- The service bounds live mailboxes, mailbox lifetime, logical envelope count,
  retained canonical bytes, poll size, requests per connection, and one
  absolute deadline per request/response exchange. Its 40-byte continuation
  cursor authenticates the position with a per-mailbox HMAC key and grants no
  receive authority by itself. Exact deposit and acknowledgement retries are
  idempotent; a same-ID deposit with different canonical bytes fails.
- All connected mailbox state is in memory. Process loss discards envelopes,
  cursors, acknowledgements, and authorities, so this evidence establishes no
  offline delivery, durability, rollback protection, or recovery guarantee.
  Relay, NAT, route-change, peer-offline, outage, and packet-capture evidence
  remains open.
- The bearer capability invitation must cross an authenticated confidential
  out-of-band channel. It is never sent to an unauthenticated first Iroh
  connector; the first network frame is the joiner's HPKE-protected request.
  ADR 0027 keeps the listener available across stray peers: at most 32
  candidates share one five-minute deadline, with two-second candidate handshake
  and first-frame bounds. Alice opens the exact HPKE request before assigning
  session ownership; rejected requests never reach her one-shot channel. The
  Fast mailbox host counts only operations with valid right-specific authority,
  including authorized semantic errors. Denied requests cannot create false
  completion. Exhaustion of the fixed ceiling or genuine bearer authority can
  still deny service. The operator handoff is bounded to five minutes. The joiner rejects directories,
  links, FIFOs, and other non-regular invitation paths before network work.

### Trust boundary: client to mixnet

The entry provider can observe the client connection. Mix and service operators
observe their local role. The anonymity claim depends on topology, delays,
padding, cover traffic, usage, and non-collusion assumptions, not solely on
packet cryptography.

Assumptions:

- Mixnet delivery can be delayed, lost, duplicated, and reordered.
- A small or single-operator deployment has a weaker anonymity set and weaker
  resistance to operator collusion.
- Application traffic patterns can undermine transport-layer privacy.
- Private mode is allowed to become unavailable rather than downgrade.

### Trust boundary: client to card website, mailboxes and Tor

**Public cards, proposed and not in force.** Nothing here is built or tested. The
[format specification](specs/PUBLIC_CARD_V1.md) has the exact checks. The table
says what each party would see:

| Who | Sees | Does not see |
| --- | --- | --- |
| The website | A Tor visitor fetched the card, and when. A visitor looks again just before joining, soon after the host answered. **The network address of anyone who opens its pages in an ordinary browser. It may match the two by time.** | The network address, from our app. **Content too, unless it swapped the card.** |
| The card's mailbox | Whose card it is, times, a fixed message size | Content, or the guest's network address |
| A chat mailbox | A random address, times, a fixed message size | Content, names, network addresses |
| The public, on an open Nostr relay | When messages reach a card | Content. We refuse such relays for this reason. |
| The guest's provider | That Tor is in use, unless hidden by other means | Whom they contacted |
| The host | The guest's words, reply times and choice of mailbox | The guest's network address, unless the host runs the website and matches the times as above |
| Someone watching both ends | May match timing | Content |

On Nostr, the message format and size may show that a message came from this app.

Assumptions:

- **Whoever supplies the card can supply a false one.** Only the website, the full
  address and a signed list can vouch for a card. The app names who vouched. It
  never says who the host is.
- **A signed list is as good as its publisher.** The first one is a test list for
  invented sites. A list past its end date never vouches.
- A mailbox can drop, delay, repeat, reorder or withhold objects, and copy them.
  The app checks for repeats, gaps and expiry itself. Neither person can see that
  the newest messages are missing.
- What a mailbox deletes, and when, is its operator's promise. The app can ask. It
  cannot check.
- **Tor hides the app's network address from the website, the mailboxes and the other
  person.** It hides nothing that a person does outside the app. A guest who opens the
  host's web page in an ordinary browser shows it their address, and the website, or a host
  who runs it, may match that visit with the fetch by time. The app says so, and connects to
  nothing for a typed address until the person confirms. Tor also does not stop someone who
  watches both ends from matching times. A network or provider may see that Tor is in use, and
  some countries block it. This is not a claim of anonymity.
- One operator that runs both mailboxes of a chat may match them by time.
- What this page says about SimpleX and Nostr comes from their own documents and
  source. **It is read, not tested** ([mailbox lessons](MAILBOX_LESSONS.md)). The
  [network test](plans/PUBLIC_CARD_NETWORK_TEST.md) comes first.

### Trust boundary: delivery coordinator, profile binder, and adapter

The session core supplies canonical opaque envelopes to a coordinator. Local
policy binds one versioned profile to one adapter or explicitly reviewed
composite adapter. The adapter then crosses a scoped network or process
boundary.

Assumptions:

- Adapter manifests and capability declarations are configuration input, not
  proof that the implementation or deployment provides the claimed behavior.
- A compromised or misconfigured adapter may attempt undeclared DNS, direct,
  relay, telemetry, update, discovery, or background connections.
- Adapter SDKs may retry, cache, reconnect, resolve names, or start background
  work without the coordinator's knowledge unless constrained.
- Code-level type separation cannot by itself enforce network isolation;
  private profiles require a scoped network broker or process/OS egress policy.
- The owner-local transaction store owns durable outbox truth and leases. The
  coordinator, not the adapter, owns total retry policy, expiry checks,
  deduplication, cursor, and acknowledgement execution without maintaining a
  competing outbox ledger.
- The retained LocalV1 coordinator slice is deposit-only. Its sender-only
  adapter surface, exact canonical reconstruction, one-attempt budget, coarse
  failures, and drop-on-supervision evidence now include the in-memory inviter
  owner port, exact retry after an unrecorded remote acceptance, and
  cross-platform wake/cancel/deadline supervision with pending-work drop for the
  standard-library blocking baseline. They do not prove durable restart
  recovery, receipt, recipient processing, or future UI-runtime wiring.
- The FastV1 binder accepts only the exact Iroh adapter declaration: canonical
  64 KiB envelopes, 192 KiB poll batches, 64 envelopes, 40-byte cursors,
  deposit/poll/acknowledgement operations, coordinator-owned retry, declared
  background work, in-process execution, and ambient network egress. The
  resulting enforcement record explicitly says the network is ambient; it
  does not turn a manifest into OS-enforced isolation or a Private profile.
- The terminal's wire carries the local transport value while each client
  binds Fast on its own. Peers cannot detect that they disagree. The value
  grants no network permission.

**Proposed, not in force:** [ADR 0040](adr/0040-require-a-complete-profile-for-interoperability.md)
would give each network profile its own authenticated value and refuse any
mismatch before membership. That would let a client detect a relabeled or
downgraded route. New risks would be a wrong shared clock refusing valid
sessions, a profile value revealing the client's choice to whoever reads the
invitation, and pressure to accept the old value for compatibility. It would
not hide metadata, prove an operator's behavior or identify the host.

**Proposed for public cards, not in force:** [ADR 0044](adr/0044-require-tor-and-separate-mailboxes-per-direction.md)
would bind one adapter for each mailbox, so up to two for a running chat. One
component would open every connection, always through Tor. A library that opens its
own connection would bypass that, so packet captures must show connections to Tor
only. The two adapters serve two directions. They are not a fallback for each other.

#### Local stream profile, proposed and not in force

The [local stream profile](specs/LOCAL_STREAM_PROFILE_V1.md) would let two
headless clients on one computer test the full exchange with synthetic data.
The opt-in in-memory example uses one implementation for both roles. A
[second guest](../spikes/stream-guest/README.md) and a
[second host](../spikes/stream-host/README.md) share no Session Chat code
with it. All three use the same MLS library and provider, so a fault there can
stay invisible in every pairing.
The profile has these assumptions and limits:

- **Trust the local launcher.** It owns the anonymous pipes, keeps the
  invitation and guest comparison on private controls and must isolate
  those controls from peer bytes. A malicious launcher can replace either
  child or approve a different guest. The signed pair proves neither pipe
  provenance nor local permission. Each role checks both policy and time.
- **Queued input can approve the wrong request.** Bind one fresh prompt
  to the retained verified package. Early, extra or stale input ends the
  attempt before Add. After a checked in-memory commit, lost output or a
  hung child can prevent readiness or clean closure. Bound shutdown and
  require both closes and EOF. A crash leaves no authoritative result.

- **Two clients can share one fault.** The second guest reads the wire and
  the joined tree with its own code and seals its request with another HPKE
  library. MLS, its AWS-LC provider and Ed25519 are the same on both sides.
  A flaw there, or in the documents, passes unnoticed.
- **The stream authenticates nobody.** Whoever holds the other end can send
  bytes or cut it. The parent process, the operating system and equally
  privileged programs can read it. MLS and HPKE protect content, not metadata.
  Envelope IDs and expiry times can be changed on the way and grant nothing. A
  receiver accepts only the exact expiry that it computes itself.
- **Visible on the stream:** invitation and envelope IDs, the recipient
  KeyPackage reference, group ID, epoch, issue and end times, sizes, direction
  and timing. Sender leaf, sequence number and message kind are encrypted, but
  an observer can work most of them out from the fixed order. The invitation,
  its secret and the response secret must never be there. The
  [full list](specs/LOCAL_STREAM_PROFILE_V1.md#what-someone-reading-the-stream-can-see)
  is part of the contract.
- **Comparison can be faked by the setup.** A test harness that copies the
  value from the host's own output approves anyone. The host cannot detect it.
- **Nobody's identity is verified.** The comparison ties approval to one
  KeyPackage only. A complete replacement invitation is still valid and signed.
- **The guest sees only the Welcome.** The provider exposes the signer and
  joined tree. Its API hides the GroupSecrets PSK list and path secret, and
  the host keeps its Commit. The guest cannot independently verify all of
  the host's construction choices.
- **Copied session state exposes the rest of that session.** One epoch means no
  key update. Short limits reduce the exposure and do not repair it.
- **A wrong clock at startup is not detected.** Nor is a sleep that a set-back
  of the clock cancels out, so the two together can lengthen a wait. During a
  run, a set-back of one second is accepted and three seconds ends the run. A
  set-back alone or a sleep alone does not lengthen a wait. A clock moved
  forward can end a run early. Someone who controls both the Unix and the
  elapsed clock controls every limit.
- **One bad request ends the run.** That denies service cheaply, and is
  acceptable only because the parent process chooses both ends.
- **The host can commit while the guest fails to join.** The guest cannot tell.
  A durable host that learns too late that its commit succeeded sends no
  Welcome, so this can also follow a slow store.

### Trust boundary: local persistent storage and operating system

Device roots, MLS state, local history, caches, notifications, logs, crash
reports, swap, and backups cross this boundary.

Assumptions:

- OS keychains and secure hardware improve key protection but do not make a
  fully compromised unlocked endpoint safe.
- Cryptographic deletion cannot remove plaintext copied by a participant or
  endpoint malware.
- Backups and OS snapshots can preserve data beyond application TTLs unless
  explicitly designed and tested.

### Trust boundary: build, dependencies, and updates

The desktop application, Rust crates, JavaScript packages, containers, CI, code
signing, and update channels can introduce privileged code.

Assumptions:

- A malicious signed client can access plaintext at an endpoint and defeat
  nearly all protocol guarantees.
- Release provenance, dependency review, reproducibility, and signed updates
  are part of the product security boundary.
- Retained evidence inventories are contributor-controlled input. Their gate
  accepts only explicit comments, HTTPS sources, and canonical regular files
  contained under declared repository evidence roots; traversal, symlinks,
  directories, and unknown lines fail closed. Inventory digests bind inventory
  text, while repository contents remain bound by the recorded Git revision.

### Attacker-controlled inputs

- Invitation URLs, fragments, deep links, QR contents, and clipboard values
- Join requests, KeyPackages, credential presentations, and attestations
- Mailbox identifiers, encrypted envelopes, acknowledgements, cursors, and
  transport frames
- Public cards: typed addresses, cards, signed lists, website responses, locked
  objects, first messages and answers
- MLS proposals, Commits, Welcome messages, and application messages
- GitHub/OAuth callback parameters and provider API responses
- DID documents, issuer metadata, credential schemas, status data, and redirects
- Message text, formatting, URLs, display names, avatars, and notification data
- Timestamps, object versions, suite identifiers, sizes, sequence numbers, and
  retry signals
- Configuration supplied by a self-hosting operator

### Operator-controlled inputs

- Allowed identity methods, issuers, transports, and session profiles
- Service endpoints, TLS certificates, bridge and realm signing keys
- TTL, participant, attachment, mailbox, and rate limits
- Mixnet topology or provider selection in organization-controlled deployments
- Logging, telemetry, backups, updates, and retention configuration

Unsafe operator configuration should be rejected or clearly identified rather
than silently weakening a named security profile.

### Developer-controlled inputs

- Dependencies and feature flags
- Protocol versions and cryptographic suites
- Serialization rules and domain separation
- Tauri command exposure and webview policy
- Container images, CI workflows, release scripts, and update manifests
- Test vectors, fuzzing dictionaries, and development-only bypasses

Development and test bypasses must not be compiled or enabled silently in
production artifacts.

### Out-of-scope guarantees

The system does not claim to prevent:

- A participant from copying, photographing, or exporting plaintext
- Malware with access to an unlocked endpoint from capturing plaintext
- A compromised GitHub account from producing a valid account-control proof
- Coercion or social engineering outside the protocol
- All traffic analysis against every adversary and deployment
- Availability when infrastructure or networks intentionally refuse service
- A website from swapping a public card and reading the chat, when nothing else
  vouches for that card
- A flood of valid first messages from stopping a public card, or from filling its mailbox
- Real-world personhood from an arbitrary DID or self-issued credential

These limitations do not make false UI statements, key leakage, identity
misbinding, or privacy downgrade acceptable.

## Attack Surface, Mitigations, and Attacker Stories

### Invitations and deep links

Relevant attacks include malformed-object parsing, oversized input, signature
confusion, scheme downgrade, replay, clock manipulation, capability leakage,
open redirects, command injection through URI handling, and accidental server,
browser-history, shell-log, or clipboard disclosure.

Required controls include canonical signed encoding, strict size and depth
bounds, explicit version and suite allowlists, domain-separated signatures,
random invitation identifiers, short expiration, replay tracking, fragment-safe
landing behavior, and fuzzing of every decoder.

Current evidence covers the canonical fixed-field encoding, exact size bounds,
explicit version/suite/mode/use-policy allowlists, application-domain-separated
strict Ed25519 verification, structural nonzero identifiers/challenges/
capabilities, configurable time policy, exhaustive per-field malformed fixtures,
and the inviter-owned v1/v2 `Available -> Reserved -> Consumed` lifecycle, with a
release edge from `Reserved` back to `Available` rather than a stored
`Released` state.
Descriptor validation is read-only and remote self-signed objects cannot create
registry state. V2 issuance accepts only the provider-generated complete
invitation wrapper. Reservation authority is bound to the schema and exact
signed local record,
so it cannot cross an expiry/reissue boundary even if invitation and request IDs
recur. The provider generates invitation randomness. The SQLCipher
laboratory commits consumption with MLS. Review entropy, rollback resistance,
deep-link leakage and decoder fuzzing before product use. Invitation v2 itself now has an independent
signature domain, exact fixture, closed suite/profile code points, and the same
pre-parse size and canonical-decoding controls as v1.

ADR 0023 closes the recovery-contract ambiguity. Its first retained slice
implements the requirement that, before publication, the durable owner retains
the exact canonical signed invitation and its matching invitation-scoped HPKE
private key. Returning a reservation to `Available` after restart is allowed
only after that context reloads, revalidates, and remains unexpired; otherwise
the generation becomes terminally unusable. This prevents identifier-only state
from masquerading as a usable invitation and prevents silent key regeneration
under an existing signed generation.

Current capability invitation v1/v2 objects are bearer secrets, not public
locators. L1 and network scripts automatically approve a valid capability
request for its exact KeyPackage; they do not verify an intended human. Copying
a published bearer invitation permits an admission race. Distribution guidance
and host output require authenticated confidential transfer and disclose
simulated automatic approval. Future public targeted descriptors remain absent.

The [interactive terminal](adr/0038-interactive-fast-terminal.md) requires
the host to approve one verified, reserved KeyPackage before Add. Compare
the displayed code with the guest over a separate authenticated channel
before typing `/approve`. The client cannot tell whether the host compared
codes. A bare command can be typed without seeing the code. A code supplied
with the command must match exactly. Retrying an unrecognized command cannot
change the pending request or extend its 60-second deadline.
During approval, `/verify` only repeats the local comparison code and
its limits. It cannot verify a person, send a decision or extend the wait.
A copied invitation can still win the race to a prompt, exhaust the wait
or trick a distracted operator.
The short code grants no authority and cannot establish who holds the key.
A refusal ends the run. The lab clock cannot establish wall-clock freshness.
Elapsed time may omit system sleep, so an open prompt after waking gives no
evidence that the request is still live. [Clock decisions and gaps](plans/POLICY_BEFORE_CONTACT.md#time-after-suspension)
record the required recheck, which the terminal does not yet perform.
The terminal reader timestamps each completed line. A queued response from
before the approval prompt cannot authorize Add. Text completed before chat
opens is discarded, and a queued local quit still ends the session. This
boundary compares monotonic timestamps after a complete line read and just
before the prompt is displayed. Equal timestamps count as current. It cannot
distinguish events within a clock tick or detect pasted, partial or buffered
input that the client has yet to read. The [repeating menu](adr/0038-interactive-fast-terminal.md#repeating-menu)
uses the same timestamp rule for each prompt. It cannot resume a previous
session or reuse approval. Cleanup failure stops the app before another
conversation starts. A menu host can replace a waiting invitation with
`/new`. Copies can still pass offline signature checks, but they name the
retired endpoint and cannot join the new session.

The waiting menu host's `/show` command trusts the local desktop and system
environment. It passes only the host's current invitation path to a file
selection helper. No shell, file handler or extra copy is needed. The path
can appear in process listings and desktop history. A single worker waits
for the helper, so a stalled launch leaves later requests with the terminal
path and time display. A desktop may still process a request after cleanup.

Local terminal input and output are trusted. The CLI refuses redirected chat,
bounds input and filters peer control characters before display. Peers can
still send misleading text. The client zeroizes its own queued lines, chat
payloads and formatted peer text on drop. This does not clear other buffers,
scrollback, recordings or copies made by the recipient. Abnormal exits can
skip cleanup. Closing ends this connection without revoking a member or
guaranteeing erasure.

On Windows, the interactive host uses a reusable invitation folder under
the trusted local temporary directory. Other local processes may observe
filenames and timing. Each invitation gets a fresh name and a protected
owner/System-only DACL before writing. Cleanup checks the file identity
before unlinking and never sweeps the folder. A same-account pathname race,
an external copy, a moved file or an interrupted run can leave a copy behind.

Attacker story: an attacker copies a public targeted invitation and submits a
validly encoded join request for their own key. Correct behavior is a policy
mismatch or explicit rejection, not membership.

### Protected capability join and local Welcome response

Relevant attacks include weak or leaked invitation capabilities, HPKE mode or
suite downgrade, cross-protocol key reuse, wrong recipient keys, context/AAD
substitution, replay across invitation generations, KeyPackage substitution,
verifier confusion, parser amplification, capability logging, cross-right
mailbox authorization, competing deposits, Welcome replacement, and retry
amplification.

ADR 0014 requires one exact RFC 9180 PSK suite, independent invitation-scoped
HPKE/signature keys, typed and domain-separated contexts, fixed canonical
schemas, complete cross-context equality before mutation, the exact ADR 0009
KeyPackage tuple, coarse provider errors, high-entropy creation, and a closed
local deposit endpoint. Deposit, receive, and acknowledgement authority remain
separate. The mailbox admits one logical bounded envelope and treats only the
same envelope ID and exact bytes as an idempotent retry.

The isolated MLS adapter also narrows AWS-LC to the sole Phase 1 ciphersuite and
requires every validated KeyPackage and retained roster leaf to advertise the
exact singleton `CURVE25519_AES128` capability list. Foreign, extra, or duplicate
ciphersuite claims fail closed; outstanding KeyPackages from the former broad
provider default must be regenerated, while persisted laboratory groups made
under that default fail closed on reload and must be recreated.

The canonical invitation-v2, protected outer/inner, exact outer AAD, local
deposit-endpoint values, and one-shot HPKE operation are implemented and
tested. Evidence includes exact fixtures, the official RFC PSK vector,
independent-provider opening of AWS-LC output, wrong-key/context and tampering
rejection, closed code points, strict bounds, structural time/lifetime checks,
and coarse secret-free public failures. The capability-admission adapter accepts
only HPKE-opened provenance, retains the exact invitation signature, enforces
current time and request lifetime, independently validates and owns the exact
provider KeyPackage, compares the reference/credential/leaf tuple before
mutation, and reserves both request ID and nonce in bounded in-memory state. It
binds that value to exact local v2 state and requires an explicit approval from
[that request's own review](#approval-answers) before MLS preparation. Rejected, expired, failed, or dropped
preparation releases invitation and replay reservations while leaving
membership unchanged. Apply rechecks request and invitation expiry using a
fresh caller-supplied time before MLS mutation, and independently rechecks the
shorter-lived response endpoint. Tests cover substitution,
same-generation replay, expiry/reissue with reused request values, stale-release
ABA, foreign-verifier reservation rejection even when both verifiers hold the
same request, capacity preservation, delayed expiry, and unchanged state after rejection or abandonment.

The separate local transport adapter generates independent deposit, receive,
and acknowledgement authorities, stores only their domain-separated
commitments, bounds mailbox count, lifetime, and envelope size, and accepts one
logical envelope. Tests reject foreign or expired authority, changed competing
deposits, and capacity violations without replacement or mutation; exact
deposit and acknowledgement retries are idempotent. The committed approved-join
result carries only the authenticated deposit endpoint alongside its MLS
outputs; a retained integration test deposits the exact encrypted Welcome and
proves later delivery failure does not roll back membership. Expired endpoints
fail before replay reservation or MLS mutation. This evidence does not establish
durability, outbox atomicity, rotation, networking, anonymity, or production
transport behavior.

The provider owns one complete invitation-v2 creation API covering every secret
and random field; callers supply only issue and expiration times. The in-memory
approval path applies MLS and then consumes invitation state before returning
the committed outputs, but that sequencing is not crash-atomic. The durable
path instead retains a one-shot applied value across SQL staging, write, and
transaction-ID recovery; it finalizes the in-memory shadow only for a proven
commit and releases it only for a proven rollback. A separate
conformance model tests the accepted inviter transaction's all-or-nothing
components, exact retries, stale-generation rejection, ambiguous commit
recovery, and bounded outbox leases over in-memory records. The SQLCipher
laboratory now supplies the corresponding real MLS transaction and durable
coordinator owner port, and a retained integration test wires it to capability
admission through restart delivery and real joiner processing. The exact Phase 1
implementation revision recorded in the closeout matrix passed the composed ADR
0023 owner and ADR 0025 process-kill suites through bounded public-manifest and
Linux, macOS, and Windows CI gates. Each later behavior or evidence revision must
repeat those exact-revision gates before the completion record advances.
Remaining product requirements include validated approval UX, rollback protection,
vault-backed confidentiality, and broader disk/power-fault evidence. The
separate checked L2 laboratory covers baseline-derived SQLite-visible
FULL/extended-IOERR failures, observed engine commit-window process kills, and
every baseline-observed inviter/joiner application checkpoint. Raw observations
remain non-public; only complete aggregate candidates passing bounded scans
may enter portable CI verification. ADR 0030 leaves redaction unverified.

[ADR 0029](adr/0029-split-phase-one-crash-atomicity-from-rollback-resistance.md)
separates these claims in the normative Phase 1 ledger: application-crash
atomic restore passed; rejection of valid older snapshots was superseded as a
Phase 1 completion blocker and remains unproved. Phase 3 retains rollback
resistance as an exit criterion requiring an independently anchored highest
accepted generation across restart.

Attacker story: Mallory captures a protected request and resubmits it after the
invitation expires and is reissued with the same invitation and request IDs.
The fresh challenge, signing key, HPKE key/key ID, exact local record, and replay
state must reject it before reservation. A stale request cannot use or replace
the new Welcome mailbox.

#### Approval answers

Relevant attacks and faults include an answer applied to a different pending
request, an old answer reused after a cancel or an identical new request, a
second use of one answer, an approval recorded on another request's row, and a
membership stored with an approval record that names something else.
A guest who holds a second invitation could benefit from such a mix-up, but
cannot cause it alone. It needs a fault in the host's own composition.

[ADR 0022](adr/0022-use-a-provider-neutral-approval-context.md#amendment-bind-one-answer-to-one-live-review)
requires each reservation to accept one answer, made by the reviewer from that
reservation's live review. Compare the live instance, never equal bytes. An
answer from another review changes neither request, whether it approves or
declines, and the right request can still be answered. Losing a review leaves
only cancellation. Restart discards every review. Deadlines, replay,
reservation and KeyPackage checks remain independent of the answer. One owner
keeps the live request and its durable row together until approval is recorded,
and refuses a row that names another request. Equal identifiers alone do not
show that a row belongs to this attempt.

When membership commits, the store [derives the approval record](specs/INVITER_JOIN_TRANSACTION_V1.md#approval-record)
from its own authorization row under the write lock. A record with another
request, method, KeyPackage or expiry is refused before anything is written.
Recovery and opening refuse a stored contradiction and leave it unchanged.

Terminal hosts and scripted runs review one request at a time, so today this
guards against a composition fault. It does not add support for several
requests in one host.

What remains:

- A person can answer the wrong review or approve without comparing. The answer
  shows which review was used. It cannot show what a person saw or understood.
- A compromised host process can answer any review it holds.
- A policy, route or vault change does not end a review by itself. The owner of
  that change must cancel it.
- The binding ends with the process. The stored approval record is history. It
  agrees with the authorization row, which cannot show what a person approved.
- Someone with the database key can change the row and the record together.
  Rows removed after the invitation expires can no longer be compared.
- One contradictory record makes the whole store refuse to open. The other
  results in it are unavailable until someone examines the file.

Attacker story: Mallory and Bob hold different invitations and both requests
are waiting. The host approves Bob, and a fault delivers that answer to
Mallory's request. Mallory must gain no membership, both requests must stay
pending and unchanged, and Bob's answer must still admit only Bob.

### Public cards

**Proposed and not in force.** Nothing here is built, and no control below has been
tested or reviewed outside the project.

Relevant attacks include a swapped card, a lookalike address, a stolen opening key, card key
or main key, a hidden cancel notice, a first message that is repeated, copied or moved to another mailbox,
KeyPackage reuse, a false answer, junk that uses up the guest's join attempt,
flooding, hidden characters, a wrong clock and links between a chat's mailboxes.

Required controls include two fetches over separate Tor circuits, a card checked
against the typed address and against who vouches for it, a clear warning when only
the website vouches, first messages locked to one card and one mailbox, a record of
every request, a person's approval of each request, one signed answer for each
request, and limits for each card that are checked before each object. The main key stays out of
the app's saved data. It certifies a new card key for each card, for at most 35 days, and signs the
notice that cancels stolen ones. The guest's app looks for a notice when it fetches a card and again
just before it joins. The app connects to nothing before the
person has agreed once to use Tor. The host's app also fetches
its own card and warns when it differs. A card or waiting message that it has seen end
stays ended. A first message dated later than the host's clock is kept and shown with a
note. It cannot be accepted yet and never changes the app's time. The specification lists
[every check](specs/PUBLIC_CARD_V1.md#checks) and
[what a hostile party can still do](specs/PUBLIC_CARD_V1.md#what-a-hostile-party-can-do).

A [formal model](models/public-card/README.md) covers part of the handshake with
ideal cryptography. With no stolen key, it finds the website attack below with a short
address, and not with a full address. Stolen keys were run separately. With a stolen
opening key, the thief reads first messages, and can write to
the host in a guest's place and read that chat. The guest still joins only a chat with
the card's owner, and the thief cannot read that one. **A thief of all that the host's app saves can
also answer as the host.** With a cancel notice that the guest sees before writing, the model
finds no attack from that thief. If the guest sees it only before joining, the thief has read the
first message, but the guest joins no false chat. A thief of the main key can do everything.
The model assumes that a typed full address is the host's own. It leaves out clocks,
timing, sizes, storage, floods, signed lists, mailbox kinds, Tor, theft of the guest's own keys
and real MLS. It says nothing about a program.

What remains:

- **With only a website vouching, that website can swap the card and read the
  chat.** So can anyone who hacks it. The two fetches and the host's own check make
  this harder. They do not prevent it.
- **A full address protects only if the guest got it from somewhere they trust other than the
  website that it checks.** That website could show the full address that fits its false card.
- **A lookalike address has its own valid card.** Only a trusted list helps, and only
  if the guest notices that it is missing.
- **A stolen opening key opens recorded first messages** to that card. The thief can
  also write to the host in a guest's place. With that key alone, the thief cannot answer
  as the host. The key lives until 7 days after the card ends, so up to 21 days by a correct
  clock, and for as long as a copy or backup of it exists.
- **A stolen card key passes the full address and the list.** Its holder needs a way to give
  guests a false card. It counts until the guest's app sees a cancel notice, or at most 35 days.
- **A copy of the host's device or app data gives the card keys, the opening keys and the mailbox
  rights at once,** to anyone who can open it. The thief can collect first messages, answer as the
  host through the real card, and write to the host in the guest's place. Every check of the guest
  passes, and the host may see nothing. A backup or snapshot is such a copy. The host has to notice,
  and cancel with the main key. Recorded first messages of that time stay readable.
- **A cancel notice helps only a guest whose app sees it.** A website that works with the thief can
  leave it out. Then only a current list helps.
- **A stolen main key passes everything and does not end by itself.** Only the give-up notice ends
  it, for guests who see that. The app cannot know whether the main key stays plugged in. If it does,
  a copy of the computer can hold it too. **Whoever controls the computer while the host opens the main
  key gets it,** also when the host opens it to cancel.
- **Whoever is found with a private card can be linked to the host.** Nothing in the file says that it
  is private, but it names the host.
- **A guest can show others what the host wrote.** The signed statement names the host's member
  key for the chat, and that key signs every message. A changed guest app can also prove the
  text of the first message that the host accepted.
- **A card's file cannot be recalled before its end.** A website can keep serving an older
  card that is still live, for up to 14 days. The host can destroy one card's keys in their own
  app. Guests are not told, and what they write gets no answer. Only a cancel or a give-up notice
  tells them. A copy or
  backup of the key still opens it.
- **A chat ends without a word if either app stops.** The other person is not told. After a
  restart, the host's app tells the host and asks the chat's mailbox to close. For that it saves
  a right that can also take locked objects out of this mailbox. The key that opens them is not
  saved.
- **The guest's computer shows that the app used Tor, and about when.** The app saves settings
  and Tor's own files. It saves nothing about cards, requests or chats, and tells the guest
  before the first connection.
- **A chat can last for weeks without a key update.** Whoever copies the chat state
  of one app can read everything that comes after it in that chat. The guest also adds no
  randomness to the chat key, so a weak random generator on the host exposes the chat.
- **About 200 valid messages, about 3 MB, stop a public card** until a person
  clears them. Real messages among them are lost, and the sender can fill the places
  again at once. Fewer messages can fill the card's mailbox while the host is away. The host's
  other cards go on. This is the largest open problem.
- **Nothing in a first message proves who wrote it.** The host cannot match a request
  to a person.
- **Invisible characters stay in the text.** A message can look empty or hide
  characters. The app must frame each message and show how many characters arrived.
- **A slow clock can go unnoticed.** The host's app would save the last clock value it
  used, and do nothing while the clock is more than 5 minutes below it. A clock that is
  slow but above that value is taken as right. Ended requests can then pass and keys live
  longer. Someone who controls the host's clock controls every time limit in the host's
  app. That can also be someone on the host's network. Computers usually set their clock over
  a connection that is not authenticated and does not go through Tor.
- **A clock far ahead loses good cards, messages and keys,** and nothing brings them back.
  A card made at that time would keep its key for years. The app destroys that key when
  the person confirms the right clock. The signed file cannot be recalled. If somebody
  serves it when its time comes, guests can accept it, but this app cannot open what they
  write. A copy or backup of the key still can.
- **Confirming a wrong clock has a cost.** Good cards that start later are finished, other
  keys live longer, and an ended request that the app has no record of can be accepted.
- **An old copy of the app's data brings back old keys and an old clock value,** and lacks
  the newer records. A request can then be accepted twice. The app cannot notice this.
- **Both networks' behavior is read, not tested.**

Attacker story: someone hacks the host's website and serves their own card to one
guest. They pass messages between that guest and the real host. With a full address from
somewhere the guest trusts other than that website, or a current list that names this address,
the guest's app must refuse before the guest writes. With a short address and no such list the
attack works, and the app must have said so before the guest wrote. With a full address taken from
the hacked website and no such list it works too, and the app can say only that the address helps
if it came from somewhere else.

### First-contact directory and sealed invitation mailboxes

Relevant attacks include unauthorized address registration, receive-key
substitution, record replay, equivocation, lookup enumeration, hashed-identifier
dictionary attacks, mailbox flooding, read-capability theft, unbounded lifetime
deduplication state, traffic correlation, and private-profile direct lookup.

Required controls include authorization bound to the stable lookup address and
complete receive bundle, an independent address-attestor signature over that
context, directory response signatures, short-lived rotating records, random
mailbox IDs, separate read capabilities, fixed envelope sizes, queue and
lifetime deposit limits, generic errors, idempotent envelope IDs, and
privacy-aware lookup transport. Hashing public usernames is not a privacy
control.

The Node simulator now shares a closed descriptor-safe envelope normalizer
between deposit and direct recipient opening. Exact encoded widths precede
regex, decoding, DER import and cryptography, and only the validated projection
is retained. Directory and attestor verification bound claims and signature
widths; bounded JSON snapshots reject accessors, cycles and excessive structure
before serialization or clone. This is an object-API boundary, not protection
for an unbounded upstream JSON parser or arbitrary JavaScript proxies. Own-key
introspection still scales with an already materialized object's property count.

The simulator signs one closed `DirectoryRecordV1` claims projection covering
the lookup key, complete bundle, complete address attestation, any continuity
signature, issuance and expiry, so no stored or returned field is authenticated
by proxy. Verification and a single expected-lookup-key acceptance API both
reject a record whose mailbox has expired. Deposit idempotency is bound to the
accepted envelope digest, so a reused envelope ID carrying different bytes is a
conflict rather than a success for invitation bytes the recipient never
receives. Both X25519 derivations reject a non-contributory shared secret before
key derivation. None of this makes the spike production cryptography.

Attacker story: Mallory registers their receive key under Bob's GitHub subject
or rebinds Bob's signed bundle under Mallory's directory entry. Registration
authorization and the directory signature must bind the lookup address, key,
mailbox, and expiry so the substitution fails.

### Admission and identity binding

Relevant attacks include OAuth code interception, callback confusion, token
leakage, mutable-login targeting, false bridge attestations, untrusted issuer
acceptance, audience or nonce omission, holder-binding failure, credential
replay, DID resolution substitution, status-check tracking, and deceptive UI.

Required controls include PKCE, exact redirect matching, provider stable subject
IDs, short-lived attestations, invitation/audience/key binding, issuer and
credential allowlists, local verification where possible, minimal disclosure,
explicit evidence provenance, and manual approval where required.

Attacker story: Mallory captures Bob's valid presentation and substitutes
Mallory's MLS KeyPackage. Verification must fail because the presentation binds
the canonical KeyPackage reference, credential identity, leaf signature key,
invitation challenge, request identifier, ciphersuite, and verifier under ADR 0009.

The [offline GitHub preview](adr/0039-preview-github-targeting-offline.md)
models a substituted destination and a same-name account substitution.
The guest checks the request verifier against the expected test host and
must explicitly consent before the synthetic issuer creates either proof.
This comparison cannot identify the person who sent an invitation. The
host checks one request in memory and stops at review. The preview provides
no evidence of real account control, bridge trust or replay protection
across restarts.

### MLS and session state

Relevant attacks include invalid KeyPackages, malformed or conflicting Commits,
rollback, replay across epochs, state desynchronization, key reuse, nonce misuse,
failure to erase obsolete secrets, incorrect member removal, and concurrency
bugs.

Required controls include a reviewed MLS implementation, strict state-machine
encapsulation, persistent monotonic state, transactionally stored epoch changes,
idempotent delivery processing, explicit pending-Commit handling, known-answer
and interoperability tests, fuzzing, and safe failure on unrecoverable state.
Backend selection must come from a compiled, reviewed allowlist for new
sessions. Network-supplied code, arbitrary dynamic crypto plugins, and silent
mid-session implementation or storage-format switching are prohibited.

Whoever holds an envelope with an application message or commit can read its MLS
group ID and epoch. Update and removal commits are signed but not encrypted
under current library defaults. A mailbox operator could link the mailboxes that
carry them. A Welcome shows neither value, so this header does not link a
mailbox that holds only a Welcome. Timing, size or network address might. A
relay on the Fast link sees encrypted traffic and connection metadata, not this
header. The terminal has no mailbox and sends no commits. A [test](../crates/session-crypto-mls/tests/lifecycle.rs) records this
framing. Padding, skipped-message and epoch-retention limits are also library
defaults, [not reviewed choices](specs/OPEN_PROTOCOL_PROFILE_V1.md#mls-settings).
Received commits are not checked for authenticated data. Only application
messages with any are refused.

A KeyPackage that stays valid for a long time gives a stolen or forgotten init
key more time to be used. The host and the guest each refuse a KeyPackage leaf
that lasts more than 3,600 seconds in total
([ADR 0041](adr/0041-cap-total-leafnode-lifetime.md)). What remains:

- **The owner of a leaf writes its times.** The signature shows who wrote them,
  not that they are true. Each side trusts its own clock, and the current
  paths supply a fixed time.
- **A leaf replaced by a key update has no lifetime.** A host can update first
  and show the guest none, so the rule cannot limit how long a session lasts.
- **A guest can refuse after the host has committed.** A hostile host can also
  cause this on purpose and use up a transient guest's one attempt. The guest
  then needs a new identity. It could already do that with a malformed Welcome.
- **Stored groups are not checked again**, so recovery cannot strand a
  committed member. A long leaf from another client would stay.

**Proposed for public cards, not in force:** [ADR 0045](adr/0045-allow-longer-key-packages-for-public-cards.md)
would allow 604,800 seconds (7 days) in that profile only, because a guest may write
while the host is away. A stolen or forgotten init key could then be used for up to 7
days instead of one hour. Every other profile keeps 3,600. Each object would also be
locked again to the reader's key, so that a mailbox operator does not see the MLS
group ID and epoch.

Current isolated evidence covers bounded exact KeyPackage/Welcome/message
parsing, retained KeyPackage ownership through Add and Welcome targeting,
two-member roster enforcement, explicit prepare/apply and abandoned-pending
handling, replay, reordering, temporarily lost epoch commits, path updates,
removal, explicit-only group-state writes, and the provider-neutral established-
session message interface from ADR 0013. ADR 0033 additionally makes transient
credentials and signers one-shot: one inviter group or one KeyPackage followed
by one Welcome attempt. The attempt is consumed before provider work, and a
successful join must reproduce the pending client's exact credential and leaf
signing key even when KeyPackage storage is shared. The headless `sessionctl`
acceptance flow now composes fresh capability admission, an atomic SQLCipher inviter
transaction, ambiguous-result recovery, exact identity/group reload, reconstructed coordinator Welcome
delivery, bidirectional protected messages, path update, removal, and
post-removal rejection across the local adapters. It adds durable-component
integration evidence, not rollback resistance or networking. The ADR 0021 L1
runner adds graceful independent-process exit and exact Alice identity/group
reload plus bounded child cleanup. It does not add abrupt kill,
disk/power-fault, rollback-resistance, or network evidence.
The separate inviter-transaction model
covers only the application-level all-or-nothing and recovery semantics over
bounded memory records. The checked SQLCipher L2 laboratory additionally
injects every baseline-derived supported FULL/extended-IOERR result and kills a
direct writer at every observed journal/main commit-window pause before a fresh
verifier accepts only I0/I1 or J0/J1 with exact retry. Separate local checked
sweeps now kill every baseline-observed inviter/joiner application checkpoint
and enforce the same complete-state and retry invariants, including
missing/duplicate coverage rejection. Raw case observations remain non-public.
The retained L2-8 gate emits only explicitly self-reported candidate v4 bundles
from complete recovery matrices, with in-process Git status, build-bound
compiler identity/digest, execution-time binary identities, and bounded
case-surface secret/canary scans. Candidates v2/v3 and unsigned v1 promotion
always fail. Candidate v4 states `capture_completeness=unproven` and
`redaction=unverified`; hosted attestation authenticates exact bytes and origin,
not omitted streams or redaction completeness. GitHub environment,
Git/compiler assertions, and tool output are not authentication. ADR 0028 requires
external GitHub/Sigstore attestation verification of the exact candidate digest,
reviewed source/workflow, repository, hosted runner and run/attempt before hosted
provenance is accepted. A compromised reviewed builder can still lie about test
results or tool diagnostics; this is not a reproducible-build attestation.
The consumer binds file checks and bounded reads to opened handles and executes
private digest-approved CLI bytes, preventing path substitution between its
verifier check and execution.
Portable passage remains per-revision three-OS CI evidence. Current evidence still does not cover product-client recovery,
cross-implementation fixtures,
cross-device acknowledgement semantics, old-secret deletion, power loss,
filesystem faults, rollback resistance, or fuzzing.

Attacker story: a malicious delivery service withholds one Commit and later
replays it after a subsequent epoch. The client must reject it without rolling
back or corrupting group state.

### Rendezvous, mailbox, and abuse

Relevant attacks include mailbox enumeration, capability guessing or leakage,
queue flooding, oversized ciphertexts, decompression bombs, retry amplification,
timing or error oracles, retained-expired data, deletion of join requests, and
cross-mailbox correlation.

Required controls include high-entropy capabilities, separated deposit/read
rights plus distinct acknowledgement and rotation authority, object and queue
bounds, TTLs, quotas, idempotency, constant-shape errors where practical,
capability rotation, no plaintext indexing, and logs that omit full identifiers
and capabilities. Delivery identifiers never authorize acknowledgement.

The implemented local one-use Welcome profile deliberately has no rotation
operation. Its tested deposit, receive, and acknowledgement separation is local
state-machine evidence only; reusable and network mailboxes still require
explicit rotation, revocation, abuse controls, and metadata analysis.

**Proposed for public cards, not in force:** on some networks one key both reads and
deletes, and the mailbox does not refuse one ID with two contents.
[ADR 0044](adr/0044-require-tor-and-separate-mailboxes-per-direction.md#existing-rules-this-changes)
would have the adapter declare which rights are really separate, treat joined rights
as one power, and leave the conflict check to the receiving app. The right to drop
off must still never let anyone read.

The local receive and acknowledgement values now have private fields and
crate-only constructors, compile-fail evidence rejects cross-right substitution
and use of a delivery identifier as authority, and a seeded foreign-deposit
fixture proves coarse diagnostics omit known authority and ciphertext bytes.
The generalized lifecycle boundary adds non-cloneable/non-debuggable rotation
authority, rejects receive-right or cursor substitution at compile time, and
tests that coarse failures omit seeded configuration, continuity, receive-scope,
and rotation-authority bytes. These checks do not establish operating-system
memory erasure, process isolation, network-metadata privacy, or that an
unimplemented provider generates non-derivable authority material.

The additive generalized operation values reject empty or oversized cursors,
zero or excessive poll counts, aggregate poll-byte limits above either the 4 MiB
contract ceiling or the caller's total operation budget, waits above 60 seconds,
deposit bytes above their operation budget, and acknowledgement batches outside
one to 64 distinct identifiers. Cursor, request, bounded-ID, and deposit-receipt types
that own full identifiers or ciphertext omit ordinary diagnostics. Received
batches also reject excess items, excess aggregate canonical bytes, and locally
expired envelopes before crossing the contract. The subsequent generalized
dispatch boundary preserves distinct provider authority types and supplies
bounded requests through runtime-neutral standard-library futures. Explicit
checkpoints separate monotonic deadlines, fallible local wall time, and
cooperative cancellation; pre-entry evidence rejects mutation, while a staged
test adapter proves it can recheck cancellation before its own local commit and
a pending test future runs cleanup on drop. Remote or already-applied provider
mutation remains explicitly ambiguous. The deterministic memory adapter now
adopts this boundary with fixed
configuration and live-byte ceilings, exact-byte delivery, normalized
idempotency conflict, exact-set idempotent acknowledgement, cursor rejection,
unacknowledged direct-receive and cursorless-poll retention,
final-observation expiry revalidation, and seeded diagnostic redaction evidence
while retaining the narrow fault tests. Provider-neutral outer right wrappers
prevent direct positional substitution even if an implementation aliases its
inner provider material. They do not prevent a defective provider from cloning,
forging, or reminting that material into another right, so conformance must
prevent cross-right derivation, validate exact scope, and review duplication
policy per right. Controlled deposit transfer remains allowed; receive and
acknowledgement authority should be non-cloneable by default. The current
memory provider retains three private, distinct capability types and
domain-separated commitments. Ambiguous post-commit cancellation, deadline,
and clock failure are reconciled only with the exact same idempotency identity
under a fresh budget; `RetryAdvice::Never` ends the current budget rather than
asserting non-commit.

The reusable-mailbox contract binds every persisted cursor to the exact
profile/configuration, continuity ID, generation, receive scope, cursor schema,
provider-state epoch, and expiry. Missing or mismatched fields fail closed;
polling again from no cursor after initialization requires an explicit recorded
resynchronization. Rotation requires a separate right, exact predecessor,
successor generation, and idempotent rotation ID. Routine overlap is bounded;
compromise rotation has none. A separate receive-state owner must atomically
compare-and-swap its checkpoint, retain canonical envelopes or duplicate
outcomes, persist exact acknowledgement intents, and advance the cursor before
it leases immediate or restart-recovered acknowledgement work. The owner port
reloads only the latest checkpoint for the exact live binding, including a
successor revision with no continuation cursor. The reusable poll request and
validated batch carry the exact binding, owner revision, checkpoint-position
kind, and cursor bytes into commit; duplicate delivery IDs fail validation.
Explicit resynchronization is owner-CAS recorded before polling from none and is
restart reloadable.
The current memory and Iroh adapters issue no authority bound to that lifecycle
identity. ADR 0032 therefore makes both reject checkpoint-bound polls before
mailbox reads or Iroh network work. Unbound experimental polls remain available;
neither adapter may be composed with durable checkpoint ownership until its
receive authority binds the complete cursor scope and the Iroh wire authenticates
that binding server-side.
Owner-defined opaque commit evidence cannot be constructed or token-spliced by
callers, and explicit wall time gates commit, load, immediate lease, and restart
recovery. Mismatched outcome cardinality, page binding, commit evidence, CAS
revision, or expiry fails before owner mutation. The adapter has no method that
can commit this owner state.

Reusable providers must declare these cursor, generation, rotation/drain,
acknowledgement-scope, and ownership semantics before use; the declaration is
non-secret and does not prove implementation behavior. Its nonlocal profile,
cursor schema, and routine-drain policy must match issuance and rotation, and
expired issuance results fail at explicit observed wall time;
LocalV1 lifecycle declarations, issue requests, and cursor bindings fail closed,
and no declaration enables a profile in the binder.

The adverse-control increment remains test-only: `transport-memory` can
script persistent outage, one normalized corrupt poll, digest-checked stale
replay, and acknowledgement-result loss before or after deletion. Its snapshot
contains counts and enums only. The publish-disabled conformance crate parses a
strict 64 KiB/256-step canonical trace whose aliases, relative clocks, fixture
sizes, controls, and normalized expectations contain no raw protocol or
authority bytes. Unknown, noncanonical, forward-referenced, and oversized input
fails before retention. Its first normalized runner generates fixtures only in
memory, keeps rights behind adapter aliases, compares canonical bytes exactly,
replays one trace against two fresh memory adapters, and rejects non-quiescent
adapter-reported state. It accepts only LocalV1 and rejects unbound profile
labels. A stale replay is an explicitly injected provider response and
never restores acknowledged provider-owned state. A composed verdict and
paired defective bridges exercise the retained adverse slice. The connected
oracle rejects destructive polling, requires byte-identical pre-acknowledgement
replay, checks immediate post-acknowledgement absence, retries acknowledgement,
and checks absence again. The bounded Phase 1 common verdict matrix is retained. This does not
certify a production network adapter.

Within the retained runner, exact retries reuse one mailbox/envelope-bound
receipt alias; poll normalization rejects a known receipt crossing mailbox
scope or carrying another fixture's bytes. A pending future must arrange a wake
before the bounded driver may drop it.

These checks do not prove remote rollback after ambiguous deposit,
preemptive cancellation inside a provider library, a trusted or rollback-safe
wall clock, incremental remote-response parsing, a conforming reusable mailbox
provider, durable product cursor recovery, or any network adapter. The P1-5 deterministic provider and owner model exercise the closed
positive/stale vocabulary. ADR 0025 adds exact checkpoint/authority matching,
owner-instance commit provenance, distinct live lease identities, terminal
acknowledgement invalidation, foreign-ID rejection and a 64-item/4 MiB
retention ceiling. Capacity rejects before mutation and never evicts live
deduplication history; restart invalidates prior live handles.

The first binder slice reduces local misbinding risk without granting network
authority: it accepts only LocalV1, one exact no-egress manifest/configuration
schema, coordinator-owned retries, complete local mailbox operations, no cursor
support, no background work, and in-process no-network enforcement. Unknown
versions, nonlocal profiles, broader limits, ambient egress, adapter-managed
retry, and zero binding fingerprints fail closed. The resulting record is
non-secret local evidence, not proof of adapter behavior or wire-level profile
negotiation.

Attacker story: an unauthenticated sender floods a public request mailbox with
maximum-sized objects. The service must bound per-invitation and global storage,
CPU, and outgoing work without requiring identity in Anonymous Private mode.

### Transport and metadata

Relevant attacks include direct-IP disclosure, malicious fallback, DNS or
telemetry side channels, traffic fingerprinting, active delay and replay,
malicious route selection, packet-size correlation, low anonymity sets, and
colluding operators.

Required controls include explicit profile selection, fail-closed Private mode,
network allowlisting or isolation, padding, retry jitter, bounded polling,
cover-traffic research, packet-capture tests, and conservative claims tied to a
documented deployment.

The profile and adapter are separate identifiers. Required controls also
include manifest validation, bounded operation budgets, typed redacted errors,
no generic fallback list, no ambient mailbox or network authority, and common
conformance tests. An adapter's self-description cannot satisfy a privacy
acceptance gate without external egress and packet-capture evidence.

Attacker story: the mixnet is temporarily unavailable. The client must show the
session as unavailable and must not connect to the peer or fast relay. The same rule
would hold for public cards when Tor fails: stop, say so and connect to nothing else.

### Client UI and content rendering

Relevant attacks include XSS, unsafe link navigation, deceptive identity text,
clipboard leakage, notification plaintext, screen preview leakage, privileged
Tauri command abuse, and link-preview requests that expose participation.

Required controls include safe text rendering, strict content security policy,
external navigation confirmation, a narrow Tauri allowlist, no remote code,
redacted notifications, privacy-aware clipboard behavior, and no automatic
external content fetches in private profiles.

### Local storage and ephemerality

Relevant attacks include plaintext databases, weak local key derivation, key
and ciphertext colocated without OS protection, backup retention, partial
deletion, crash dumps, logs, and silent history retention.

Required controls include a documented key hierarchy, reviewed key wrapping
with factual capability reporting, encrypted databases, lock and idle behavior,
transactional deletion, log and panic redaction, backup analysis, and tests that
map implementation behavior to the selected retention policy. A stronger mode
may require OS-backed device binding or fresh user presence, but a platform name
alone does not establish either property.

ADR 0018 treats portability drift as a security risk. The baseline local vault,
storage format, failure behavior, and lifecycle must pass the same conformance
suite on macOS, Windows, and Linux before being called implemented. Native
enhancements remain isolated adapters and cannot silently alter the core format
or lower the selected policy on one platform. A missing platform implementation
blocks the feature gate; it is not deferred as a later port.

ADR 0016 and `session-storage` now make part of the client-vault proposal a
deterministic conformance boundary: sealed mode may append only bounded
canonical opaque envelopes, while decrypt, signing, admission, MLS mutation,
acknowledgement, and rotation require the exact open session. Linear vault and
inbox generations reject delayed completion and identifier-reuse ABA in the
model. ADR 0020 additionally separates provider work from lifecycle ownership:
an unlock request is bound to one process-local vault instance, exact session,
generation, and minimum policy; one shared limiter rejects excess work without
queueing; and an exact-session credential can be acquired only once. Explicit
lock, expiry polling, or a replacement generation invalidates work before
credential acquisition/provider entry when observed and makes any already
prepared result unusable. This is not encrypted or durable storage, and the
deterministic key protector is not platform protection evidence. Platform key
stores have different user-presence and unlock-sharing semantics, so production
adapters must report and test their actual behavior. Database encryption does
not establish rollback resistance, and malware controlling an unlocked session
remains out of scope.

ADR 0017's `storage-sqlcipher` adapter adds keyed, encrypted file-backed
evidence for both real owner-local MLS transactions. The inviter snapshot and
join/outbox state share one SQL commit; the joiner snapshot and exact one-time
KeyPackage deletion share another. All cloned storage handles reject reads and
unrelated writes while the split joiner callback transaction is open; only the
KeyPackage-deletion callback can reacquire it. The exact pending reference may
finish the transaction, while any foreign 32-byte reference rolls it back. The
upstream deletion trait cannot prove which same-process clone called it, so
same-open-scope callers remain trusted not to invoke that callback directly.
ADR 0031 additionally separates transient and durable MLS types. A durable Add
sets an exact pending-persistence obligation; ordinary writes reject it, raw
provider writes are private, and transport outputs become available only from
the successfully persisted result. Failed or stale staging yields no
transport-capable value and requires authoritative recovery or reload.
ADR 0033 prevents one transient client identity from creating or joining more
than one session and consumes failed Welcome attempts. Durable identity reuse
remains limited to the exact stored group and is required for restart and
replacement-KeyPackage workflows. These controls do not prevent correlation by
other local state, endpoint metadata, timing, or application behavior.
Wrong-key, pre-commit rollback, ambiguous-result recovery,
close/reopen, and closed-file checks are retained on
the required Linux, macOS, and Windows CI runners. Schema version 2 also makes
that inviter row the sole Welcome-delivery ledger with persistent store
identity, exact canonical material, bounded attempts, generation/identity-bound
leases, a persisted attempt ceiling, and delivered/exhausted/expired terminal
states. The schema version is paired with SQLite's application `user_version`,
migration is exclusive, and retained configuration is read back on open.
Unix creation atomically reserves the main database at owner-only `0600`; open
tightens recognized existing database and sidecar handles, rejects unsafe
foreign-owned or non-sticky writable ancestry, passes SQLite a canonical
no-follow path, and relies on SQLite sidecar mode inheritance. Permissive-umask
and main/sidecar symlink-collision tests retain that evidence. Windows
arbitrary-path ACL validation remains unimplemented; supported compositions
must supply a protected parent with inherited DACLs.
Retained tests reject old-open-scope, stale, and foreign results and reconcile
an ambiguous prior adapter acceptance byte-identically after reopen. Schema
version 3 adds one opaque, versioned client-identity record; version 4 adds the
exact nonzero group binding. Creation is insert-only; reload validates the binding,
stored credential, signer/public-key match, provider/version identifiers, and
the loaded group's local member before MLS use. The durable client also rejects
creation, join, or reload for another group. Retained tests cover absence,
malformed records, replacement, cross-group use, fresh-client mismatch, and
exact close/reopen reload. The record contains signing secret material and
therefore crosses the public storage boundary only as a non-`Clone`,
non-`Debug`/non-`Display` opaque secret type and remains inside the keyed
database and outside logs, transport, and evidence output. The real capability path additionally recovers
an ambiguous SQL commit before finalizing its in-memory invitation shadow,
reopens the store, delivers once, and proves the original joiner consumes that
Welcome without a second MLS Add. The headless flows also reload Alice's exact
identity and group after close/reopen, including one graceful
independent-process exit/reload path. The test-only raw key handoff uses an unread controller-routed anonymous
pipe between Alice roles, including hostile-test inspectors, or an in-memory
move for same-process compositions. No raw key resume file is written or read.
The fixed frame rejects malformed, truncated, zero-key/group, and trailing
input without a file fallback. This removes shared-directory key exposure,
but not same-account process-memory/handle inspection or bearer-invitation
access. Cross-platform OS isolation and platform custody remain blockers to
running truly untrusted local service code. This does not establish a deployable
independent-process client, platform key protector, rollback resistance,
production packaging, behavior on broader hardware/OS versions, power-loss
safety beyond the checked local L2 process-kill laboratory, or secure deletion.

ADR 0023 adds active invitation opening context and non-authorizing
authorization shadows to the SQLCipher laboratory state. The canonical signed
invitation contains the bearer
capability, and its paired HPKE private key can open requests for that exact
generation. Both are therefore high-value local secrets: issuance must commit
before publication, loading must prove their exact public/private binding, and
expiry, consumption, corruption, or missing material must make the generation
unusable without fallback regeneration. The implemented authorization shadows
retain request ID, nonce, fingerprint, verifier, and the ADR 0009 tuple for
replay/conflict recovery, but never KeyPackage bytes or provider-owned
membership authority. They abandon lost pre-membership authority after restart.
Reservation repeats opening-context restoration under its write transaction;
decode or restoration failure atomically marks the exact available generation
unusable and zeroes its opening key, including corruption introduced after an
earlier successful load.
The authorized membership transaction consumes a provider-created binding for
the exact applied KeyPackage tuple, group/epoch, Welcome, group-instance state
revision, and one-shot originating-thread write authority. An MLS-owned
provider-facing wrapper additionally fingerprints the exact serialized group
state and ordered epoch insert/update records before any caller-supplied
storage wrapper runs. The application staging callback receives no Welcome
accessor. SQLCipher can materialize the canonical Welcome envelope only while
the originating provider write and its domain-separated SHA-256 state digest
are active. It rechecks the resulting binding with the
exact authorization and fresh monotonic elapsed time under the database write
lock. It rounds that time up to a whole second, so a lost fraction
cannot admit a stale authorization. The check excludes delay before staging, the disk commit
that follows it and system sleep. It commits the terminal authorization and invitation states atomically
with MLS and outbox state; exact
non-commit recovery that wins the lock first fences any staged writer. Store
open also rejects contradictory terminal cross-row state. The headless
admission compositions use this owner and settle their bounded in-memory
shadows only after exact durable recovery.
The persisted attempt policy independently limits simultaneous live
authorizations and retained replay shadows for each exact invitation
generation. Rejected, abandoned, and committed shadows remain replay evidence
through invitation expiry without consuming unrelated live-attempt capacity;
the checked product of invitation and attempt limits bounds total rows, and
capacity pressure never evicts unexpired replay evidence.
Schema v6 persists these three ceilings separately and migrates v5 metadata in
an exclusive transaction, preventing a same-version policy reinterpretation.
This contract still depends on SQLCipher confidentiality with a caller-supplied
key and remains vulnerable to stale-snapshot rollback; platform custody,
rollback detection, and secure deletion are later gates.

ADR 0019 and `key-protector-passphrase` add only a bounded portable conformance
construction, now connected to the deterministic ADR 0020 lifecycle boundary.
The fixed 102-byte record authenticates its complete public
prefix and a caller-supplied expected `SessionId`; unknown versions, suites,
profiles, parameter values, lengths, and trailing bytes fail before Argon2 work.
Wrong passphrases, record tampering, and cross-session substitution expose only
coarse failures. Passphrase size is bounded before orchestration; one shared
nonzero limiter bounds concurrent provider work before the synchronous KDF
begins.

A copied record still permits unlimited offline guesses, and Argon2id cannot
create passphrase entropy. The fixed `m=65,536 KiB`, `t=3`, `p=4` profile is a
three-OS measurement starting point, not a production parameter claim. Rust
owners apply best-effort zeroization to the passphrase, KEK, caller-owned Argon2
blocks, and temporary plaintext, but native AEAD key-schedule cleanup, registers,
swap, dumps, UI copies, and OS snapshots remain unproved. Work already running
cannot be cancelled preemptively; only a later lifecycle result may be rejected.
The exact-session protector owns only the wrapped record and consumes a
separately supplied passphrase credential once per attempt. It provides no
device binding, fresh user presence, desktop credential UI, recovery, rollback
resistance, secure deletion, SQLCipher key handoff, or unlocked-endpoint
protection, and no durable or product path currently uses it.

Secret-bearing owners across the protected-join and inviter-transaction paths
classify their fields once, in an exhaustive destructuring drop, so a field
added later cannot silently escape clearing: adding one fails to compile until
it is classified. That classification now covers the invitation generation and
join-request identifier in every owner that holds them, matching the spec's own
never-log list. The HPKE-opened join-request plaintext and the canonical
re-encodings compared during protected-join decoding take zeroizing ownership on
both the accept and the reject path; the public `encode_canonical` surfaces
remain deliberate serialization that transfers cleanup to the caller. Observing
that a freed allocation is actually scrubbed would need a custom allocator and
therefore `unsafe`, which the workspace forbids, so these remain best-effort
source-level controls rather than measured ones.

ADR 0027 also creates L1 Unix directories as 0700 and files as 0600 regardless
of umask, rejecting permissive or linked channel directories on validation.
Shared channel, marker and provenance reads reject non-regular files, use
nonblocking/no-follow Unix opens with identity checks, and reject Windows
reparse points. A FIFO or symlink cannot enter the blocking frame-read path.
Windows inherited ACLs and a trusted parent directory remain assumptions;
same-account mutation, unresponsive filesystems and OS-enforced isolation are
not covered by these local conformance checks.

The current deterministic `session-storage` model rechecks the unlock deadline
after a protector returns and remains sealed when completion is late. A shared
active-generation marker prevents work that observes cancellation before
provider entry and rejects foreign-vault or stale-generation completions. Work
already inside the synchronous KDF still runs through cleanup. This is
conformance evidence for pre-entry cancellation and result discard only; it
does not prove a production scheduler, threading, process isolation, or secure
desktop-to-core credential path.

### Realm replacement and disaster recovery

Relevant attacks include DNS or TLS-account takeover being treated as realm
continuity, stale database restore, online service-key compromise gaining
long-term migration authority, capability confusion during endpoint changes,
backup retention, and a Private-mode failover to ordinary HTTPS.

The [portable-hosting design spike](spikes/client-vault-portable-hosting/proposals/portable-realm-hosting.md)
proposes separating a pinned realm identity from its current network location.
Any future implementation must keep realm configuration signatures distinct
from admission, MLS membership, and right-specific mailbox authority. Clients
must reject non-monotonic realm state, session members must authenticate active
session endpoint rotation, and loss of an offline realm root must require an
explicit new-realm trust decision rather than silent recovery.

### Retired legacy web application

The Angular/NestJS application is no longer present on the default branch. Its
historical attack classes included authentication and authorization bypass,
forged or replayed participant links, weak JWT configuration, Socket.IO input
validation, Redis state races, room enumeration, XSS through message rendering,
denial of service, secret leakage, CORS and TLS misconfiguration, and plaintext
exposure to the server.

TLS, JWT validation, and deleting a participant link after successful use were
useful controls within the legacy model, but they did not create end-to-end
encryption. New work must not revive that server-trusted architecture through a
compatibility layer. See `docs/legacy-v1/` and the `legacy-v1` tag for evidence.

### Diagnostic formatting

`IncomingMessage::Application` exposes plaintext only through explicit data
access; ordinary and pretty Debug report the variant and length. Both
`OpaqueEnvelope` and `ReceivedEnvelope` Debug redact all fields, including
ciphertext, envelope/delivery identifiers and expiration. Nested diagnostic
formatting inherits the redaction. This does not sanitize explicit byte
accessors, serialization, third-party provider internals, or process dumps.

### Test artifact ownership

Predictable shared temporary database paths allow local co-tenants to redirect
SQLite and tamper-copy writes through links. ADR 0028 places core and spike test
databases and sidecars inside exclusively created randomized owner-only
directories. Unix permissions and Windows DACLs apply at creation; new copied
artifacts use exclusive creation and cleanup checks directory identity. Checked
L2 executable snapshots use the same boundary. Same-account or privileged OS
compromise and malicious replacement of the temporary parent remain outside it.

### Test evidence capture

Caller-selected output slices cannot prove that every process, diagnostic,
control-frame, or retained-artifact stream was captured. ADR 0030 removes that
public inventory from L2 candidate construction and forbids a complete
redaction claim. Existing runners scan their known case surfaces and actual
secret catalog, but complete capture remains unproved until one runner owns and
closes every required stream before serialization.

### Supply chain and updates

Relevant attacks include dependency compromise, lockfile manipulation,
unreviewed cryptographic features, malicious build scripts, signing-key theft,
rollback to a vulnerable client, and unsigned or ambiguously sourced updates.

ADR 0026 records the AI Central setup boundary. The wrapper validates every tracked regular file against its
Git blob at the reviewed commit, rejects dirty bytes, staged differences,
symlink/submodule trees and source symlinks, and ignores extra untracked or
ignored content. It constructs a fresh retained snapshot from the verified
buffers before executing any installer. Managed skill links, including prior
checkout links, point to those verified snapshot bytes. Source edits after
validation cannot change execution or installed skills. Pin recording applies
the same content checks. Git replace objects and inherited Git redirection
variables are disabled. Snapshot files are owner-readable and read-only (with
execute permission where required); this is not protection from a malicious
same-account process that can change permissions or replace snapshots. Trusted
local tooling, Git object integrity, and the reviewed commit remain assumptions.

Workflow-reference policy inspects decoded mapping keys in the supported YAML
subset, including quoted and flow forms, and rejects unsupported representations.
Docker references require a full SHA-256 digest; other remote actions and reusable
workflows require full commit pins. A tag or expression never satisfies the gate.

Required controls include pinned dependencies, minimal crypto dependencies,
reviewed feature sets, CI isolation, artifact signing, protected release keys,
version rollback policy, provenance, and an independent security review before
strong public claims.

## Severity Calibration (Critical, High, Medium, Low)

Severity assumes a realistic production deployment and considers content,
identity, metadata, membership integrity, affected population, exploitability,
and whether the violation contradicts a named profile guarantee.

### Critical

Critical issues generally allow broad, unauthenticated, or infrastructure-level
compromise of the product's central guarantees.

Examples:

- Rendezvous, relay, or realm infrastructure can derive MLS group keys or
  decrypt arbitrary sessions by design or through a remotely exploitable flaw.
- An unauthenticated remote attacker can forge MLS membership or authenticated
  messages across sessions.
- A signed update path permits remote arbitrary code execution across clients.
- A protocol-wide nonce, key-derivation, signature-validation, or downgrade flaw
  systematically defeats message confidentiality or membership integrity.
- The identity bridge exposes raw provider tokens for many users and permits
  account takeover at scale.

### High

High issues compromise a session or a promised privacy boundary with practical
preconditions, but are narrower than a protocol-wide failure.

Examples:

- A copied targeted invitation admits the wrong GitHub account.
- A captured admission presentation can be rebound to an attacker's session
  key.
- Removing a member fails to prevent future message decryption.
- Private mode silently connects directly or through the fast relay.
- An app connects outside Tor for a public card, accepts a card that does not match
  the full address, joins with a card key that a notice it has seen cancels, or leaves out the
  warning that only the website vouches.
- A remotely supplied deep link achieves code execution or extracts local
  session secrets.
- The mailbox service can substitute a joiner's key without detection.
- Anonymous Private mode automatically calls an identity or telemetry endpoint
  with session-correlating data.

### Medium

Medium issues cause meaningful but bounded confidentiality, integrity,
availability, or privacy impact and normally require additional conditions.

Examples:

- Logs contain stable participant identifiers, full mailbox IDs, or admission
  presentation payloads but not private keys or message plaintext.
- A malicious joiner can exhaust one invitation mailbox until its TTL.
- Message loss or reordering causes a recoverable session desynchronization or
  duplicate user-visible messages.
- Expired ciphertext persists beyond the documented TTL without remaining
  decryption keys.
- UI wording materially overstates a credential or GitHub account proof in a
  way that can influence an approval decision.
- An external link preview leaks that a client opened a particular conversation
  in a profile not claiming full anonymity.

### Low

Low issues have limited security effect, require unusual local conditions, or
primarily weaken defense in depth without violating a core guarantee.

Examples:

- Non-sensitive operational errors reveal software versions already otherwise
  visible.
- Rate limits allow modest extra work without sustained service impact.
- A locally authenticated user can recover non-secret UI preferences after a
  session closes.
- A development-only diagnostic includes opaque identifiers but is excluded
  from production and requires explicit local enablement.
- A minor timing difference exists where the attacker lacks the observations or
  anonymity set needed to extract meaningful information.

An issue may move upward when it violates an explicit named-profile guarantee,
affects many sessions, exposes durable secrets, enables remote code execution,
or composes with an infrastructure position. It may move downward when the
necessary attacker control is absent from real deployments, only test tooling
is affected, data is already public, or independent cryptographic verification
prevents the claimed outcome.

This living model covers the [architecture decisions](adr/) through
[terminal approval](adr/0038-interactive-fast-terminal.md). Git history
identifies the reviewed version. Recheck claims before carrying a commit
reference into later evidence.

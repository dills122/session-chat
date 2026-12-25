# Research backlog

Use the [build queue](ROADMAP_V2.md#build-queue) for engineering priorities
and the [RC9 record](evidence/rc9-mac-droplet.md) for live results. Research
priorities apply within each phase. Keep account proof fixtures offline until
bridge trust is specified.
Update design docs and record foundational decisions in ADRs before adoption.

## Prioritization

- **P0** blocks the protocol or threat model.
- **P1** blocks a product profile or first implementation.
- **P2** is useful exploration after the core is proven.

## Questions for the platform plan

Use the [scenario review](plans/FIRST_CONTACT_GAP_REVIEW.md#implementation-order)
for acceptance criteria and the [milestones](ROADMAP_V2.md#platform-milestones)
for active issues. The decisions below precede claims about deployed systems.

| Cases | Open decision | Evidence needed |
| --- | --- | --- |
| A03–A05, P01–P02 | Which decisions and clocks govern the next local effect? | Independent client traces at timeout, cancellation, initial contact, outage and restart |
| C01–C03 | How does a second proof method preserve provider-free admission? | [Synthetic refusal, replay and isolation](IDENTITY_AND_ADMISSION.md#alternate-capability-and-targeted-runs) exist. Review shared approval support before the [bridge decision](#github-identity). |
| B01–B07 | Who establishes a recipient expectation and binds it to the eventual creator? | Compare [early and late authorization](research/RECIPIENT_AUTHENTICATION.md#two-ways-to-authorize-the-creator), issuer changes, staleness and revocation |
| D03–D09, P03 | What survives lock, duplicate delivery, operator change and rollback? | Review of the [proposed Welcome contract](specs/GUEST_WELCOME_RECOVERY_V1.md), exact import recovery, independent freshness or explicit reset, and successful authorized resume alongside refusal cases |

## Cryptographic protocol

### Decision recorded: MLS implementation selection

ADR 0012 selects reduced non-FIPS `mls-rs` 0.56.0 and
`mls-rs-crypto-awslc` 0.25.0 (ADR 0036 patch), RFC 9420 mandatory suite.
ADR 0011's OpenMLS 0.8.1 [applicability map](research/OPENMLS_0_8_1_APPLICABILITY.md)
tracks eight May 2026 SRLabs findings, one unresolved Low at publication,
and blocking HPKE/libcrux advisories. That audit excluded crypto and storage
providers and gives no mls-rs assurance.

- Independently review mls-rs, AWS-LC and storage boundaries. Produce
  cross-implementation fixtures for KeyPackages, Welcome, pending Commits,
  epoch recovery, updates, loss/reordering and removal.
- Preserve owner-local atomicity. Inviter commits authorization, replay,
  consumption, MLS and Welcome outbox. Joiner commits MLS with KeyPackage
  deletion. Remote acknowledgement cannot gate or reverse membership.
  [Phase 1](evidence/phase1-closeout.md) covers headless authorization,
  graceful reload and bounded join and Welcome kills. Power loss, broader
  recovery and rollback remain open.

### P0: invitation protocol

ADRs 0005/0007/0008 fix deterministic CBOR, strict Ed25519, read-only
validation and single-use lifecycle with bounded lifetime/skew. Preserve
v1 fixtures and `session-chat/signed-invitation/v1`. ADR 0014 separates v2
signing and [protected join](specs/PROTECTED_CAPABILITY_JOIN_V1.md).
The [HPKE analysis](research/HPKE_JOIN_REQUEST_PROFILE.md) and
[verifier and response analysis](research/PHASE1_RESPONSE_DEPOSIT_AND_VERIFIER_CONTEXT.md)
explain typed PSK opening, exact AAD and deposit-only response authority.
Keep RFC, independent-provider and hostile-context vectors.

- Preserve provider-generated randomness and linear ADR 0009 binding through
  approval and Add. Never serialize or reconstruct a lost KeyPackage.
  Abandon safely and retain replay through expiry (ADR 0023).
- Specify rollback resistance, revocation and bounded multi-use separately.
  Draft wire formats and vectors separating public, encrypted and local fields
  for GitHub and credential invitations. Existing bearer invitations stay secret.

### P1: cryptographic agility

- Determine which algorithm identifiers are required in persisted objects.
- Define rejection rules for unsupported and downgraded suites.
- Plan migrations without advertising unsupported post-quantum guarantees.

## GitHub identity

### P0: GitHub App and OAuth flow

- Confirm GitHub App versus OAuth App behavior for desktop clients.
- Confirm authorization-code with PKCE and callback/deep-link constraints.
- Define minimum scopes for stable account ID, organization, team, repository,
  and collaborator claims.
- Determine which claims require organization installation or approval.

### P0: attestation format and bridge trust

- Decide whether the bridge issues a project-specific signed object, a
  verifiable credential, or both.
- Define bridge key rotation, issuer discovery, revocation, and audit behavior.
- Define how self-hosted realms trust one or more bridges.
- Model a malicious or compromised bridge issuing a false account binding.

### P2: bridge-free GitHub proof

- Evaluate signed commit or tag challenges.
- Determine usability, signature-policy ambiguity, replay handling, and account
  key discovery limitations.

## Verifiable credentials and SSI

### P1: presentation interoperability

- Evaluate OpenID4VP wallet support on desktop and mobile.
- Select the smallest initial credential format and securing mechanism.
- Define holder binding to a fresh session member key.
- Define verifier identity and cross-device presentation flows.

### P1: trust and status

- Define issuer allowlists or trust frameworks.
- Compare status-list, short-lived credential, and online-validation designs.
- Measure correlation introduced by status retrieval and issuer metadata.
- Determine how organization revocation propagates to offline clients.

### P2: unlinkable and predicate proofs

- Track BBS cryptosuite standardization and interoperable implementations.
- Compare BBS, one-time credentials, pairwise identifiers, and other
  privacy-preserving presentations.
- Test whether non-cryptographic metadata defeats claimed unlinkability.

### P2: DID method evaluation

- Determine whether any use case actually requires a DID.
- If so, compare resolution availability, privacy, key rotation, recovery,
  registry dependence, and offline verification.
- Do not choose a DID method merely to label the system SSI-compatible.

## Transport and rendezvous

### Landscape review retained: transport and adjacent security technologies

- The 2026-08-20
  [technology landscape](research/TRANSPORT_SECURITY_LANDSCAPE_2026-08-20.md)
  compares Tor/Arti, SimpleX SMP, Katzenpost, Nym, Veilid, Reticulum,
  Briar-style disruption tolerance, OHTTP, Privacy Pass, KEYTRANS, secure
  updates, credential presentation, post-quantum hybrids, and PAKE pairing.
- The review recommends a portfolio of distinctly named profiles rather than a
  single interchangeable privacy tier.
- The review does not select dependencies or create product privacy claims.

### P0: profile-bound transport abstraction

[ADR 0015](adr/0015-bind-transport-adapters-to-versioned-profiles.md)
and the [Phase 1 plan](plans/PHASE1_PROTOCOL_CLOSEOUT.md) cover static
futures, bounded dispatch, lifecycle/issuance models, adverse double replay,
deliberately faulty bridges and common authority/resource verdicts.
Keep cancellation and monotonic budgets separate from fallible wall time.
Only scoped rights authorize exact-set acknowledgement. Protect provider
receipt handles separately from non-authorizing cursors and delivery IDs.

- Extend the [receive lifecycle](research/TRANSPORT_RECEIVE_CURSOR_LIFECYCLE_2026-08-25.md)
  to durable providers. Persist before acknowledgement, bind generation and
  epoch, resynchronize explicitly and rotate by compare-and-swap. LocalV1
  remains cursorless.
- Preserve the [coordinator](research/WELCOME_DELIVERY_COORDINATOR_2026-08-25.md)
  owner's lease ABA defenses, exhaustion handling, canonical payload checks,
  endpoint reconstruction and wake/drop obligations.
- Decide broker versus process/OS isolation per adapter. Require common
  adverse traces, redacted verdicts, provider-wide conformance and packet
  evidence beyond [connected FastV1](evidence/transport-iroh-fast.md).

### Spike completed: sealed invitation post office

- See [the sealed invitation provider spike](spikes/SEALED_INVITATION_PROVIDER.md).
- See the deeper
  [provider protocol draft](spikes/SEALED_INVITATION_PROVIDER_PROTOCOL.md).
- The spike recommends independently deployable directory and sealed-mailbox
  roles with rotating receive bundles.
- The extended simulator now exercises monotonic bundle rotation and rollback
  rejection.
- Remaining work includes OHTTP lookup privacy, production HPKE, anonymous
  deposit authorization, key transparency, persistence, concurrency, and
  realistic envelope-size measurement.
- The production gate requires durable generation/digest compare-and-swap,
  crash recovery, stale-snapshot rejection, and competing-successor tests
  across multiple service instances; simulator-only rotation is insufficient.

### P1: private first-contact lookup

- Spike an RFC 9458 OHTTP relay/gateway path for directory lookups.
- Bind directory signatures to lookup address, receive bundle, and expiration.
- Compare ordinary HTTPS, OHTTP, and mixnet lookup metadata using packet
  captures and an explicit observer matrix.
- Evaluate equivocation detection and whether short-lived recipient-signed
  bundles are sufficient before considering transparency logs.

### P1: anonymous invitation abuse control

- Spike RFC 9578 Privacy Pass one-use stamps or another unlinkable
  bounded-deposit authorization.
- Separate token issuance from redemption in time and operator context.
- Measure whether token type, issuer configuration, or redemption context
  partitions the anonymity set.
- Keep strict mailbox lifetime quotas as a required control even with tokens.
- Track the batched-token publication process and the active Anonymous
  Rate-Limited Credential drafts; do not depend on the expired per-origin
  rate-limited token draft.

### P1: receive-bundle authenticity and transparency

- Bind the complete receive bundle to the GitHub subject or credential through
  an address-attestor signature independent of directory storage.
- Specify routine rotation, draining generations, explicit continuity reset,
  and client rollback-cache behavior.
- Track IETF KEYTRANS architecture and protocol maturity.
- Compare mature KEYTRANS adoption with a smaller independently reviewed
  transparency mechanism only after requirements and monitoring state are
  measured.

### P0: fast transport and mailbox division

- Verify direct/relay metadata exposure and relay operational requirements.
- Decide which Iroh services are adopted and which mailbox functions remain
  separate.
- Model offline delivery, NAT changes, and mobile suspension.

### P1: Katzenpost application integration

- Determine the correct client and service integration boundary.
- Measure interactive latency and delivery variance.
- Design SURB/reply, mailbox polling, retry, acknowledgement, and expiration
  behavior.
- Confirm how client authentication to an entry provider affects linkability.

### P1: Tor/Arti Private Interactive experiment

- Host and access an opaque mailbox through Arti onion-service support.
- Measure bootstrap, interactive latency, resource usage, suspension, outage,
  onion-service key lifecycle, and censorship behavior.
- Prove through egress-denial tests that the profile opens no direct peer,
  normal relay, ordinary DNS, identity, telemetry, update, preview, or crash path.
- Preserve Tor's low-latency timing-correlation limitation in product language.

### P1: SimpleX SMP mailbox experiment

- Compare direct SMP carriage of canonical Session Chat envelopes with an
  independently specified mailbox that uses SMP only as prior art.
- Map separate sender/recipient queue identifiers and credentials to ADR 0010
  rights without importing SimpleX membership or end-to-end encryption.
- Measure fixed-block overhead, offline delivery, queue rotation, two-router
  routing, and failure behavior.
- Review current security assessment results, exact protocol revision, Rust or
  process integration options, and AGPL implications before embedding code.

### P1: Nym comparison

- Run Nym and Katzenpost through the same workload, adverse trace, observer
  matrix, and packet-capture format.
- Compare public-network anonymity-set potential, provider linkability,
  latency, variance, cover traffic, availability, cost, governance, and SDK
  stability.
- Keep Nym chain, credential, and token systems outside Session Chat admission,
  membership, and envelope formats.

### P1: anonymity-set requirements

- Define the adversaries a private profile intends to resist.
- Determine required operator diversity, cover traffic, concurrent users, and
  padding.
- Establish which privacy claims are justified for local, private-realm, and
  public-network deployments.

### P1: no-downgrade verification

- Build integration tests that deny direct and normal relay connections.
- Audit DNS, update, telemetry, avatar, preview, crash, and identity traffic.
- Decide whether private mode uses process-level or OS-level network isolation.

### P2: Veilid experiment

- Reassess project maturity and threat model after the generic transport API is
  proven.
- Compare DHT discovery metadata, routed operations, offline behavior, and
  operational complexity with the other profiles.

### P2: disruption-tolerant and off-grid experiment

- Evaluate Reticulum and Briar-style Bluetooth/Wi-Fi/local synchronization as
  design inputs for an explicitly named off-grid profile.
- Measure metadata on shared radio or local media, fragmentation, replay,
  store-and-forward behavior, independent review evidence, and Rust integration.
- Never use the off-grid profile as an automatic fallback from an active Fast
  or Private session.

## Client and storage

### P0: desktop security boundary and UI framework

- After the headless cases, use synthetic fixtures or the terminal to check
  comprehension of approval, device changes, provider use and metadata.
  This decision gates desktop work only.
- Evaluate Tauri's command/permission boundary and alternative desktop shells.
- Select the UI framework only after privilege separation, update signing,
  accessibility, packaging, and dependency surface are compared.
- Record the selection in a dedicated ADR. V1's Angular history is evidence,
  not a default choice.

### P0: device and session key storage

The [vault proposal](spikes/client-vault-portable-hosting/proposals/client-state-vault.md)
explores OS user presence and whole-store fallback. The [SQLCipher spike](../spikes/sqlcipher-inviter-store/README.md)
tested raw/wrong keys, copies, tampering, crashes and inviter atomicity on
Apple silicon. ADR 0017 adds three-OS encrypted transactions. The
[protector review](research/PLATFORM_KEY_PROTECTOR.md) and ADR 0018 require
a common baseline before native enhancements.

ADRs 0016/0019/0020 model sealed operations, bounded inbox, generation checks
and one-shot unlock. RC5 pins `argon2` 0.6.0 with zeroize and AWS-LC 1.18.1
for the 102-byte SessionId-bound wrapper. The original 0.5.3 review cannot
establish current assurance. No SQLCipher wiring or production selection.

- Measure the fixed Argon2id `m=65,536 KiB`, `t=3`, `p=4` profile's wall-clock
  latency and peak memory on minimum supported Linux, macOS, and Windows
  hardware, including low-memory and concurrent-load behavior. CI conformance
  alone is not representative endpoint performance evidence.
- The shared contract now provides exact-session one-shot credential handoff,
  a nonzero process-local concurrency bound, cancellation checks before
  provider entry, and generation-bound result discard. Decide the desktop
  credential-acquisition UI/IPC boundary, offline-guessing UX and cost
  assumptions, production scheduling/isolation, atomic database-key handoff,
  rekey, recovery, and rollback behavior before selecting a production
  portable baseline. The synchronous KDF cannot be preemptively cancelled once
  started.
- Independently review the pinned RustCrypto `argon2` or retain the explicit unknown.
  The original review found no primary-source independent audit. Decide whether the incomplete
  evidence for native AWS-LC AEAD key-schedule cleanup is acceptable.
- Evaluate Tauri and Rust integration with platform keychains and secure
  hardware.
- Define database encryption, key hierarchy, lock behavior, and crash recovery.
- Decide which keys are device-root, invitation-scoped, session-scoped, or
  epoch-scoped.
- Measure platform-specific device binding, prompt, backup, biometric-change,
  and cross-application unlock behavior rather than treating "keychain" as one
  uniform guarantee.
- Prove that sealed mode permits only bounded opaque receipt and rejects
  decrypt, sign, admission, MLS mutation, acknowledgement, and rotation.

### P0: deep links and invitation handling

- Define HTTPS landing-to-app and custom-scheme behavior by platform.
- Test browser, shell, log, clipboard, referrer, and crash-report leakage.
- Fuzz all descriptor decoders and bound decoded object sizes.

### P1: ephemerality behavior

- Define local retention modes and cryptographic erasure.
- Test backups, OS snapshots, notifications, search indexes, and swap behavior.
- Write user-facing language that distinguishes deletion from preventing a
  recipient copy.

### P2: multi-device and recovery

- Compare independent MLS clients with synchronized state.
- Define device addition, revocation, recovery, and visible key-change events.
- Avoid designing recovery before the first single-device model is secure.

## Operations and self-hosting

### P1: realm packaging

- **Design spike completed:** the
  [portable realm hosting proposal](spikes/client-vault-portable-hosting/proposals/portable-realm-hosting.md)
  recommends a digest-pinned single-host Compose appliance followed by a
  client-pinned, offline-root-signed realm descriptor. This is not a deployable
  service or accepted protocol decision.
- Define the minimum Docker Compose realm and service separation.
- Establish TLS, service signing keys, secret rotation, backups, and upgrades.
- Ensure backups cannot recover client group keys or plaintext.
- Define planned and sudden replacement semantics, including monotonic realm
  generations, role-key delegation, bounded old/new overlap, and explicit
  trust reset when the realm root is lost.
- Keep active session endpoint rotation authenticated by session members; realm
  discovery or redirects must not grant receive, acknowledgement, rotation,
  admission, or MLS membership authority.

### P1: abuse resistance

- Bound unauthenticated mailbox writes, object sizes, queue depth, and CPU.
- Compare rate limits, capabilities, proof-of-work, anonymous tokens, and
  invitation quotas without destroying anonymous-mode privacy.
- Define constant-shape rejection behavior where useful.

### P1: observability without surveillance

- Define allowed metrics and structured log fields.
- Prohibit message bodies, private keys, raw tokens, full capabilities,
  presentation payloads, and stable identifiers by default.
- Test redaction on error and panic paths.

## Product and usability

### P0: assurance language

- User-test the distinction between account control, personhood, and trust in
  the early product-validation track before Phase 3/4 commitments.
- Explain fast, private, pseudonymous, and anonymous profiles accurately.
- Make transport failure and non-downgrade understandable.

### P1: approval and safety numbers

- Determine which evidence is useful without overwhelming users.
- Test fingerprint and QR comparison flows.
- Make device-key changes and new admission events difficult to miss.

### P2: competitive and protocol study

- Compare SimpleX, Signal, Matrix, Session, Cwtch, Veilid-based applications,
  and relevant mixnet messengers.
- Focus on invitation semantics, metadata threat models, offline delivery,
  self-hosting, abuse resistance, and recovery rather than feature checklists.

# Session Chat 2.0 design documents

Session Chat aims to support independently built clients and separately
hosted services for temporary two-person conversations. The terminal is the
first client. A working component is evidence only for the path tested.

## Where to start

- [Where Session Chat is going](DIRECTION.md), draft, proposes the next priority.
- [Public card chat](plans/PUBLIC_CARD_CHAT.md) is a new program next to RC10. The design is
  approved. Nothing is built, and nobody outside the project has reviewed it. See its
  [parts and order](ROADMAP_V2.md#public-card-chat).
- [Mailbox lessons](MAILBOX_LESSONS.md) is a running list of what other networks teach us.
- [Product goals](PRODUCT_V2.md) define the use cases and limits.
- [Roadmap](ROADMAP_V2.md#build-queue) sets priorities and phase gates.
  [Platform milestones](ROADMAP_V2.md#platform-milestones) link to issues and dependencies.
- [Scenario review](plans/FIRST_CONTACT_GAP_REVIEW.md) maps each case to
  evidence and gaps. Start with the [forwarded invitation](plans/FIRST_CONTACT_GAP_REVIEW.md#first-implementation-ticket).
- [Open protocol profile](specs/OPEN_PROTOCOL_PROFILE_V1.md), proposed, tells client and
  provider authors what they can replace, what must match and what is missing.
- [Architecture](ARCHITECTURE_V2.md) and [ADRs](adr/) govern
  boundaries. Research notes inform decisions and carry no release authority.
- [Audit brief](INDEPENDENT_AUDIT_BRIEF.md#claims-and-evidence-ledger)
  and [release status](ROADMAP_V2.md#terminal-and-release-status) bound claims.

## Current implementation

[Download RC10](https://github.com/dills122/session-chat/releases/tag/v0.1.0-rc.10)
for Windows x64, Apple silicon or Linux x64. Choose the same tool and revision
on both computers. Use disposable test data with these unsigned builds.
Keep each fresh handoff confidential and authenticate the sender. The two
`.v2` files grant different rights. See [release status](ROADMAP_V2.md#terminal-and-release-status)
for RC10 verification. The [RC9 internet runs](evidence/rc9-mac-droplet.md)
below cover an earlier build.

| Question | Run | Evidence so far |
| --- | --- | --- |
| Can the host approve a guest and chat? | [Interactive terminal chat](../apps/sessionctl/README.md#interactive-terminal-chat) and [build guide](../apps/sessionctl/TERMINAL_BUILD.md) | RC9 passed menu and direct joins with either host. [Two extra runs](evidence/rc9-mac-droplet.md#extra-rc9-conversations) covered `/new`, `/verify` and Linux paste recovery. [RC3](evidence/sessionctl-chat-rc3.md) covered a Windows host. |
| Does the connected mailbox preserve bytes through retries? | [Fast adapter](../apps/sessionctl/FAST_HANDOFF.md) | [Direct loopback](evidence/transport-iroh-fast.md) and RC9 internet runs passed. Both auto joiners moved from relay to direct. Relay-only stayed on relay at every observation. |
| Does the scripted MLS lifecycle work over the internet? | `sessionctl-net` from source, automatic approval | [Windows and macOS each hosted successfully](evidence/sessionctl-net-2026-12-12.md), including update, removal and subsequent rejection. |

The [GitHub preview](IDENTITY_AND_ADMISSION.md#try-the-offline-preview) uses
synthetic accounts and runs offline from source. Chat uses no GitHub login.
Online runs use public Iroh N0 services and can expose addresses and timing.
None establishes offline delivery, anonymity, durable client storage or
production readiness. See the [audit brief](INDEPENDENT_AUDIT_BRIEF.md)
for claim limits.

## Document map

Use the contracts and accepted ADRs for behavior, the roadmap for sequencing
and revision-specific results for claims. Research and earlier test reports
are background. [Contributor guidance](../AGENTS.md) defines security rules.

- [Product](PRODUCT_V2.md) · [Architecture](ARCHITECTURE_V2.md) · [Identity and admission](IDENTITY_AND_ADMISSION.md) · [Transports](TRANSPORTS.md)
- [Threat model](THREAT_MODEL.md) · [Secure development](SECURE_DEVELOPMENT.md) · [Rust coverage](CODE_COVERAGE.md)
- [State machines, property tests and fuzzing](GENERATED_TESTING.md)
- [Security invariants and regression evidence](SECURITY_INVARIANTS.md)
- [Research backlog](RESEARCH_BACKLOG.md) · [Reference ledger](REFERENCES.md)

### Protocol contracts and proposals

- [Open protocol profile, proposed](specs/OPEN_PROTOCOL_PROFILE_V1.md) · start here to build against the protocol
- [Local stream profile, proposed](specs/LOCAL_STREAM_PROFILE_V1.md) · the first complete set of rules for testing two separate clients on one computer
- [Public card, proposed](specs/PUBLIC_CARD_V1.md) · exact bytes, checks and states for starting a chat from a posted card, not reviewed outside the project
- [Transport abstraction specification](specs/TRANSPORT_ABSTRACTION_V1.md)
- [Signed invitation specification](specs/SIGNED_INVITATION_V1.md)
- [Protected capability join specification](specs/PROTECTED_CAPABILITY_JOIN_V1.md)
- [Inviter join transaction specification](specs/INVITER_JOIN_TRANSACTION_V1.md)
- [Guest Welcome recovery, proposed](specs/GUEST_WELCOME_RECOVERY_V1.md)
- [Sealed invitation provider spike](spikes/SEALED_INVITATION_PROVIDER.md)
- [Sealed invitation provider protocol](spikes/SEALED_INVITATION_PROVIDER_PROTOCOL.md)
- [Client vault and portable realm hardening review](spikes/client-vault-portable-hosting/hardening.md)

### Plans and test evidence

- [Public card chat](plans/PUBLIC_CARD_CHAT.md), approved design for starting a chat from a posted card over Tor
  - [Test results and where we are](evidence/private-mailbox-test.md): a message left over Tor for somebody offline, and the decisions that are open
  - Work plans: [network test](plans/PUBLIC_CARD_NETWORK_TEST.md), [formats](plans/PUBLIC_CARD_FORMATS.md), and [groundwork with SimpleX](plans/PUBLIC_CARD_GROUNDWORK.md), proposed
  - [Checked model, proposed](models/public-card/README.md): ProVerif runs of the handshake, including the website attack. Not reviewed outside the project.
  - [Request for review](plans/PUBLIC_CARD_REVIEW_REQUEST.md), draft for the owner to send: one page and six questions for a reviewer outside the project
- [Platform validation](plans/FIRST_CONTACT_VALIDATION.md) · [Scenario catalog](plans/FIRST_CONTACT_SCENARIOS.md) · [Evidence and gaps](plans/FIRST_CONTACT_GAP_REVIEW.md)
- [Policy before contact](plans/POLICY_BEFORE_CONTACT.md) covers route decisions, expiry, retry and restart
- [Real-world test strategy and scenario IDs](plans/REAL_WORLD_E2E_TESTING.md)
- [Transport implementation](plans/TRANSPORT_ABSTRACTION_IMPLEMENTATION.md)

#### Laboratory plans and retained evidence

The [Phase 1 evidence matrix](evidence/phase1-closeout.md) records the portable
laboratory pass on `5a220bd9376d51b9b3943e997fc5c93ddcfa91ca`.
See the [closeout review](evidence/phase1-closeout-review.md) for scope.
Later changes need their own evidence.

- [Completed portable vault baseline](plans/PORTABLE_VAULT_BASELINE_IMPLEMENTATION.md)
- [Phase 1 protocol laboratory closeout plan](plans/PHASE1_PROTOCOL_CLOSEOUT.md)
- [L2 process and storage fault-testing plan](plans/L2_PROCESS_FAULT_TESTING.md)
- [Hostile L1/L2 wave-1 execution index](plans/HOSTILE_L1_L2_EXECUTION.md)
- [Invitation model pilot](evidence/invitation-model-pilot.md) · [Fast adapter](evidence/transport-iroh-fast.md)
- [Local transport baseline evidence](evidence/transport-local-baseline.md)
- [Local transport capability-boundary evidence](evidence/transport-capability-boundaries.md)
- [Secret handling and redaction checks](evidence/security-secret-boundaries-2026-09-06.md)
- [Ingress resilience](evidence/security-ingress-resilience.md)
- [Security-stabilized protocol laboratory alpha `v0.1.0-alpha.2`](releases/v0.1.0-alpha.2.md)
- [Protocol laboratory alpha `v0.1.0-alpha.1`](releases/v0.1.0-alpha.1.md)

### Research by topic

- [Designing for people facing targeted surveillance](research/HIGH_RISK_COMMUNICATIONS.md) · [Build and evaluation plan](research/HIGH_RISK_BUILD_PLAN.md)
  - [Who should prove their identity first?](research/RECIPIENT_AUTHENTICATION.md)
  - [Source protection and user needs](research/HIGH_RISK_USER_NEEDS.md) · [Messenger architectures](research/PRIVATE_MESSENGER_ARCHITECTURES.md) · [Independent hosting and trust](research/INDEPENDENT_TRUST_SERVICES.md)
- [Starting a two-person chat with one invitation](research/FIRST_CONTACT_AND_INVITATIONS.md)
- [First contact across roadmap phases and security gates](research/FIRST_CONTACT_ROADMAP_REVIEW.md)
- [Transport and security technology landscape](research/TRANSPORT_SECURITY_LANDSCAPE_2026-08-20.md)
- [Transport dispatch and mailbox semantics research](research/TRANSPORT_DISPATCH_AND_MAILBOX_SEMANTICS_2026-08-24.md)
- [Adverse trace and conformance research](research/TRANSPORT_ADVERSE_TRACE_AND_CONFORMANCE_2026-08-25.md)
- [State-machine testing and fuzzing for Session Chat](research/STATE_MACHINE_TESTING_AND_FUZZING.md)
- [Receive cursor and mailbox lifecycle research](research/TRANSPORT_RECEIVE_CURSOR_LIFECYCLE_2026-08-25.md)
- [Welcome delivery coordinator research](research/WELCOME_DELIVERY_COORDINATOR_2026-08-25.md)
- [HPKE and capability join-request research](research/HPKE_JOIN_REQUEST_PROFILE.md)
- [Phase 1 response-deposit and verifier-context research](research/PHASE1_RESPONSE_DEPOSIT_AND_VERIFIER_CONTEXT.md)
- [Inviter storage and vault-key decision packet](research/INVITER_STORAGE_ENGINE.md)
- [Platform key-protector decision packet](research/PLATFORM_KEY_PROTECTOR.md)
- [MLS implementation comparison](research/MLS_IMPLEMENTATION_COMPARISON.md)
- [OpenMLS 0.8.1 applicability map](research/OPENMLS_0_8_1_APPLICABILITY.md)
- [SQLCipher outbox faults](research/SQLCIPHER_DURABLE_OUTBOX_FAULTS_2026-08-25.md)

### [Architecture decision records](adr/)

- Foundations — [0001 Separate layers](adr/0001-separate-security-layers.md),
  [0002 Session keys](adr/0002-session-scoped-member-keys.md),
  [0003 Fail closed](adr/0003-private-transport-fails-closed.md),
  [0004 Phase 1 build](adr/0004-build-v2-as-a-parallel-protocol-laboratory.md),
  [0005 Deterministic CBOR](adr/0005-use-deterministic-cbor-for-v2-wire-objects.md),
  [0006 V1 retirement](adr/0006-retire-v1-from-the-default-branch.md),
  [0040 Complete profile for interoperability, proposed](adr/0040-require-a-complete-profile-for-interoperability.md).
- Admission — [0007 Invitation signature](adr/0007-sign-capability-invitations-with-ed25519.md),
  [0008 Invitation lifecycle](adr/0008-use-an-inviter-owned-transactional-invitation-lifecycle.md),
  [0009 Admission-to-KeyPackage](adr/0009-bind-admission-to-the-mls-key-package.md),
  [0014 Protected capability join](adr/0014-use-hpke-psk-and-a-local-welcome-deposit-for-phase-1.md),
  [0022 Provider-neutral approval context](adr/0022-use-a-provider-neutral-approval-context.md),
  [0023 Durable capability authorization](adr/0023-use-restartable-durable-capability-authorization-shadows.md),
  [0039 Offline GitHub invitation preview](adr/0039-preview-github-targeting-offline.md),
  [0043 Public card admission, proposed](adr/0043-admit-a-guest-through-a-public-card.md).
- MLS — [0011 Superseded OpenMLS](adr/0011-select-openmls-for-the-phase-1-laboratory.md),
  [0012 Current MLS implementation](adr/0012-select-mls-rs-for-the-phase-1-laboratory.md),
  [0013 Provider-neutral message interface](adr/0013-use-a-provider-neutral-message-session-interface.md),
  [0031 Durable MLS Add binding](adr/0031-separate-transient-and-durable-mls-add-results.md),
  [0033 One-shot transient MLS identities](adr/0033-make-transient-mls-identities-one-shot.md),
  [0041 Maximum leaf lifetime](adr/0041-cap-total-leafnode-lifetime.md),
  [0045 Longer KeyPackages for public cards, proposed](adr/0045-allow-longer-key-packages-for-public-cards.md).
- Transport — [0010 Mailbox authority](adr/0010-use-right-specific-mailbox-capabilities.md),
  [0015 Profile-bound transport](adr/0015-bind-transport-adapters-to-versioned-profiles.md),
  [0024 Iroh Fast online link](adr/0024-use-iroh-for-the-fast-online-link.md),
  [0032 Unbound adapter checkpoint rejection](adr/0032-reject-unbound-adapter-checkpoints.md),
  [0037 Offline Fast handoff import](adr/0037-import-fast-handoffs-offline.md),
  [0038 Interactive Fast terminal](adr/0038-interactive-fast-terminal.md),
  [0044 Tor and a mailbox for each direction, proposed](adr/0044-require-tor-and-separate-mailboxes-per-direction.md).
- Storage and platforms — [0016 Session-scoped sealed vault](adr/0016-use-a-session-scoped-sealed-vault-contract.md),
  [0017 Durable storage laboratory](adr/0017-use-sqlcipher-for-the-durable-storage-laboratory.md),
  [0018 Cross-platform client baseline](adr/0018-require-cross-platform-local-app-baselines.md),
  [0019 Portable key-wrapper laboratory](adr/0019-use-argon2id-and-aes-gcm-for-the-portable-key-wrapper-laboratory.md),
  [0020 Vault unlock orchestration](adr/0020-separate-vault-unlock-work-from-lifecycle-acceptance.md),
  [0029 Phase 1 crash-atomicity and rollback-resistance split](adr/0029-split-phase-one-crash-atomicity-from-rollback-resistance.md).
- Evidence — [0021 Independent-process L1](adr/0021-use-bounded-filesystem-ipc-for-the-l1-process-runner.md),
  [0025 Recovery and conformance closeout](adr/0025-close-phase-one-recovery-and-conformance-evidence.md),
  [0028 Authenticated L2 evidence and private test artifacts](adr/0028-authenticate-l2-evidence-and-own-test-artifacts.md),
  [0030 Demoted L2 redaction claims](adr/0030-demote-l2-redaction-until-capture-is-owned.md),
  [0034 Evidence tool provenance](adr/0034-bind-evidence-to-in-process-git-and-build-compiler.md).
- Hardening — [0026 AI Central content verification](adr/0026-verify-ai-central-content-before-setup.md),
  [0027 Experimental ingress hardening](adr/0027-bound-experimental-ingress-before-session-ownership.md),
  [0035 Capability-bound local artifact handling](adr/0035-bind-local-artifacts-to-created-filesystem-objects.md),
  [0036 Patched rustls dependency graph](adr/0036-update-aws-lc-for-patched-rustls.md).

## Decision labels

A **Decision** sets the baseline and requires an ADR update to change.
**Proposed** marks a preference awaiting validation. **Research** leaves a
question open. **Deferred** puts it outside the named milestone.

## Retired v1 versus v2

The [legacy-v1 archive](legacy-v1/README.md) preserves Angular, NestJS,
Socket.IO, JWT and Redis UX history. Its server checked membership and
rebroadcast messages carrying both body and bearer token. V1 lacked E2EE.
V2 requires client-owned keys and opaque infrastructure traffic.

## Reference standards and projects

- [RFC 9420: Messaging Layer Security](https://www.rfc-editor.org/rfc/rfc9420)
- [RFC 9750: MLS Architecture](https://www.rfc-editor.org/rfc/rfc9750)
- [RFC 9180: Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180)
- [W3C Verifiable Credentials Data Model 2.0](https://www.w3.org/TR/vc-data-model-2.0/)
- [W3C Decentralized Identifiers 1.0](https://www.w3.org/TR/did-core/)
- [OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html)
- [Katzenpost specifications](https://katzenpost.network/docs/specs/)
- [Iroh documentation](https://docs.iroh.computer/)

References indicate relevant standards and prior art. They do not commit the
project to a particular library, credential format, DID method, network, or
service operator.

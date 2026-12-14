# Session Chat 2.0 design documents

Status: Phase 1 protocol laboratory complete; product phases remain later work

These documents describe the proposed Session Chat 2.0 pivot. They are a
working design baseline, not a claim that the current protocol laboratory
implements the described security properties.

The central product idea is:

> Publish the door, not the key.

The [secure-development policy](SECURE_DEVELOPMENT.md) maps the repository's
threat and supply-chain boundaries to the required CI and GitHub merge gates.
The [Rust code-coverage policy](CODE_COVERAGE.md) records the production-only
measurement method, clean-master baseline, enforced ratchets, and exclusions.

For an outside review, start with the
[independent-audit brief](INDEPENDENT_AUDIT_BRIEF.md). It separates current
code-backed evidence from accepted-but-unimplemented contracts, proposed
experiments, deferred work, and explicit non-goals.

Session Chat should provide disposable, end-to-end encrypted conversations
between people who can be admitted using an external identity, a portable
credential, a secret capability, or manual approval. Identity and network
privacy are independent choices: a GitHub-verified conversation can travel
over a mixnet, while an anonymous conversation can use no external identity at
all.

The [Phase 1 closeout evidence matrix](evidence/phase1-closeout.md) maps the
retained requirements to exact tests and records the passing full three-platform
gate on `5a220bd9376d51b9b3943e997fc5c93ddcfa91ca`. The later status-documentation
checkpoint is distinct from that immutable tested code revision.

## Document map

- [Product definition](PRODUCT_V2.md) defines the product promise, primary
  workflows, user-visible modes, and non-goals.
- [Architecture](ARCHITECTURE_V2.md) separates session security, admission,
  rendezvous, and transport.
- [Identity and admission](IDENTITY_AND_ADMISSION.md) covers GitHub, verifiable
  credentials, SSI/DIDs, capability admission, and session-scoped identities.
- [Transports](TRANSPORTS.md) covers fast delivery, mixnets, offline mailboxes,
  reliability, and privacy downgrade rules.
- [Transport abstraction specification](specs/TRANSPORT_ABSTRACTION_V1.md)
  defines the accepted, partially implemented profile-bound and right-specific
  envelope-delivery contract.
- [Transport and security technology landscape](research/TRANSPORT_SECURITY_LANDSCAPE_2026-08-20.md)
  compares candidate transport families, threat assumptions, and evidence gaps
  without selecting a production provider.
- [Transport dispatch and mailbox semantics research](research/TRANSPORT_DISPATCH_AND_MAILBOX_SEMANTICS_2026-08-24.md)
  records the runtime-neutral dispatch, clock/cancellation, acknowledgement,
  cursor, rotation, and restart decisions behind the current increment.
- [Adverse trace and conformance research](research/TRANSPORT_ADVERSE_TRACE_AND_CONFORMANCE_2026-08-25.md)
  records the strict secret-free trace schema, ownership, bounds, and runner
  seams used to build Tasks 5 and 6.
- [Receive cursor and mailbox lifecycle research](research/TRANSPORT_RECEIVE_CURSOR_LIFECYCLE_2026-08-25.md)
  records generation-bound cursor, persist-before-acknowledge, rotation, and
  restart requirements without selecting a network provider.
- [Welcome delivery coordinator research](research/WELCOME_DELIVERY_COORDINATOR_2026-08-25.md)
  maps the implemented deposit-only coordinator and standard-library
  supervision baseline to the inviter-owned outbox while preserving the
  remaining product-storage, delivery-fault, and UI-runtime gaps.
- [Recovery and conformance closeout decision](adr/0025-close-phase-one-recovery-and-conformance-evidence.md) records checked Welcome kills and exact deterministic owner authority.
- [Phase 1 crash-atomicity and rollback-resistance split](adr/0029-split-phase-one-crash-atomicity-from-rollback-resistance.md) makes the acceptance ledger normative and keeps stale-snapshot rejection as an explicit later gate.
- [Phase 1 protocol laboratory closeout plan](plans/PHASE1_PROTOCOL_CLOSEOUT.md)
  is historical and complete; it records durable-admission composition,
  transport conformance, independent-process recovery and the exact-revision
  evidence supporting the laboratory completion decision.
- [Security-stabilized protocol laboratory alpha `v0.1.0-alpha.2`](releases/v0.1.0-alpha.2.md)
  records the recommended two-computer test checkpoint, completed audit fixes,
  retained evidence, and explicit non-product limits.
- [Protocol laboratory alpha `v0.1.0-alpha.1`](releases/v0.1.0-alpha.1.md)
  records the first source-only Phase 1 release scope and trial instructions.
- [Transport abstraction implementation plan](plans/TRANSPORT_ABSTRACTION_IMPLEMENTATION.md)
  sequences stabilization of the existing local adapter and outbox model, the
  generalized contract, conformance harness, coordinator, and later
  real-network experiments.
- [Real-world end-to-end security test strategy](plans/REAL_WORLD_E2E_TESTING.md)
  defines permanent scenario IDs, layered environments, evidence bundles, CI
  cadence, and release gates without claiming unavailable integrations.
- [L2 process and storage fault-testing plan](plans/L2_PROCESS_FAULT_TESTING.md)
  records the retained application-kill, SQLite-visible fault, complete-state
  oracle, and portable evidence gates without making power-loss claims.
- [Hostile L1/L2 wave-1 execution index](plans/HOSTILE_L1_L2_EXECUTION.md)
  preserves the completed historical handoff into the retained L2 plan.
- [Local transport baseline evidence](evidence/transport-local-baseline.md)
  maps the implemented one-Welcome adapter and inviter outbox model to the
  generalized contract without overstating missing behavior.
- [Local transport capability-boundary evidence](evidence/transport-capability-boundaries.md)
  records ownership, movement, redaction, zeroization, and compile-time
  right-separation evidence without claiming a generalized provider contract.
- `transport-conformance` retains the canonical adverse-trace parser, hostile
  fixtures, and a first normalized double-replay runner over the real memory
  adapter. Composed lifecycle, queue-saturation, and bounded arbitrary-delay
  verdicts plus deliberately defective bridges cover the retained adverse
  slices. The cursor-bearing provider/owner composition and closed lifecycle
  evidence matrix complete the P1-5 common verdict work.
- `transport-iroh` pins Iroh 1.3.0 and retains a direct-only loopback proof of
  authenticated endpoint identity, a crate-wide 256 KiB frame ceiling, local
  oversize rejection, fallible bounded allocation, remote length rejection,
  checked operation deadlines, poisoned-link rejection after partial I/O,
  canonical endpoint text, authenticated-peer rejection, and receipt-before-
  close behavior that rejects peer resets. Its first connected FastV1
  `EnvelopeDelivery` slice adds versioned canonical deposit, poll, and
  acknowledgement frames; split right-specific capabilities; a volatile
  bounded mailbox service; authenticated opaque cursors; an exact Fast
  manifest/binding; and the shared byte-identity/retry delivery case over
  direct loopback. It is not an offline or durable mailbox, and Task 10's
  relay, route-change, outage, lifecycle, and packet-capture evidence remains
  open.
- [Iroh Fast adapter evidence](evidence/transport-iroh-fast.md) records the
  implemented connected contract, its direct-loopback shared conformance case,
  the dependency-policy re-review, and every remaining Task 10 evidence gate.
- [Interactive terminal chat](../apps/sessionctl/README.md#interactive-terminal-chat)
  supports one manually approved Fast conversation on a single live link.
  The [RC3 check](evidence/sessionctl-chat-rc3.md) covered Windows hosting,
  macOS joining, messaging and guest-initiated close.
- [Terminal handoff and Fast adapter checks](../apps/sessionctl/FAST_HANDOFF.md)
  covers local testing and the two-computer procedure for macOS, Windows and Linux.
- The [two-computer internet check](evidence/sessionctl-net-2026-12-12.md)
  passed on 2026-12-12 with Windows hosting macOS and with macOS hosting
  Windows. `sessionctl-net` requires a separate authenticated, confidential
  channel for the bearer invitation. The scripted exchange exercises
  protected join, Welcome, messages in both directions, a path
  update, removal, and rejection after removal. The automated test uses
  direct loopback. Public N0 reachability tests require an explicit opt-in.
- `session-transport` now also fixes the reusable mailbox lifecycle boundary:
  bounded four-right issuance, exact generation/cursor binding,
  compare-and-swap rotation, explicit resynchronization, and a separate atomic
  receive-state owner with committed-checkpoint reload, cursorless successor
  revisions, exact cursor-position page/checkpoint binding, owner-recorded
  resynchronization, restart-safe acknowledgement leases, opaque commit evidence,
  duplicate-ID rejection, and explicit expiry checks. Lifecycle declarations bind issuance and rotation and reject
  LocalV1 lifecycle state. A publish-disabled deterministic FastV1 provider now
  exercises issuance and rotation, and a companion bounded owner model covers
  cursor progress, overlap deduplication, restart-safe acknowledgement intent,
  and explicit resynchronization. The provider now also drives bounded canonical
  deposit, cursor-bearing poll, and acknowledgement through the shared dispatch
  boundary. LocalV1 stays cursorless and has no rotation operation.
- `sessionctl` now routes application messages, epoch updates, removal, and the
  post-removal rejection check through that common bounded dispatch interface.
  Its LocalV1 memory composition remains explicitly cursorless, and a
  deliberately mismatched adapter proves that the composition rejects broken
  delivery identity without changing MLS or admission code.
- [Threat model](THREAT_MODEL.md) defines assets, trust boundaries, attackers,
  invariants, and severity calibration.
- [Rust code-coverage policy](CODE_COVERAGE.md) defines the source-based
  production measurement, vital component gates, baseline, and ratchet path.
- [Roadmap](ROADMAP_V2.md) proposes an incremental implementation and validation
  sequence.
- [Phase 1 build decision](adr/0004-build-v2-as-a-parallel-protocol-laboratory.md)
  commits the next slice to a capability-first Rust protocol laboratory.
- [Signed invitation specification](specs/SIGNED_INVITATION_V1.md) defines the
  exact Phase 1 capability wire object, signature boundary, and replay policy.
- [Invitation signature decision](adr/0007-sign-capability-invitations-with-ed25519.md)
  selects scoped Ed25519 keys, strict verification, and application-domain separation.
- [Invitation lifecycle decision](adr/0008-use-an-inviter-owned-transactional-invitation-lifecycle.md)
  separates read-only descriptor validation from reservation and post-membership consumption.
- [Admission-to-KeyPackage decision](adr/0009-bind-admission-to-the-mls-key-package.md)
  binds every admission method to the exact MLS leaf proposed for membership.
- [Mailbox authority decision](adr/0010-use-right-specific-mailbox-capabilities.md)
  separates deposit, receive, acknowledgement, and rotation authority in transport APIs.
- [Current MLS implementation decision](adr/0012-select-mls-rs-for-the-phase-1-laboratory.md)
  selects a pinned, reduced-feature `mls-rs`/AWS-LC boundary for the isolated
  laboratory and defines its ownership, audit, and persistence stop conditions.
- [Provider-neutral message interface decision](adr/0013-use-a-provider-neutral-message-session-interface.md)
  keeps established-session message handling independent of the selected MLS
  backend while prohibiting arbitrary plugins and silent active-session swaps.
- [Protected capability join decision](adr/0014-use-hpke-psk-and-a-local-welcome-deposit-for-phase-1.md)
  selects the exact local Phase 1 HPKE PSK profile, capability verifier, closed
  join schemas, and one-Welcome response authority, and records the retained
  local implementation without claiming a hosted transport.
- [Provider-neutral approval-context decision](adr/0022-use-a-provider-neutral-approval-context.md)
  gives headless and later UI composition one display-only decision seam while
  concrete providers retain exact proof, reservation, and KeyPackage authority.
- [Iroh Fast online-link decision](adr/0024-use-iroh-for-the-fast-online-link.md)
  selects a pinned authenticated direct/relay substrate for the explicit
  cross-computer experiment while keeping offline mailbox semantics and
  admission authority out of scope.
- [Restartable durable capability-authorization decision](adr/0023-use-restartable-durable-capability-authorization-shadows.md)
  retains exact invitation opening state and non-authorizing replay/approval
  shadows while abandoning unreconstructible pre-membership authority after a
  restart.
- [Session-scoped sealed-vault decision](adr/0016-use-a-session-scoped-sealed-vault-contract.md)
  defines the locked-mode capability matrix, linear lifecycle transitions, and
  bounded opaque receipt contract without selecting durable storage.
- [Durable storage laboratory decision](adr/0017-use-sqlcipher-for-the-durable-storage-laboratory.md)
  selects the exact SQLCipher graph for real inviter/joiner MLS transaction
  evidence without making a production or platform-vault claim.
- [Cross-platform local-app decision](adr/0018-require-cross-platform-local-app-baselines.md)
  requires one common macOS, Windows, and Linux baseline and merge gate before
  any native local capability is considered implemented.
- [Portable key-wrapper laboratory decision](adr/0019-use-argon2id-and-aes-gcm-for-the-portable-key-wrapper-laboratory.md)
  fixes one Argon2id/AES-256-GCM conformance construction and its limits without
  selecting a production key-protection baseline.
- [Vault unlock orchestration decision](adr/0020-separate-vault-unlock-work-from-lifecycle-acceptance.md)
  separates bounded credential/protector work from generation-bound lifecycle
  acceptance without claiming preemptive KDF cancellation or durable key use.
- [Independent-process L1 decision](adr/0021-use-bounded-filesystem-ipc-for-the-l1-process-runner.md)
  fixes the bounded local IPC and redacted-manifest contract for graceful
  Alice/Bob/untrusted-service process evidence.
- [Protected capability join specification](specs/PROTECTED_CAPABILITY_JOIN_V1.md)
  assigns the fixed-array layouts, code points, cryptographic contexts, parsing
  order, mailbox lifecycle, and retained-evidence gates for ADR 0014.
- [Inviter join transaction specification](specs/INVITER_JOIN_TRANSACTION_V1.md)
  defines the exact all-or-nothing inviter state and recovery contract that a
  durable storage adapter must satisfy.
- [HPKE and capability join-request research](research/HPKE_JOIN_REQUEST_PROFILE.md)
  records the bounded RFC 9180 PSK comparison and provider evidence behind ADR
  0014.
- [Phase 1 response-deposit and verifier-context research](research/PHASE1_RESPONSE_DEPOSIT_AND_VERIFIER_CONTEXT.md)
  records the verifier and authority analysis behind ADR 0014's local
  one-Welcome endpoint and 21-field inner request.
- [Inviter storage and vault-key decision packet](research/INVITER_STORAGE_ENGINE.md)
  compares transaction engines and recommends a bounded SQLCipher compatibility
  spike without selecting a production storage dependency.
- [Platform key-protector decision packet](research/PLATFORM_KEY_PROTECTOR.md)
  separates macOS, Windows, and Linux protection semantics and frames the
  bounded portable laboratory and remaining production decision gates.
- [Portable vault-key baseline implementation plan](plans/PORTABLE_VAULT_BASELINE_IMPLEMENTATION.md)
  tracks the decision, closed format, hostile-input tests, three-OS evidence,
  and explicit stop before SQLCipher or product wiring.
- [Superseded OpenMLS decision](adr/0011-select-openmls-for-the-phase-1-laboratory.md)
  retains the bounded OpenMLS evaluation and its dependency blocker.
- [MLS implementation comparison](research/MLS_IMPLEMENTATION_COMPARISON.md)
  compares exact released provider graphs and records the disposable ownership
  and storage-boundary evidence behind ADR 0012.
- [OpenMLS 0.8.1 applicability map](research/OPENMLS_0_8_1_APPLICABILITY.md)
  maps all published audit findings and the separately scoped provider to the
  evaluated in-memory boundary and records the dependency-policy blocker.
- [Profile-bound transport decision](adr/0015-bind-transport-adapters-to-versioned-profiles.md)
  records the accepted separation of stable profile policy, delivery
  coordination, adapter identity, and scoped network authority while the
  generalized transport API is implemented in reviewed increments.
- [V1 retirement decision](adr/0006-retire-v1-from-the-default-branch.md)
  removes the old runtime while preserving its exact tagged snapshot and lessons.
- [Legacy v1 archive index](legacy-v1/README.md) records recovery commands,
  behavior, security lessons, and project-history evidence.
- [Research backlog](RESEARCH_BACKLOG.md) records unresolved questions without
  prematurely turning them into architecture decisions.
- [Reference ledger](REFERENCES.md) records the standards and projects that
  informed the current baseline, including their status when reviewed.
- [Sealed invitation provider spike](spikes/SEALED_INVITATION_PROVIDER.md)
  explores first-contact delivery without an external messaging platform.
- [Sealed invitation provider protocol](spikes/SEALED_INVITATION_PROVIDER_PROTOCOL.md)
  develops the spike into roles, objects, lifecycles, abuse policies, and
  deployment profiles.
- [Client vault and portable realm hardening review](spikes/client-vault-portable-hosting/hardening.md)
  compares sealed client-state and replaceable self-hosting designs without
  selecting a desktop store or deployment dependency.
- [AI Central content verification](adr/0026-verify-ai-central-content-before-setup.md)
  records verified snapshot execution and managed skill-link migration.
- [Security secret-boundary tranche evidence](evidence/security-secret-boundaries-2026-09-06.md)
  records local verification of five scan fixes and the remaining portable CI gate.
- [Authenticated L2 evidence and private test artifacts](adr/0028-authenticate-l2-evidence-and-own-test-artifacts.md)
  records external attestation verification, executable identity,
  immutable workflow references, and private SQLCipher fixtures.
- [Demoted L2 redaction claims](adr/0030-demote-l2-redaction-until-capture-is-owned.md)
  records bounded case-surface secret scans, unproved capture
  completeness, and unverified redaction.
- [Durable MLS Add binding](adr/0031-separate-transient-and-durable-mls-add-results.md)
  separates transient output APIs from durable Add persistence obligations.
- [Unbound adapter checkpoint rejection](adr/0032-reject-unbound-adapter-checkpoints.md)
  prevents memory or Iroh poll results from inheriting foreign owner bindings.
- [One-shot transient MLS identities](adr/0033-make-transient-mls-identities-one-shot.md)
  prevent one transient credential or signer from spanning multiple sessions.
- [Evidence tool provenance](adr/0034-bind-evidence-to-in-process-git-and-build-compiler.md)
  replaces PATH-selected Git and rustc with in-process status and build-bound compiler identity.
- [Capability-bound local artifact handling](adr/0035-bind-local-artifacts-to-created-filesystem-objects.md)
  binds L1 cleanup to retained directory authority and Fast Windows handoffs to verified native handles.
- [Patched rustls dependency graph](adr/0036-update-aws-lc-for-patched-rustls.md)
  records the AWS-LC provider manifest patch needed to remove a vulnerable TLS dependency.
- [Offline Fast handoff import](adr/0037-import-fast-handoffs-offline.md)
  separates downloaded attachments from protected join inputs.
- [Interactive Fast terminal](adr/0038-interactive-fast-terminal.md)
  defines the human decision and chat framing for a single session.
- [Architecture decision records](adr/) record the foundational decisions that
  other documents rely on.

- [Experimental ingress hardening](adr/0027-bound-experimental-ingress-before-session-ownership.md) records bounded candidate acceptance, complete-exchange poisoning, closed Node objects and regular-file L1 IPC; the [tranche evidence](evidence/security-ingress-resilience.md) records local verification and its limits.

## Decision labels

The documents use the following labels:

- **Decision**: the current design baseline. Changing it should update an ADR.
- **Proposed**: preferred direction, but not yet validated enough for an ADR.
- **Research**: deliberately unresolved.
- **Deferred**: potentially useful, but outside the currently named milestone.

## Retired v1 versus v2

The retired Angular, NestJS, Socket.IO, JWT, and Redis application is preserved
at `legacy-v1`. It is useful as product and UX history, but it is not the
security foundation for v2. Its wire format sent the message body and bearer
token together, and the backend validated server-managed membership before
rebroadcasting the same message object. The v2 design instead requires clients
to own session keys and infrastructure to handle opaque encrypted envelopes.

Nothing in these documents should be read as retroactively describing the
legacy application as end-to-end encrypted.

## Current implementation

The final unchanged legacy baseline is preserved by the `legacy-v1` tag and
indexed under `docs/legacy-v1/`; it is no longer present in the active source
tree. Phase 1 now implements the bounded opaque envelope, the canonical signed
secret-capability invitation from ADR 0007, and the bounded inviter-owned
`Available -> Reserved -> Consumed` lifecycle from ADR 0008. Releasing a
reservation returns it from `Reserved` to `Available`; it is not a terminal
stored state. The separate `session-crypto-mls` crate now retains an isolated,
in-memory two-party MLS 1.0 lifecycle: bounded exact KeyPackage validation,
Add/Welcome, encrypted application messages, path updates, removal, replay and
reordering rejection/recovery evidence, and explicit-only provider storage
writes.
The implementation-free `session-crypto` crate now defines the bounded,
object-safe application message seam, and `session-crypto-mls` is its only
current implementation. This defines where a future client can select a
reviewed backend for a new session; it does not yet provide backend negotiation
or migrate active MLS state.
The implementation-free `session-admission` crate now defines an object-safe,
display-only approval context and shared decision. It exposes no proof, bearer
capability, parsed KeyPackage, reservation, or membership authority.

The `admission-capability` crate accepts only an HPKE-authenticated request,
retains the exact signed-invitation provenance, independently validates and owns
its exact provider KeyPackage, verifies the ADR 0009 tuple, and reserves the
request ID and nonce in bounded in-memory state. It now binds that value to the
exact local v2 invitation, consumes an explicit simulated approval decision,
and permits only the approved one-shot value to reach MLS preparation. Its
pending value implements the shared approval observation seam without releasing
the provider-owned evidence or exact KeyPackage.

The invitation's self-contained key proves descriptor integrity only. The
registry accepts provider-generated invitation v2 and models its bounded
reservation lifecycle. The approval-gated in-memory path now connects it to
automated admission and MLS sequencing.
ADR 0023's SQLCipher boundary now commits the exact signed invitation and
matching HPKE private key before publication, validates that context on reload,
and owns bounded non-authorizing authorization/replay transitions through
restart and exact membership-outcome recovery. Both headless admission paths
compose through that owner while preserving live provider authority only in
memory.
ADR 0014 now defines the HPKE capability-proof and local response contracts.
Their bounded canonical invitation-v2, protected outer/inner, exact AAD, and
deposit-endpoint value types are implemented with retained fixtures. The
one-shot HPKE operation has RFC and independent-provider evidence. Replay-safe
automated capability admission, explicit simulated approval, exact v2
reservation, failure release, and post-Add consumption now have retained
in-memory evidence. The headless paths now add durable opening, replay,
approval, membership, and Welcome ownership through SQLCipher. Human approval
UX, rollback protection, and network transport remain unimplemented at product
level. A bounded fault-injectable model now retains evidence for the
required atomic visibility, retry, and Welcome-outbox state semantics without
claiming disk durability. A right-specific local one-Welcome mailbox now has
bounded in-memory evidence, and the committed approved-join result carries its
exact deposit-only endpoint beside the encrypted MLS Welcome. The current
sequential delivery path is not a durability or crash-atomicity claim.
The separate `transport-memory` adapter now implements both the narrow and
generalized right-specific opaque-envelope traits with bounded deterministic
loss, duplication, reordering, retry, expiry, clock/cancellation, cursor
rejection, exact-set acknowledgement, and redaction controls for headless tests.
It is not a network, encryption, or privacy implementation.
The `sessionctl` binary now composes the implemented local boundaries into one
fresh two-client run covering protected capability admission, explicit
simulated approval, atomic SQLCipher MLS join/outbox commit, ambiguous-result
recovery, reconstructed coordinator Welcome delivery, bidirectional MLS
application messages, path update, removal, and post-removal rejection. It
reloads Alice's exact identity and group after a SQLCipher close/reopen, prints
coarse milestones or a versioned redacted scenario record. The separate ADR
0021 `sessionctl-l1` conformance binary runs Alice, Bob, and an untrusted
forwarder as independent processes, reloads Alice after graceful process exit,
and emits a bounded redacted manifest. Neither path is a networked,
platform-vault-backed, or deployable client; that product path still has no
general abrupt-kill or power-loss result.
The checked L2 storage protocol and reusable `sessionctl` controller/verifier
now provide a bounded application-kill foundation. A separate publish-disabled
named SQLite VFS delegates to the unchanged process default, records bounded
path-free operation evidence, and injects actual `SQLITE_FULL` and extended
`SQLITE_IOERR_*` results only for explicitly named connections. The checked L2
suite now exercises every baseline-derived supported inviter/joiner I/O ordinal,
every observed journal/main commit-window pause, and every baseline-observed
application checkpoint. Each direct writer is killed while blocked before a
fresh reopen that accepts only exact I0/I1 or J0/J1 state and unchanged exact
retry. Raw case records remain non-public. The retained L2-8 gate lets complete
recovery matrices emit self-reported candidate v4 bundles with in-process Git
status, build-bound compiler/binary identities, and bounded case-surface secret/canary scans.
Capture completeness remains unproved and redaction unverified under ADR 0030.
ADR 0028 requires external GitHub attestation verification before those bytes
can authenticate a hosted run. A portable passing claim is
per-revision CI evidence; power-loss, filesystem-durability,
rollback-resistance, and production evidence remain open.
The `session-storage` crate now retains a deterministic in-memory conformance
model for one-session unsealing, bounded external unlock work, exact-session
one-shot credential acquisition, forced relock events, stale/foreign-owner
completion rejection, post-provider unlock-deadline enforcement, and bounded
canonical opaque receipt/import. Cancellation invalidates work that has not
entered the provider and discards a key returned by already-running work; it
does not preempt that provider operation. The crate provides no encrypted
persistence, production scheduler, durability, rollback, or crash-recovery
claim.
The separate `key-protector-passphrase` crate now retains ADR 0019's bounded
portable wrapping experiment: one fixed Argon2id/AES-256-GCM construction and
closed 102-byte record authenticated to an expected `SessionId`. It reports
only `ApplicationWrapped`, device-binding `Unknown`, user-presence `None`, and
`MayBackup` capabilities. Its exact-session protector owns the wrapped record
and consumes one passphrase through ADR 0020's bounded lifecycle contract. It
does not supply SQLCipher, provide product credential UI, or establish a
production key-protection baseline.
The separate `storage-sqlcipher` crate now exercises both owner-local
transactions through the real MLS storage path and recovers them after close
and reopen on the required Linux, macOS, and Windows CI runners. Schema version
2 implements the coordinator's sole-owner Welcome port with explicit v1
migration fixtures, restart leasing, terminal states, and ambiguous exact retry.
Schema version 3 adds an insert-only versioned client identity; version 4 binds
it to one exact group. The opaque non-cloneable/non-debuggable secret boundary
supports exact identity/group reload with fail-closed member and group-scope
matching.
A retained real capability-admission/MLS integration now resolves an ambiguous
SQL commit before in-memory finalization, reopens the store, and delivers the
exact Welcome to the original joiner. The same composition now backs the
single-process `sessionctl` path and the ADR 0021 graceful process-exit runner,
but it is not wired to the vault lifecycle and adds no general abrupt-kill,
production packaging, broader platform, rollback-resistance, or
production-storage claim beyond the separate checked L2 engine-window
laboratory described above.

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

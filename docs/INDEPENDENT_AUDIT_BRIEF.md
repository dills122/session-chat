# Session Chat 2.0 independent-audit brief

Review the architecture and protocol laboratory. No production client,
vault, network service or deployable realm is ready for certification.
Record the exact Git revision, comparison base, `Cargo.lock` digest, Cargo
features and tool versions. Git identifies the reviewed snapshot.

## Claim states

Every claim in this package has one of these states:

| State | Meaning |
| --- | --- |
| **Implemented and tested** | Present in retained code with deterministic evidence. |
| **Accepted contract, unimplemented** | Required by an accepted ADR or normative design contract, but absent from runtime code. |
| **Implemented experiment** | Runnable within explicit limits. Track operator observations separately from deterministic tests. |
| **Proposed experiment** | Research-backed recommendation that still needs a spike and decision record. |
| **Deferred** | Deliberately outside the current phase. |
| **Out of scope** | Not promised, including resistance to a compromised unlocked endpoint or a participant copying plaintext. |

Document-level headings such as “proposed architecture” do not override these
per-claim states. “Opaque” means content-agnostic framing, not encryption.
Method names such as `reserve_after_admission` and `consume_after_membership`
state caller preconditions; `session-core` does not verify admission or
perform MLS membership changes.

<!-- current-claim:hpke_join=implemented_laboratory -->
<!-- current-claim:durable_authorization=implemented_laboratory -->
<!-- current-claim:fast_v1_delivery=implemented_experimental -->

## Current system in one page

The [architecture](ARCHITECTURE_V2.md#current-phase-1-evidence) maps crate
ownership. Review each path separately.

- **Headless.** `sessionctl` simulates approval, commits authorization,
  MLS and Welcome state through SQLCipher, reconciles an ambiguous result,
  reloads Alice's group and identity, delivers Welcome and exercises
  two-way messages, path update, removal and post-removal rejection.
  `sessionctl-l1` repeats this across graceful Alice exit with Bob and
  an untrusted forwarder. ADR 0021 bounds seven canonical IPC frames,
  keeps bearer data outside forwarding, passes a disposable database key
  via Alice-only inherited pipe, reaps children and emits a redacted
  manifest. Same-account processes lack OS isolation. Checked L2 runs
  separately test application kills.
- **Online experiments.** [Scripted MLS](evidence/sessionctl-net-2026-12-12.md)
  automatically approves a valid capability. [Terminal chat](evidence/sessionctl-chat-rc3.md)
  requires human approval after code comparison. Both use a live Iroh link.
  The [Fast adapter](evidence/transport-iroh-fast.md) tests connected delivery
  with volatile state. None establishes offline delivery, anonymity, durable
  network recovery or production readiness. Check each revision separately.
- **Disposable simulator.** The Node post office tests authorization
  order, rotation, capacity and closed objects. Directory and attestor
  entry points reject unknown, cyclic, accessor-backed, symbol-keyed, deep
  or oversized input before cloning or authorization. Its crypto composition
  and placeholder address control are experimental.

```mermaid
flowchart LR
  I["Implemented: canonical invitation v1/v2 and join framing"] --> P["Implemented: one-shot HPKE PSK operation"]
  P --> C["Implemented: automated capability verification and replay reservation"]
  I --> R["Implemented: in-memory lifecycle"]
  E["Implemented: bounded opaque envelope"]
  M["Implemented: isolated MLS lifecycle and group-bound identity reload"]
  Q["Implemented laboratory: atomic SQLCipher inviter state and resumable outbox"]
  L["Implemented L1: bounded independent client/service processes"]
  D["Implemented: deterministic opaque-envelope transport"]
  N["Non-production Node boundary simulator"]
  C --> O["Implemented: display-only approval context"]
  O --> A["Implemented: simulated approval and invitation/MLS coordination"]
  R --> A
  A --> M
  A --> Q
  M --> Q
  Q --> T
  M --> T["Implemented: local right-specific Welcome delivery"]
  Q --> L
  T --> L
  E --> T
  E --> D
  E --> V["Implemented: sealed lifecycle and bounded opaque inbox model"]
  L --> K["Checked L2 application kills"]
  K -. future .-> S["Power loss, rollback resistance and platform vault"]
  O --> F["Experimental terminal approval on live Fast link"]
  F --> M
  F --> Q
  T -. proposed .-> H["Portable self-hosted realm"]
```

## Claims and evidence ledger

### Implemented and tested in the laboratory

Use the [Phase 1 matrix](evidence/phase1-closeout.md) to locate exact tests.
A passing row covers only its stated boundary.

| Boundary | Evidence and limits |
| --- | --- |
| Wire | `session-protocol` bounds opaque envelopes and preserves canonical signed v1/v2 invitations, protected outer/inner bytes, exact AAD and deposit endpoint. ADRs 0005/0007/0014 cover strict Ed25519, all accepted fields, expiry, closed codes, malformed, non-preferred, trailing and size fixtures. An arbitrary envelope may hold plaintext. Fast discloses unverified producer content. Require typed HPKE/MLS producers for encryption claims. |
| Issuance | Provider-only local v2 generation. `InvitationReservation.record_signature` and schema bind the exact instance. Stale release/consume fails across expiry and reused invitation/request IDs. |
| Proof | One-shot typed AWS-LC HPKE PSK, RFC 9180 vector, independent opening, wrong-key/context and tamper rejection. The verifier retains the exact signature and independently validated, non-cloneable provider KeyPackage. Tuple and reservation checks reject substitution and foreign authority. |
| Approval | ADR 0022 exposes redacted observations and one live review per reservation. Only that review's answer counts, once, inside one process. It cannot show what a person compared. Provider owns proof, KeyPackage and reservations. No verified-to-MLS shortcut. In memory, rejection, expiry, failed preparation and abandonment release both reservations. Approved Add consumes the invitation. Check authenticated endpoint expiry before reservation and MLS mutation. Delivery failure cannot undo membership. |
| MLS | Pinned lifecycle and hostile-member tests cover exact reference, credential and leaf through Add/Welcome, replay, reordering and delayed Commit. Schema v3 adds insert-only 141-byte v1 identity, v4 binds one group. Move SQL-loaded bytes into zeroizing buffers before validation. No Clone, Debug or Display. Reject cross-group create/load/join. Preserve RFC 8032 fixture and valid v3 pair reload. |
| SQLCipher | ADRs 0017/0023 exercise real owner-local MLS calls, wrong keys, rollback, exact retry and reopen. Persist opening context before publication. Retain non-authorizing approval/replay shadows with request ID, nonce and fingerprint through generation expiry. Abandon interrupted pre-membership work. Reconcile exact outcomes without repeating Add. Derive the approval record from the authorization row under the write lock and refuse any difference. Joiner commits state with one-time KeyPackage deletion. |
| Welcome | Authenticated deposit endpoint accompanies encrypted Welcome. Model and SQLCipher persist one owner ledger with attempts and leases. Retry ambiguous acceptance with the same canonical envelope and endpoint across reopen, preserving one logical delivery and membership commit. |
| Dispatch | `EnvelopeDelivery` compile-fail cases cover aliased associated types, IDs and cursors. Positional wrappers cannot prevent cross-right derivation. Require provider scope checks and explicit duplication policy. Control deposit transfer and default to non-cloneable read/ack rights. Local memory uses three private non-cloneable types and domain-separated commitments. Rotation has a separate model and no LocalV1 operation. |
| Time | Check monotonic deadline, fallible wall time and cancellation before entry and after provider work. Blocking worker supervisor tolerates delayed wakes, wakes on cancellation/deadline and drops pending work. No provider preemption or UI runtime choice. |
| Memory | Test loss, duplication, hold/reorder, capacity, exact canonical retry, conflict and cursor rejection, final expiry, count/byte/live ceilings and idempotent exact-set acknowledgement including unknown IDs. Bounded one-shot/persistent outages preserve pending faults. Corrupt poll retains data. Stale replay checks digest without restoring acknowledged state. Secret-free counts distinguish lost ack results before/after commit. |
| Conformance | Adverse trace v1 rejects unknown, noncanonical, oversized, duplicate/forward aliases, excessive lines/steps/checkpoints, unreachable expectations and seeded diagnostics. Two fresh LocalV1 runs compare exact bindings/bytes, bounded wake/drop and quiescence. Alias-only verdicts detect defective bridges. Provider-wide conformance remains open. |
| Vault model | ADRs 0016/0020 bind result to instance/session/generation. Bound work, check cancellation before provider entry, discard late results. Enforce TestOnly, DeviceBound or FreshUserPresence policy. Test opaque append in all states, malformed input, expiry, quotas and vault/inbox ABA. Import requires matching open and insertion generations. Local removal cannot acknowledge remotely. |
| Key wrapping | ADR 0019 exact-session protector consumes one credential and retains only the wrapped record. ApplicationWrapped, unknown device binding, no presence, MayBackup. No native adapter or SQLCipher handoff. |

### Process recovery and evidence provenance

The [L2 suites](plans/L2_PROCESS_FAULT_TESTING.md) derive every supported
ordinal and checkpoint from fresh baselines. A publish-disabled, non-default
named VFS records path-free operations, injects one-shot and persistent
`SQLITE_FULL` and extended `SQLITE_IOERR_*`, and pauses at journal/main
commit windows. Kill the blocked direct writer before acknowledgement.
Cover inviter, joiner and the specific Welcome lease/result windows in ADR
0025. Reject duplicate or missing sweeps and incomplete code/pause coverage.
Disable faults or confirm termination before fresh verification. Require
exact SQL/MLS I0/I1 or J0/J1 states and mutation-free exact retry. Reject
retained KeyPackages and conflicting retries.

Keep raw L2-5 cases private. Complete matrices can emit unsigned L2-8
`l2-evidence-candidate-v4` bundles with in-process Git status, build-bound
compiler identity/digest, execution-time binary/artifact binding and bounded
case-surface secret/canary scans. Capture completeness remains unproved and
redaction unverified (ADR 0030). Verify hosted attestations externally
(ADR 0028). Diagnostics alone cannot authenticate a run. Require Linux,
macOS and Windows CI per revision (ADR 0018). Filesystem durability,
power loss, rollback resistance and production packaging remain open.

### Unimplemented claims

Product forward secrecy, post-compromise recovery, durable removal isolation
and interoperability require independent review, cross-implementation
fixtures and deletion/rollback evidence. Platform custody and a common desktop
baseline remain accepted requirements. Realm replacement is proposed.
GitHub, credentials, recovery, multi-device, mixnets and federation lie beyond
the capability laboratory.

## Intended architecture and authority boundaries

Session security, admission, rendezvous, and transport are independent layers.
No layer inherits authority merely because it carries another layer's bytes.

- MLS membership, not transport delivery, authorizes participation in a group.
- Admission proves authorization for one exact proposed member key; it neither
  adds that member nor grants mailbox rights.
- Invitation possession permits only the versioned invitation flow and never
  implies a stable external identity.
- Directory or address-attestor signatures bind routing material but do not
  grant receive, acknowledgement, rotation, admission, or MLS authority.
- Deposit, receive, acknowledgement, and rotation capabilities are distinct.
- A realm operator may control availability and observe profile-specific
  metadata. It must not receive client plaintext or MLS group secrets.
- Private transport must fail closed instead of silently using a faster,
  less-private path.

The future join path is conditional on one ownership chain:

1. Bound and parse an untrusted canonical join request.
2. Verify its proof over the invitation, challenge, verifier audience, exact
   KeyPackage, credential identity, leaf key, expiration, and replay context.
3. Return a linear `VerifiedAdmission` that owns the parsed KeyPackage.
4. Obtain explicit inviter approval and reserve the invitation instance.
5. Use that same owned object for MLS Add/Commit; no caller may substitute bytes
   or a separately supplied digest.
6. Atomically persist MLS state, replay state, approval/result, invitation
   consumption, and an encrypted idempotent Welcome outbox item.
7. Release the reservation on pre-commit failure; after commit, resume delivery
   without replaying membership.

Only two crash-recovery outcomes are acceptable: uncommitted and safely
releasable, or committed and consumed with resumable Welcome delivery.

## Data and trust-boundary inventory

| Component | Allowed input/state | Must never receive or retain |
| --- | --- | --- |
| UI/webview | Redacted display models, explicit user decisions | Vault roots, database keys, MLS secrets, raw provider tokens, unrestricted mailbox capabilities |
| Session core | Validated protocol objects and narrowly owned capabilities | Unbounded or side-effecting decoded input |
| Isolated MLS adapter | Session-scoped credential/key material, exact validated KeyPackage, provider-owned group/KeyPackage state, and one opaque group-bound durable identity record | Stable external identity as an MLS identity claim; admission authority, raw secret diagnostics, or cross-group signer reuse |
| Future admission adapter | Minimum evidence needed for the invitation policy | Reusable provider tokens after verification, unrelated identity fields |
| Directory | Public or recipient-authorized routing bundle and freshness data | Conversation plaintext, MLS secrets, receive or membership authority |
| Sealed mailbox | Bounded opaque items and one exact right per operation | Plaintext, group keys, interchangeable rights, stable sender identity by default |
| Fast/private transport | Opaque encrypted envelopes and profile-required routing metadata | Admission authority or an implicit profile downgrade |
| Realm operator | Service policy, public descriptor, role-scoped service keys, operational metadata | Client vault keys, MLS group keys, plaintext, offline root in online services |
| Logs/telemetry/crash reports | Bounded redacted operational events | Invitations, capabilities, tokens, plaintext, keys, raw protocol objects |
| Backups | Versioned encrypted state required by an explicit recovery policy | Decrypted client state or a path that silently restores stale MLS state |
| Build/update system | Source, lockfiles, immutable action references, signed release inputs | Long-lived credentials in logs or untrusted pull-request execution |

## Cryptographic inventory

Implemented dependencies are pinned in `Cargo.toml` and `Cargo.lock`:

- `ed25519-dalek` 3.0.0 with strict verification for invitation signatures;
- `minicbor` 2.3.0 for the restricted deterministic CBOR profile; and
- `zeroize` 1.9.0 for best-effort clearing of owned secret buffers.

The isolated MLS adapter pins `mls-rs` 0.56.0 and
`mls-rs-crypto-awslc` 0.25.0 (manifest patched for `aws-lc-rs` 1.18.1
under ADR 0036) with a reduced feature set and the RFC 9420
mandatory-to-implement X25519/AES-128-GCM/SHA-256/Ed25519 ciphersuite. The
[comparison](research/MLS_IMPLEMENTATION_COMPARISON.md) records the dated
dependency screening and disposable ownership/storage-boundary experiment. Upstream
states that `mls-rs` has not received a full independent third-party audit, so
the selection is not inherited assurance for Session Chat. ADR 0011 and the
[OpenMLS applicability map](research/OPENMLS_0_8_1_APPLICABILITY.md) retain the
rejected OpenMLS graph and its published audit context.

The adapter uses upstream's BasicCredential provider only as an MLS credential
format. It generates each session-scoped identity through the selected AWS-LC
ciphersuite provider and exposes that identity read-only for exact admission
binding; this is not an authentication or admission claim. Because pinned
`mls-rs` 0.56.0 exposes no public KeyPackage leaf accessor, the adapter
re-decodes the already
provider-validated KeyPackage through a private mirror of that exact TLS layout
to enforce the closed leaf extension/capability policy, including the exact
singleton `CURVE25519_AES128` capability list. Adapter clients narrow AWS-LC to
that same list, and retained negative fixtures reject foreign and duplicate
ciphersuite claims. Review that maintenance seam and its negative test on every
provider update. Pre-correction KeyPackages and persisted laboratory groups
advertise the former broad provider list; they fail closed and require
regeneration or recreation rather than an unproven migration.

The HPKE join adapter and SQLCipher encrypted-storage adapter are selected and
tested for their bounded laboratory roles. Production OS key protectors, realm
signing, and signed updates have not been selected. Citations in the reference
ledger are research inputs, not dependency decisions.

## Conditional target guarantees

These are release gates, not present-tense promises:

| Target claim | Required evidence before the claim is allowed |
| --- | --- |
| Content confidential from infrastructure | Interoperable MLS/HPKE vectors, negative tests, packet/storage inspection, and no server-held content keys |
| Only approved members participate | Exact KeyPackage admission ownership, explicit approval, MLS membership tests, replay rejection, and cross-layer transaction evidence |
| Removed members cannot read future messages | Deterministic removal/epoch tests plus persistence and reordered/lost-message tests |
| Compromise recovery | Key updates and epoch advancement tested against the stated MLS compromise model; endpoint compromise limitations remain explicit |
| Ephemeral local state | Retention policy, deletion/backup/swap/notification tests, and honest recipient-copy language |
| Locked client data is unusable | Per-platform vault conformance, sealed-operation matrix, memory/IPC/crash-dump checks, and rollback analysis |
| Private profile does not downgrade | Network-deny integration tests, dependency traffic inventory, packet captures, and explicit failure UX |
| Metadata-private or anonymous operation | Named observer and non-collusion assumptions, measured traffic, anonymity-set requirements, and abuse controls |
| Replaceable self-hosted realm | Digest-pinned deployment, scoped service keys, tested restore/migration, signed monotonic discovery, and explicit trust-reset behavior after root loss |
| Production-ready software | Independent implementation review, operated vulnerability response, signed reproducible updates, release provenance, platform tests, and all roadmap gates |

## Storage, rollback, deletion, and recovery questions

Encryption at rest does not prove freshness. The future persistence design must
test every write boundary involving MLS state, invitation consumption, replay
records, approval, and Welcome delivery. Copies, backups, database pages, swap,
notifications, and crash reports are within the deletion boundary.

The proposed vault permits only bounded opaque receipt and non-sensitive
settings while sealed. Decrypt, sign, admission, MLS mutation,
acknowledgement, and capability rotation require the relevant session to be
unsealed with user presence. A whole-device snapshot can still roll encrypted
state back; a monotonic anchor remains an open research question. Recovery and
multi-device synchronization are deferred because they can undermine deletion,
device continuity, and forward-secrecy assumptions.

## Hosting and disaster-recovery questions

The proposed first deployment is a one-host, digest-pinned Compose appliance
with automatic TLS, scoped secrets, durable storage, and tested restore. The
next design level separates stable realm identity from DNS and any one host with
an offline-root-signed, monotonic realm descriptor and online role keys. Active
session endpoint rotation remains member-authenticated and right-specific.

Host loss may cause availability loss. A planned migration may preserve a
pinned realm only through a newer valid descriptor. Loss of the offline root
requires an explicit new-realm trust decision; DNS or TLS alone must not
silently re-establish continuity. None of this is implemented today.

## Recommended audit stages

1. **Now — architecture and protocol contracts:** assess layer separation,
   authority, invitation state, canonical formats, threat completeness, and
   feasibility of the accepted future invariants.
2. **Now and after broader fault coverage — MLS/storage review:** assess
   the current crypto provider boundary, exact KeyPackage ownership,
   Add/Commit/Welcome, update/removal, group-bound identity record, SQLCipher
   atomicity, close/reopen recovery, outbox behavior, and explicit non-claims;
   then reassess abrupt power loss, rollback anchoring, and old-secret deletion.
3. **After the first client and hosted vertical slice — endpoint/network review:**
   assess the vault, IPC/UI privilege boundary, updates, platform artifacts,
   packet captures, deployment, operations, and disaster recovery.

High-value questions for the current review include:

- Does the retained `mls-rs`/AWS-LC/SQLCipher composition actually prevent
  split-brain membership, Welcome state, secret logging, and cross-group signer
  reuse across every public storage and reload seam?
- Is the proposed linear ownership API sufficient to prevent KeyPackage,
  credential, or leaf-key substitution at every seam?
- Which monotonic anchor can reject stale device or database snapshots without
  creating a new availability or tracking oracle?
- Can any directory, realm root, redirect, or transport component acquire a
  right it did not already possess?
- Are the clock, expiry, replay, reservation, and restore rules fail closed?
- Are the proposed observer and non-collusion assumptions strong enough for
  each Fast, Private, or future Anonymous label?
- Can build dependencies or signed updates bypass all endpoint guarantees?

## Near-term research and implementation sequence

Follow the [roadmap](ROADMAP_V2.md#current-target) for live checks.
Repeat portable attestation and canary gates after changes. Extend checked
Welcome recovery to migration/restore while preserving exact group identity.
Resolve rollback and common platform key custody before connecting SQLCipher
to desktop credentials. Require parser fuzzing, state-machine properties and
explicit RNG/clock contracts at new durable and network boundaries.
Keep identity fixtures separate from the durable capability work. Defer
OHTTP, Privacy Pass, framework selection, mixnets, recovery and federation
to their own gates.

## Reproduction and evidence index

Run from a clean checkout of the exact revision under review:

```sh
cargo fetch --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
cargo test --workspace --all-features --locked --offline
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked --offline
cargo deny --all-features --locked check
node --test scripts/check-repository.test.mjs scripts/setup-codex-links.test.mjs
node --test spikes/sealed-invitation-provider/test/provider.test.mjs
node scripts/check-repository.mjs
git diff --check
```

Relevant source documents:

- [`PRODUCT_V2.md`](PRODUCT_V2.md): conditional product outcomes and non-goals
- [`ARCHITECTURE_V2.md`](ARCHITECTURE_V2.md): components, dependency direction,
  join transaction, and current implementation boundary
- [`IDENTITY_AND_ADMISSION.md`](IDENTITY_AND_ADMISSION.md): evidence and exact
  member-key binding
- [`TRANSPORTS.md`](TRANSPORTS.md): profiles, rights, metadata, and no-downgrade
- [`THREAT_MODEL.md`](THREAT_MODEL.md): assets, adversaries, mitigations, and
  residual risk
- [`ROADMAP_V2.md`](ROADMAP_V2.md): phase gates and exclusions
- [`RESEARCH_BACKLOG.md`](RESEARCH_BACKLOG.md): unresolved decisions
- [`REFERENCES.md`](REFERENCES.md): standards and primary research inputs
- [`adr/`](adr/): accepted decisions and their scope
- [`specs/SIGNED_INVITATION_V1.md`](specs/SIGNED_INVITATION_V1.md): implemented
  invitation wire and caller-precondition limits
- [`spikes/SEALED_INVITATION_PROVIDER_PROTOCOL.md`](spikes/SEALED_INVITATION_PROVIDER_PROTOCOL.md): non-production first-contact contract
- [`spikes/client-vault-portable-hosting/hardening.md`](spikes/client-vault-portable-hosting/hardening.md): proposed vault and realm options

CI demonstrates only the commands and policies it actually runs. Repository
settings such as required checks, branch protection, secret scanning, and
private vulnerability reporting require separate GitHub configuration evidence.

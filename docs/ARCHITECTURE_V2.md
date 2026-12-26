# Session Chat 2.0 architecture

Status: proposed

The [Phase 1 closeout evidence matrix](evidence/phase1-closeout.md) is the
current requirement/test/claim index. [ADR 0025](adr/0025-close-phase-one-recovery-and-conformance-evidence.md)
adds checked Welcome application and SQLite commit-window process kills,
fresh complete-state verification, and deterministic lifecycle model fixes.
All findings from the authorized independent-review closeout are remediated,
and the immutable merged revision recorded in the matrix passed the full
three-platform gate. Later behavior or evidence revisions require their own
exact-revision result.

## Architectural principle

**Decision:** Session security, admission, rendezvous, and transport are
independent layers.

```text
Out-of-band invitation
        |
        v
+---------------------------+
| Session protocol core     |
| invitation state machine  |
| MLS group state           |
| replay/expiry rules       |
+---------------------------+
      |             |
      v             v
+-------------+  +------------------+
| Admission   |  | Envelope delivery|
| GitHub      |  | direct/relay     |
| credential  |  | mixnet           |
| capability  |  | test/local       |
| manual      |  +------------------+
+-------------+           |
      |                   v
      |          +------------------+
      +--------->| Opaque rendezvous|
                 | and mailboxes    |
                 +------------------+
```

Identity providers do not send chat messages. Transports do not evaluate
identity claims. Rendezvous services do not decide MLS membership. Only an
admitted client holds session keys.

## Platform boundaries

The [roadmap](ROADMAP_V2.md#build-queue) prioritizes the behavior any client
must reproduce. The existing terminal and headless tools exercise different
paths through the Rust implementation. They do not establish independent
client interoperability.

| Question | Authority | Evidence to carry between implementations |
| --- | --- | --- |
| May this client start an operation? | Local policy constrained by the realm, the invitation and available provider capabilities | Allowed and prohibited effects before first contact and on retry |
| May this guest join? | Admission provider, explicit inviter decision and exact MLS Add | Versioned proof binding and refusal cases for the proposed guest device |
| Is this the expected recipient? | Independent guest expectation and authenticated creator evidence, still under research | Stop before unapproved contact and again before readiness on a changed creator |
| Has membership committed? | Each client's durable transaction owner for its own state | Exact recovery after an interrupted write without repeating Add |
| Who can deliver or collect an item? | Service-specific, scoped deposit, receive and acknowledgement rights | Foreign rights fail even if an opaque identifier is known |

The [open protocol profile](specs/OPEN_PROTOCOL_PROFILE_V1.md) (proposed)
turns this table into roles, exact versions and histories an author can run.
It also lists what still blocks a second client.

These are conformance targets. Local policy across profiles, verified
recipients and durable remote mailboxes remain open. A second client may
reuse the Rust core or implement the same versioned protocol. Test agreement
on accept, refuse, retry and expiry. Treat native bindings, browser code
delivery and remote APIs as separate security decisions.

For a fresh session, test an independently operated directory, sealed
invitation store or session mailbox one role at a time. Only the affected
service's routing and rights should change. A combined operator may observe
more metadata. Hosting a service confers no membership or decryption right.
See [operator visibility and substitution](research/INDEPENDENT_TRUST_SERVICES.md).

## Core components

### Client

The client owns:

- Device root material protected by the operating system where possible
- Fresh session- or invitation-scoped signing keys
- MLS credentials, KeyPackages, group state, and epoch secrets
- Invitation creation and verification
- Admission proof creation and verification
- Encrypted local session state
- Message ordering, retry, replay, and expiration logic
- User-visible descriptions of verified evidence and privacy guarantees

The desktop shell remains a research decision. Tauri with Rust responsible for
protocol, cryptography, storage, and networking is the leading boundary, but no
web UI framework is selected. Whatever shell is chosen, UI code is not the
authority for keys or membership decisions. ADR 0018 additionally prohibits a
native API from shaping the core contract: one baseline local workflow and
format must build and pass conformance on macOS, Windows, and Linux before the
capability is considered implemented. Stronger native behavior is optional and
reported through factual adapter capabilities.

### Identity bridge

The optional identity bridge converts an external authorization event into a
short-lived attestation bound to:

- The stable provider-side subject identifier
- The canonical MLS KeyPackage reference, session-scoped credential identity,
  leaf signature key, MLS version and ciphersuite, and join-request identifier
  defined by ADR 0009
- The invitation identifier and challenge
- The intended verifier or realm
- Issue and expiration times

It must not receive chat plaintext, MLS group secrets, or recipient history.
Raw provider tokens must not leave the bridge and must not enter logs.

The bridge is unnecessary for secret-capability admission. Credential
presentations may be verified entirely on the client when the chosen format and
status mechanism allow it.

### Optional first-contact directory and post office

The Session Post Office closes the gap between knowing a recipient's external
address and delivering the first invitation. It has two independently
deployable roles:

- An invitation directory maps a verified address or unguessable receive code
  to a signed, rotating receive bundle.
- A sealed invitation mailbox accepts fixed-size ciphertext under the random
  mailbox identifier in that bundle.

The directory learns the target lookup but must not receive invitation traffic.
The mailbox learns a random mailbox and delivery metadata but must not receive
the external identity, read capability, or invitation plaintext. Private
profiles access these roles through OHTTP, the mixnet, or another explicitly
evaluated privacy layer.

For verified addresses, the identity bridge or credential verifier signs an
attestation over the complete receive bundle. Senders validate that attestation
independently of the directory. The directory signature authenticates its
response and freshness but is not the sole identity-to-key trust anchor.

The post office is not an MLS Delivery Service, admission authority, permanent
user directory, or generic pre-admission messenger. The detailed proposal and
validated simulator are in the
[sealed invitation provider spike](spikes/SEALED_INVITATION_PROVIDER.md).

### Rendezvous and mailbox service

The service stores opaque, expiring envelopes addressed by unguessable mailbox
capabilities. It assists with:

- Encrypted join requests
- Admission responses and MLS Welcome delivery
- Offline application messages where supported
- TTL enforcement
- Deduplication hints and bounded object sizes

It must not receive message plaintext, admission plaintext, OAuth tokens,
device private keys, MLS epoch secrets, or a canonical plaintext participant
list.

### Delivery transport

Transports move already encrypted envelopes. Initial adapters are expected to
include:

- Local/in-memory transport for deterministic tests
- Fast direct delivery with encrypted relay fallback
- Katzenpost-backed delivery for a high-privacy experiment

Transport selection is a session profile property. A high-privacy session must
fail closed rather than silently use a fast direct path.

The proposed detailed boundary separates a stable, versioned profile from a
local adapter implementation. The owner-local transaction store remains the
authority for durable outbox records and leases. A delivery coordinator
executes leased work and owns adapter-independent expiry checks, deduplication,
retry policy, polling, and acknowledgement scheduling without creating a
second outbox ledger. A profile binder supplies one adapter with only the
network and mailbox authority allowed by the selected profile; adapters cannot
select fallbacks or broaden egress. See the
[transport abstraction specification](specs/TRANSPORT_ABSTRACTION_V1.md) and
[accepted ADR 0015](adr/0015-bind-transport-adapters-to-versioned-profiles.md).

### Realm administration

A self-hosted realm configures:

- Enabled identity/admission methods
- Trusted identity and credential issuers
- Allowed credential types and claims
- Maximum expiration and participant limits
- Enabled transport profiles and explicit profile-change policy
- Attachment and retention policies
- Service endpoints and operator keys

The realm operator may observe service-level operational metadata according to
the chosen transport, but should not possess message keys or plaintext.

## Protocol objects

### Current Phase 1 evidence

The [audit ledger](INDEPENDENT_AUDIT_BRIEF.md#claims-and-evidence-ledger)
records evidence and limits. The laboratory assigns authority as follows.

| Crate | Responsibility |
| --- | --- |
| `session-protocol` | Bound and verify canonical envelopes, signed capability invitations v1/v2, protected join frames, exact AAD and local deposit endpoints. |
| `session-core` | Own bounded local issue, reservation, release and consumption. Require provider-generated v2 issuance. Validate remote descriptors read-only. |
| `session-admission` | Object-safe display context and decision only. No proof, bearer, KeyPackage, reservation or membership authority. |
| `session-crypto-hpke` | One-shot typed AWS-LC PSK seal/open and fresh invitation X25519 key generation. |
| `admission-capability` | Accept only HPKE opens. Bind exact signature to local v2 state, independently validate and own the ADR 0009 KeyPackage tuple, reserve request ID/nonce, require approval and move that one value into MLS. |
| `session-crypto` | Object-safe message contract for bounded protected bytes, redacted events and coarse errors. |
| `session-crypto-mls` | Sole message implementation. Isolate pinned mls-rs/AWS-LC, bounded inputs, two-party Add/Welcome, messaging, path update and removal. |
| `session-transport` | Separate local one-Welcome rights, expiry and exact retry. Bind profiles, bound dispatch and lifecycle operations, supervise cancellation and deadlines. Deposit coordinator takes one owner lease and makes one sender-only attempt. |
| `transport-memory` | Cursorless deterministic faults on both delivery traits. No network. |
| `transport-iroh` | Authenticated ordered frames and volatile connected FastV1 delivery. Test the shared nine-operation case on direct loopback. Public N0 requires explicit invocation. Both adapters reject checkpoint-bound polls before I/O. |
| `transport-conformance` | Publish-disabled offline trace parser, virtual controls, double replay, byte and quiescence verdicts, defective bridges and lifecycle models. Production provider conformance remains open. |
| `session-inviter-transaction` | Fault-injectable atomic inviter, exact retry and outbox lease model without persistence. |
| `session-storage` | In-memory sealed lifecycle and bounded opaque inbox. Limit concurrent unlock preparation without queuing. Bind one-shot work to vault/session/generation. Cancel before provider entry or discard late results. |
| `key-protector-passphrase` | Argon2id KEK and AWS-LC AES-256-GCM wrap one random 32-byte key in a 102-byte record authenticated to the expected external `SessionId`. Drives the model only. |
| `storage-sqlcipher` | Encrypted owner-local MLS transactions. Schema v2 adds restartable Welcome leases, bounded attempts and terminal states, v3 insert-only opaque identity, v4 exact group binding, v5 authorization shadows and v6 separate attempt limits. Require matching local member on reload. No platform protector. |
| `storage-sqlcipher-fault-vfs` | Publish-disabled named SQLite delegator for checked L2 faults and path-free evidence. Ordinary connections never select it. |
| `session-native-fs` | Verify Windows owner/System-only creation before writing bearer bytes. Open join handoffs once and check regular file, reparse, identity and DACL by handle. |
| `sessionctl` | Compose headless local, process and fault tests. Separate online tools run scripted MLS, interactive terminal chat and Fast adapter checks. |

The invitation registry, replay verifier, and MLS adapter remain separate
in-process state machines. The capability adapter coordinates them through an
approval-gated one-shot API: rejection and pre-commit failure release both
reservations, abandonment also clears the MLS pending Commit, and the legacy
in-memory apply consumes the invitation before returning its outputs. Durable
composition instead retains an applied, durability-pending value until SQL
recovery proves commit or rollback, then settles the provider's in-memory
shadows from that exact result. The SQLCipher-backed headless paths issue the
opening context before publication, retain replay and approval shadows across
restart, and abandon rather than reconstruct lost provider authority. This is
retained laboratory integration, not a rollback-resistant product client.
ADR 0031 makes transient and durable MLS state distinct types. Durable Add
application records a state-revision obligation, rejects ordinary provider
writes, and withholds Welcome and Commit outputs until its exact bound
stage-and-write succeeds. Bound application staging carries only envelope
metadata; SQLCipher obtains Welcome ciphertext inside the exact active provider
write. Explicit transient write and output APIs remain only for process-local
lifecycle and provider tests.
ADR 0033 makes each transient MLS credential and signer one-shot across group
creation and join. A transient client either creates one inviter group or
generates one KeyPackage and consumes its pending identity on the first Welcome
attempt. Durable clients remain reusable only inside their bound group.
Headless approval is simulated. The experimental terminal host decides
after comparing codes (ADR 0038). Neither turns sequential in-memory changes
into a durable transaction. The in-memory result returns only authenticated
deposit authority alongside MLS outputs for local Welcome delivery.

ADR 0023 specifies the restartable pre-membership boundary. SQLCipher
commits the exact signed invitation and matching HPKE private key before
publication, validates that context on reload, and owns bounded,
non-authorizing authorization/replay shadows. Restart abandons a lost live
KeyPackage instead of reconstructing it, retains replay state through the
generation expiry, and returns the generation to `Available` only when its
exact opening context reloads successfully. The authorized membership write
consumes a provider-created binding for the exact applied KeyPackage, member
identity/key, group, epoch transition, and Welcome. It revalidates that binding with the
one-shot authorization under the database write lock. An MLS-owned
provider-facing wrapper fingerprints the exact serialized group state and
ordered epoch records before delegating, so the durable owner rejects state
substitution by a caller-supplied wrapper. The transaction atomically commits
MLS, outbox, authorization, and invitation state. Exact
non-commit recovery fences a staged writer, while terminal outcomes are
idempotent in the same open scope; recovery never repeats MLS Add. Both headless
composition paths now use this owner while retaining the exact parsed
KeyPackage only in the live provider value.

ADR 0014 accepts the local-only contract: a signed capability invitation v2,
RFC 9180 PSK-protected join request, the invitation-scoped Ed25519 key as
intended verifier, and a closed local one-Welcome deposit endpoint. The
canonical value types, AAD derivation, and one-shot HPKE operation exist in
code. Hosted verifier and network route meaning remain outside that schema.

Every persisted or transmitted object should declare enough version and suite
information to reject ambiguity:

- Protocol and serialization version
- Object type
- Invitation encryption suite
- Signature suite
- MLS protocol version and ciphersuite
- Credential/admission proof type
- Transport profile where relevant
- Creation and expiration times
- Replay identifier

Canonical binary encoding is preferred for signed protocol objects. JSON can
remain a diagnostic representation, but ad hoc JSON serialization must not be
the signature boundary.

### Invitation descriptor

An invitation descriptor can contain:

- Random invitation identifier
- Expiration and admission mode
- Join challenge
- Invitation encryption public key
- Opaque rendezvous descriptors
- Supported protocol versions and transports
- Inviter's session-scoped public credential
- Signature

It must not contain an MLS group secret, message key, OAuth token, unrestricted
membership token, or private capability unless the invitation mode explicitly
requires the link itself to remain secret.

### Encrypted join request

For the local capability profile, ADR 0014 and the
[protected capability join specification](specs/PROTECTED_CAPABILITY_JOIN_V1.md)
define a closed encrypted request containing:

- Admission proof or capability proof
- Join-request replay identifier
- MLS KeyPackage and its ciphersuite KeyPackage reference
- Session-scoped credential identity and leaf signature key extracted from that KeyPackage
- Supported versions and transports
- Response deposit endpoint carrying deposit authority only; it conveys no
  receive, acknowledgement, or rotation authority
- Fresh nonce and expiration

The request uses RFC 9180 PSK mode with the secret invitation capability and an
invitation-scoped X25519 recipient key. The exact signed invitation, visible
outer header, HPKE contexts, inner request, KeyPackage tuple, verifier, protocol
selection, and local response descriptor are cross-checked before mutation.
The headless laboratory protects the complete request over local test
channels. [Terminal Chat](adr/0038-interactive-fast-terminal.md) carries a
protected request over one live Fast link. A hosted rendezvous service
and its corresponding ingress checks remain future work.

The accepted Phase 1 response endpoint has no URL, hostname, generic route,
realm, receive, acknowledgement, or rotation field. Those require later
transport-specific schemas rather than an extension to the local profile.

### Admission and MLS join

The durable inviter follows this sequence.

1. The inviter validates the admission proof, invitation binding, expiry,
   replay identifier, and exact admission-to-KeyPackage binding from ADR 0009.
2. The inviter reserves the locally issued invitation for that request.
3. The inviter records explicit approval or releases the reservation on rejection.
4. The inviter consumes the opaque one-shot `VerifiedAdmission` to construct an
   MLS Add and Commit with its owned, exact verified KeyPackage.
5. The applied Add advances the in-memory epoch. Durable mode withholds
   transport outputs until the post-Add MLS state, replay, invitation
   consumption, approval result and exact Welcome outbox commit together.
6. The committed outbox may release the Welcome to the authorized response
   endpoint. The laboratory can recover the exact job after restart.
   The interactive terminal cannot resume a closed conversation.

A verified rejection or failure before the transaction releases the invitation
reservation. Once commit begins, an ambiguous result is recovered from durable
state rather than guessed: a committed result proceeds only through idempotent
outbox retry, while an uncommitted result may safely release. Retry never
repeats the MLS Add/Commit, and delivery failure never reopens the invitation.

MLS protects group content and membership transitions; the invitation protocol
only protects the pre-membership exchange.

## Interfaces

Illustrative boundaries:

```rust
trait AdmissionVerifier {
    async fn verify(
        &self,
        proof: AdmissionProof,
        context: AdmissionContext,
    ) -> Result<VerifiedAdmission>;
}

trait EnvelopeDelivery {
    async fn deposit(
        &self,
        destination: &DepositRight<ProviderDepositMaterial>,
        envelope: &CanonicalEnvelope,
        budget: OperationBudget,
    ) -> Result<DepositReceipt, TransportFailure>;

    async fn poll(
        &self,
        authority: &ReceiveRight<ProviderReceiveMaterial>,
        request: PollRequest,
    ) -> Result<ReceiveBatch, TransportFailure>;

    async fn acknowledge(
        &self,
        authority: &AcknowledgementRight<ProviderAcknowledgementMaterial>,
        deliveries: BoundedDeliveryIds,
        budget: OperationBudget,
    ) -> Result<AcknowledgementReceipt, TransportFailure>;
}
```

`VerifiedAdmission` is privately constructible, opaque, non-`Clone`, and
one-shot. It contains the full `AdmissionContext` and the exact parsed, verified KeyPackage. The
membership state machine consumes it directly; the verifier interface does not
return a detachable reference that can be reused with another request or
reconstructed KeyPackage, and the membership API accepts no separately supplied
KeyPackage or invitation/request context.

`DepositRight`, `ReceiveRight`, `AcknowledgementRight`, and the future
`RotationRight` are distinct provider-neutral authority-bearing wrappers under
ADR 0010. An already-issued wrapper cannot directly occupy a different
operation position even when inner provider types alias. The wrappers do not
prevent cross-right derivation: adapters must ensure material for one right
cannot produce another, validate exact scope, and review cloning/serialization
policy per right. Deposit endpoints may support controlled transfer; receive,
acknowledgement, and rotation authority should be non-cloneable by default.
Secret-bearing variants do not implement `Debug` or enter transport metadata.
`CanonicalEnvelope` is one validated view of the exact deterministic bytes
owned by `session-protocol`; adapters do not create alternative envelope
representations. The portable baseline is unordered and duplicate-capable; the
coordinator makes bounded attempts without promising eventual delivery, and the
protocol core remains correct under loss, omission, arbitrary delay, expiry,
and unavailability.

Invitation publication is intentionally outside `EnvelopeDelivery`. Future targeted public descriptors may be posted to GitHub. Current capability
invitations must instead be transferred privately to the intended recipient
through an authenticated confidential channel; QR codes carrying them must
remain private.

## Proposed repository layout

```text
session-chat/
|-- apps/
|   |-- desktop/                 # selected desktop shell around Rust core
|   |-- landing/                 # public invite landing page
|   `-- sessionctl/              # terminal, headless and test clients
|-- crates/
|   |-- session-core/            # state machines and invariants
|   |-- session-protocol/        # canonical wire formats
|   |-- session-crypto/          # provider-neutral message-session contract
|   |-- session-crypto-hpke/
|   |-- session-crypto-mls/      # MLS integration
|   |-- session-admission/       # admission traits and policies
|   |-- session-native-fs/       # narrow native local-file security controls
|   |-- admission-github/
|   |-- admission-credential/
|   |-- admission-capability/
|   |-- session-inviter-transaction/
|   |-- storage-sqlcipher/
|   |-- storage-sqlcipher-fault-vfs/
|   |-- session-storage/
|   |-- key-protector-passphrase/
|   |-- session-transport/
|   |-- transport-memory/
|   |-- transport-conformance/
|   |-- transport-iroh/
|   `-- transport-katzenpost/
|-- services/
|   |-- identity-bridge/
|   |-- invitation-directory/   # optional rotating receive-bundle lookup
|   |-- invitation-mailbox/     # optional sealed first-contact envelopes
|   |-- rendezvous/
|   `-- admin/
|-- deploy/
`-- docs/
```

The retired application is preserved by the `legacy-v1` tag and documented
under `docs/legacy-v1/`; it is intentionally absent from the active layout.
Restoring it as a compatibility layer would risk turning server-authoritative
Socket.IO rooms into accidental cryptographic protocol state.

## Architecture invariants

1. Infrastructure never receives application plaintext or MLS group secrets.
2. Admission evidence is bound to the invitation and the exact MLS KeyPackage,
   credential identity, and leaf signature key proposed for membership.
3. Copying a targeted public invite does not grant membership.
4. A session-scoped key is not silently reused as a global identity.
5. Transport selection does not change the session protocol or message format.
6. Identity selection does not change MLS or delivery semantics.
7. Expired or consumed protocol objects fail closed.
8. Private mode never silently downgrades to a less private transport.
9. Anonymous mode makes no external identity-provider requests.
10. Logs, telemetry, and crash reports exclude secrets, plaintext, raw tokens,
    admission proofs, and stable identifiers unless explicitly justified.
11. Descriptor validation is read-only; single-use consumption occurs only with
    the successful membership transaction.
12. Deposit, receive, acknowledgement, and rotation rights are not interchangeable.
13. A cryptographic backend is selected from a reviewed allowlist for a new
    session; an active session never silently changes backend or storage format.
14. A transport adapter cannot select a different profile, fallback path, or
    broader network authority than the locally authorized profile binding.

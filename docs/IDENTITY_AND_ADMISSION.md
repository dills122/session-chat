# Identity and admission

Status: proposed, with credential-format research remaining open

## Terminology

Session Chat should avoid using "identity" for several different concepts.

- **Device root**: locally protected material used to establish continuity on a
  device. It is not automatically disclosed to peers.
- **Session member key**: the fresh MLS leaf signature public key authenticated
  by the exact KeyPackage proposed for one session.
- **External identity**: an application-meaningful account such as a stable
  GitHub subject identifier.
- **Credential claim**: a statement made by a configured issuer, such as
  organization membership or role.
- **Admission proof**: evidence bound to a specific invitation and proposed
  session member key.
- **Trust**: a human or policy decision. Successful cryptographic verification
  is evidence, not a declaration that a person is trustworthy.

The preferred modern standards terminology is "verifiable credentials" and
"decentralized identifiers." "SSI" can remain useful shorthand, but it should
not imply that all issuers, registries, wallets, and trust decisions disappear.

## Decision: external identity is optional evidence

Every member needs a cryptographic key so that MLS can authenticate group
operations. A member does not need a globally stable username, DID, GitHub
account, email, or phone number.

Admission determines whether one exact proposed MLS KeyPackage may join. It can consider:

- GitHub control proof
- A verifiable presentation from a trusted issuer
- Possession of a secret capability
- A manual approval decision
- An out-of-band fingerprint comparison
- Boolean combinations of the above

The KeyPackage containing the session-scoped credential identity and leaf
signature key, rather than the external identity, is added to the encrypted
session.

## Who checks whom

**The inviter checks a guest request.** A copied proof for a different
KeyPackage must fail. A fresh request by someone who obtained the secret
can be valid. The provider verifies the binding and retains the exact
request. The inviter decides whether to admit that device. Test both
outcomes in the [forwarded invitation case](plans/FIRST_CONTACT_GAP_REVIEW.md#first-implementation-ticket).

**The guest may need to check the recipient.** The current signed handoff
binds an endpoint to an invitation. An internally valid replacement can
name a different host. Independent trust in a desk or named person and
continuity to the actual MLS creator are [open questions](research/RECIPIENT_AUTHENTICATION.md).
Do not derive these claims from a directory entry, the guest's approval
code, a verified account or a valid MLS roster.

Keep both decisions separate from authorization to use any hosted service.
The GitHub example exercises guest review only. Credential evidence for
a role would still need an issuer, scope, freshness and reassignment policy.

## Common proof binding

Every admission method must bind its evidence to:

```text
invitation ID
invitation challenge
join request ID
canonical MLS KeyPackage reference
MLS protocol version and ciphersuite
session-scoped credential type and identity
MLS leaf signature public key
intended verifier or realm
issue time
expiration time
admission-proof protocol version
```

This prevents a valid proof captured for one invitation from being replayed to
admit a different KeyPackage, credential, signature key, or session. The
KeyPackage reference is the selected ciphersuite's RFC 9420 hash reference over
the canonical TLS-serialized KeyPackage; Session Chat does not define a second
hash representation.

The inviter verifies the KeyPackage signature, current validity,
[total lifetime](adr/0041-cap-total-leafnode-lifetime.md), version, ciphersuite,
credential, and extension policy, extracts the credential identity and leaf
signature key, and compares them with the proof before approval. The exact
verified KeyPackage/reference must be passed unchanged to MLS Add. See ADR 0009.

The inviter records the join-request replay identifier separately. A valid
request reserves locally issued invitation state; only the successful durable
membership transaction consumes it under ADR 0008.

`admission-capability` retains the HPKE-opened signature, owns the validated
KeyPackage and binds request ID, nonce and local v2 reservation. Only the
approved one-shot value reaches MLS preparation. In memory, rejection,
expiry, failed preparation or abandonment releases both reservations.
Success applies MLS then consumes the invitation. These steps lack crash
atomicity. Headless runs simulate the decision. Terminal chat requires host
approval after independent code comparison (ADR 0038).

Both SQLCipher headless paths implement ADR 0023. Before publication, the
owner retains the exact canonical signed invitation and its matching HPKE
private key. After automated verification it retains only a non-authorizing
shadow of the exact generation, request ID/nonce/fingerprint, verifier, complete
ADR 0009 tuple, expirations, decision state, and any membership transaction ID.
It never serializes the parsed KeyPackage or live membership authority. Restart
abandons pending or approved pre-membership work, retains replay state through
the invitation-generation expiry, and returns the invitation to `Available`
only when the exact opening context reloads validly.

For the local secret-capability profile accepted by ADR 0014, the intended
verifier is the exact invitation-scoped Ed25519 verifying key authenticated by
the signed invitation. Successful RFC 9180 PSK opening proves possession of the
high-entropy invitation capability for that exact context; it does not prove a
person, device, DNS name, or realm identity and does not itself approve or add
the member. Credential, GitHub, manual, and hosted-realm proofs may use new
verifier-context and proof versions rather than overloading those 32 bytes.

## GitHub admission

### Try the offline preview

With workspace dependencies cached, run the headless example from the repository root.

```sh
cargo run -p sessionctl --example github_preview --locked --offline
```

Read the guest view first. Demo Host is the expected test destination.
The preview cannot verify who sent the invitation. It shows which account
and device details the host would see. Nothing goes to GitHub or a peer.

- Press Enter to cancel before the preview creates a proof. A different
  destination also stops the preview, even before the prompt.
- Type `/share` and press Enter to try host review. Two synthetic accounts
  share the name Demo Guest. The host rejects the other account, reviews
  the targeted numeric account once and rejects a replay.

The example cannot approve anyone or grant membership.
See [ADR 0039](adr/0039-preview-github-targeting-offline.md).

### Run the signed admission laboratory

The [test-only laboratory](../apps/sessionctl/tests/signed_admission_lab.rs)
runs a second provider with a synthetic issuer and no network.

```sh
cargo test --locked --offline -p sessionctl --test signed_admission_lab
```

The guest consents to one account, destination, request and device before the
issuer is contacted. The host derives the expected ADR 0009 binding from its
own invitation and the validated KeyPackage. One matching proof reaches review
once. A refused proof leaves the request pending. Restart loses pending
requests and refuses their request IDs.

The results have these limits:

- Restart is simulated in one process. Seen request IDs stay in memory, so
  this is not evidence of durable replay handling.
- A mutex serializes simultaneous submissions in the test.
- The flow ends at review. It has no approval, MLS Add or mailbox step.
- No live issuer, OAuth flow or wire format is exercised.

The laboratory does not implement the shared `PendingAdmission` contract.
`AdmissionMethod` names only `SecretCapability`, and the approval record
stores that method as a code. [ADR 0022](adr/0022-use-a-provider-neutral-approval-context.md)
binds each approval to one live review, for capability requests only. Naming
another method needs a further reviewed change to that record and the approval
record format. That decision is open.

### Alternate capability and targeted runs

The [mixed-method driver](../apps/sessionctl/tests/mixed_admission.rs) runs
capability admission and the targeted laboratory one after another.

```sh
cargo test --locked --offline -p sessionctl --test mixed_admission -- --nocapture
```

Every run gets a fresh invitation, host group, mailbox and device. Capability
runs use the real admission, MLS and local mailbox code. Targeted runs end at
review. The test supplies every decision, so an approval here is not evidence that
a person compared anything. The driver counts account lookups, bridge contacts, signed evidence
and reviews, then prints categories and counts only.

| Run | Lookup | Bridge | Evidence | Review | Host group members |
| --- | --- | --- | --- | --- | --- |
| Capability, approved | 0 | 0 | 0 | 0 | 2 |
| Targeted, guest declines | 1 | 0 | 0 | 0 | 1 |
| Targeted, saved account changed | 1 | 0 | 0 | 0 | 1 |
| Targeted, issuer unavailable | 1 | 1 | 0 | 0 | 1 |
| Targeted, matching proof | 1 | 1 | 1 | 1 | 1 |

Two waiting capability runs that receive each other's answers decide nothing
and make no account calls. A stopped targeted run never tries capability admission. Proofs, requests and
approvals from one run fail in the next. The [durable headless flow](../apps/sessionctl/tests/phase_one.rs)
also completes before and after an issuer outage.

The shipped capability code has no account-provider hook, so its zero counts
show that the driver kept the paths separate. They do not test a client that
selects between live providers. Targeted runs send nothing, so protected
delivery of account evidence is untested.

The [sequence model](../apps/sessionctl/tests/admission_sequence_model.rs)
generates consecutive sessions over the same steps. It varies the method,
provider availability, saved account, disclosure, decisions, restart and
replay. After every action it compares all four counts, the group's members
and epoch, and which run's exact device was added. An invitation keeps the
account it was issued for. Correcting the saved account needs a new invitation.

Restart discards the host's in-memory invitation and pending work. Durable
restart has [separate evidence](adr/0023-use-restartable-durable-capability-authorization-shadows.md).
See [replay instructions](GENERATED_TESTING.md#replay-admission-sequences).

### Recommended flow

1. The recipient creates or loads local device material and generates a fresh
   session-scoped credential, leaf signature key, and MLS KeyPackage.
2. The client starts a GitHub authorization-code flow with PKCE through the
   configured identity bridge.
3. The bridge resolves GitHub's stable numeric subject identifier and any
   explicitly requested organization or repository claims.
4. The bridge signs a short-lived attestation containing the common proof
   binding.
5. The client encrypts the attestation and MLS KeyPackage to the invitation
   key.
6. The inviter verifies the bridge signature, provider subject, policy match,
   challenge, audience, key binding, expiry, and replay state.
7. The UI presents the evidence and requires approval.

The bridge keeps OAuth tokens out of clients where practical and always keeps
them out of invitations, rendezvous infrastructure, peers, logs, and message
storage.

### Stable identifier versus display name

Policies target the provider's stable account identifier, not a mutable GitHub
login. The UI may display both:

```text
GitHub login: @bob
Provider subject: github:user:789012
Proof time: 2026-08-16T18:42:00Z
Expected account: match
```

The UI must say "proved control of this account" rather than "is definitely
this person."

### GitHub without an identity bridge

An advanced flow might verify a challenge using a signed commit, tag, or other
GitHub-visible proof. This reduces dependence on the Session Chat bridge but is
slower, remains GitHub-mediated, and introduces signature-policy complexity.
It is a research item, not an MVP requirement.

## Verifiable credentials and SSI

### Good uses

Credential admission is useful for:

- Organization, team, role, or qualification proofs
- Cross-realm admission without a shared GitHub integration
- User-controlled presentation of portable evidence
- Selective disclosure when the credential format actually supports it
- Replacing provider-specific policies with issuer-and-claim policies

The project should accept presentations through a standards-based boundary such
as OpenID for Verifiable Presentations rather than inventing a Session Chat
wallet protocol.

### Trust remains configured

A DID proves control of keys described by a DID method. It does not prove the
semantic truth of "I am Bob" or "I work for example.org." Credential policies
must configure:

- Trusted issuers or trust frameworks
- Accepted credential types and securing mechanisms
- Required claims and acceptable values
- Holder-binding requirements
- Expiration and status handling
- Audience, nonce, and session-key binding
- Whether manual approval is still required

Arbitrary self-issued credentials must not satisfy an organization-issued
membership policy.

### Privacy constraints

Stable DIDs, subject identifiers, credential identifiers, signing material,
issuer-specific metadata, and online status checks can correlate presentations.
Therefore:

- Do not place a global DID in every MLS credential or envelope.
- Prefer a fresh session member key and bind the presentation to it.
- Request only the claims required by the admission policy.
- Prefer local verification and privacy-preserving cached status information.
- Warn when a proof contains stable identifiers.
- Do not claim unlinkability merely because selective disclosure is available.
- Treat BBS unlinkable derived proofs as experimental until the standard and
  implementation ecosystem meet the project's maturity requirements.

For the first credential adapter, portable verified admission is the goal;
strong cross-session unlinkability is a later research goal.

### DIDs are not required

Verifiable credentials and presentations can use several identifier and proof
formats. Session Chat should not require every credential to expose a DID and
should not select a DID method before defining resolution, availability,
privacy, recovery, and trust requirements.

## Capability and anonymous admission

A secret-capability invitation contains sufficient entropy to resist guessing
and is distributed through a channel suitable to the participants' threat
model. The capability permits a join request; it need not grant automatic MLS
membership.

ADR 0014 requires production creation to obtain the capability from a reviewed
cryptographic generator. Fixed length and rejection of the reserved all-zero
value are structural checks, not evidence of entropy.

Recommended policy:

```text
AllOf(
  ValidSecretCapability,
  ExplicitInviterApproval
)
```

The guest uses a fresh session member key and discloses no external
identity. In [terminal Chat](adr/0038-interactive-fast-terminal.md#host-approval),
compare the pending request independently over a separate trusted channel.
The code represents the first six bytes of the guest KeyPackage reference.
It is not a password or proof that anyone compared it. A different workflow
or QR-based check needs its own policy and evidence.

Anonymous public request links are substantially more exposed to spam and
resource exhaustion. They require bounded mailboxes, rate limits or anonymous
resource proofs, queue caps, expiration, and a deliberate abuse strategy.
Secret capability links should be the first anonymous mode.

## Policy model

Illustrative policy types:

```rust
enum AdmissionRule {
    GitHubSubject(String),
    Credential {
        trusted_issuers: Vec<IssuerId>,
        credential_type: String,
        claims: Vec<ClaimConstraint>,
    },
    SecretCapability,
    ManualApproval,
    OutOfBandFingerprint,
    AllOf(Vec<AdmissionRule>),
    AnyOf(Vec<AdmissionRule>),
}
```

Verification should return normalized evidence without erasing provenance:

```rust
struct VerifiedAdmission {
    invitation_id: InvitationId,
    invitation_challenge: JoinChallenge,
    join_request_id: JoinRequestId,
    intended_verifier: VerifierRealm,
    admission_proof_version: AdmissionProofVersion,
    proof_issued_at: Timestamp,
    proof_expires_at: Timestamp,
    // The exact parsed object verified above; not reconstructible from the ref.
    verified_key_package: ParsedVerifiedKeyPackage,
    key_package_ref: KeyPackageRef,
    mls_protocol_version: MlsProtocolVersion,
    mls_ciphersuite: MlsCiphersuite,
    credential_type: CredentialType,
    credential_identity: SessionCredentialId,
    leaf_signature_key: MlsSignaturePublicKey,
    assurance: AssuranceLevel,
    evidence_source: EvidenceSource,
    policy_claims: Vec<PolicyClaim>,
    display_claims: Vec<DisplayClaim>,
    verified_at: Timestamp,
}
```

`VerifiedAdmission` has private constructors, is opaque, does not implement
`Clone`, and is consumed once by the membership state machine. It owns both the
full admission context and the exact parsed KeyPackage that produced these
values. No API exposes a path to reconstruct, substitute, or separately pair a
KeyPackage after verification, and no membership API accepts an additional
KeyPackage or invitation/request context beside this value.

One SQLCipher owner commits MLS, authorization, replay, invitation
consumption and the Welcome outbox atomically. Earlier authorization
shadows follow ADR 0023 restart rules.

ADR 0022's shared `ApprovalContext` is display-only metadata for that decision.
The reviewer answers from the live review of that exact pending request, and
the answer works once. A copied context or a bare decision approves nothing.
It does not replace `VerifiedAdmission`, erase evidence provenance, or grant
membership authority; each concrete provider retains its original exact proof,
KeyPackage, and reservations through the one-shot membership operation.

The UI must retain the difference between a provider attestation, an
issuer-signed credential, capability possession, and manual approval.

## Recovery and multi-device concerns

Device recovery and multi-device support are intentionally deferred because
they can undermine otherwise clear identity guarantees. Future designs must
answer:

- Whether device roots are recoverable or deliberately non-exportable
- How a recovered or new device is announced to existing contacts
- Whether external identity proof is sufficient to replace a device
- How key rotation appears in ongoing sessions
- How an organization revokes a credential without learning every presentation
- Whether multiple devices are separate MLS clients or share group state

Changing a session member key must always be visible as a new device or new
admission event; it must never be silently treated as continuity.

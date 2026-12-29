# ADR 0014: Use HPKE PSK and a local Welcome deposit for Phase 1

Status: accepted; canonical protocol values, one-shot HPKE, bounded in-memory
approval-gated MLS coordination, and local Welcome delivery implemented;
SQLCipher laboratory composition retained; restart behavior extended by ADR
0023; exception for
public cards proposed in [ADR 0043](0043-admit-a-guest-through-a-public-card.md), not in force

Date: 2026-08-20

## Context

Protected joins must bind ADR 0009's exact KeyPackage to a secret invitation,
separate mailbox rights under ADR 0010 and allow ADR 0008's inviter transaction
to commit encrypted Welcome with idempotent outbox before delivery. Avoid
premature realm identity, arbitrary routing or production rendezvous.

[HPKE research](../research/HPKE_JOIN_REQUEST_PROFILE.md) reproduced PSK
seal/open, negative contexts and bidirectional interop. [Deposit
research](../research/PHASE1_RESPONSE_DEPOSIT_AND_VERIFIER_CONTEXT.md) compared
verifier and authority designs and proposed a closed local one-Welcome mailbox.

## Decision

Adopt
[`PROTECTED_CAPABILITY_JOIN_V1.md`](../specs/PROTECTED_CAPABILITY_JOIN_V1.md)
locally. `session-protocol` owns canonical types and AAD derivation.
Provider-neutral `session-crypto-hpke` uses pinned AWS-LC. Its tests alone
establish no admission, replay, transport or production assurance.

### Invitation and HPKE profile

- Introduce `SignedCapabilityInvitationV2`. Never reinterpret v1 or fall back to
  plaintext, Base mode or compatibility paths.
- Use RFC 9180 PSK mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
  AES-128-GCM. The 32-byte secret capability supplies the PSK. Production
  requires reviewed cryptographic generation for all secrets/random fields.
  Length and nonzero checks cannot establish entropy.
- Use one invitation-scoped X25519 recipient pair independent of Ed25519 and
  capability. Reissue after expiry/revocation requires fresh challenge,
  capability, encryption key ID, HPKE pair and signing key even when reusing
  invitation ID.
- Derive exact `psk_id`, `info` and AAD from typed values. Deny caller overrides
  including mode, suite and domain. Create provider context first, bind
  encapsulated key into AAD, seal once and drop. Mirror on open.
- Keep `mls-rs-crypto-awslc` types and cloneable secrets private behind one-shot
  operations. Implement no local crypto primitives.

### Admission and verifier binding

PSK opening proves high-entropy capability possession for that context alone.
Omit raw capability, hash and custom HMAC from the inner request. V1 verifier
means the exact signed invitation's 32-byte Ed25519 verifying key without user,
device, DNS, TLS, realm or cross-invitation continuity claims.

Compare all repeated signed invitation, outer header, HPKE context and inner
request values before mutation. Validate canonical KeyPackage and complete ADR
0009 tuple. Opening grants no approval, reservation, consumption or membership.

### Local Welcome deposit

Only `LocalWelcomeDepositEndpointV1` may enter the protected request. It carries
local transport instance ID, mailbox ID, high-entropy deposit capability,
profile and expiry. Exclude receive, acknowledgement, deletion, rotation,
administration, URLs, hostnames, arbitrary routes, realms, headers, metadata and
extensions.

Joiners create mailboxes with three typed rights, transferring deposit only and
retaining receive and acknowledgement. Accept one bounded `OpaqueEnvelope`.
Retry identical ID and bytes idempotently. Reject replacement. Untrusted
`DeliveryId` requires matching acknowledgement capability. No rotation.

### Parsing and state ordering

Require four fixed-length deterministic CBOR array schemas with explicit
versions and allowlisted types. Reject maps, tags, floats, indefinite lengths,
generic extensions, trailing bytes, unsupported codes, wrong lengths and
non-preferred encodings. Bound input and variable fields before allocation,
recursive parsing, copying or provider work.

Remain read-only through authentication, canonical inner parsing, cross-context
matching, replay checks and KeyPackage validation. Only then reserve. ADRs 0008,
0009 and 0012 separately govern Add, inviter/outbox atomicity and joiner
state/package deletion.

### Implemented evidence

`session-crypto-hpke` retains the official RFC 9180 PSK vector and independent
dev-only opening of AWS-LC requests. Wrong keys, signed context changes, inner
mismatches and encapsulation/ciphertext/AAD tampering share one coarse public
error. Callers supply only issue/expiry times. Provider generates invitation ID,
challenge, capability, encryption key ID, Ed25519 seed and HPKE pair and signs
v2.

`admission-capability` requires private successful-open provenance. It
independently verifies and owns the parsed MLS package, comparing canonical
reference, identity and leaf signature key. Bounded replay binds request ID and
nonce to generation. Monotonic reservation IDs prevent stale-release ABA. The
exact invitation signature and unreconstructed package pass local v2
reservation, explicit simulated approval and MLS preparation. Rejection, expiry,
failure or abandonment releases both reservations without changing membership.
Successful Add consumes before returning. Memory provides no human UI, durable
replay, membership transaction or outbox.

ADR 0023 commits signed invitation and matching HPKE private key before
publication. Verified authorization/replay shadows grant no authority. Restart
abandons lost packages, preserving replay through generation expiry. Only
successful exact opening-context reload permits `Available`.

`session-transport` generates independent rights, retaining only
domain-separated commitments. Tests cover bounded mailbox count/lifetime, exact
retries and rejection. Check endpoint expiry before replay reservation and again
before MLS mutation. Committed results carry authenticated deposit endpoint
beside MLS outputs. Delivery tests establish encrypted Welcome and membership
retention on failure, without durability, atomicity, network, anonymity or
production claims.

## Consequences and limits

- Headless SQLCipher replaces sequential coordination with one transaction for
  approved admission evidence, replay result, invitation consumption, MLS
  transition and Welcome outbox. Recover ambiguous commits. Deposit, receipt or
  acknowledgement failure requires exact outbox retry without reversing
  membership. Rights stay separate.
- Hosted, public rendezvous, direct, relay, mixnet and private-network endpoints
  require new schemas. No generic routes. Credential, GitHub, manual and hosted
  proofs must avoid overloading verifier bytes and may need separate
  contexts/versions.
- Limit bearer deposit to encrypted, high-entropy, short-lived, single-purpose
  local use. Research sender constraints for networks.
- No product authorization owner, rollback resistance, deployable client,
  network service, hosted trust, forward-secret deletion or production
  guarantee.

## Alternatives considered

### HPKE Base mode plus a custom capability proof

Rejected. PSK already proves possession through the standard schedule. Extra
HMAC or capability transmission duplicates proofs and secrets.

### HPKE Auth or AuthPSK sender identity

Rejected. KEM identity adds correlation and lifecycle without improving bearer
admission.

### Realm ID, DNS name, or URL as the Phase 1 verifier

Rejected. The authenticated invitation key suffices locally. Decide hosted
identity, discovery, rotation, rollback and migration separately.

### Generic deposit route or extension map

Rejected. Unknown authority fields enlarge parsing, network, redirect and SSRF
risks.

### Reuse receive authority for deposit or acknowledge by delivery ID

Rejected under ADR 0010 for excess authority, leakage and confused-deputy risk.

### Key-bound deposit capability for local memory

Deferred pending demonstrated network need and new schema. Additional keys,
signatures, replay and lifecycle are unnecessary locally.

## Upgrade and removal conditions

- Any field-layout, code-point, HPKE-domain, fixed-length, or canonicalization
  change requires a new schema version and compatibility/negative fixtures.
- Inviter-owned lifecycle state may accept invitation v2 only through the
  provider-generated wrapper; it must not add a caller-constructed claims path.
- Do not connect the contract to MLS membership until the one-shot admission
  ownership and before-mutation rejection matrix pass.
- Do not enable a network or user-facing join until the inviter-local durable
  transaction, exact Welcome outbox retry, joining-client transaction, crash,
  rollback, and replay evidence pass.
- Supersede this ADR before adding a generic route, hosted verifier meaning,
  another HPKE mode/suite, or authority broader than one local Welcome deposit.

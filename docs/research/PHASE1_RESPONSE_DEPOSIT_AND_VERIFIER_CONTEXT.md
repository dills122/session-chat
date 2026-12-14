# Phase 1 response-deposit and verifier-context research packet

Status: research complete; endpoint value and separate local mailbox behavior
subsequently adopted and implemented under ADR 0014

Reviewed: 2026-08-20

Decision record: ADR 0014 and `docs/specs/PROTECTED_CAPABILITY_JOIN_V1.md`

## Decision question and scope

Which verifier and response authority let an inviter return one MLS Welcome?
This companion to the HPKE research proposes a local-only profile. Network,
private realm, mixnet and public rendezvous require separate descriptors and
threat analyses.

## Executive conclusion

Use the invitation-scoped Ed25519 verifier and
`LocalWelcomeDepositEndpointV1`. Before building the HPKE request, the
joiner creates the mailbox and retains separate receive and acknowledgement
capabilities. Send only deposit authority. One logical envelope and exact
retry suffice for the inviter's atomic outbox obligation.

## Method and source index

The 2026-08-20 review compared the standards below with ADRs 0005, 0008,
0009, 0010 and 0012, architecture, identity/admission, transports, threat model
and HPKE research.

## Facts, observations, and inferences

### Standards facts

- [RFC 6750: OAuth 2.0 Bearer Token Usage](https://www.rfc-editor.org/rfc/rfc6750.html) requires protecting secrets in storage and transit because possession
  grants use. Restrict audience and lifetime. Avoid URLs, history and logs.
- [RFC 8707: Resource Indicators for OAuth 2.0](https://www.rfc-editor.org/rfc/rfc8707.html) restricts authority to exact resources against confused deputies.
  Both OAuth references are analogies only. Adopt no OAuth token syntax,
  authorization server or HTTP authentication.
- [RFC 4086: Randomness Requirements for Security](https://www.rfc-editor.org/rfc/rfc4086.html) requires adversarial unpredictability. Statistical appearance cannot
  establish generator provenance.
- [RFC 8949: Concise Binary Object Representation](https://www.rfc-editor.org/rfc/rfc8949.html) leaves field meaning and unknown rejection to applications. Specify
  array/map constraints and preferred encodings.

### Repository observations

- ADR 0010 separates `DepositEndpoint`, `ReceiveCapability`,
  `AcknowledgementCapability` and `RotationCapability`. A profile grants no
  authority. Only deposit travels in the request. Untrusted `DeliveryId`
  alone cannot authorize acknowledgement.
- Inviter requirements bind membership, consumption, replay, result, exact
  encrypted Welcome and durable idempotent outbox in one commit. Delivery
  follows commit and must resume on restart.
- At review the lab lacked a transport crate, admission orchestrator,
  durable outbox and connected HPKE path. Phase 1 was local. Portable realm
  discovery remained proposed.
- Existing `OpaqueEnvelope` and MLS adapter bounds appear below. The signed
  capability descriptor already authenticates the invitation key proposed
  for HPKE `info`.

### Design inferences

The invitation key satisfies ADR 0009 without hosted trust. Instance binding
prevents mailbox ID reuse across adapters. Bind lookup and policy to instance,
mailbox, purpose and expiry. Generic routes introduce network parsing, SSRF,
proxy and realm-trust risks. Sender proofs add little locally.

## Options considered

| Option | Benefit | Cost or risk | Result |
| --- | --- | --- | --- |
| Invitation-scoped verifier key | Exact, already signed, no extra discovery or stable identity | Valid only for that invitation generation; says nothing about who owns the key | Propose for Phase 1 capability mode |
| Hosted realm ID and root context | Can support stable operator discovery and verifier policy | Realm descriptor, rotation, rollback, migration, and custody are only proposals | Defer to a new hosted profile |
| DNS name or URL as verifier | Familiar routing syntax | Conflates routing with trust; creates redirects, canonicalization, migration, and correlation concerns | Reject |
| Local single-Welcome bearer deposit capability | Small, right-specific, testable, no ambient credential | Any possessor can deposit until expiry or first use | Propose with high entropy, encryption, scope, and one-use policy |
| Key-bound or DPoP-style deposit | Sender compromise does not transfer authority without its key | Adds a key, signature scheme, proof replay rules, and lifecycle to a local-only slice | Defer to evidence from a network profile |
| Generic route object or extension map | One schema could carry many transports | Unknown fields become authority and parser surface; version meaning drifts | Reject for version 1 |
| Reuse receive capability for deposit | Fewer values | Violates ADR 0010 and lets the inviter read or delete responses | Reject |

## Proposed verifier context

`CapabilityInvitationVerifierV1` is the raw 32-byte Ed25519 key from
`SignedCapabilityInvitationV2`. Admission schema and proof version supply
meaning. Require equality across signed invitation, HPKE `info`, decrypted
request and exact local generation record.

The key implies no global account/device, realm root/service, DNS/TLS
identity, reissue continuity or authority over other KeyPackages. After
expiry/revocation, same-ID reissue requires fresh signature key, HPKE pair,
challenge and key ID. Reject stale bindings before reservation. Structured
credential, GitHub or hosted contexts require a new proof or request version.

## Proposed local response descriptor

`LocalWelcomeDepositEndpointV1` is a fixed seven-item deterministic-CBOR array:

| Position | Field | Proposed constraint |
| ---: | --- | --- |
| 0 | Endpoint schema version | unsigned integer `1` |
| 1 | Object type | new allowlisted local-Welcome-deposit type |
| 2 | Transport profile | unsigned integer `1` for local memory |
| 3 | Transport instance ID | exactly 16 random bytes; non-zero |
| 4 | Mailbox ID | exactly 16 random bytes; non-zero |
| 5 | Deposit capability | exactly 32 CSPRNG bytes; non-zero; secret-bearing |
| 6 | Expiration | unsigned 64-bit Unix seconds |

Require expiry within request expiry and configured maximum lifetime and
skew. This closed schema excludes all other rights (including deletion and
administration), routing data (host, URL, IP, port, proxy, redirect or opaque
route), realm/user/external/global device IDs, HTTP headers, cookies, provider
credentials, metadata, extensions and transport or privacy overrides. Enforce
the parser exclusions below.

Keep bearer plaintext only in owned client memory and the zeroizing builder.
Move serialized bytes into that builder. Allow only HPKE ciphertext and future
protected inviter outbox storage. Retry identical protected bytes without
rebuilding or cloning plaintext. Forbid `Debug`, `Display`, transport metadata,
clipboard and all diagnostic sinks below.

## Proposed canonical inner join request

With the local response descriptor defined, `CapabilityJoinRequestV1` can be a
fixed 21-item deterministic-CBOR array:

| Position | Field | Proposed constraint |
| ---: | --- | --- |
| 0 | Join-request schema version | unsigned integer `1` |
| 1 | Object type | new allowlisted capability-join-request type |
| 2 | Admission-proof version | unsigned integer `1` for capability HPKE-PSK possession |
| 3 | Invitation ID | exactly 16 bytes |
| 4 | Join challenge | exactly 32 bytes |
| 5 | Invitation encryption key ID | exactly 16 bytes |
| 6 | Intended verifier | exact 32-byte invitation Ed25519 verifying key |
| 7 | Join-request ID | exactly 16 random bytes; non-zero |
| 8 | Issue time | unsigned 64-bit Unix seconds |
| 9 | Expiration | unsigned 64-bit Unix seconds; later than issue time |
| 10 | Request nonce | exactly 32 CSPRNG bytes; non-zero |
| 11 | MLS protocol version | unsigned integer `1` for MLS 1.0 |
| 12 | MLS ciphersuite | unsigned integer `1` |
| 13 | KeyPackage reference | exactly 32 bytes under ciphersuite 1 |
| 14 | Canonical KeyPackage | non-empty exact TLS object; at most 16 KiB |
| 15 | Credential type | unsigned integer `1` for BasicCredential |
| 16 | Credential identity | exactly 32 non-zero session-scoped bytes |
| 17 | Leaf signature key | exactly 32 bytes for Ed25519 under ciphersuite 1 |
| 18 | Application protocol version | unsigned integer `1` |
| 19 | Transport profile | unsigned integer `1` for local memory |
| 20 | Response deposit endpoint | exact nested `LocalWelcomeDepositEndpointV1` array |

ADR 0014's specification governs wire codes. Match endpoint profile to
position 19, invitation/challenge/key ID/verifier/profile to signed or HPKE
values and request expiry to invitation validity. After canonical parsing,
compare positions 11–17 against the exact provider-validated KeyPackage.
Consume private non-`Clone` `VerifiedAdmission` directly in MLS Add. Never
substitute a reference or reconstructed package.

PSK opening proves only contextual capability possession. It supplies no
identity, approval, reservation, consumption, membership or extra transport
authority.

## Proposed memory-transport boundary

```text
create_welcome_mailbox(now, expires_at)
  -> (LocalWelcomeDepositEndpoint, ReceiveCapability,
      AcknowledgementCapability)

send_welcome(endpoint, envelope_id, exact_opaque_envelope)
  -> DeliveryId

receive_welcome(receive_capability)
  -> zero or one ReceivedEnvelope

acknowledge_welcome(ack_capability, delivery_id)
  -> acknowledged
```

Omit `RotationCapability` for one-use mailboxes. Add it explicitly for
future reusable or network mailboxes. Use distinct records or independent
random rights, never role flags on shared bytes. Check instance, mailbox,
right, purpose and expiration before reads, copies, clones, provider work or
mutation.

### Deposit and idempotency lifecycle

The mailbox starts `Empty` and has these logical transitions:

```text
Empty
  exact valid first deposit -> Occupied(envelope_id, digest, exact bytes)

Occupied
  same envelope_id + same digest + same bytes -> Occupied (idempotent success)
  any different envelope -> unchanged rejection

Occupied
  authorized acknowledgement of delivered envelope -> Acknowledged

Any nonterminal state
  expiration -> Expired
```

Compare ID and exact bytes even on digest match. Never inspect opaque
payload recursively. Hold one bounded copy (`OpaqueEnvelope` ≤64 KiB,
ciphertext ≤60 KiB, expiry ≤endpoint expiry). Reject invalid, expired,
malformed or misdirected operations coarsely without mutation or revival.

Persist protected envelope, endpoint, ID and idempotency state atomically
as above. Retry committed bytes without repeating MLS Add/Commit. Delivery
or acknowledgement failure cannot release consumption.

The joiner receives separately, validates and applies under ADR 0012, then
uses acknowledgement authority for deletion/status. Acknowledge unusable
or malformed Welcomes only after retaining unambiguous coarse local results.
Remote acknowledgement neither proves nor gates inviter membership.

## Required retained evidence before adoption

### Encoding and parser boundary

- retain canonical fixtures for the endpoint and complete 21-item request;
- round-trip through independent deterministic-CBOR implementations;
- reject maps, extra/missing/reordered array items, unknown object/profile/type
  values, tags, floats, indefinite lengths, non-preferred integers, trailing
  bytes, wrong fixed lengths, all-zero reserved identifiers, invalid time
  ordering, and nested profile or expiry mismatches;
- pre-bound the protected object, plaintext, nested descriptor, KeyPackage, and
  envelope before allocation, recursive parsing, cloning, or provider calls;
  and
- prove unknown/accessor-backed/symbol-keyed object data cannot enter a native
  authorization or serialization boundary if a JavaScript shell is later added.

### Capability and lifecycle behavior

- obtain all IDs and capabilities from an injected reviewed CSPRNG in
  production paths, with deterministic sources available only to tests;
- prove deposit cannot receive, acknowledge, delete, rotate, administer, or
  address another mailbox/instance;
- prove receive and acknowledgement capabilities cannot deposit or exercise
  each other's rights;
- prove exact retransmission succeeds without storing a second copy and a
  different second envelope cannot replace the first;
- reject wrong right, instance, mailbox, purpose, expiration, envelope ID, or
  byte content without mutation;
- prove the one-envelope and byte limits under concurrency and competing
  deposits; and
- prove capability bytes never appear in formatting, errors, logs, metrics,
  traces, URLs, test snapshots, or crash diagnostics.

### Join and outbox integration

- compare every signed/outer/HPKE/inner duplicate before reservation;
- reject replay and stale-generation requests, including same invitation ID
  and same request ID after expiry/reissue;
- consume the exact provider-validated KeyPackage only through a one-shot
  admission value;
- retain crash-point tests for the inviter-local membership/invitation/replay/
  result/Welcome-outbox transaction and prove restart retries only the exact
  committed envelope;
- retain separate joiner-local atomicity tests for joined group state and
  one-time KeyPackage deletion; and
- prove delivery and acknowledgement failures neither reopen an invitation nor
  roll back committed membership.

## Confidence, limitations, and unresolved work

High confidence in local verifier scope and bounded ADR 0010 separation.
Medium confidence in lifecycle pending concurrency, crash and outbox tests.
Repeated-byte fixtures cannot demonstrate entropy for 16-byte IDs and
32-byte capabilities.

Later profiles must resolve hosted descriptors, root custody, generation,
rollback and verifier rotation, network discovery and authentication, TLS,
proxy/SSRF/redirect policy, metadata leakage, anonymous abuse/accounting,
sender constraints, replacement, revocation, draining and migration.
Withhold network confidentiality, source privacy, host-compromise, realm
continuity, DNS trust, migration, durable rollback and production assurances.

## Adopted decision and next gate

ADR 0014 adopted local values, specified codes and updated the threat model.
The proposed first slice isolated canonical values, one-Welcome mailbox,
CSPRNG creation with deterministic tests and hostile-input tests from
admission, MLS, durability and networking. Stop for URLs, ambient credentials,
extensions, hosted trust or broader rights.

Subsequently `session-transport` implemented the local mailbox. The committed
approved-join result connected authenticated endpoint to exact MLS Welcome in
memory. This establishes local admission, delivery API and lifecycle behavior
only. Durability, crash atomicity and hosted transport remain outside scope.

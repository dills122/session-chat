# Sealed invitation provider protocol draft

Status: exploratory protocol design; not an implementation specification

Date: 2026-08-16

Related material:

- [Initial spike and recommendation](SEALED_INVITATION_PROVIDER.md)
- [Runnable boundary simulator](../../spikes/sealed-invitation-provider/)
- [Identity and admission design](../IDENTITY_AND_ADMISSION.md)
- [Transport design](../TRANSPORTS.md)

## Viability conclusion

Bounded sealed first contact appears feasible with reviewed HPKE,
independently authenticated receive bundles and rotating inboxes. Ordinary
HTTPS under one operator exposes the social graph. OHTTP, split operators,
caching, delay and mixing address different exposures. Avoid anonymity claims
and leave targeted starvation of public anonymous inboxes unresolved.

## Goals

- Deliver an invitation without GitHub, email, or another messenger carrying
  the invitation itself.
- Keep invitation plaintext and reply rendezvous details off the provider.
- Authenticate the recipient receive key independently of directory behavior.
- Support GitHub, credential, and high-entropy receive-code addressing.
- Bound storage, computation, retries, and lifetime writes.
- Support Fast, privacy-partitioned, and mixnet access profiles.
- Rotate receive keys and mailboxes without silent rollback.
- Keep the invitation inbox separate from MLS session delivery.

## Non-goals

- Permanent Session Chat usernames or public social discovery
- Arbitrary messages before admission
- Server-readable moderation
- Proof that a provider delivered, displayed, or decrypted an invitation
- Guaranteed availability
- Guaranteed anonymity against a global observer or colluding operators
- Multi-device recovery in the first protocol version
- Designing new HPKE, anonymous-token, PIR, or transparency cryptography

## Roles

### Recipient

Creates receive key, distinct read and acknowledgement capabilities,
bundle generation and optional continuity signature. Polls, decrypts,
validates inner objects and decides whether to respond.

### Sender

Resolves address, validates attestation and continuity, signs invitation,
seals to receive key and deposits a fixed-size envelope.

### Address attestor

GitHub bridge, trusted credential issuer/verifier or realm authority verifies
address control and signs the full bundle binding independently of storage.

### Invitation directory

Distributes current bundles and freshness. Can refuse, delay, replay or fork.
Key substitution must invalidate attestation.

### Sealed mailbox

Stores fixed ciphertexts by random ID. Knows access metadata only. Exclude
external addresses, invitation plaintext and MLS state.

### Privacy relay or mixnet

Reduce network address correlation via OHTTP role partitioning or a distinct
higher-latency mixnet traffic model.

### Deposit authorization issuer

Optional one-use or bounded stamps authorize mailbox work only. They imply
no sender identity, trust or admission.

## Trust reduction through signed receive bundles

A directory controlling key selection could substitute its own key and
decrypt invitations. Require independent attestation covering all of the
following.

```text
external address type and stable subject
display alias, if relevant
realm and directory scope
bundle generation
previous bundle digest
invitation HPKE public key and suite
random mailbox deposit identifier
mailbox service and transport profile
deposit policy
not-before and expiration
protocol and serialization versions
```

Alice verifies with a configured attestor key. Directory signatures bind
freshness and response shape. First contact relies on the selected attestor
or receive code. A compromised attestor can issue false bindings. Transparency
can help detect targeted equivocation later.

## Address modes

### GitHub address

Sign GitHub's stable subject. Resolve mutable login aliases such as `@bob` and show both.

```text
Requested: @bob
Verified provider subject: github:user:789012
Receive bundle generation: 4
Attestation age: 12 minutes
```

Treat changed subject behind a known login as an identity change.

### Credential address

Configure accepted issuers and claims per realm for organizational subjects
or credential-derived addresses. Self-issued DIDs alone cannot establish
semantic identity.

### Receive code

Exchange a pseudonymous code once to carry subsequent invitations internally.
Include or derive an unguessable directory key and expected bundle or continuity
key commitment. Low-entropy short codes require interactive pairing, rate
limits and second verification.

### No permanent Session Chat handle

Exclude global handles and their durable social directory, account state,
enumeration, impersonation, namespace, recovery and moderation burdens.

## Protocol objects

Illustrative only. Require canonical binary encoding, explicit suite
registries, strict bounds and vectors before finalization.

### `ReceiveBundleBodyV1`

```text
version
bundle_id                    random 256-bit identifier
generation                   monotonic positive integer
previous_bundle_digest       null for generation 1
recipient_address_binding    typed stable subject or receive-code scope
invite_hpke_suite
invite_hpke_public_key
mailbox_service_id
mailbox_deposit_id           random 256-bit identifier
deposit_policy
envelope_size_class
not_before
expires_at
```

The mailbox read and acknowledgement capabilities are never included. A full
receive-code payload may contain additional secret material, but the directory
record must not.

Every receive-bundle body version is a closed schema. Unknown fields are
rejected; new transport, suite, policy, or privacy-profile fields require a new
supported schema whose canonical digest covers every body field.
The current simulator deliberately implements only `version`, `generation`,
`previousBundleDigest`, `mailboxId`, `recipientPublicKey`, and `expiresAt`.

### `AddressAttestationV1`

```text
claims:
  issuer
  subject_type
  stable_subject
  display_alias?
  realm
  receive_bundle_body_digest
  issued_at
  expires_at
  assurance claims
signature
```

Sign canonical `claims` excluding `signature`. This authenticates only
address authorization of a receive key. MLS admission has a separate purpose
and audience.

### `AttestedReceiveBundleV1`

```text
body                          ReceiveBundleBodyV1
recipient_continuity_signature?
address_attestation           AddressAttestationV1
```

The address attestation signs the canonical `ReceiveBundleBodyV1` digest and
the address scope. An optional continuity signature signs an explicitly
domain-separated projection of that same body. Neither signature is a field of
the body it authenticates.

### `DirectoryRecordV1`

```text
claims:
  version
  directory_lookup_key
  attested_receive_bundle     AttestedReceiveBundleV1
  issued_at
  expires_at
directory_signature
```

The directory signature covers the canonical `claims` object, including every
field and nested signature in the attested bundle, but never covers the
`directory_signature` field itself. Each body, claims, attestation, and wrapper
version is independently closed. Implementations reject unknown fields instead
of authenticating one projection while storing or returning another.

### `SealedInviteEnvelopeV1`

Visible header:

```text
version
mailbox_deposit_id
bundle_id or bundle_digest
random envelope_id
expires_at
size_class
HPKE encapsulated key
ciphertext
```

HPKE authenticated context includes the visible header and a domain separation
label such as `session-chat/invite-knock/v1`. The receive key is not reused for
chat content, attachments, join requests, or MLS operations.

Encrypted fixed-size body:

```text
object_type = InviteKnockV1
signed invitation descriptor
inviter admission evidence?
reply rendezvous descriptor
client compatibility information
random padding
```

An inviter attestation remains optional and is verified only after decryption.
The mailbox cannot prioritize senders based on encrypted identity unless a
separate deposit-stamp class is deliberately exposed.

The simulator's v1 envelope is a closed object containing exactly `version`,
`mailboxId`, `envelopeId`, `expiresAt`, `ephemeralPublicKey`, `salt`, `nonce`,
`ciphertext`, and `authenticationTag`. Deposit and direct opening share the
same descriptor-safe normalizer. Canonical Base64url widths are checked before
regex/decoding; keys, salt, nonce, ciphertext and tag decode to 44, 32, 12, 1024
and 16 bytes respectively. Directory and attestor claims are bounded before
canonicalization and signatures decode to exactly 64 bytes. Unknown fields,
accessors, symbols, non-plain prototypes and noncanonical encodings reject.
A future byte transport must bound bytes before JSON parsing. See ADR 0027.

### `MailboxBatchV1`

```text
mailbox generation
poll nonce
zero or more fixed-size sealed envelopes
dummy slots up to the response size class
next cursor
service signature or MAC
```

Padding empty and non-empty polling responses reduces simple size leakage but
increases bandwidth. Exact batch classes and polling cadence require
measurement.

## Lifecycle

### Registration

1. Bob creates a dedicated invitation HPKE key plus distinct mailbox read and
   acknowledgement capabilities.
2. Bob asks the mailbox service to create a random deposit mailbox with strict
   TTL, queue, and lifetime-write limits.
3. Bob constructs generation 1 of `ReceiveBundleBodyV1`.
4. Bob proves control of the selected external address to the address attestor,
   or binds the body to a private receive code.
5. The attestor signs the complete body digest and address scope.
6. Bob constructs `AttestedReceiveBundleV1` and uploads it to the directory.
7. The directory validates authorization, record shape, expiry, and generation,
   then returns `DirectoryRecordV1`, whose signature covers its complete claims.
8. Bob stores the directory record and begins polling the mailbox.

The directory must validate proof type, encoded size, nesting depth, entry
count, and bundle structure before invoking complex attestation logic. It must
snapshot the complete validated bundle body and proof before any asynchronous
authorization and authorize, sign, and store that same snapshot. Exact-schema
normalization must happen before recursive cloning: fixed field types and
lengths bound the entire accepted body, while unknown, oversized, deep, cyclic,
accessor-backed, or symbol-keyed properties fail closed.

### Lookup

1. Alice canonicalizes the address type and input.
2. Alice queries the appropriate realm directory using the selected privacy
   profile.
3. The directory returns a padded positive or negative response.
4. Alice validates the directory response, address attestation, requested
   address, stable subject, expiry, supported suites, and bundle continuity.
5. Alice caches the validated record subject to its expiry and privacy policy.

Negative responses should be indistinguishable in size and close in timing to
positive responses where practical. This does not prevent a directory from
learning an ordinary lookup.

### Deposit

1. Alice creates a normal signed Session Chat invitation and reply mailbox.
2. Alice encodes it as a strictly typed `InviteKnockV1` body.
3. Alice pads and seals the body with reviewed HPKE to Bob's receive key.
4. Alice acquires the required deposit authorization for the bundle's policy.
5. Alice sends a fixed-size deposit through the selected transport.
6. The mailbox validates only visible bounds, expiry, envelope-ID reuse against
   the accepted envelope digest, mailbox state, and deposit authorization.
7. The mailbox stores the opaque envelope and returns an acceptance identifier.

Acceptance is not proof of recipient delivery or decryption.

### Poll and acknowledgement

1. Bob polls using the read capability through the profile's required path.
2. The mailbox returns a bounded padded batch with at-least-once semantics.
3. Bob durably stores the envelopes locally before acknowledgement.
4. Bob attempts decryption and strict typed decoding.
5. Bob uses the separate acknowledgement capability to acknowledge valid,
   malformed, undecryptable, and locally rejected envelopes so poison objects
   do not loop forever.
6. Bob deduplicates by envelope ID independently of provider state.
7. The UI quarantines new invitations until local validation completes.

Acknowledgements can be delayed or included in a later padded poll to reduce a
simple fetch-to-ack timing signal.

### Invitation response

Use the decrypted invitation's scoped response rendezvous for the ordinary
encrypted join request. Never reply through the receive inbox. After approval
use MLS and selected session transport.

## State machines

### Receive bundle

```text
Unregistered
    |
    v
Active generation N -----> Rotating N+1
    |                           |
    |                           v
    |                     Grace for N
    |                           |
    +-----> Revoked             v
    |                        Expired N
    v
Expired
```

The old mailbox can remain readable during a short grace interval so in-flight
envelopes are not lost, but new directory lookups return only generation N+1.

### Envelope

```text
Created -> Sealed -> Accepted -> Fetched -> Acknowledged
               |         |          |
               |         |          +-> Rejected locally
               |         +-> Expired
               +-> Rejected by mailbox
```

The provider observes only its delivery states. It does not learn whether local
decryption, validation, display, approval, or MLS admission succeeded.

### Mailbox

```text
Open -> Draining -> Closed
  |         |
  +-------> Expired
```

`Draining` rejects new deposits while allowing the recipient to fetch remaining
objects during rotation or revocation.

## Rotation, rollback, and recovery

### Routine rotation

Each new bundle contains:

- `generation = previous generation + 1`
- The digest of the complete previous bundle
- A fresh invitation receive key
- A fresh mailbox with distinct read and acknowledgement capabilities
- A fresh address attestation
- Optionally, a signature from the prior continuity key

Directory rejects non-successors. Cached clients independently reject
rollback and broken chains. The simulator rechecks the predecessor after
asynchronous authorization so only one competing successor commits in-process.
Cached history and out-of-band fingerprints detect some attacks. Complete
fork detection requires transparency or multiple parties.

### Durable registration transaction

Production requires durable compare-and-swap per address. Even if authorization
precedes the transaction, recheck current generation and complete previous-bundle
digest inside it. Commit highest generation, current digest, continuity/reset
status, expiry and bounded drain history. Require rollback detection across
restart and restore alongside atomicity before continuity claims.

Required production evidence includes these checks.

- two concurrent successors for generation `N + 1` cannot both commit;
- multiple directory processes produce the same result;
- crashes before and after every write boundary recover to either generation
  `N` or one complete generation `N + 1`, never a partial record;
- restart with stale durable state is detected and fails closed;
- the old mailbox drains according to the same committed rotation; and
- an explicit continuity reset cannot be confused with ordinary rotation.

### Recovery

After losing all continuity keys, require fresh address-control proof and
mark an explicit reset. Prior contacts display prominent key-change warnings
and may require manual or out-of-band confirmation. New contacts rely on
current attestation and any transparency proof.

### Revocation

Use short bundle/mailbox lifetimes. Explicit revocation can stop new lookup
and deposit earlier. Copies survive and retained private keys can decrypt them.

## Key transparency

IETF KEYTRANS targets false bindings and inconsistent histories. At review
both architecture and protocol remained Internet-Drafts. Use for modeling
and monitoring only. Avoid custom trees or premature production claims.

MVP protections:

- Address-attestor signature over the complete bundle
- Monotonic generation and previous-bundle digest
- Client caching of the highest validated generation
- Explicit continuity-reset warnings
- Optional out-of-band fingerprint comparison
- Short record lifetimes

Future path:

- Adopt a mature KEYTRANS-compatible log or independently reviewed equivalent
- Provide inclusion and consistency evidence with directory results
- Support owner and contact monitoring
- Preserve monitoring state across client upgrades and backups
- Define auditor/non-collusion deployment policy

## Deposit policies and abuse

The receive bundle declares one deposit policy. A sender cannot downgrade it.

### `PrivateCapability`

Prefer unguessable private bundles or receive codes for anonymous MVP.
Possession locates the mailbox. Keep queue and lifetime limits after leaks.

### `AuthenticatedFast`

Require short-lived provider authorization after login or realm checks.
Useful for GitHub Fast. Disclose increased contact-graph exposure. This
controls abuse only. Bob independently verifies sealed sender identity.

### `AnonymousStamp`

Require a pre-issued one-use anonymous token. Basic Privacy Pass is standardized.
Batched issuance remained in progress. Privacy depends on issuance/redemption
separation, challenge scope, consistent configuration, attesters and anonymity
set size.

The per-origin rate-limited token draft expired. Anonymous Rate-Limited
Credential work remained draft. Avoid novel ARC cryptography or claims of
mature anonymous per-sender quotas.

Follow this research sequence.

1. Strict mailbox limits under every policy.
2. Authenticated Fast deposits for public verified addresses.
3. Private-capability deposits for anonymous contacts.
4. A focused RFC 9578 Privacy Pass spike using pre-issued, one-use realm-wide
   stamps.
5. Track batched-token and ARC maturity.
6. Do not enable an open anonymous public inbox until queue-starvation tests
   demonstrate acceptable behavior.

### `OpenBounded`

No sender authorization; only mailbox bounds and optional proof of work. This
is simple but permits cheap targeted denial of service. Proof of work is an
accessibility and resource-pricing tradeoff, not an identity or trust proof. It
should remain a development experiment.

## Privacy and deployment profiles

### Single-operator Fast

```text
Client -> Realm directory
Client -> Realm mailbox
```

The operator can correlate network addresses, target lookups, mailbox IDs,
timing, and polling. It cannot decrypt correctly sealed invitations. This is a
useful provider-independent delivery profile, but not metadata-private.

### Split OHTTP

```text
Client -> independent OHTTP relay -> directory gateway
Client -> independent OHTTP relay -> mailbox gateway
```

The relay observes client address and encrypted request boundaries. Gateways
see operations without original address only under non-collusion and absent
identifying relay metadata. Shared gateways or colluding services may correlate
immediate lookup/deposit despite caching, fixed sizes, randomized delays,
shared configurations and operator separation.

### Mixnet Private

```text
Client -> mixnet -> directory service
Client -> mixnet -> mailbox service
```

Lookup, deposit, polling, and acknowledgement all use the selected mixnet. The
profile inherits mixnet latency, loss, reordering, cover-traffic, anonymity-set,
gateway, and operator assumptions. It must never fall back to the direct/OHTTP
path silently.

### Split operators without a privacy relay

Separating the directory and mailbox databases prevents an ordinary single
service from directly joining identity records to mailbox contents, but each
service still observes client network addresses. This is defense in depth, not
sender anonymity.

## What each party can correlate

| Observer | Fast profile | Split OHTTP | Mixnet Private |
| --- | --- | --- | --- |
| Directory | Sender IP, target address, timing | Target address, relay, timing | Target address/service request, mixnet-local metadata |
| Mailbox | Client IP, mailbox, timing, volume | Mailbox, relay, timing, volume | Mailbox/service request, mixnet-local metadata |
| OHTTP relay | Not used | Client IP, gateway, padded sizes/timing | Not required |
| Address attestor | Identity proof and bundle issuance | Same unless issuance is separately protected | Same unless issuance uses private transport |
| Network observer | Client-to-service flows | Client-to-relay flows | Client-to-entry-provider flow |
| Recipient | Decrypted invitation and included evidence | Same | Same |

No column implies protection against endpoint compromise or a fully colluding
global observer.

## API sketch

These endpoints describe semantics, not final HTTP paths.

### Directory

```text
POST directory/registration-challenges
PUT  directory/records/{typed-address}
GET  directory/records/{typed-address}
POST directory/records/{typed-address}/revoke
GET  directory/configuration
```

Requirements:

- Registration and revocation are authenticated.
- Lookup supports OHTTP encapsulation and fixed-size responses.
- Address parsing is canonical and bounded.
- Missing, expired, and unauthorized records use non-enumerating response
  shapes where practical.
- Configuration and signing keys rotate with explicit overlap.

### Mailbox

```text
POST mailbox/mailboxes
POST mailbox/deposit/{mailbox-deposit-id}
POST mailbox/poll
POST mailbox/acknowledge
POST mailbox/rotate-or-drain
GET  mailbox/configuration
```

Requirements:

- Mailbox creation is recipient-authorized and quota-bound.
- Deposit accepts exactly supported fixed envelope shapes.
- Poll authenticates using proof of the read capability; acknowledgement uses
  proof of a distinct acknowledgement capability. Neither is sent in a URL.
- Missing mailbox, wrong capability, expired mailbox, and closed mailbox avoid
  useful enumeration differences.
- Deposit authorization is validated before expensive or persistent work.
- Acknowledgement accepts only a bounded list of canonical delivery identifiers
  no larger than the mailbox queue bound.
- Retry and acknowledgement are idempotent over the exact accepted request. A
  retry that reuses an accepted envelope ID with different bytes is an
  idempotency conflict, never a delivery acceptance.

The mixnet adapter can carry equivalent binary operations without HTTP.

## Provisional bounds to measure

The simulator uses a 1 KiB plaintext block, queue depth and acknowledgement
batch limit 16, lifetime deposit limit 64, registration-proof limit 8 KiB with
bounded nesting/entries, address-control proof limit 4 KiB, and seven-day
mailbox lifetime only to demonstrate boundaries. They
are not selected production values.

Before choosing limits, encode realistic objects containing:

- Signed invitation descriptor
- GitHub or credential evidence where included
- Reply mailbox descriptor
- Protocol negotiation fields
- HPKE and signature overhead
- Canonical serialization overhead

Then select as few size classes as possible. Many distinctive classes can leak
admission or client information; one unnecessarily large class increases abuse
cost and cover-traffic bandwidth.

## Retention and observability

Directory may retain:

- Current and short rotation history required for continuity
- Address-attestation digest and issuer
- Expiry and generation
- Aggregated operational metrics

Mailbox may retain:

- Opaque envelope bytes
- Random mailbox, envelope, and delivery identifiers
- Expiry, acknowledgement, and bounded quota counters

Neither service logs:

- Invitation plaintext
- Read capabilities
- Full bearer deposit credentials
- OAuth tokens
- MLS secrets
- Decrypted sender evidence

Access logs and IP retention remain security-sensitive metadata. A deployment
cannot claim metadata minimization merely because application logs omit
plaintext.

## Failure behavior

- Directory unavailable: use a still-valid cached bundle or report unavailable;
  never substitute an unverified key.
- Directory returns stale generation: warn/reject according to cached state.
- Bundle expired: do not deposit; refresh through the selected profile. An
  expired record is rejected by verification as well as lookup.
- Mailbox full: report invitation not accepted; do not claim delivery.
- Deposit response lost: retry the same envelope ID and bytes.
- Poll response duplicated: recipient deduplicates locally.
- Envelope cannot decrypt: acknowledge and record only a privacy-safe local
  diagnostic.
- Private transport unavailable: fail closed.
- Address attestor unavailable: existing valid bundles remain usable until
  expiry; new or recovery registration waits.
- Continuity reset: show a key-change warning and require the selected policy's
  re-verification.

## Recommended MVP slice

Build only:

- GitHub stable-subject and high-entropy receive-code addresses
- Address-attestor signature over the complete receive-bundle body
- One active bundle plus one short draining generation
- Fresh receive key and mailbox on rotation
- Fast HTTPS transport with explicit metadata language
- `AuthenticatedFast` for public GitHub address deposits
- `PrivateCapability` for anonymous/pseudonymous deposits
- Fixed-size `InviteKnockV1` objects only
- Polling, no platform push
- Strict queue, lifetime-write, object, retry, and TTL bounds
- Client caching of generation and previous-bundle digest
- Explicit continuity-reset warnings

Do not include initially:

- Open anonymous public inboxes
- Generic pre-admission messages
- Custom key-transparency trees
- Custom anonymous rate-limiting cryptography
- Permanent Session Chat handles
- Push notifications
- Multiple devices per address
- Claims that Fast mode hides the contact graph

## Research gates after MVP

1. OHTTP relay/gateway interoperability and traffic-correlation measurements.
2. Mixnet directory, deposit, poll, and acknowledgement integration.
3. Privacy Pass one-use stamp issuance separated from redemption in time and
   operator role.
4. KEYTRANS draft maturity and compatibility with rotating receive bundles.
5. Multi-device receive bundles and recovery without silent continuity.
6. Envelope size measurements and padding policy.
7. Queue-starvation simulation under authenticated and anonymous policies.
8. Push notification metadata and mobile suspension behavior.

## Primary sources reviewed

- [RFC 9180: Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180)
- [RFC 9458: Oblivious HTTP](https://www.rfc-editor.org/rfc/rfc9458)
- [RFC 9576: Privacy Pass Architecture](https://www.rfc-editor.org/rfc/rfc9576)
- [RFC 9578: Privacy Pass Issuance Protocols](https://www.rfc-editor.org/rfc/rfc9578)
- [RFC 9497: Oblivious Pseudorandom Functions](https://www.rfc-editor.org/rfc/rfc9497)
- [IETF KEYTRANS Architecture draft](https://datatracker.ietf.org/doc/draft-ietf-keytrans-architecture/)
- [IETF KEYTRANS Protocol draft](https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/)
- [Privacy Pass Batched Tokens draft](https://datatracker.ietf.org/doc/draft-ietf-privacypass-batched-tokens/)
- [Privacy Pass ARC Protocol draft](https://datatracker.ietf.org/doc/draft-ietf-privacypass-arc-protocol/)
- [Privacy Pass ARC Cryptography draft](https://datatracker.ietf.org/doc/draft-ietf-privacypass-arc-crypto/)

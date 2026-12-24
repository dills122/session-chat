# Spike: optional sealed invitation provider

Status: spike validated; production design remains proposed

Date: 2026-08-16

Implementation: [`spikes/sealed-invitation-provider`](../../spikes/sealed-invitation-provider/)

Deeper protocol draft:
[sealed invitation provider protocol](SEALED_INVITATION_PROVIDER_PROTOCOL.md)

## Question

How can Alice reach Bob without sending an invitation through GitHub,
email, Slack or another messenger? First contact still requires an address,
directory entry, shared capability or external channel. Where should trust
and metadata exposure reside?

## Recommendation

Offer an optional **Session Post Office** for invitations and admission
responses only. Deploy a verified-address directory of short-lived bundles
separately from a sealed mailbox holding fixed ciphertexts under random
capability-derived addresses. Exclude plaintext messaging, permanent accounts,
MLS authority and canonical chat history.

```text
Bob                                      Directory
 |                                           |
 | create rotating receive key + mailbox    |
 | register verified address -> bundle       |
 |------------------------------------------>|
                                             |
Alice                                        |
 | lookup Bob's address                      |
 |------------------------------------------>|
 | receive signed bundle                     |
 |<------------------------------------------|
 |
 | HPKE-seal invitation to Bob's receive key
 v
Sealed Mailbox -------------------------> Bob polls and acknowledges
  random mailbox ID                        with separate read and acknowledgement
  fixed-size ciphertext                    and decrypts locally
  TTL and strict bounds
```

Ordinary directory requests reveal targets. Mailbox connections expose
source and mailbox. Separate operators and privacy transports can partition
that knowledge.

## Receive bundle

A directory lookup returns a signed record resembling:

```text
claims:
  version
  directory address binding
  complete receive-bundle body
  address-attestor signature over the body
  optional recipient/device continuity signature over the body
directory signature over the complete claims
```

Require independent attestor binding of stable subject, lookup scope and
complete body. Require directory binding of lookup address, all body fields,
full attestation and any continuity signature. Exclude each signature's own
field. Verify both against cross-account substitution.

Authorize registration via short-lived stable-subject GitHub attestation,
trusted credential plus holder proof, existing controlling-key signature or
realm administrator policy. Display names grant no authority. Public username
hashes permit dictionary lookup.

## Address modes

### Verified address

Examples:

```text
github:user:789012
credential-subject under a configured trust framework
organization-local employee identifier
```

GitHub can attest without delivering. Ordinary directories see targets.

### Receive code

Exchange a high-entropy pseudonymous code verbally, by QR, business card or
prior encounter. Directory lookup avoids public identity but still requires
initial exchange.

### Public handle

Defer permanent handles. They recreate durable accounts and social graphs
requiring namespace, impersonation, moderation, recovery, enumeration and
privacy policies.

## Invitation envelope

Use reviewed RFC 9180 HPKE with rotating recipient key. Authenticate protocol
and envelope versions, mailbox ID, random envelope ID, expiry, size class and
object type. Encrypt signed invitation and reply rendezvous. Bob decrypts,
validates signature and policy, reviews evidence and chooses whether to respond.
The provider neither authenticates nor admits inviters.

Limit deposits to a few fixed-size invitations. Arbitrary anonymous messages
invite harassment, phishing, moderation, storage and rendering problems.

## Provider knowledge

| Party | Normally observes | Must not receive |
| --- | --- | --- |
| Directory | Lookup address, rotating receive bundle, lookup timing | Invitation ciphertext or plaintext |
| OHTTP relay | Sender network address, encrypted lookup request size/timing | Target lookup address or response |
| OHTTP gateway/directory | Target lookup and response, relay address | Original sender network address |
| Mailbox | Random mailbox ID, fixed ciphertext, access timing, source address unless hidden | Directory identity, invitation plaintext, read or acknowledgement capabilities |
| Recipient | Decrypted invitation and inviter-provided evidence | Nothing beyond the selected admission flow |

State non-collusion assumptions in deployment and UI claims. Common control
or collusion among these roles and the attestor weakens partitioning.

## Lookup privacy options

### Baseline: ordinary HTTPS

Fast only. Disclose that the directory sees requester address and target.

### Recommended next step: Oblivious HTTP

RFC 9458 partitions relay and gateway as above. Traffic analysis, sparse
volume, identifying padding, relay metadata and collusion remain risks.
Use shared configurations and fixed request/response classes to avoid tiny
anonymity sets.

### Private profile: mixnet access

Anonymous Private and GitHub Private inherit selected mixnet latency,
reliability, anonymity-set and operator assumptions.

### Deferred: OPRF or private information retrieval

Oblivious pseudorandom functions or private information retrieval may hide
targets better at substantial protocol, availability, abuse and engineering
cost. Username hashing cannot substitute.

## Abuse resistance

Public bundles grant deposit attempts to anyone, enabling queue exhaustion.
Protect opaque resources without relying on content moderation.

- Recipient opt-in
- Rotating receive keys and mailboxes
- Short bundle and envelope TTLs
- Fixed envelope size
- Strict per-mailbox queue and lifetime-deposit caps
- Per-route and global resource budgets
- Idempotency by random envelope ID
- Recipient acknowledgement
- Generic error responses
- No automatic rendering or link fetching before local validation
- Client-side reject/block and mailbox rotation

Study RFC 9576 Privacy Pass for bounded deposits without stable sender
accounts. Analyze deployment separation, token caching, anonymity sets and
issuance metadata. Realms may require GitHub authentication for abuse control
at the cost of anonymous contact. Keep it optional.

## Availability and malicious-provider behavior

Providers can drop/delay registrations or invitations, return stale or
inconsistent records, correlate timing/access, exhaust or misreport capacity
and refuse participants or realms. Independent attestation stops unilateral
key invention but leaves omission, replay and attestor compromise. Tolerate
denial and reject substitution. Investigate short validity, recipient
signatures, continuity warnings, auditable logs, independent directories
and fingerprint checks.

## Push notifications

Start with bounded polling. Push leaks device IDs, timing and mailbox activity
and adds mobile availability dependencies. Study only explicitly less-private
generic content-free signals with separated tokens.

## Spike implementation

The dependency-free simulator implements:

- Separate directory and mailbox classes
- Independent address-attestor signing over the address and complete bundle
- Authorized directory registration using the attestation
- Snapshotted bundle/proof inputs across asynchronous authorization
- Bounded registration, address-control proof, and acknowledgement inputs
- A closed provisional receive-bundle schema whose authenticated projection is
  exactly the stored projection; unknown and recursive extras are rejected
- Directory signatures over one closed `DirectoryRecordV1` claims projection
  covering the lookup key, complete bundle, complete address attestation, any
  continuity signature, issuance, and expiry
- Record freshness enforced by verification and by a single acceptance API that
  also requires and binds a caller-supplied expected lookup key
- Monotonic receive-bundle generation, chaining, and rollback rejection
- Post-authorization predecessor recheck so one in-process concurrent successor wins
- X25519 receive and ephemeral keys with an explicit non-contributory
  shared-secret rejection on both seal and open
- HKDF-SHA-256 plus AES-256-GCM sealed envelopes
- 1 KiB padded plaintext blocks
- Random mailbox, read-capability, envelope, and delivery identifiers
- TTL, queue bounds, lifetime deposit bounds, digest-bound retry
  deduplication with idempotency-conflict rejection, fetch, and acknowledgement
- Confidentiality, authorization, attestation binding, tamper, expiry, replay,
  substitution, rotation, rollback, and competing-successor tests

The simulation requires replacement with reviewed RFC 9180 code and vectors.
In-process checks demonstrate no durable transaction. See production gates.

## Spike result

The split is feasible as a proposed optional v2 component. Retain external
sharing and secret codes. Restrict ordinary HTTPS to metadata-visible Fast.
Spike OHTTP before private lookup claims. Require mixnet lookup, deposit,
polling and acknowledgement for Private. Exclude arbitrary pre-admission
messages. Require focused Privacy Pass, PIR, OPRF and transparency spikes
before selection.

## Acceptance criteria for a production prototype

1. The provider cannot decrypt invitation envelopes.
2. Mailbox storage contains no external identity or plaintext read or
   acknowledgement capability; it stores only their one-way digests.
3. Directory storage and logs contain no invitation traffic.
4. Registration authorization binds lookup address, receive key, mailbox, and
   expiry.
5. An independently verified address attestation binds the stable subject to
   the complete receive-bundle body.
6. Directory responses are signed over closed claims containing the lookup
   address, complete body, attestation, and any continuity signature.
7. Envelopes use reviewed HPKE and published test vectors.
8. Queues, total lifetime writes, sizes, retries, and computation are bounded.
9. Expired, duplicate, malformed, and tampered objects fail safely.
10. Private profile lookups, deposits, and polls never use direct network paths.
11. The UI distinguishes invitation delivery from inviter verification and MLS
    admission.
12. Registration uses durable compare-and-swap over generation and previous
    bundle digest; concurrent competing successors cannot both commit.
13. Crash, restart, and stale-snapshot tests prove monotonic bundle continuity
    across multiple service instances.

## Primary references

- [RFC 9180: Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180)
- [RFC 9458: Oblivious HTTP](https://www.rfc-editor.org/rfc/rfc9458)
- [RFC 9576: Privacy Pass Architecture](https://www.rfc-editor.org/rfc/rfc9576)
- [RFC 9614: Partitioning as an Architecture for Privacy](https://www.rfc-editor.org/rfc/rfc9614)

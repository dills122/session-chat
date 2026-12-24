# HPKE and capability join-request research packet

Status: research complete; framing and one-shot HPKE implemented under ADR 0014

Reviewed: 2026-08-19

Decision record: ADR 0014 and `docs/specs/PROTECTED_CAPABILITY_JOIN_V1.md`

## Decision question and scope

How should pre-membership capability requests bind versions and admission
context? This research compares Rust providers and a local one-shot flow.
Admission orchestration, network joins and production rendezvous lie outside
the protection adapter.

## Executive conclusion

Use RFC 9180 PSK mode with a reviewed CSPRNG-generated 32-byte invitation
capability (`SecretCapability`). Reuse pinned `mls-rs-crypto-awslc` 0.25.0 `CipherSuiteProvider`.
Keep pure Rust `hpke` 0.14.0 for interoperability and possible replacement
after fresh dependency review.

- KEM `0x0020`: DHKEM(X25519, HKDF-SHA256);
- KDF `0x0001`: HKDF-SHA256; and
- AEAD `0x0001`: AES-128-GCM.

## Method and source index

Reviewed repository code, published sources and temporary exact-version
Cargo graphs against standards and upstream materials.

- [RFC 9180: Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180.html),
  especially sections 5.1.2, 7, 9.5, 9.7, 10, and appendix A.1.2.
- [`mls-rs` 0.56.0 source and security notice](https://github.com/awslabs/mls-rs/tree/0.56.0).
- [`mls-rs-core` 0.27.0 HPKE provider contract](https://docs.rs/mls-rs-core/0.27.0/mls_rs_core/crypto/trait.CipherSuiteProvider.html).
- [`mls-rs-crypto-awslc` 0.25.0](https://docs.rs/mls-rs-crypto-awslc/0.25.0/mls_rs_crypto_awslc/).
- [`hpke` 0.14.0](https://docs.rs/crate/hpke/0.14.0), including its exact
  feature and known-answer-test documentation.
- [`hpke-rs` 0.6.1](https://docs.rs/crate/hpke-rs/0.6.1) and its published
  libcrux provider graph.
- [RustSec advisories for `hpke-rs`](https://rustsec.org/packages/hpke-rs.html)
  and the exact advised libcrux packages resolved by the disposable graph.
- Repository contracts at review — ADR 0005, ADR 0007, ADR 0008, ADR 0009, ADR
  0010, ADR 0012, the signed invitation specification, architecture, threat
  model, and dependency policy.

All web/project facts in this packet were checked on 2026-08-19. Advisory and
release status can change and must be refreshed when the recommendation is
adopted.

## Standards facts

- RFC 9180 binds `psk` and nonempty `psk_id` into the key schedule,
  authenticating possession. Require at least 32 bytes of entropy. Observable
  decryption outcomes risk dictionary attacks on passwords.
- Applications must encode encapsulation, ciphertext, ordering and
  non-implicit context (including key selection) unambiguously. They own
  replay, downgrade, rendezvous, durable consumption, key lifetime and
  deletion. Recipient long-term compromise defeats forward secrecy.
- Appendix A.1.2 supplies matching PSK vectors.

## Repository observations

At review, v1 `SignedCapabilityInvitation` signed a 32-byte challenge,
32-byte bearer capability and invitation Ed25519 verifier without HPKE
recipient, suite, key ID or encrypted request schema. `SecretCapability::new`
accepted any nonzero 32 bytes. Tests used repeated bytes. Production generation
was absent.

ADR 0009 requires the full inner binding below. MLS suite 1 already uses
these algorithms via `mls-rs-crypto-hpke` 0.21.0. AWS-LC implements
`mls-rs-core`'s one-shot `hpke_seal_psk` and `hpke_open_psk`. Hide cloneable
provider keys in private non-`Clone` wrappers. Policy allows Apache-2.0
and MIT, excludes MPL-2.0.

## Disposable reproduced evidence

Ran outside the repository on macOS aarch64 with pinned Rust. Temporary
source and locks excluded. `cargo audit --no-fetch` used 1,169 cached
advisories. Results establish dated feasibility only.

### Existing AWS-LC provider

`mls-rs-core` 0.27.0 and `mls-rs-crypto-awslc` 0.25.0 generated an X25519
pair and completed PSK seal/open. Opening was rejected after any change to
the 32-byte PSK, identifier, `info` or authenticated header. No vulnerabilities
reported across 51 packages.

### Standalone `hpke` alternative

`hpke` 0.14.0 compiled without defaults using only `aes`, `alloc`, `getrandom`
and `x25519`. Same PSK flow passed. No vulnerabilities reported in 41 packages
including root. With AWS-LC-generated recipient keys and identical suite, PSK,
identifier, `info` and AAD, each implementation opened the other's seals.
This run supplied neither retained fixture nor independent audit.

### `hpke-rs`/libcrux alternative

Exact `hpke-rs` 0.6.1 with its libcrux and `std` features resolved 130 packages
including the disposable root. `cargo audit --no-fetch` reported six
vulnerabilities in the resolved graph:

- `RUSTSEC-2026-0207` and `RUSTSEC-2026-0208` in `libcrux-sha3`;
- `RUSTSEC-2026-0209` and `RUSTSEC-2026-0211` in `libcrux-aesgcm`;
- `RUSTSEC-2026-0124` in `libcrux-chacha20poly1305`; and
- `RUSTSEC-2026-0212` in `libcrux-secrets`.

The same graph reported two unmaintained warnings, and the directly evaluated
crates use MPL-2.0 outside the current allowlist. This exact provider graph is
not eligible for adoption. No advisory or license exception is proposed.

## Option comparison

| Option | Security construction | Dependency/provider result | Decision |
| --- | --- | --- | --- |
| Pinned `mls-rs` AWS-LC | Standard one-shot PSK | Existing graph, passes probes, lacks full independent audit | Laboratory |
| `hpke` 0.14.0 | PSK, compile-time suite, RFC vectors | Interoperable but duplicates primitives | Oracle/fallback |
| `hpke-rs` 0.6.1/libcrux | PSK, provider abstraction | Advisories and license above | Reject |
| Base with capability inside ciphertext | Recipient encryption | Copies bearer without key-schedule authentication | Reject |
| Base plus custom HMAC | Separate proof | Redundant keys, domains and verification ordering | Reject |
| Auth or AuthPSK | Static sender KEM authentication | Key lifecycle and correlation risk for anonymous capability admission | Reject |

## Proposed provider-neutral boundary

Hide provider types. Never accept arbitrary context, mode or suite bytes.

```text
InvitationJoinProtector
  generate_invitation_key() -> (non-clone secret, public key)
  seal_capability_request(verified invitation context, bounded canonical plaintext)
      -> bounded protected join request
  open_capability_request(owned invitation secret, verified invitation context,
                          bounded protected join request)
      -> zeroizing canonical plaintext or one coarse rejection
```

Allow one suite, one shot and no reusable public context. Keep secret keys
and capabilities non-`Clone`, non-`Debug` and zeroizing on drop within Rust
limits. Construct `info`, `psk_id` and AAD internally from typed context.
Validate sizes and fixed fields before cloning/provider work. Return coarse
errors only. Ban runtime plugins, network loading, silent fallback and
active-invitation swaps. Keep selection independent of ADR 0013 sessions.

## Researched cryptographic profile

ADR 0014 adopted these drafts. [`PROTECTED_CAPABILITY_JOIN_V1.md`](../specs/PROTECTED_CAPABILITY_JOIN_V1.md)
governs layouts and codes.

### Invitation versioning

`SignedCapabilityInvitationV2` adds signed encryption suite, request schema,
application version, local transport profile, random 16-byte encryption
key ID and exact 32-byte X25519 recipient public key. Generate an independent
invitation-scoped HPKE pair. Never derive it from signing key or capability.
After expiry/revocation reissue with fresh challenge, capability, signing key,
HPKE pair and key ID even for identical invitation IDs. Preserve v1 lab bytes
and signature domain. Forbid unencrypted network fallback.

### PSK identifier

```text
ASCII("session-chat/invitation-capability-psk/v1") || 0x00 ||
invitation_id[16] || join_challenge[32] || invitation_key_id[16]
```

Both sides implicitly derive this fixed-length construction from the
strictly verified invitation, excluding capability and hash.

### HPKE `info`

```text
ASCII("session-chat/join-request-hpke/v1") || 0x00 ||
invitation_schema_u16_be || invitation_encryption_suite_u16_be ||
join_request_schema_u16_be || application_protocol_u16_be ||
transport_profile_u16_be ||
invitation_id[16] || join_challenge[32] || invitation_key_id[16] ||
recipient_public_key[32] || inviter_ed25519_verifying_key[32]
```

Implicit context binds exact profiles, signed generation, recipient and
invitation verifier using fixed-width network-order integers outside CBOR.

### Protected outer object

`ProtectedJoinRequestV1` uses a fixed seven-item deterministic-CBOR array.

| Position | Field | Draft constraint |
| ---: | --- | --- |
| 0 | Wire schema version | unsigned integer `1` |
| 1 | Object type | unsigned integer `3` |
| 2 | Invitation encryption suite | unsigned integer `1` |
| 3 | Invitation ID | exactly 16 bytes |
| 4 | Invitation key ID | exactly 16 bytes |
| 5 | HPKE encapsulated value | exactly 32 bytes for X25519 |
| 6 | HPKE ciphertext and tag | non-empty; bounded before allocation/copy |

AAD encodes positions 0–5 alone as a deterministic six-item CBOR array,
binding the complete header including KEM encapsulation. Validate proposed
24 KiB canonical plaintext and 32 KiB protected limits against final endpoint.
These fit the 16 KiB KeyPackage and 64 KiB generic cap.

### Canonical inner capability request

See the [response-deposit and verifier-context packet](PHASE1_RESPONSE_DEPOSIT_AND_VERIFIER_CONTEXT.md)
for `CapabilityJoinRequestV1`'s 21 positions. Bind request/proof versions,
invitation, challenge, encryption key ID, 32-byte Ed25519 verifier, fresh ID
and nonce, validity, MLS version/suite, exact canonical KeyPackage and
reference, credential identity, leaf signature key, application and transport.
`LocalWelcomeDepositEndpointV1` binds local instance, mailbox, deposit
capability and expiry only. Exclude receive, acknowledgement, rotation,
URLs, hosts, arbitrary routes and extensions.

PSK opening proves possession only. Transmit no raw capability, hash or HMAC.
Compare every duplicated/extracted field across invitation, outer header,
HPKE context, inner request and validated package. Reject unknown, unsupported
or mismatched versions/suites before mutation. Forbid v1, Base or plaintext
downgrade.

## Key lifecycle and state ordering

The invitation encryption private key belongs to the inviter's invitation
record and future client vault. It should be unavailable while the vault is
sealed and deleted after the invitation is consumed, expires, or is revoked,
subject to the durable replay/acknowledgement design.

The first safe ordering remains:

1. pre-bound and parse the protected outer object;
2. locate an exact locally issued invitation generation by invitation ID and
   encryption key ID;
3. enforce invitation/version/time policy without mutation;
4. open HPKE with one coarse failure result;
5. pre-bound and canonically parse the zeroizing plaintext;
6. enforce exact outer/signed/inner equality and replay checks;
7. validate the exact MLS KeyPackage and full ADR 0009 binding;
8. reserve only after capability/admission verification;
9. consume the resulting non-clone `VerifiedAdmission` directly into MLS Add;
   and
10. later persist inviter state and publish Welcome under the transaction and
    outbox rules already required by ADR 0008 and ADR 0012.

HPKE does not make steps 6 through 10 atomic and does not replace the existing
stale-generation reservation token defense.

## Required retained evidence before adoption

### Standards and interoperability

- reproduce the RFC 9180 appendix A.1.2 PSK vectors for the exact suite;
- retain a deterministic cross-provider fixture that AWS-LC and an independent
  implementation both seal/open; and
- record exact dependency locks, licenses, advisories, upstream revisions, and
  target-platform builds.

### Entropy and secret ownership

- add an invitation-creation API that obtains capability, invitation ID,
  challenge, key ID, HPKE key pair, nonce, and signing key material from a
  reviewed CSPRNG/provider;
- keep deterministic injection only for fixtures/tests; do not use statistical
  tests as proof of entropy;
- prove secret-bearing types cannot be cloned or formatted through public APIs;
  and
- test zeroization/drop behavior where observable without claiming allocator,
  OS, backup, or hardware erasure.

### Hostile boundary and state-machine cases

- reject wrong PSK, recipient key, PSK ID, `info`, AAD, suite, object type,
  schema version, invitation generation, and every duplicated binding field;
- reject malformed/all-zero X25519 public keys and encapsulated values as the
  provider requires, trailing data, non-deterministic CBOR, empty ciphertext,
  and every over-limit input before recursive parsing or allocation;
- reject expired/future requests, replayed request IDs/nonces, another
  invitation/challenge/verifier, and stale requests after same-ID reissue;
- prove all authentication/decryption failures are externally coarse and leave
  lifecycle, admission, MLS, replay, and outbox state unchanged;
- prove no capability, private key, plaintext, KeyPackage private material, or
  provider diagnostic reaches logs/errors; and
- retain crash/rollback evidence before any durable or networked claim.

## Confidence and limitations

High confidence in high-entropy PSK construction and pinned API feasibility
from context rejection, dated scan and interoperability. Medium confidence
in integration. Hosted verifier identity, durable deletion and cross-layer
transactions remained open. No audit here of AWS-LC or either implementation.
Withhold post-quantum, production, metadata-hiding, forward-secrecy,
anonymous-rendezvous, durable replay and host-compromise claims.

## Adopted decision and next gate

ADR 0014 accepted mode, suite, provider boundary, bindings and local schemas.
The original sequence retained invitation v2, protected v1, inner and endpoint
schemas, then provider-neutral `session-crypto-hpke` with AWS-LC. It called
for CSPRNG creation and RFC/cross-provider fixtures before read-only validation,
separating reservation, admission, MLS, outbox and network work.

Subsequent local evidence covers provider-owned invitation creation, vectors,
interoperability, negative context and automated stateful admission. Manual
approval, v2 lifecycle orchestration and durable state remained separate.
Keep hosted and network schemas distinct. Stop for URLs, ambient credentials,
generic extensions or rights beyond one Welcome deposit.

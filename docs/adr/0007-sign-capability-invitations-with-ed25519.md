# ADR 0007: Sign capability invitations with Ed25519

Status: accepted for the Phase 1 invitation contract; exception for
public cards proposed in [ADR 0043](0043-admit-a-guest-through-a-public-card.md), not in force

Date: 2026-08-16

## Context

ADR 0005 left invitation signing and domain separation open. Integrity, exact
fixtures and replay tests need reviewed signatures. A self-contained verifying
key requires channel authentication, out-of-band fingerprints or future
admission evidence to establish its owner.

## Decision

Sign version 1 capability invitations with plain RFC 8032 Ed25519. Pin
`ed25519-dalek` 3.0.0 in `session-protocol` with only `fast` and `zeroize`.
Disable generation, batch verification, PKCS#8, PEM, digest, legacy
compatibility and hazardous low-level APIs.

```text
"session-chat/signed-invitation/v1" || 0x00 || canonical_unsigned_invitation
```

The zero-terminated prefix binds purpose. The deterministic 11-field CBOR array
in `docs/specs/SIGNED_INVITATION_V1.md` binds protocol version, object type,
signature suite, admission mode, use policy, time interval, invitation ID, join
challenge, bearer capability and verifying key.

Require ADR 0005 decode/re-encode equality and `VerifyingKey::verify_strict` to
reject weak keys and both documented signature malleability classes. Higher
layers supply invitation-specific signing keys from an OS CSPRNG. Protocol owns
neither generation nor persistence.

## Alternatives considered

### Ed25519ph with the RFC 8032 context mechanism

Rejected. `ed25519-dalek` 3.0.0 requires `digest` for Ed25519ph contexts. Fixed
objects need no streaming or prehash dependencies. The prefix preserves plain
Ed25519 interoperability.

### A signature over the CBOR bytes without a domain label

Rejected. Accidental key reuse could authenticate identical bytes in another
context.

### A long-lived device or external-identity key

Rejected under ADR 0002 for cross-session linkability. Optional external
evidence binds fresh session material.

### HMAC with the bearer capability

Rejected. Any bearer could rewrite descriptors, conflating admission and inviter
authentication.

## Consequences

- One allowlisted suite yields stable bytes. New purposes need distinct labels
  and fixtures. Reject other suites pending reviewed contracts. Never silently
  downgrade.
- Never post secret bearer invitations publicly. Verification proves integrity
  and key possession alone, leaving GitHub identity, personhood, trust and
  channel authenticity unverified.
- Decide HPKE, admission binding, MLS, durable replay and storage separately.

## Sources reviewed

- [RFC 8032: Edwards-Curve Digital Signature Algorithm](https://www.rfc-editor.org/rfc/rfc8032.html)
- [`ed25519-dalek` 3.0.0 crate documentation](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/)
- [`VerifyingKey::verify_strict`](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/struct.VerifyingKey.html#method.verify_strict)
- [`ed25519-dalek` 3.0.0 feature flags](https://docs.rs/crate/ed25519-dalek/3.0.0/features)
- [`zeroize` 1.9.0 documentation](https://docs.rs/zeroize/1.9.0/zeroize/)

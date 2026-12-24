# ADR 0005: Use deterministic CBOR for v2 wire objects

Status: accepted for the Phase 1 protocol laboratory

Date: 2026-08-16

## Context

Attacker-controlled objects need unique bytes across signatures, storage, replay
IDs, transport and cross-implementation fixtures. Start with opaque envelopes.
Invitation signatures, HPKE and MLS remain separate P0 decisions.

## Decision

Implement version 1 using [RFC 8949 section
4.2.1](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1) core
deterministic encoding with the type-directed `minicbor` encoder/decoder pinned
to 2.3.0.

- Use fixed positional top-level arrays, definite arrays and byte strings,
  shortest integers and explicit allowlisted version and object type.
- Exclude maps, tags, floats, indefinite items and generic extensions.
- Bound input before decoding. Reject trailing bytes, incorrect field
  counts/types, oversized variable fields and any byte mismatch after decoding
  and re-encoding.

Signatures and content-derived identifiers must cover validated deterministic
bytes. Never sign diagnostic JSON. Ordinary and pretty Debug redact every
`OpaqueEnvelope` and transport `ReceivedEnvelope` field, including ciphertext,
IDs and expiry. Explicit encoding and byte access remain unchanged.

Upgrades must preserve wire fixtures and negative tests.

## Alternatives considered

### Postcard

Compact and stable but leaves canonicalization and schema evolution to
applications. Re-encoding checks help, yet standardized CBOR supports
cross-language implementations better.

### Ad hoc JSON

Diagnostics only. Signing requires additional canonicalization and
text-processing surface.

### Unrestricted CBOR

RFC 8949 representation choices permit serialization malleability.

## Consequences

Compact standard schemas require new versions for incompatible layouts. Bounded
re-encoding costs extra work but lets the first crate test opacity and parser
limits independently of crypto choices. Every language must enforce this
restricted profile and reproduce fixtures exactly.

## Sources reviewed

- [RFC 8949: Concise Binary Object Representation](https://www.rfc-editor.org/rfc/rfc8949.html)
- [`minicbor` 2.3.0 documentation](https://docs.rs/minicbor/2.3.0/minicbor/)
- [Postcard wire-format canonicalization behavior](https://postcard.jamesmunns.com/wire-format#canonicalization)

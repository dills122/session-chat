# ADR 0002: Bind admission evidence to session-scoped member keys

Status: accepted for the v2 design baseline

Date: 2026-08-16

## Context

MLS requires authenticated member keys. Reusing GitHub accounts, DIDs,
verifiable credentials or stable device identifiers enables cross-context
correlation.

## Decision

Generate a fresh session- or invitation-scoped key per join. Bind optional
external proofs to that key, invitation challenge, verifier and expiration.
Anonymous admission binds only capability possession and optional
manual/out-of-band approval to that key.

## Consequences

Anonymous cryptographic membership needs no external persona. MLS credentials
and envelopes need no global DID or provider ID. Verify credential holder and
invitation binding. Treat key changes as new device/admission events.
Multi-device and recovery need explicit future design.

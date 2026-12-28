# ADR 0009: Bind admission to the MLS KeyPackage actually added

Status: accepted for the Phase 1 admission contract; restart persistence
constrained by ADR 0023; exception for
public cards proposed in [ADR 0043](0043-admit-a-guest-through-a-public-card.md), not in force

Date: 2026-08-16

## Context

Separate checks let proof for key A authorize substitution of key B's valid MLS
KeyPackage. Session Chat must also authenticate the link between
`BasicCredential` identity bytes and signature key.

## Decision

The member key is the exact proposed KeyPackage leaf's authenticated signature
public key. Every proof and normalized `VerifiedAdmission` binds this tuple.

```text
invitation ID
invitation challenge
join request ID
canonical MLS KeyPackage reference
MLS protocol version and ciphersuite
credential type and session-scoped credential identity
leaf signature public key
intended verifier or realm
issue time and expiration time
admission-proof protocol version
```

Use only the RFC 9420 ciphersuite hash reference over canonical TLS
serialization. Before approval the inviter must parse with the selected MLS
provider, verify signature, lifetime, version, suite, credential type and
extensions, recompute the reference, extract leaf identity and signature key and
compare every value against signed admission context.

Opaque, privately constructed, non-cloneable `VerifiedAdmission` owns the tuple
and exact parsed verified KeyPackage. MLS Add must consume that one-shot value
directly. Forbid detached references, reconstruction and substitution.

Use fresh random opaque session-scoped `BasicCredential` identity without GitHub
subject, DID, email, permanent account or trust semantics. GitHub, credential,
capability and manual evidence authorize the full tuple.

## Required negative evidence

Automated tests must reject all of these cases before completion.

- Mismatched proof/package pairs, changed packages, unchanged identity with
  changed leaf key or vice versa.
- Wrong suite/version references and expired, unsupported, malformed or
  incorrectly signed packages.
- Replay across invitations, challenges, request IDs, realms or verifiers.

## Alternatives considered

### Bind only the leaf signature public key

Rejected. Identity, capabilities, lifetime, extensions and HPKE init key remain
substitutable.

### Bind only opaque credential identity bytes

Rejected. BasicCredential alone leaves the leaf key unbound.

### Treat successful KeyPackage validation as admission

Rejected. MLS authenticates group operations independently of identity,
capability, realm and human policy.

## Consequences

Join schemas and fixtures must explicitly carry this binding. Keep session
identity independent and ownership linear from evidence evaluation through Add.

## Implemented evidence

In memory, `admission-capability` requires private HPKE-open provenance. It
retains the opened invitation signature, independently verifies the exact
package with pinned MLS, checks canonical reference, `BasicCredential` identity
and leaf key, and reserves matching local v2 state. In the original headless flow,
only explicit simulated approval permitted the private non-`Clone`, non-`Debug`
provider value into MLS preparation. For subsequent interactive approval see
[ADR 0038](0038-interactive-fast-terminal.md). Substitution and rejection
leave replay unchanged.
Rejection, expiry, failure or abandonment releases in-memory reservations
without membership changes. Successful Add consumes the invitation.

SQLCipher and both headless paths atomically retain inviter MLS,
invitation/replay/approval shadows and Welcome outbox. ADR 0023 allows only
durable conflict/replay and approval-result shadows before membership. Restart
abandons lost provider values without serializing or reconstructing packages,
retaining replay. Committed recovery settles shadows without another Add.
Rollback anchor and production key custody remain absent.

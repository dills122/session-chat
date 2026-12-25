# ADR 0039: Preview GitHub targeting offline

Status: accepted for the headless example only

Date: 2026-12-24

## Decision

Keep the [preview](../IDENTITY_AND_ADMISSION.md#try-the-offline-preview) in
a Cargo example, outside Chat, Fast and admission libraries. A temporary
Ed25519 issuer signs two synthetic numeric subjects for one fixed invitation
and request. Both display the same name. The host pins the issuer, selects
the expected subject independently and verifies the signature strictly.

The example signs a versioned, domain-separated, fixed-width input covering
the subject and [ADR 0009 binding](0009-bind-admission-to-the-mls-key-package.md).
The host reconstructs that binding from the request and a freshly generated,
validated MLS KeyPackage. A simulated clock limits proofs to 60 seconds.
Failures leave the request pending. A match removes it before displaying
review, so a replay cannot reopen review.

## Limits

The example accepts no external input and defines no wire format. It cannot
approve, add a member or start a session. A live provider still needs
[bridge and OAuth decisions](../RESEARCH_BACKLOG.md#github-identity),
protected delivery and durable replay handling.

# ADR 0039: Preview GitHub targeting offline

Status: accepted for the headless example only

Date: 2026-12-24

## Decision

Keep the [preview](../IDENTITY_AND_ADMISSION.md#try-the-offline-preview) in
a Cargo example, outside Chat, Fast and admission libraries. Before offering
a choice, the example compares the request's verifier with the expected
Demo Host fixture. A match identifies only the simulated destination.
The guest view warns that the inviter is unverified. It lists the numeric
account ID, credential identity, public signing key and MLS KeyPackage
reference the host would see.
Only a complete `/share` line permits signing. A different verifier, any
other reply or an incomplete line stops the preview before proof creation.

After consent, a temporary Ed25519 issuer signs two synthetic numeric
subjects for one fixed invitation and request. Both display the same name.
The host pins the issuer, selects the expected subject independently and
verifies the signature strictly.

The example signs a versioned, domain-separated, fixed-width input covering
the subject and [ADR 0009 binding](0009-bind-admission-to-the-mls-key-package.md).
The host reconstructs that binding from the request and a freshly generated,
validated MLS KeyPackage. A simulated clock limits proofs to 60 seconds.
Failures leave the request pending. A match removes it before displaying
review, so a replay cannot reopen review.

The [signed admission laboratory](../IDENTITY_AND_ADMISSION.md#run-the-signed-admission-laboratory)
shares the example's synthetic issuer and proof input. Both stay in example
and test sources. The interactive preview remains separate.

## Limits

The example reads one bounded reply and accepts no credentials or external
invitations. It defines no wire format, contacts no service and cannot
approve, add a member or start a session. A live provider still needs
[bridge and OAuth decisions](../RESEARCH_BACKLOG.md#github-identity),
protected delivery and durable replay handling.

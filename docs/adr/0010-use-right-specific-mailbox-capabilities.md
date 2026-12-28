# ADR 0010: Use right-specific mailbox capabilities

Status: accepted; local Welcome and deterministic memory adapters implemented; exception for
public cards proposed in [ADR 0044](0044-require-tor-and-separate-mailboxes-per-direction.md), not in force

Date: 2026-08-16

## Context

The illustrative `EnvelopeTransport` reused `MailboxId` for send/receive and
acknowledged by `DeliveryId` alone. First-contact and rendezvous mailboxes need
distinct deposit, read, acknowledge/delete and rotation rights. Sharing
identifiers encourages ambient credentials or secrets leaking through logs and
sends.

## Decision

Transport and mailbox APIs use capability types scoped to one right:

```rust
struct DepositEndpoint { /* route + mailbox id + deposit authority */ }
struct ReceiveCapability { /* route + mailbox id + read authority */ }
struct AcknowledgementCapability { /* mailbox + delivery-scoped delete authority */ }
struct RotationCapability { /* mailbox continuity/rotation authority */ }

trait EnvelopeTransport {
    async fn send(
        &self,
        destination: &DepositEndpoint,
        envelope: OpaqueEnvelope,
    ) -> Result<DeliveryId>;

    async fn receive(
        &self,
        authority: &ReceiveCapability,
        cursor: Option<Cursor>,
    ) -> Result<Vec<ReceivedEnvelope>>;

    async fn acknowledge(
        &self,
        authority: &AcknowledgementCapability,
        delivery: DeliveryId,
    ) -> Result<()>;
}
```

Routing and secrets may separate further. Preserve typed rights. Share only
deposit endpoints with senders. Never derive rights from ambient credentials or
transport profiles, which select routing and privacy. Exclude secret-bearing
types from `Debug`, `Display`, generic error context and telemetry. Zeroize
where ownership permits. Publish invitations separately.

## Implemented evidence

`session-transport` generates three independent local Welcome authorities and
retains domain-separated commitments. Bound mailbox count, lifetime and one
opaque envelope. Retry exact deposits and acknowledgements idempotently. Reject
foreign, expired or competing authority without replacement. Approved joins
expose only authenticated deposit endpoints. Joiners keep receive and
acknowledgement rights. No rotation, durability, networking, anonymity or
production guarantee. Reusable and network schemas require separately typed
rotation and revocation.

The provider-neutral trait has right-specific associated types.
`transport-memory` uses generated secrets and retained commitments for bounded
headless tests. Its adapter-only delivery plan exercises drop, hold/release
reordering, duplicates, exact retry and acknowledgement without network or
privacy claims.

## Alternatives considered

### One mailbox URL or identifier for every operation

Rejected. A bearer super-capability impairs least authority and redaction.

### Adapter-owned ambient credentials

Rejected. They obscure authorization, hinder substitution and fragment leakage
controls.

### A generic capability byte string plus runtime permission enum

Rejected. Distinct types exclude unauthorized inputs at compile time.

## Consequences

- The memory transport must model rights even when it needs no network secret.
- Provider and rendezvous protocols must specify how each capability is issued,
  rotated, revoked, and serialized.
- Acknowledgement cannot be authorized by an untrusted `DeliveryId` alone.
- Logging and error tests must prove that capability bytes never appear.

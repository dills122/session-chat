# Session Chat 2.0 product definition

## Product thesis

> I know someone through an existing context. We need a temporary conversation
> without exchanging phone numbers, email addresses or permanent usernames.

Build a self-hostable way for two people to meet with external identities,
credentials, pseudonyms or no external persona. Avoid permanent accounts,
server-readable history and a durable social graph.

**Available for testing.** [Terminal chat](../apps/sessionctl/TERMINAL_BUILD.md)
uses a confidential invitation, independent code comparison, host approval
and one live Fast link. See the [RC9 evidence](evidence/rc9-mac-droplet.md).
Use disposable test data. The promises below are goals.

## Product promises

- Encrypt between admitted devices. Keep plaintext and group keys away
  from delivery services, including self-hosted operators.
- Show the inviter verified evidence. Copying a public targeted invitation
  grants neither a session key nor membership.
- Expire sessions and encrypted envelopes automatically.
- Let people choose identity and network privacy separately. Fail closed
  when a Private transport is unavailable.

Account control cannot establish trust. Recipients may save plaintext.
Metadata exposure varies by transport.

## Primary workflows

### Targeted GitHub invitation

1. Alice targets a GitHub account and posts a signed expiring invitation
   in an issue, pull request, discussion, profile or other channel.
2. Bob proves account control for this invitation. Bind the
   [full ADR 0009 tuple](adr/0009-bind-admission-to-the-mls-key-package.md)
   including the canonical KeyPackage reference, session credential, leaf
   signature key, MLS version and suite, and join-request ID.
3. Alice reviews the account, proof time and device fingerprint. Accounts can
   be compromised. After approval, add Bob to MLS and send encrypted Welcome.

### Anonymous capability invitation

Alice shares an expiring high-entropy secret confidentially. Bob proves
possession with a fresh session key without contacting an identity provider.
Alice can compare fingerprints out of band before approving. Both use the
same MLS protocol. Anonymous here means no external persona. Members still
need cryptographic keys.

### Credential-based invitation

Request a verifiable presentation such as incident-response team membership
or a credential from example.org. Policy determines trusted issuers and
claims. Self-assertion alone conveys no trust.

### GitHub identity over a mixnet

Peers disclose GitHub identities to each other. A mixnet aims to limit IP
and traffic correlation while participants remain identified.

## User-visible profiles

The terminal currently offers invitation-only Fast. The other profiles
are design goals. The UI should explain what each choice exposes.

| Profile | Admission | Delivery | Intended guarantee |
| --- | --- | --- | --- |
| Invitation only · Fast | Confidential file and host approval | Live Iroh link | No account required. Identity stays unverified. Peers and services may observe addresses and timing. |
| GitHub Fast | Targeted GitHub proof and approval | Direct or encrypted relay | Strong content security with low latency |
| GitHub Private | Targeted GitHub proof and approval | Mixnet | Identified participants with stronger network-metadata protection |
| Credential Private | Trusted credential and approval | Mixnet | Policy-based admission with stronger network-metadata protection |
| Anonymous Private | Secret capability and approval | Mixnet | No external identity and stronger network-metadata protection |

Deployment policy may disable profiles, identity providers, or transports. A
session may only select a profile allowed by its realm.

## Invitation modes

| Mode | Publicly postable | Admission rule |
| --- | ---: | --- |
| Targeted | Yes | Expected external identity or credential plus approval |
| Verified request | Yes | Any accepted identity or credential may request; inviter approves |
| Secret capability | No | Possession of an unguessable, expiring capability permits a request |
| Anonymous request | Risky | Anyone may request; requires abuse controls and explicit approval |

A URL fragment can carry an invitation descriptor so a normal landing-page
request does not send that descriptor to the web server. The descriptor still
must be signed, versioned, expiring, and safe to disclose according to its
invitation mode.

### Optional first-contact provider

Session Chat may operate a Session Post Office so the invitation itself does
not have to be delivered through GitHub, email, or another messenger. An
invitation directory maps a verified address or unguessable receive code to a
rotating receive bundle. A separately deployable sealed mailbox stores only
fixed-size encrypted invitations.

This is an optional delivery convenience, not an account system or membership
authority. Ordinary directory lookup exposes the target address to the
directory. Private profiles must use a privacy-partitioned or mixnet lookup and
state the remaining operator-collusion assumptions. See the
[sealed invitation provider spike](spikes/SEALED_INVITATION_PROVIDER.md).

## Ephemerality

"Ephemeral" should mean:

- Relay and mailbox ciphertexts have enforced TTLs.
- Invitations expire and can be consumed or revoked.
- Clients can destroy session and invitation keys.
- Removed members cannot derive later MLS epochs.
- Local encrypted history can be disabled or automatically deleted.
- The service holds no server-side plaintext transcript.

It cannot guarantee that a participant did not copy plaintext, take a
screenshot, photograph a display, export a transcript, or run a compromised
client. Product language should promise deletion of Session Chat's own retained
copies and cryptographic access, not impossible control over recipient devices.

## Delivery milestones

### Phase 1 protocol laboratory

The [completed headless flow](evidence/phase1-closeout.md) uses two MLS
clients, deterministic memory delivery, secret capability and simulated
approval. It tests invitations, admission, membership, replay, removal and
expiry without external identity, network service or desktop dependencies.

### Early UX-validation prototype

Keep the terminal simple. Use fixtures or the headless core with representative
users before choosing a desktop framework or completing network services.
Check that people understand GitHub, credential, capability and manual
evidence, why approval still matters, fingerprints and key changes, Fast
versus Private availability and metadata, and when to reject, retry or close.
Usability evidence cannot authorize a join or prove deployment security.

### First user-testable product slice

- Deliver one desktop workflow on macOS, Windows and Linux. ADR 0018 gates
  shell, storage, vault, deep links, updates and packaging together. Evaluate
  Tauri around Rust and select shell and UI in a dedicated ADR. Angular
  remains optional.
- Store device material locally and use session-scoped keys. Require explicit
  approval for targeted GitHub and provider-free capability admission.
- Support two-person MLS text, Fast direct/relay transport, encrypted offline
  rendezvous, configurable expiry and Docker Compose self-hosting.

Mixnets, verifiable credentials and larger groups remain experimental design
work. Defer voice/video, public discovery, permanent names or social graph,
contact sync, attachments, multi-device sync, cross-realm federation and
anonymous public rooms. Never guarantee recipient-side deletion.

### Initial security-focused release

The first release that makes security-focused product claims additionally
requires the Phase 7 hardening gates, durable rollback-resistant state,
release/update provenance, external protocol and implementation review, and
published operational limits. A successful user-testable slice alone is not
that release.

## Success criteria

The architecture is successful when the same encrypted session core can run
once with GitHub admission and fast transport, and again with capability
admission and mixnet transport, without changing MLS, message formats, or the
session state machine.

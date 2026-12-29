# Session Chat 2.0 product definition

## Product thesis

> I know someone through an existing context, or someone posted a way to reach
> them. We need a temporary conversation without exchanging phone numbers, email
> addresses or permanent usernames.

Build a self-hostable way for two people to meet with external identities,
credentials, pseudonyms or no external persona. Avoid permanent accounts,
server-readable history and a durable social graph.

**Platform goal.** Independent clients should be able to exchange messages
and swap compatible service providers without inheriting a particular
interface, central account, mailbox operator or identity provider. A person
or group may host just one role. Every supported configuration must preserve
end-to-end encryption, explicit admission and the selected privacy policy.

**First use case.** A reporter and a source with a trusted introduction want
to clarify one fact without creating a permanent contact. A maintainer and
a researcher may need the same separation. Test whether it is worth leaving
their existing channel. A session cannot promise a filing receipt, a future
reply or deletion of a recipient’s copy.

**Next use case.** [Public card chat](#public-card-chat) would let a stranger write
to someone who posted a card. The design is approved. Nothing is built.

**Available for testing.** [Terminal chat](../apps/sessionctl/TERMINAL_BUILD.md)
uses a confidential invitation, independent code comparison, host approval
and one live Fast link. See [tested builds and limits](ROADMAP_V2.md#terminal-and-release-status).
Use disposable test data. The promises below are goals.

## Product promises

- Encrypt between admitted devices. Keep plaintext and group keys away
  from delivery services, including self-hosted operators.
- Show the inviter verified evidence. Copying a public targeted invitation
  grants neither a session key nor membership.
- Expire sessions and encrypted envelopes automatically.
- Let people choose identity and network privacy separately. Fail closed
  when a Private transport is unavailable.

A public card brings no evidence about the guest, and the app must say so.
Account control cannot establish trust. Recipients may save plaintext.
Metadata exposure varies by transport.

## Primary workflows

These are design targets. The live terminal supports only private
capability handoff. It requires independent comparison before approval.
The first [headless cases](plans/FIRST_CONTACT_VALIDATION.md) exercise
that flow. A public invitation needs a separate safe format. The first one is
[proposed for public cards](specs/PUBLIC_CARD_V1.md) and not in force.

### Public card chat

The project owner approved this [design](plans/PUBLIC_CARD_CHAT.md) on 2026-12-28.
Nothing is built. Nobody outside the project has reviewed it. The joining and
vouching parts wait for that review.

**Who it is for.** Anyone who wants a private chat that ends. Two demanding cases
come first. In both, one side can be checked and the other stays unnamed.

- A stranger writes to a journalist who posted a card.
- An outside agency posts a card so that a whistleblower can talk with it.

**How it starts.** The host posts a card, which holds no secret. The guest's app
fetches it through Tor, says who vouches for it, and locks a first message to it.
The host reads the message later and accepts or ignores it. There is no private
invitation, second channel or code to compare.

**Who vouches.** The website that serves the card always does. A full address makes a
false card much harder if the guest got it from somewhere they trust other than that
website. So does a current signed list that names this address. A thief of the host's
keys passes both, until the guest's app sees that the host cancelled them. Trust authorities stay in scope as
publishers of such lists. The app names who vouched. It never says who a person is.
**With only a website vouching, that website can swap the card and read the chat.**

**What it does not do.** It is a chat. It does not deliver documents, and it does not
handle tips or file reports. It is not a service to sign up to, and not a directory of
people. It does not claim to make anyone anonymous. The first version needs the guest
to keep the app open until the host replies.

GitHub invitations, wallets and credentials come after it.

### Checking the recipient

An unnamed guest may need assurance about the host. Test whether an
independently trusted organization authorizes the expected endpoint
before contact and the actual group creator before conversation. A desk
role alone cannot establish a named reporter. [Recipient verification](research/RECIPIENT_AUTHENTICATION.md)
is open research. The terminal cannot establish either claim. A public card would
show only that a named voucher ties a key to an address.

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
For the current terminal, Alice compares the pending request code with
Bob independently before approval. The code is not a second secret. Both use the
same MLS protocol. Anonymous here means no external persona. Members still
need cryptographic keys.

### Credential-based invitation

Request a verifiable presentation such as incident-response team membership
or a credential from example.org. Policy determines trusted issuers and
claims. Self-assertion alone conveys no trust.

### GitHub identity over a mixnet

In a proposed mutual-proof flow, peers would disclose GitHub identities to
each other. A targeted guest proof alone establishes no host identity.
A mixnet aims to limit IP and traffic correlation while participants remain identified.

## User-visible profiles

Each client should state what identity it discloses, which network it
uses and why a connection may be refused. The live terminal experiment
covers the first row. The remaining combinations are proposals.

| Profile | Admission | Delivery | Intended guarantee |
| --- | --- | --- | --- |
| Invitation only · Fast | Secret capability and explicit approval | Live Fast link | Experimental account-free chat. Addresses and timing may be visible. |
| GitHub Fast | Targeted GitHub proof and approval | Direct or encrypted relay | Strong content security with low latency |
| GitHub Private | Targeted GitHub proof and approval | Mixnet | Verified guest account and intended reduction of network metadata |
| Credential Private | Trusted credential and approval | Mixnet | Policy-based admission with stronger network-metadata protection |
| Anonymous Private | Secret capability and approval | Mixnet | No external identity and stronger network-metadata protection |
| Public card | Posted card and approval | Tor, to one mailbox for each reader | Mailboxes cannot read the chat, but a website that alone vouches for the card could. The app gives neither a network address. Timing may still be matched. |

Deployment policy may disable profiles, identity providers, or transports. A
session may only select a profile allowed by its realm.

## Invitation modes

These are design options. No current chat invitation is safe to post publicly.

| Mode | Publicly postable | Admission rule |
| --- | ---: | --- |
| Targeted | Yes | Expected external identity or credential plus approval |
| Verified request | Yes | Any accepted identity or credential may request; inviter approves |
| Secret capability | No | Possession of an unguessable, expiring capability permits a request |
| Anonymous request | Risky | Anyone may request; requires abuse controls and explicit approval |
| Public card, [proposed](adr/0043-admit-a-guest-through-a-public-card.md) | Yes | An anonymous request to a signed card. The card holds no secret. A person approves each request. A flood can still block real people. |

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
- Secret invitations expire and can be consumed or revoked. A public card also expires,
  but it is not used up, and its file cannot be recalled before its end. The host can destroy
  its key early. Guests are not told.
- Clients can destroy session and invitation keys.
- Removed members cannot derive later MLS epochs.
- Local encrypted history can be disabled or automatically deleted.
- The service holds no server-side plaintext transcript.

It cannot guarantee that a participant did not copy plaintext, take a
screenshot, photograph a display, export a transcript, or run a compromised
client. Product language should promise deletion of Session Chat's own retained
copies and cryptographic access, not impossible control over recipient devices.

For public cards, how long a mailbox keeps a locked message is only its operator's
promise. The app can ask for deletion and must not say that the message is gone.

## Delivery milestones

### Phase 1 protocol laboratory

The [completed headless flow](evidence/phase1-closeout.md) uses two MLS
clients, deterministic memory delivery, secret capability and simulated
approval. It tests invitations, admission, membership, replay, removal and
expiry without external identity, network service or desktop dependencies.

### Platform validation

Use the [headless plan](plans/FIRST_CONTACT_VALIDATION.md) and existing
clients to check who may act, what changes on refusal and what survives
restart. Keep later usability research separate. With synthetic cases,
check whether people understand approval, changing keys, account disclosure
and network exposure before selecting a desktop framework or completing
network services. A successful protocol run cannot answer those questions.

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

Test each kind of independence separately.

- Change the client implementation while holding the protocol version and
  fixtures fixed. Both sides must agree on membership, rejection and expiry.
- Change admission or transport while keeping the shared MLS protocol.
  Exercise both provider-free and account-based admission across approved
  delivery profiles, including refusal when a profile is unavailable.
- Change one service operator for a fresh session. Reissue only the rights
  needed for that service. Unrelated trust and admission rules must hold.
- For public cards, run the same chat with both people on SimpleX, both on Nostr,
  and one on each. The card, encryption and chat rules must not change.

These are future demonstration criteria. Two instances of the same client
cannot by themselves establish interoperability.

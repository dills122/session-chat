# ADR 0044: Require Tor and separate mailboxes per direction

Status: proposed, not in force

Date: 2026-12-28

## Context

[Public card chat](../plans/PUBLIC_CARD_CHAT.md) lets two people talk through
mailboxes on networks that already run. The first two are SimpleX and Nostr. A
**mailbox** is a server that holds locked messages until they are collected.

**Tor** passes a connection through several relays, so the server at the far end
does not get your network address. An **adapter** is the part of our program that
speaks to one kind of mailbox network. A **profile** is the fixed set of rules a
chat uses to connect.

The [transport contract](../specs/TRANSPORT_ABSTRACTION_V1.md) was written before
we looked closely at real networks. Three of its rules
[do not fit](../MAILBOX_LESSONS.md#where-our-mailbox-interface-does-not-fit).

What this record says about SimpleX and Nostr comes from the projects' own
documents and source. We have not tested it. Labels such as F1 and W1 are row
numbers in our [mailbox lessons](../MAILBOX_LESSONS.md).

## Proposed decision

These rules apply only to the public card profile.

1. **Tor is required, with no fallback.** Both people use it for every
   connection, including the website and name lookup. If Tor fails, the app stops
   and says so. It never connects directly. It makes no connection at all before the person
   has [agreed once to use Tor](../specs/PUBLIC_CARD_V1.md#agreeing-to-use-tor). This applies
   [ADR 0003](0003-private-transport-fails-closed.md).
2. **One component opens every connection.** Adapters ask it for one. No library
   may open its own. Each fetch and each mailbox gets a separate connection and a
   separate Tor circuit, which is one route through the relays. The app only
   connects out. It does not host.
3. **Each direction of a chat may use a different network.** Each person reads
   from their own mailbox for the chat and drops messages in the other person's.
   A running chat may therefore bind two adapters, one for each of its two
   mailboxes. An adapter is bound before its first connection. A chat's network
   path and mailboxes stay the same until it ends. The guest's mailbox must be of
   a kind that the card lists, because the host's app has shown that it can use
   that kind. So a guest cannot bring in a network that the card does not list.
   The host's mailbox must be of the kind of the guest's mailbox, or of the card's
   mailbox that the guest wrote to. The guest's app has shown that it can use both.
   So two people can use different networks only if the card lists both. The host chooses
   the server. The app proposes one that is not on the card, because a server on the card
   already knows whose card it is.
4. **A card's mailbox is separate.** It has its own binding, which does not count
   towards those two.
5. **One request belongs to one mailbox on the card.** A request is one first
   message. A retry sends the same bytes to that same mailbox and nowhere else.
   What the person may do next depends on the mailbox's reply:
   - **A clear "refused" or "full".** The mailbox says that it kept nothing. The
     person may write a new request to another mailbox on the card. A new request
     has a new request ID, KeyPackage, chat mailbox, reply key (the key that the
     answer is locked to) and locked bytes. The app never does this by itself.
   - **No clear reply.** The app offers only a retry to the same mailbox. Giving up
     and writing a new request is a separate choice. The app first warns that the
     host may then see two messages.

   The first message is locked for the mailbox that the person chose. A copy in
   another mailbox does not open
   ([ADR 0043](0043-admit-a-guest-through-a-public-card.md#repeats-and-restarts)).
6. **Each adapter declares five facts about its mailboxes.** The app shows them in
   plain words before a mailbox is chosen.

| Fact | SimpleX | Nostr |
| --- | --- | --- |
| Deletes one message after pickup | Its rules say yes | Only if the relay supports the request |
| Erases a whole mailbox | On request. Some records may stay for a time. | Only if the relay supports the request |
| Holds an unread message | 21 days by default. The operator can change it. | Not promised |
| Who can copy the locked message | The server | Possibly anyone, unless the relay limits reading |
| Terms to accept | Yes, on the preset servers | Depends on the relay |

These facts are the operator's promises, not proof. An adapter that cannot do
something says so. It must not return success. The app may say that it asked for
deletion. It must not say that the message is gone.

## Existing rules this changes

Each change applies to this profile only.

| Rule today | Under this profile | Why |
| --- | --- | --- |
| [One adapter.](../specs/TRANSPORT_ABSTRACTION_V1.md#profile-bound-delivery-runtime) The runtime binds a profile to "one adapter or to one explicitly reviewed composite adapter". | One adapter for each mailbox. That is up to two for a running chat. Each card mailbox in use has its own. | The two people may choose different networks (F6) |
| [The mailbox refuses conflicts.](../specs/TRANSPORT_ABSTRACTION_V1.md#deposit-idempotency) Reusing an ID with different bytes "MUST produce a conflict". | The receiving app finds and refuses the conflict. The mailbox need not. | Neither network checks this (F5) |
| [Separate rights.](../specs/TRANSPORT_ABSTRACTION_V1.md#acknowledgement) The right to read alone "MUST NOT authorize deletion". Every provider must [prevent one right from giving another](../specs/TRANSPORT_ABSTRACTION_V1.md#delivery-interfaces). [SEC-003](../SECURITY_INVARIANTS.md#sec-003--authority-stays-within-its-scope) says transport "must distinguish deposit, receive and acknowledgement". | The adapter declares which rights the network really separates. Where one key both reads and deletes, the app treats them as one power. | On SimpleX one key does both. Nostr's rights differ again (F1). |

**What does not bend:** the right to drop off never lets anyone read. On Nostr
the app uses only relays that refuse to show a mailbox to strangers, and it tests
that by trying to read without logging in.

Three parts of the contract follow from these changes:

- The [shared tests](../specs/TRANSPORT_ABSTRACTION_V1.md#common-tests) require a
  conflict from the mailbox and refusal of a wrong right. For this profile the
  first test moves to the receiving app. The second covers the rights that the
  network separates.
- The contract says services [also enforce expiry](../specs/TRANSPORT_ABSTRACTION_V1.md#expiration).
  A Nostr relay may keep an expired message
  ([W1](../MAILBOX_LESSONS.md#warnings-the-app-must-show-or-act-on)). The app's own
  check, already required there, is the one that counts.
- An adapter's [declaration](../specs/TRANSPORT_ABSTRACTION_V1.md#adapter-declaration-and-binding)
  gains the five facts. The contract also has no way to ask a mailbox to close.
  The adapter groundwork must add one.

The contract allows [two ways to control connections](../specs/TRANSPORT_ABSTRACTION_V1.md#network-authority-and-isolation).
This profile uses the first, one component that grants each connection. It does
not use the second, a separate process for a library that opens its own.

The contract [cannot be weakened](../specs/TRANSPORT_ABSTRACTION_V1.md#versioning-and-compatibility)
without updating [ADR 0010](0010-use-right-specific-mailbox-capabilities.md) or
replacing [ADR 0015](0015-bind-transport-adapters-to-versioned-profiles.md). If
this is accepted, these change together: the contract, ADR 0010, ADR 0015 and
SEC-003.

## Rules that stay

- The app never tries one adapter after another until one works. In a chat, two
  adapters serve two directions. They are not two paths for one message.
- A retry never changes operator, as the
  [project rules](../../AGENTS.md#security-requirements) and
  [SEC-007](../SECURITY_INVARIANTS.md#sec-007--privacy-policy-cannot-silently-weaken)
  require.
- Locked bytes are identical through every adapter.
- Messages may be lost, late, repeated or out of order. The app checks for this
  and never relies on the mailbox.
- Packet captures must show that the program connects only to Tor. An adapter's
  own report is not enough.
- Every other profile keeps today's contract unchanged. RC10, the current release
  candidate, does not use Tor and does not change.

## Consequences and limits

- **This does not make anyone anonymous.** Someone watching both ends may match
  timing. A network or provider may see that Tor is in use, and some countries
  block it. The app says so and asks before its first connection, and saves the answer.
- **Tor's own files stay on the computer,** also a guest's. They show that the app used Tor, and
  about when. New entry relays at every start would be worse. The
  [format specification](../specs/PUBLIC_CARD_V1.md#what-is-saved) says what they hold.
- **A wrong clock can stop Tor,** because its directory is accepted only near its own dates.
- A mailbox operator sees times and a fixed message size. The operator of a card's
  mailbox also sees whose card it is. Either can hide the newest messages without
  the two people knowing.
- A chat depends on two mailboxes. If one stops, messages in that direction stop.
  The app does not move them elsewhere.
- Separate connections cost more circuits and more waiting. One shared connection
  would tell an operator that two mailboxes belong together (W8).
- Each app must be able to drop off on the network the other person reads from.
  Which networks a client must support stays open until the
  [network test](../plans/PUBLIC_CARD_NETWORK_TEST.md) reports.
- The [format specification](../specs/PUBLIC_CARD_V1.md#transport-profile) names this
  profile `session-chat.transport.public-card.v1`. The name is proposed too. This record
  turns on none of the contract's
  [reserved profile names](../specs/TRANSPORT_ABSTRACTION_V1.md#stable-profile-identity-versus-adapter-identity).

## Alternatives considered

- **Fall back to a direct connection.** It would expose network addresses exactly
  when something is wrong. ADR 0003 already forbids it.
- **One network for the whole chat.** Less work. It would not show that the parts
  can be swapped, and both people would have to agree on a network first.
- **Build our own mailbox first.** We would be its only operator, and we would be
  guessing at what it needs.
- **Call the pair a composite adapter.** The contract allows a reviewed one. That
  would hide which network carries which direction, and people need to see it.
- **Keep the mailbox rules and have adapters imitate them.** An adapter would then
  report a refusal or a separation that the network does not provide.

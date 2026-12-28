# ADR 0043: Admit a guest through a public card

Status: proposed, not in force

Date: 2026-12-28

## Context

Today a chat starts with a secret invitation. The host passes it over a private
channel. Before approving, the host compares a short code with the guest over a
separate trusted channel. A stranger who only has a posted address can do
neither. [Public card chat](../plans/PUBLIC_CARD_CHAT.md) is the approved design
for that case.

A **contact card** is a small signed file that anyone may read. It holds an
address, a signing key, a key for locking first messages, up to four mailbox
addresses, and start and end times. A **mailbox** is a server that holds locked
messages until they are collected. The card holds no secret.

## Proposed decision

Add **admission mode 2, "public card"**. The admission mode is the number that
says how a guest may ask to join. Mode 1, the secret invitation, does not
change. Mode 2 never appears in a secret invitation.

A guest locks a first message to the card's key. The message includes a new
**KeyPackage**, a one-use set of public keys that lets the host add the guest to a
chat under MLS, the group encryption standard we use. The host reads the message
and accepts or ignores it. Ignoring sends nothing.

### What replaces the handoff and the comparison

| Secret invitation | Public card | What is lost |
| --- | --- | --- |
| **Confidential handoff.** Only the guest gets the invitation, from someone the guest can recognize. | **A checked card.** There is no secret to hide. The guest's app checks the card's signature, address and dates, and names who vouches for it. | The guest relies on whoever vouched. |
| **Code comparison.** It helps the host match a request to the person they are talking to. | **A signed statement.** It shows the guest that the card's key accepted this exact request and made this exact chat. | The host cannot tell who is asking. Nothing in a first message proves who sent it. |
| **Explicit approval** | **Explicit approval.** A person accepts one request. The app adds that request's exact KeyPackage once. | Nothing |

The statement is signed by the card's signing key. It covers a version label,
the end time, the host's mailbox for this chat, the group ID and epoch (the
group's version number), both members' keys, and fingerprints of the exact card,
the exact locked first message and the Welcome. The **Welcome** is the MLS
message that lets the guest join.

The guest's app ignores any answer that does not unlock or lacks a valid
statement. Only then does it open the Welcome, which uses its one join attempt
under [ADR 0033](0033-make-transient-mls-identities-one-shot.md). It then
compares the group with the statement. A mismatch ends the attempt.

Each request gets at most one answer. A retry sends the same bytes. People who
can compare a code may still do so as an extra.

### Who vouches for a card

| Method | What it proves | What it does not prove |
| --- | --- | --- |
| **Website** (always) | The site published this card | That the site is honest, was not hacked, or is the site the guest meant |
| **Full address** | The card's signing key matches the part after `#`, which is 120 bits of the key's fingerprint | That the guest got the address from an honest place |
| **Signed list** | A named group confirms that this key belongs to this address | That the group is right or was not hacked |

**With only a website vouching, that website can swap the card and read the
chat.** So can anyone who hacks it. The app must say this before the guest
writes a message.

Both apps also fetch the card again over separate connections and warn or
refuse if the copies differ. That makes a swap harder. It does not prove that
the site is honest.

The app names who vouched. It never claims to know who the host is. The first
list is a test list that we publish for invented sites. The project owner
chooses a real group later.

## Existing rules this changes

Each change applies to mode 2 only.

| Rule today | Where | Under mode 2 |
| --- | --- | --- |
| Hand over the invitation confidentially, from an authenticated sender | [Project rules](../../AGENTS.md#security-requirements), [ADR 0024](0024-use-iroh-for-the-fast-online-link.md), [ADR 0038](0038-interactive-fast-terminal.md#single-file-handoff-rc7) | Does not apply. The card is public. |
| Never publish capabilities, meaning secrets or rights that let the holder act | [Project rules](../../AGENTS.md#security-requirements), [ADR 0007](0007-sign-capability-invitations-with-ed25519.md#consequences) | A card publishes one right on purpose: to drop off a message. It gives no right to read, delete or join. |
| Compare the pending request over a separate channel before approving | [Project rules](../../AGENTS.md#security-requirements), [ADR 0038](0038-interactive-fast-terminal.md#host-approval) | Optional |
| Lock a join request with a mode of HPKE, the public-key locking standard, that needs the invitation's secret. Replace the decision before using another mode or granting more than one local Welcome deposit. | [ADR 0014](0014-use-hpke-psk-and-a-local-welcome-deposit-for-phase-1.md#upgrade-and-removal-conditions) | There is no secret, so locking uses HPKE base mode, which needs only the reader's public key. Each person gives the other the right to drop off messages for the whole chat. |
| Bind a request to an invitation ID and its challenge | [ADR 0009](0009-bind-admission-to-the-mls-key-package.md#decision) | It names the exact card and carries its own request ID. The host refuses a request ID or KeyPackage it has seen since the card's key was made. |
| Use up an invitation when a member joins. Reuse needs explicit counters and policy. | [ADR 0008](0008-use-an-inviter-owned-transactional-invitation-lifecycle.md#consequences) | A card is not used up. Each request is, and it leads to at most one chat. |
| Sign with a key made for one invitation, not a long-lived one | [ADR 0007](0007-sign-capability-invitations-with-ed25519.md#a-long-lived-device-or-external-identity-key) | The card's signing key stays when a card is renewed, so full addresses and lists keep working. It is never a member's key inside a chat. |

## Rules that stay

- **Secret invitations keep both the confidential handoff and the code
  comparison.** RC10, the current release candidate, does not change.
- Only MLS grants membership. Each chat uses new member keys
  ([ADR 0002](0002-session-scoped-member-keys.md)).
- One answer belongs to one live review
  ([ADR 0022](0022-use-a-provider-neutral-approval-context.md#amendment-bind-one-answer-to-one-live-review)).
  That record covers secret invitations only and asks for separate reviewed
  evidence before another method may be approved. Mode 2 has none yet.
- The host checks the KeyPackage itself as ADR 0009 requires. The maximum
  lifetime is decided separately in
  [ADR 0045](0045-allow-longer-key-packages-for-public-cards.md).

## Consequences and limits

- **No code for vouching or joining may be written until someone outside the
  project reviews the handshake.** It is new, although its parts are standard.
  The [format specification](../plans/PUBLIC_CARD_FORMATS.md) and a formal model
  come first.
- Approval, locking and storage work only with a secret invitation today. Mode 2
  needs new code for each.
- A lookalike site can publish its own valid card. Only a trusted list helps, and
  only if the guest notices that it is missing.
- If the card's signing key is stolen, a swapped card signed with it still
  matches the full address and the list.
- The signing key links the host's cards to each other. A guest who keeps the
  statement can show others that this card's key accepted that chat.
- The key that opens first messages lives up to 21 days: 14 for the card and 7
  for late messages. Until it is destroyed, someone who takes the host's device
  and its passphrase could open first messages they had recorded.
- Anyone can write to a public card. A determined flood can still block real
  people.

## Alternatives considered

- **Keep requiring a secret invitation and a comparison.** People who already
  have a private channel and a second one do not need us.
- **Refuse a card that only a website vouches for.** Safer, but a short address
  would not work until a real list exists. The design warns instead.
- **Treat a code comparison as proof of identity.** It never was. It helps match
  a request ([ADR 0038](0038-interactive-fast-terminal.md#host-approval)).
- **Publish a secret invitation.** Anyone could use it, and the first person to
  join would lock out the rest.

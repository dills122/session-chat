# Request for review: starting a chat from a public card

Status: draft for the project owner to send. The handshake is proposed, not in force.

Repository: **[OWNER: link]**. Commit to review: **[OWNER: full hash]**.

## What it is

Session Chat is an open-source Rust project for temporary, end-to-end encrypted chats
between two people. We want a review of a new way to start one. The host is named and can
be checked, such as a journalist or an outside agency, and posts a small signed file, the
card. A guest who gives no name uses it to write while the host is offline. It is only a
chat. It does not handle documents, tips or reports.

## The handshake

It joins standard parts in a new way: Ed25519, HPKE base mode (X25519, HKDF-SHA256,
AES-128-GCM) and a two-person MLS group. Mailboxes are untrusted servers that hold sealed
messages, at first on SimpleX and Nostr, reached through Tor.

1. **Card.** Holds a long-lived signing key, an opening key for first messages, up to four
   mailbox addresses and dates. The signing key signs it.
2. **Check.** The guest fetches it from the host's website. With a **short address**, only
   the website vouches for it. A **full address** adds 120 bits of the signing key's
   fingerprint. A signed list can vouch too.
3. **First message.** Sealed to the opening key, with the card and the mailbox in `info`.
   Holds the text, a request ID, a one-use MLS KeyPackage, a reply key and the guest's
   mailbox.
4. **Answer.** A person accepts. The host makes a new group and adds that KeyPackage once.
   The Welcome and a statement, signed by the signing key, go back sealed to the reply key.
5. **Join.** The guest checks the statement, opens the Welcome and compares the group.

## What to read

About 11,000 words, and no code.

| Page | Read | Skip |
| --- | --- | --- |
| 1. [Design](PUBLIC_CARD_CHAT.md) | "Who vouches for a card", "How a chat starts": 600 words | The rest |
| 2. [Specification](../specs/PUBLIC_CARD_V1.md) | Handshake, encoding, locked object, objects, "Who vouches", MLS rules, checks, hostile parties, open items: 7,500 words | The rest. "Time", 1,500 words, helps with question 5. |
| 3. [Model](../models/public-card/README.md) | "Results" to "What each result rests on", and "What the model leaves out": 2,600 words | The rest |
| 4. [Decision record](../adr/0043-admit-a-guest-through-a-public-card.md) | Optional, for our reasons: 2,400 words | |

## What was done, and what it rests on

A ProVerif model covers the main handshake with ideal cryptography.

| Case | Result |
| --- | --- |
| Honest website | First message and chat stay secret. The guest joins only the card owner's chat. |
| Hostile website, full address | The same |
| Hostile website, short address | **Attack found.** The website swaps the card and reads everything. |
| Stolen opening key, honest website, short address | The thief reads first messages. It can also write to the host in a guest's place and read that chat. The guest still joins only the owner's chat, which the thief cannot read. |

- "One request, one chat" is **assumed**, not shown.
- The statement's signature decides a result only with a stolen opening key, or when the
  check of the card's signature is removed as well. Otherwise the results rest on the first
  message staying private.
- Time, signed lists, MLS's own details and theft of the signing key are not modelled.
- Only the project's own AI agents have checked this work. That is not a review.

## Five questions

1. **Is the statement complete?** See its [fields](../specs/PUBLIC_CARD_V1.md#acceptance-statement-type-10)
   and the [guest's checks](../specs/PUBLIC_CARD_V1.md#guest-checks-an-answer). We think so.
   It covers the guest's mailbox and reply key only through the first message's digest.
2. **Can a mailbox or website do more than we say?** See
   [our list](../specs/PUBLIC_CARD_V1.md#what-a-hostile-party-can-do). We think not, but we
   did not model what timing shows them.
3. **Is it acceptable to use one opening key for up to 21 days?** A card lasts 14 days,
   and late messages get 7 more. See the [limits](../adr/0043-admit-a-guest-through-a-public-card.md#consequences-and-limits)
   and the [stolen key runs](../models/public-card/README.md#a-stolen-opening-key-the-evidence-for-r4).
   We think so, because the host may be away for days. We have not compared it with one-use
   keys.
4. **Is the [warning](../specs/PUBLIC_CARD_V1.md#who-vouches) for a short address honest
   enough?** "Only the website vouches for this card. Whoever controls the website could swap
   the card and read this chat. A full address, with the part after #, protects against
   that." We think it is true but may say too little: the website could also answer as the
   host.
5. **What did we not ask?** We would look first where the
   [model stops](../models/public-card/README.md#what-the-model-leaves-out): clocks, saved
   records and real MLS.

## Also open

The owner has yet to decide the first two.

- A chat can last for weeks without a key update, so a copied chat state reads everything
  after it.
- A card cannot be withdrawn before its end.
- One opening key serves all first messages to a card for up to 21 days, so its theft opens
  recorded ones.
- Time rests on the host's own clock. Whoever controls it controls the host's time limits.
- About 200 valid messages stop all of a host's cards until a person clears them.

## What the review holds up

The vouching and joining code, [parts 8 and 9](PUBLIC_CARD_CHAT.md#work). No other part waits
for the review itself. Nothing of this is built, and we promise no date.

## What to send back

One text or Markdown file: the commit, what you skipped, an answer to each question, and
each finding with its place, who can do what, and how serious it is.

We would publish it unchanged, with our replies. We would name you only if you agree.
**[OWNER: confirm or change]**

| Contact, also for urgent findings | Fee | Start and end |
| --- | --- | --- |
| **[OWNER: name and address]** | **[OWNER]** | **[OWNER: dates]** |

A clean review would not make the project ready for sources at risk. It covers a design on
paper, not a program.

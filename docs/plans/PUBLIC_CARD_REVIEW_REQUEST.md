# Request for review: starting a chat from a public card

Status: draft. **Do not send it before the owner has decided the points under
[Also open](#also-open).** The handshake is proposed, not in force.

Repository: **[OWNER: link]**. Commit to review: **[OWNER: full hash]**.

## What it is

Session Chat is an open-source Rust project for temporary, end-to-end encrypted chats
between two people. We want a review of a new way to start one. The host is named and can
be checked, such as a journalist or an outside agency, and posts a small signed file, the
card. A guest who gives no name uses it to write while the host is offline.

It carries text only. It sends no files and handles no cases. But people may use it to tell a
journalist something sensitive, so please review it for that use.

**Goals.** No mailbox, network or stranger may be able to read, change or join a chat. The same
must hold for the website if the guest has a full address from somewhere else, or a current
signed list. See the [threat model](../THREAT_MODEL.md#public-cards). How the host's keys are
stored is not designed yet.

## The handshake

It joins standard parts in a new way: Ed25519, HPKE base mode (X25519, HKDF-SHA256,
AES-128-GCM) and a two-person MLS group. Mailboxes are untrusted servers, at first SimpleX
and Nostr, reached through Tor.

1. **Card.** Holds a long-lived signing key, an opening key for first messages, up to four
   mailbox addresses and dates. The signing key signs it.
2. **Check.** The guest fetches it from the host's website. With a **short address**, only
   the website vouches for it. A **full address** adds 120 bits of the signing key's
   fingerprint. A signed list can vouch too. Version 1 has only a test list for invented sites.
3. **First message.** Sealed to the opening key, with the card and the mailbox in `info`.
   Holds the text, a request ID, a one-use MLS KeyPackage, a reply key and the guest's
   mailbox.
4. **Answer.** A person accepts. The host makes a new group and adds that KeyPackage once.
   The Welcome and a statement, signed by the signing key, go back sealed to the reply key.
5. **Join.** The guest checks the statement, opens the Welcome and compares the group.

## What to read

About 14,500 words, and no code.

| Page | Read | Skip |
| --- | --- | --- |
| 1. [Design](PUBLIC_CARD_CHAT.md) | "Who vouches for a card", "How a chat starts", "Who can see what": 800 words | The rest |
| 2. [Specification](../specs/PUBLIC_CARD_V1.md) | Handshake, encoding, locked object, objects, address, making and fetching a card, MLS rules, checks, states, hostile parties, keys, open items: 11,000 words | Text, sizes, the list format and the rest. "Time", 1,700 words, helps with question 5. |
| 3. [Model](../models/public-card/README.md) | "Results" to "What each result rests on", and "What the model leaves out": 2,700 words. For what "full address" means: `GuestFull` in [`protocol.pvl`](../models/public-card/protocol.pvl) and [its scenario](../models/public-card/website-hostile-full.pv), 18 lines. | The rest |
| 4. [Decision record](../adr/0043-admit-a-guest-through-a-public-card.md) | Optional, for our reasons: 2,800 words | |

## What was done, and what it rests on

A ProVerif model covers the main handshake with ideal cryptography and one honest host.

| Case | Result |
| --- | --- |
| Honest website | First message and chat stay secret. The guest joins only the card owner's chat. |
| Hostile website, full address that the guest got somewhere else | The same |
| Hostile website, short address and no signed list | **Attack found.** The website swaps the card and reads everything. |
| Stolen opening key, signing key safe, honest website, short address | The thief reads first messages. It can also write to the host in a guest's place and read that chat. The guest still joins only the owner's chat, which the thief cannot read. |

- "One request, one chat" is **assumed**, not shown.
- The results rest on the first message staying private and on the mailbox digest in `info`.
  The statement's signature decides a result only with a stolen opening key, or when the check
  of the card's signature is removed as well. With the stolen key, the first message digest
  is needed too, so that guest and host agree on the request.
- `run.sh` repeats the table and the removal of three digests. We did not keep the edits for
  the other removals.
- Not modelled: time, storage, timing, a second honest host, signed lists, real MLS, theft of
  the signing key, and theft of the whole device, which lets a thief
  [answer as the host](../specs/PUBLIC_CARD_V1.md#a-copy-of-everything-that-the-hosts-app-saves).
- Only the project's own AI agents have checked this work. That is not a review.

## Five questions

1. **Is the statement complete?** See its [fields](../specs/PUBLIC_CARD_V1.md#acceptance-statement-type-10)
   and the [guest's checks](../specs/PUBLIC_CARD_V1.md#guest-checks-an-answer). We think so.
   It covers the guest's mailbox and reply key only through the first message's digest. With
   MLS signatures, it also lets a guest prove to others what the host wrote.
2. **Can a mailbox or website do more than we say?** See
   [our list](../specs/PUBLIC_CARD_V1.md#what-a-hostile-party-can-do). We think not, but we
   did not model what timing shows them.
3. **Is it acceptable to use one opening key for up to 21 days by a correct clock?** That is 14
   for the card and 7 for late messages. The real length is until the last copy or backup of
   the key is gone. See the
   [stolen key runs](../models/public-card/README.md#a-stolen-opening-key-the-evidence-for-r4).
   We think so, because the host may be away for days.
4. **Is the [warning](../specs/PUBLIC_CARD_V1.md#who-vouches) for a short address honest
   enough?** "Only news.example vouches for this card. Whoever runs that website, breaks into
   it or takes over its domain could give you a false card, read what you write and answer as
   the card's owner. To guard against that, get the full address, with the part after #, from
   somewhere other than news.example." We think so. Nobody has tested it with real users.
5. **What did we not ask?** We would look first where the
   [model stops](../models/public-card/README.md#what-the-model-leaves-out): clocks, saved
   records and real MLS.

## Also open

The owner decides these. Comment on any of them.

- Should an offline main key certify a short-lived key for each card? How would a key or card
  be retired? Today no card can be withdrawn before its end.
- Should there be an opening key for each day?
- Should a chat be deniable? Today it is not.
- Should keys be updated right after joining, and regularly? Today a chat can last for weeks
  without that, and a copied chat state reads everything after it.
- May time come from the signed Tor directory? Today whoever controls the host's own clock
  controls the host's time limits.
- Should each card have its own limit, or each first message a cost? Today about 200 valid
  messages stop all of a host's cards until a person clears them.
- Should the app wait longer before it fetches a card? A website can match the fetch by time
  with a visit in an ordinary browser.
- Should a guest's keys stay only in memory for up to 7 days, or be saved under a passphrase?

## What the review holds up

The vouching and joining code, [parts 8 and 9](PUBLIC_CARD_CHAT.md#work). No other part waits
for the review itself. Nothing of this is built, and we promise no date.

## What to send back

One text or Markdown file: the commit, what you skipped, an answer to each question, and
each finding with its place, who can do what, and how serious it is.

We would publish it unchanged, with our replies. We would name you only if you agree.
**[OWNER: confirm or change]**

| For the owner to fill in | |
| --- | --- |
| Contact, also for urgent findings | **[OWNER: name and address]** |
| Fee | **[OWNER]** |
| Start and end | **[OWNER: dates]** |
| Who decides on findings, and by when | **[OWNER: name and date]** |

A clean review would not make the project ready for sources at risk. It covers a design on
paper, not a program.

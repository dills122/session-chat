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
address, the public halves of three keys, up to four mailbox addresses, and start
and end times. A **mailbox** is a server that holds locked messages until they
are collected.

- The **main key** stands for the address. It signs card keys and cancel notices, and nothing
  else. It stays the same when a card is renewed. The host keeps it on something that can be
  unplugged, and the app keeps no copy.
- The **card key** signs one card, and the answers to people who wrote to that card.
- The **opening key** opens first messages. Every new card gets a new one, and a new card key.

The host keeps the private halves, so the card holds no secret. A
**fingerprint** is a short value computed from some data. If the data changes,
so does the fingerprint.

## Proposed decision

Add **admission mode 2, "public card"**. The admission mode is the number that
says how a guest may ask to join. Mode 1, the secret invitation, does not
change. Mode 2 never appears in a secret invitation.

A guest locks a first message to the card's opening key. The message includes a
new **KeyPackage**, a one-use set of public keys that lets the host add the guest
to a chat under MLS, the group encryption standard we use. The host reads the
message and accepts or ignores it. Ignoring sends nothing.

| Limit | Value |
| --- | --- |
| A card is valid for | At most 14 days |
| A card key counts | At most 35 days: two cards of 14 days and 7 days for late messages. The host needs the main key at least every four weeks. |
| Its opening key is destroyed | 7 days after that card ends, or earlier if the person [destroys the card](../specs/PUBLIC_CARD_V1.md#destroying-a-card-early) or [confirms a clock](../specs/PUBLIC_CARD_V1.md#confirming-the-clock) that is before the card's start |
| A first message waits | At most 7 days, by the dates that it carries |
| Waiting first messages the host holds | At most 200 for each public card and 20 for each private one |
| Requests the host remembers | At most 100,000 for each card |

### What replaces the handoff and the comparison

| Secret invitation | Public card | What is lost |
| --- | --- | --- |
| **Confidential handoff.** Only the guest gets the invitation, from someone the guest can recognize. | **A checked card.** There is no secret to hide. The guest's app checks the card and names who vouches for it. | The guest relies on whoever vouched. |
| **Code comparison.** It helps the host match a request to the person they are talking to. It never proved who that person is. | **A signed statement.** It shows the guest that the card's own key accepted this exact request and made this exact chat. | The host cannot match the request to anyone. Nothing in a first message proves who sent it. |
| **Explicit approval** | **Explicit approval.** A person accepts one request. The app adds that request's exact KeyPackage once. | Nothing |

The statement is signed by the card key. It covers:

- a version label and the end time
- the host's mailbox for this chat, including the reader key that objects sent to
  that mailbox are locked to
- the group ID and epoch, which is the group's version number
- both members' keys
- fingerprints of the exact card, the exact locked first message and the Welcome,
  the MLS message that lets the guest join

The guest's app ignores an answer that does not unlock or has no valid statement.
It opens the Welcome only after an answer unlocks, its statement is valid, and it has looked for a
[cancel notice](#a-stolen-key).
Opening it uses the guest's one join attempt under
[ADR 0033](0033-make-transient-mls-identities-one-shot.md). The app then compares
the group with the statement. A mismatch ends the attempt.

Each request gets at most one answer. If the host's app sends it again, it sends
the same bytes. People who can compare a code may still do so as an extra.

### Who vouches for a card

| Method | What it proves | What it does not prove |
| --- | --- | --- |
| **Website** (always) | The site published this card | That the site is honest, was not hacked, or is the site the guest meant |
| **Full address** | The main key that signed the card's key matches the part after `#`, which is 120 bits of that key's fingerprint | That the guest got the address from an honest place |
| **Signed list** | A named group confirms that this main key belongs to this address, and can pass on a cancel notice | That the group is right or was not hacked |

**With only a website vouching, that website can swap the card and read the
chat.** So can anyone who hacks it.

The guest's app connects to nothing for a typed address until the person confirms. Before
that, it says that the site may match the fetch with a visit in an ordinary browser.

Then it fetches the card twice over separate connections. The host's app
regularly fetches its own card the same way. This makes a swap harder. It does
not prove that the site is honest.

| What an app finds | What it does |
| --- | --- |
| The card has a bad signature, names another address or is outside its dates | The guest's app refuses |
| A full address does not match the card's main key | The guest's app refuses |
| The two fetched copies differ | The guest's app refuses |
| A current signed list names a different main key for this address | The guest's app refuses |
| A cancel notice, on the website or in a list, covers the card's key | The guest's app refuses |
| A signed list is past its end date | The list never vouches. The guest's app shows "out of date". |
| There is no full address, and no current list confirms the key | Before the guest writes, the guest's app says that only the website vouches, and that whoever controls it could give a false card, read the chat and answer as the host |
| The published card is not one that the host's app made | The host's app warns its owner. If it is signed with one of the app's card keys, someone may have copied the app's data, and the host has to cancel. If its card key was signed by the main key and the app does not know it, someone may have the main key, and it takes a new address. In both cases it can also be the host's own old copy. |

After a refusal, the guest's app sends no message.

The app names who vouched. It never claims to know who the host is. The first
list is a test list that we publish for invented sites. The project owner
chooses a real group later.

### A stolen key

- **Cancel.** Every card key has a number. With the main key, the host signs a notice that every
  number below the next one no longer counts. It goes on every later card, and lists can carry it.
  A cancelled key never counts again. Waiting messages to those cards are lost. **The host must do this
  on a computer that the thief does not control.** Opening the main key there gives it to the thief, and
  then only giving up the address helps.
- **When a guest finds out.** The guest's app looks when it fetches a card, and once more just
  before it joins. If it cannot look, it says so and the person decides. A chat that has started
  goes on.
- **Give up.** When the app makes a main key, it also makes a notice that ends that key for good.
  The host keeps it somewhere else. It is the way out if the main key is lost or stolen. The host
  then needs a new full address.

| Stolen | The thief can | What ends it |
| --- | --- | --- |
| The app's data | Open first messages to the cards of that time, and answer as the host | A cancel notice that the guest sees, or 35 days at most. Recorded messages stay readable. |
| The main key | Make cards that pass the full address and the lists | Only the give-up notice, for guests who see it |

**A website that works with the thief can hide a notice.** Then only a current list helps.

### Private cards

The host can make a card for one person they already know, and hand over the file. It is never on the
website. It has its own keys, mailboxes and limit, so a flood on the public card does not reach it. A
host has at most 20 at a time. It is an extra: a stranger never needs one. Whoever is found with the
file can be linked to the host, and the app says so.

### Repeats and restarts

The host refuses a request ID or KeyPackage that it has already seen on any of
its cards whose opening key still exists. So it shows one request only once, even if
a mailbox delivers it twice or a guest uses one KeyPackage in two requests.

The guest's app sends a request to one mailbox only, and locks it for that mailbox.
A copy in another mailbox does not open. The host sees no message, only the count of
objects that could not be used. The operator can still delay the message, drop it,
repeat it in its own mailbox, or give the locked bytes to others. They cannot open them
without the card's opening key.

To do this, the host keeps one record for each request it has seen, with the
request ID and the KeyPackage's init key, the one-use key that the Welcome is locked
to. The KeyPackage's bytes would not be enough, because a guest can sign the same
keys again and get other bytes. The record stays until that card's opening key is
destroyed. The host keeps at most 100,000 records for each card. A card that
reaches the limit stops collecting, and the app tells the host. A new card starts
its own count. The app never drops an old record to make room.

A waiting first message survives a restart of the host's app. The app loads it,
runs every check again and opens a fresh review. Loading a saved message is not a
repeat. **An acceptance that had not yet added the guest never carries over.** The
host must decide again. If the app stopped while adding a guest, it first finds
out whether that happened. It never adds a guest twice.

**A chat does not survive a restart, and the guest is not told.** So that the host's app can still
ask the chat's mailbox to close, it saves the right to do so when it saves the acceptance. After a
restart it tells the host about a chat that was cut off. The
[format specification](../specs/PUBLIC_CARD_V1.md#the-used-mark) says what this right can do.

### A wrong clock

The host's app saves the last clock value it used. If the clock is later more than 300
seconds below it, the app collects, accepts and confirms nothing, and erases nothing by
itself. It goes on when the clock is right, or when the person confirms that the clock is
right and the saved value was wrong. Without this rule, a slow clock after a restart would
make ended requests look current and keep keys for longer.

- **A card or waiting message that the app has seen end stays ended,** whatever the clock says
  later. A message that was refused as too late leaves no record, so this does not cover it.
- **On confirming, the app finishes every card that starts after the confirmed time** and
  destroys its opening key. A card made while the clock was far ahead would otherwise keep
  its key for years. The signed file cannot be recalled. If somebody serves it when its time
  comes, guests can accept it, but this app cannot open what they write. A copy or backup of
  the key still can.
- **A first message dated later than the host's clock is kept and shown with a note.** It can
  be accepted only when the clock reaches that date. It never changes the app's time.

**The rule notices only a clock that is slower than the last value used.** A clock that is
slow but above it is taken as right. Ended requests can then pass, and keys live longer.
Someone who controls the host's clock controls every time limit in the host's app. That can
also be someone on the host's network, because computers usually set their clock over a
connection that is not authenticated and does not go through Tor. An old
copy of the app's data also brings back an old clock value, and the app cannot notice. The
[format specification](../specs/PUBLIC_CARD_V1.md#time) has the details.

## Existing rules this changes

Each change applies to mode 2 only.

| Rule today | Where | Under mode 2 |
| --- | --- | --- |
| Hand over the invitation confidentially, from an authenticated sender | [Project rules](../../AGENTS.md#security-requirements), [ADR 0024](0024-use-iroh-for-the-fast-online-link.md), [ADR 0038](0038-interactive-fast-terminal.md#single-file-handoff-rc7) | Does not apply. The card is public. |
| Never publish capabilities, meaning secrets or rights that let the holder act | [Project rules](../../AGENTS.md#security-requirements), [ADR 0007](0007-sign-capability-invitations-with-ed25519.md#consequences) | A card publishes one right on purpose: to drop off a message. It gives no right to read, delete or join. |
| Compare the pending request over a separate channel before approving | [Project rules](../../AGENTS.md#security-requirements), [ADR 0038](0038-interactive-fast-terminal.md#host-approval) | Optional |
| Lock a join request with a mode of HPKE, the public-key locking standard, that needs the invitation's secret. Replace the decision before using another mode or granting more than one local Welcome deposit. | [ADR 0014](0014-use-hpke-psk-and-a-local-welcome-deposit-for-phase-1.md#upgrade-and-removal-conditions) | There is no secret, so locking uses HPKE base mode, which needs only the reader's public key. Each person gives the other the right to drop off messages for the whole chat. |
| Bind a request to an invitation ID and its challenge | [ADR 0009](0009-bind-admission-to-the-mls-key-package.md#decision) | It names the exact card and carries its own request ID |
| Use up an invitation when a member joins. Reuse needs explicit counters and policy. | [ADR 0008](0008-use-an-inviter-owned-transactional-invitation-lifecycle.md#consequences) | A card is not used up. Each request is, and it leads to at most one chat. |
| Sign with a key made for one invitation, not a long-lived one | [ADR 0007](0007-sign-capability-invitations-with-ed25519.md#a-long-lived-device-or-external-identity-key) | The main key stays when a card is renewed, so full addresses and lists keep working. It signs no card and no answer. Each card has its own short-lived key. None of them is a member's key inside a chat. |
| A restart abandons a request that was waiting for approval. The guest must send a new one. | [ADR 0023](0023-use-restartable-durable-capability-authorization-shadows.md#durable-authorization-shadow), [ADR 0022](0022-use-a-provider-neutral-approval-context.md#amendment-bind-one-answer-to-one-live-review) | The host saves the waiting message and reviews it afresh. It never saves a review, an acceptance to use later or the power to add a member. |
| One waiting request for each invitation. At most 8 live attempts, and at most 8 remembered for each invitation. | ADR 0022 and ADR 0023, in the same sections | One card may have many waiting messages, up to 200 for a public card and 20 for a private one. Each has its own review. The host remembers at most 100,000 requests for each card. The limits of 8 do not count any of these. |

## Rules that stay

- **Secret invitations keep both the confidential handoff and the code
  comparison.** They also keep the restart rule and the limits of 8. RC10, the
  current release candidate, does not change.
- The algorithms stay the same: Ed25519 signatures with strict checking, HPKE with
  X25519, HKDF-SHA256 and AES-128-GCM, and MLS ciphersuite 1.
- Only MLS grants membership. Each chat uses new member keys
  ([ADR 0002](0002-session-scoped-member-keys.md)).
- One decision belongs to one live review, and both end when the app stops. The
  ADR 0022 amendment says so and calls the decision an answer. That record covers
  secret invitations only. It asks for separate reviewed evidence before another
  method may be approved, and mode 2 has none yet.
- The host checks the KeyPackage itself as ADR 0009 requires. Its maximum
  lifetime is decided separately in
  [ADR 0045](0045-allow-longer-key-packages-for-public-cards.md).

## Consequences and limits

- **No code for vouching or joining may be written until someone outside the
  project reviews the handshake.** It is new, although its parts are standard.
  The [format work plan](../plans/PUBLIC_CARD_FORMATS.md) puts an exact format
  specification and a formal model first.
- Approval, locking and storage work only with a secret invitation today. Mode 2
  needs new code for each.
- **A small flood can stop a public card.** Anyone can write to it. 200 valid messages, about 3 MB,
  stop collection on that card until the host clears them. Other cards go on. The app offers one
  action that ignores every waiting message of a card. It erases them, keeps their records and sends
  nothing. Real messages among them are lost, and anyone can fill the places again at once.
- **A larger flood can stop one card for good.** Filling its 100,000 records takes about 1.6 GB at
  15,512 bytes a message. The card then collects nothing more, and messages still waiting in its
  mailboxes are not read. A new card has its own records and places, and can be flooded too.
- A flood can also fill a mailbox itself. A SimpleX queue holds
  [128 messages by default](../plans/PUBLIC_CARD_CHAT.md#flooding). That needs no valid message, and
  turns real people away. Each message has 512 bytes to spare, and each mailbox on a card says what it
  asks for, so that a puzzle can come later. This version asks for nothing.
- A lookalike site can publish its own valid card. Only a trusted list helps, and
  only if the guest notices that it is missing.
- If a card key or the main key is stolen, a swapped card made with it still matches the
  full address and the list, until the guest's app sees a [notice](#a-stolen-key).
- **The second look tells the website that a guest is about to join.** Someone who runs or watches
  both the website and a mailbox can match the two by time.
- The host has one more thing to keep safe, and one more to lose. Without the main key and the give-up
  notice, an address can neither get new cards nor be ended.
- **A full address protects only if the guest got it from somewhere they trust other than the
  website that it checks.** A website that gives a false card can also show the full address that
  fits it.
- The main key links the host's cards to each other, private ones too.
- **A guest can show others what the host wrote.** The card key signs the statement, and
  the statement names the host's member key for that chat. That key signs every MLS message
  ([RFC 9420 section 6.1](https://www.rfc-editor.org/rfc/rfc9420#section-6.1)). So a guest who
  keeps the statement, an opened message with its signature and the full group context that the
  signature covers can show that the host's key signed those words. A changed guest app that
  keeps the one-time secret of its HPKE lock can also prove the text of the first message that
  the host accepted. The statement's position 7 is the digest of those locked bytes.
- An opening key can live for up to 21 days by a correct clock, and
  [longer by a wrong one](#a-wrong-clock). Until its last copy or backup is gone, someone who
  has it can open first messages that they had recorded.
- **Someone who copies the host's device or the app's data, and can open the copy, gets the card
  keys, the opening keys and the mailbox rights together,** but not the main key, unless it was plugged
  in. They can collect first messages and answer as the host through the real card, and every check of
  the guest passes until the guest's app sees a cancel notice. The host may see nothing. A backup or
  snapshot is such a copy. The [format
  specification](../specs/PUBLIC_CARD_V1.md#a-copy-of-everything-that-the-hosts-app-saves) has the
  details.
- **The host can also [destroy one card early](../specs/PUBLIC_CARD_V1.md#destroying-a-card-early)
  without the main key, but only in their own app.** The card's file cannot be recalled. Guests can
  still accept it until its end, are not told, and get no answer. This does not stop a thief who has
  copied the card's keys.

## For the owner to decide

This record chooses none of these. The
[format specification](../specs/PUBLIC_CARD_V1.md#for-the-owner-to-decide) says what holds today.

- The numbers for the main key, card keys, waiting messages and private cards
- An opening key for each day, instead of one for up to 21 days
- Whether a chat should be deniable. The signed statement prevents that.
- A key update right after joining, and regular ones after that
- The time from the signed Tor directory, which the app's Tor client fetches anyway
- A cost for each first message
- A wait of the app's own, between the person's confirmation and the fetch of the card
- A guest's keys only in memory for up to 7 days, or saved under a passphrase

## Alternatives considered

- **One long-lived key that signs every card and answer.** Simpler, and this record had it first. One
  copy of the host's data then lets a thief answer as the host for good, and nobody is told.
- **Cancel by time instead of by number.** A wrong clock on either side could then bring a stolen key
  back.
- **Keep requiring a secret invitation and a comparison.** People who already
  have a private channel and a second one do not need us.
- **Refuse a card that only a website vouches for.** Safer, but a short address
  would not work until a real list exists. The design warns instead.
- **Publish a secret invitation.** Anyone could use it, and the first person to
  join would lock out the rest.
- **Refuse a first message dated later than the host's clock.** A slow clock on the host's
  side would then lose good messages, and nobody would be told.
- **Take the time from a mailbox or website.** A stranger could then move every time limit.
- **Abandon waiting messages at a restart, as today.** The stranger would keep
  waiting for a reply that can no longer come.

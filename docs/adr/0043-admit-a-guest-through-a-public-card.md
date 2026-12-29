# ADR 0043: Admit a guest through a public card

Status: proposed, not in force

Date: 2026-12-28

This record does not have the design's [additions](../plans/PUBLIC_CARD_CHAT.md#added-on-2026-12-28)
yet. They change who signs a card and how many messages can wait.

## Context

Today a chat starts with a secret invitation. The host passes it over a private
channel. Before approving, the host compares a short code with the guest over a
separate trusted channel. A stranger who only has a posted address can do
neither. [Public card chat](../plans/PUBLIC_CARD_CHAT.md) is the approved design
for that case.

A **contact card** is a small signed file that anyone may read. It holds an
address, the public halves of two keys, up to four mailbox addresses, and start
and end times. A **mailbox** is a server that holds locked messages until they
are collected.

- The **signing key** signs the card. It stays the same when a card is renewed.
- The **opening key** opens first messages. Every new card gets a new one.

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
| Its opening key is destroyed | 7 days after that card ends, or earlier if the person [destroys the card](../specs/PUBLIC_CARD_V1.md#destroying-a-card-early) or [confirms a clock](../specs/PUBLIC_CARD_V1.md#confirming-the-clock) that is before the card's start |
| A first message waits | At most 7 days, by the dates that it carries |
| Waiting first messages the host holds | At most 200 |
| Requests the host remembers | At most 100,000 for each card |

### What replaces the handoff and the comparison

| Secret invitation | Public card | What is lost |
| --- | --- | --- |
| **Confidential handoff.** Only the guest gets the invitation, from someone the guest can recognize. | **A checked card.** There is no secret to hide. The guest's app checks the card and names who vouches for it. | The guest relies on whoever vouched. |
| **Code comparison.** It helps the host match a request to the person they are talking to. It never proved who that person is. | **A signed statement.** It shows the guest that the card's signing key accepted this exact request and made this exact chat. | The host cannot match the request to anyone. Nothing in a first message proves who sent it. |
| **Explicit approval** | **Explicit approval.** A person accepts one request. The app adds that request's exact KeyPackage once. | Nothing |

The statement is signed by the card's signing key. It covers:

- a version label and the end time
- the host's mailbox for this chat, including the reader key that objects sent to
  that mailbox are locked to
- the group ID and epoch, which is the group's version number
- both members' keys
- fingerprints of the exact card, the exact locked first message and the Welcome,
  the MLS message that lets the guest join

The guest's app ignores an answer that does not unlock or has no valid statement.
It opens the Welcome only after an answer unlocks and its statement is valid.
Opening it uses the guest's one join attempt under
[ADR 0033](0033-make-transient-mls-identities-one-shot.md). The app then compares
the group with the statement. A mismatch ends the attempt.

Each request gets at most one answer. If the host's app sends it again, it sends
the same bytes. People who can compare a code may still do so as an extra.

### Who vouches for a card

| Method | What it proves | What it does not prove |
| --- | --- | --- |
| **Website** (always) | The site published this card | That the site is honest, was not hacked, or is the site the guest meant |
| **Full address** | The card's signing key matches the part after `#`, which is 120 bits of that key's fingerprint | That the guest got the address from an honest place |
| **Signed list** | A named group confirms that this signing key belongs to this address | That the group is right or was not hacked |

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
| A full address does not match the card's signing key | The guest's app refuses |
| The two fetched copies differ | The guest's app refuses |
| A current signed list names a different key for this address | The guest's app refuses |
| A signed list is past its end date | The list never vouches. The guest's app shows "out of date". |
| There is no full address, and no current list confirms the key | Before the guest writes, the guest's app says that only the website vouches, and that whoever controls it could give a false card, read the chat and answer as the host |
| The published card is not one that the host's app made | The host's app warns its owner. If the card is signed with the address's own key, the app says that someone else has that key, unless the person restored an old copy of the app's data. A new card does not help then. It takes a new address. |

After a refusal, the guest's app sends no message.

The app names who vouched. It never claims to know who the host is. The first
list is a test list that we publish for invented sites. The project owner
chooses a real group later.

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
| Sign with a key made for one invitation, not a long-lived one | [ADR 0007](0007-sign-capability-invitations-with-ed25519.md#a-long-lived-device-or-external-identity-key) | The signing key stays when a card is renewed, so full addresses and lists keep working. It is never a member's key inside a chat. |
| A restart abandons a request that was waiting for approval. The guest must send a new one. | [ADR 0023](0023-use-restartable-durable-capability-authorization-shadows.md#durable-authorization-shadow), [ADR 0022](0022-use-a-provider-neutral-approval-context.md#amendment-bind-one-answer-to-one-live-review) | The host saves the waiting message and reviews it afresh. It never saves a review, an acceptance to use later or the power to add a member. |
| One waiting request for each invitation. At most 8 live attempts, and at most 8 remembered for each invitation. | ADR 0022 and ADR 0023, in the same sections | One card may have many waiting messages, up to 200 for the host in all. Each has its own review. The host remembers at most 100,000 requests for each card. The limits of 8 do not count any of these. |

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
- **A small flood can stop every card.** Anyone can write to a public card. The 200
  waiting messages are counted over all of the host's cards. So 200 valid messages,
  about 3 MB, stop collection on every card, new ones included, until the host clears
  them. The app offers one action that ignores every waiting message. It erases them,
  keeps their records and sends nothing. Real messages among them are lost, and
  anyone can fill the places again at once.
- **A larger flood can stop one card for good.** Filling its 100,000 records takes
  about 1.5 GB at 15,000 bytes a message. The card then collects nothing more, and
  messages still waiting in its mailboxes are not read. A new card has its own
  records, but shares the 200 places.
- A flood can also fill a mailbox itself. A SimpleX queue holds
  [128 messages by default](../plans/PUBLIC_CARD_CHAT.md#flooding).
- A lookalike site can publish its own valid card. Only a trusted list helps, and
  only if the guest notices that it is missing.
- If the signing key is stolen, a swapped card signed with it still matches the
  full address and the list.
- **A full address protects only if the guest got it from somewhere they trust other than the
  website that it checks.** A website that gives a false card can also show the full address that
  fits it.
- The signing key links the host's cards to each other.
- **A guest can show others what the host wrote.** The signing key signs the statement, and
  the statement names the host's member key for that chat. That key signs every MLS message
  ([RFC 9420 section 6.1](https://www.rfc-editor.org/rfc/rfc9420#section-6.1)). So a guest who
  keeps the statement, an opened message with its signature and the full group context that the
  signature covers can show that the host's key signed those words. A changed guest app that
  keeps the one-time secret of its HPKE lock can also prove the text of the first message that
  the host accepted. The statement's position 7 is the digest of those locked bytes.
- An opening key can live for up to 21 days by a correct clock, and
  [longer by a wrong one](#a-wrong-clock). Until its last copy or backup is gone, someone who
  has it can open first messages that they had recorded.
- **Someone who copies the host's device or the app's data, and can open the copy, gets the
  signing key, the opening keys and the mailbox rights together.** They can collect first
  messages and answer as the host through the real card, and every check of the guest passes.
  The host may see nothing. A backup or snapshot is such a copy.
- **Making a new card does not stop that thief on the old one.** The old card works until its
  end, and for up to 7 days more for requests already sent. Recorded first messages to the old
  cards stay readable for as long as the copy exists. After that time the thief needs a way to
  give guests a false card, such as the website, its domain or a certificate for it. A new
  address with a new signing key protects the guests who use the new full address, or a current
  list that names the new key. With only the new short address, the website can still swap the
  card. Those who hold the old full address stay exposed, and nothing tells them. The
  [format specification](../specs/PUBLIC_CARD_V1.md#a-copy-of-everything-that-the-hosts-app-saves)
  has the details.
- **The host can [destroy a card early or give up an
  address](../specs/PUBLIC_CARD_V1.md#destroying-a-card-early), but only in their own app.** The app
  destroys the keys and asks the mailboxes to close. The card's file cannot be recalled. Guests can
  still accept it until its end, are not told, and get no answer.

## For the owner to decide

This record chooses none of these. The
[format specification](../specs/PUBLIC_CARD_V1.md#for-the-owner-to-decide) says what holds today.

- An offline main key that certifies a short-lived key for each card, and a way to retire a
  key or a card
- An opening key for each day, instead of one for up to 21 days
- Whether a chat should be deniable. The signed statement prevents that.
- A key update right after joining, and regular ones after that
- The time from the signed Tor directory, which the app's Tor client fetches anyway
- Limits for each card instead of for all cards, or a cost for each first message
- A wait of the app's own, between the person's confirmation and the fetch of the card
- A guest's keys only in memory for up to 7 days, or saved under a passphrase

## Alternatives considered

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

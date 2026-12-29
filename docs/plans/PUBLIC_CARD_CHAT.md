# Public card chat: design

Status: approved by the project owner on 2026-12-28, but not yet with the
[changes](#changed-since-the-approval) and [additions](#added-on-2026-12-28) below. Nothing
here is built. The joining and vouching parts still need an outside review before any code.

Date: 2026-12-28. Revised the same day after a builder review and a security
review of the first draft. The revision itself has not been reviewed.

This replaces the verified host demo draft. That draft needed a private
invitation and a code compared over a second channel. People who already have
both do not need us. See [where Session Chat is going](../DIRECTION.md).

## Changed since the approval

**The owner has approved the design, but not yet these changes.** They came from writing the
[specification](../specs/PUBLIC_CARD_V1.md) and from checks by the project's own agents. The
text below already includes them where it covers the point.

New or different rules:

- **Connections.** No connection of any kind before the person has agreed once to use Tor. For
  a typed address, nothing is fetched until the person confirms it.
- **Repeats** are checked across all of the host's cards whose opening keys still exist, not
  for one card.
- **A first message dated later than the host's clock** is kept with a note and can wait up to
  21 days, not 7.
- **Kinds of mailbox.** The guest reads only from a kind that the card lists. The host reads
  only from the kind of the guest's mailbox, or of the card mailbox that the guest wrote to. A
  kind that an app does not know is skipped, and the rest of the card still counts.
- **Limits.** A card stops for good after 100,000 recorded requests. A chat text holds at
  most 1,024 bytes. In one chat the host can send 1,023 texts and the guest 1,022.
- **The chat's server.** The host picks the server for their own mailbox in each chat, and the
  app proposes one that is not on the card.
- **The address as typed.** The app shows an address exactly as the guest typed it.
- **The clock.** The host's app saves the last clock value that it used. If the clock is far
  below it, the app waits until the clock is right or the person confirms it. Confirming can
  finish cards early.
- **A full address that fits** is shown as "matches the address you typed", never as "yes".
- **A chat that was cut off.** The host's app saves the right to close its chat mailbox, so
  that it can still ask after a crash. That right can also take locked objects out of the
  mailbox, but nothing saved can open them.
- **What the guest's computer keeps.** Settings and Tor's own files. They show that the app
  used Tor, and about when. Nothing about cards, requests or chats is saved.
- **Two new actions for the host:** destroy a card early, and give up an address. Guests are
  not told when a card is destroyed, and its file cannot be recalled.

Corrections. The first text was wrong or said too much:

- What the website and the host can match by time, and so learn about the guest's network
  address
- What a full address or a list proves, and when it helps
- What a thief of the host's data can do
- The warning for a card that only a website vouches for
- "Locked so only the card's owner can open it". The message is locked to the key on the card,
  and a website could have swapped the card.
- `/end`. Each app can ask only its own mailbox to close.

## Added on 2026-12-28

The owner asked for these after the first tests. The owner chose what to add. The numbers and the
details are proposals, and the owner has not approved them yet.

- [A main key kept apart, and a way to cancel a stolen key](#keys-and-what-happens-if-one-is-stolen)
- [Own limits for each card](#flooding)
- [Private cards](#private-cards)
- [Room for a puzzle](#room-for-a-puzzle) in the formats. No puzzle is chosen.
- [A front desk](#a-front-desk-later), as a later part

The [specification](../specs/PUBLIC_CARD_V1.md), the [decision
record](../adr/0043-admit-a-guest-through-a-public-card.md), the threat model, the [formal
model](../models/public-card/README.md) and the review request have them too. Writing them out added
these points:

- **Numbers, not dates.** Every card key has a number. A cancel notice says which numbers still count,
  so a wrong clock cannot bring a cancelled key back.
- **A notice can stand alone on the website,** for a host who gave up the address or lost the main key.
- **The website learns a little more.** The second look shows it that somebody is about to join.
- **Lists count longer for cancels.** A list past its end vouches for nothing, but its cancels stay.
- **Only one running copy** of the host's app may use its data. A second one would close open chats.
- **The host's app watches for its own keys.** If the website or a list shows something signed with them
  that it did not make, it says which key was probably stolen and what to do.

## Goal

A stranger uses a journalist's posted address, writes a message while the
journalist is offline, and later the two chat. The mailboxes in between cannot
read it. Each person's mailbox can be on a different network.

**It works if** the same chat runs with both people on SimpleX, both on Nostr,
and one on each, without changing the card, the encryption or the chat rules.

**It fails, even if everything runs, if** starting a chat needs a second
channel, if a mailbox has to be trusted with content, or if the app claims
more than it knows about who vouched for a card or what was deleted.

### Not part of this

- Sending files, filing reports, groups, voice, phones
- Our own mailbox server or protocol
- Hosting hidden addresses from the app
- Any change to the released terminal chat (RC10), its formats or its tests.
  This is a new program.

## What people see

**The journalist, once**

```text
Your main key is ready. It proves that a card is yours.
  Save it on something that you can unplug, such as a USB stick.  [choose where]
  Save your "give up" notice in another place.                   [choose where]
    You need the notice if the main key is lost or stolen.
  This app keeps no copy of either. You need the main key at least every four weeks.

Your card for news.example/anna is ready.
  Upload this file to:  https://news.example/.well-known/session-chat/anna
  Full address to share:  news.example/anna#K7QF-2M9D-X4TB-8HWC-P3RJ-6NVA
    Print it, or put it in a profile somewhere else. Do not publish it only on
    news.example. Whoever swaps the card there can swap this address too.
  Mailboxes on it:      SimpleX (relay.example), Nostr (nostr.example)
  Works until:          11 January. We will remind you on 4 January.
Anyone who reads it can write to you. It contains nothing secret.
```

**Both, the first time the app starts**

```text
This app uses Tor for every connection. Your network or internet provider may
see that you use Tor. Some countries block it.
This app saves a few settings and Tor's own files on this computer. They show
that it has used Tor, and about when.
  [use Tor]  [not now]
```

**The stranger**

```text
Who do you want to reach?  news.example/anna
This app gets the card through Tor, so it does not show news.example your
network address. An ordinary browser does show it, and news.example can match
the two by time. If you just visited that website in an ordinary browser, stop
and come back later. Next time, use Tor Browser for it.
  [get the card]  [stop]
Connecting through Tor...
Card found. Who vouches for it:
  news.example (website)       yes
  Example Press List           yes
Your message:  Can we talk about the bridge inspection?
Sent. Locked to the key on this card.
  This does not mean it was read. Keep this window open. If you close it, you
  cannot read a reply.
```

If only the website vouches, the app says so before the message is written:

```text
Only news.example vouches for this card. Whoever runs that website, breaks into
it or takes over its domain could give you a false card, read what you write and
answer as the card's owner. To guard against that, get the full address, with the
part after #, from somewhere you trust other than news.example.
```

After sending, it then also says: "Only news.example vouches for that key."

**The journalist, later**

```text
1 new message from someone unnamed
  "Can we talk about the bridge inspection?"
  Your mailbox for this chat: relay2.example (SimpleX)  [choose another]
  [accept]  [ignore]
Accepted. Waiting for them to join.
```

Ignoring sends nothing. `/end` tells the other side, erases the local copy and asks
the app's own mailbox for this chat to close. Each app can ask only its own mailbox.

## Approaches considered

| Approach | For | Against |
| --- | --- | --- |
| **A. SimpleX and Nostr behind one interface (chosen)** | Uses networks that already run. Two real networks test whether parts swap. | Two adapters. Neither network fits our interface exactly. |
| B. One network only | Less work | Would not show that anything swaps |
| C. Our own mailbox first | Full control over deletion and limits | We would be the only operator, and we would be guessing at what it needs |

The owner chose A on 2026-12-28, with our own mailbox later, using
[what we learn](../MAILBOX_LESSONS.md).

## What is fixed and what can be swapped

| Part | First choice | Can become | Never changes |
| --- | --- | --- | --- |
| Vouching for a card | Website, full address, one signed list | More lists, other methods | The card format. The app names who vouched. |
| Network path | Tor | A mixnet | No connection outside the chosen path |
| Mailbox | SimpleX or Nostr | Self-hosted, another network, our own | The locked message bytes |
| Client | Our terminal | Anyone's | Formats, checks and limits below |

A chat keeps its network path and mailboxes until it ends.

## Who vouches for a card

The guest has to get the right key. A mailbox cannot change it, but **whoever
supplies the card could**. A website could give one visitor its own card, then
pass messages between that visitor and the real journalist. It would read
everything and both sides would look normal.

| Method | What it proves | What can still go wrong |
| --- | --- | --- |
| **Website** (always) | The site published this card | The site, or whoever hacked it, swaps the card. A lookalike site has its own. |
| **Full address** | The host's main key matches the part after `#`. If the guest got the address somewhere they trust other than the website, the website cannot swap in a card with another main key. | The guest got the address from that website or another false place, or a key was stolen and the guest did not hear that it was cancelled |
| **Signed list** | A named group confirms this main key belongs to this address. A list can also carry a [cancel notice](#keys-and-what-happens-if-one-is-stolen). | The group is wrong or hacked |

Two checks make a swap harder but do not prove honesty. The guest's app fetches
the card twice over separate Tor circuits, and the host's app regularly fetches
its own card the same way. Either one refuses or warns when the cards differ.

The part after `#` is 120 bits of the main key's fingerprint. A code
comparison remains as an optional extra for people who can do it.

For version 1 the signed list is a test list that we publish for invented
sites. A real list needs a real group, which the owner chooses later.

## How a chat starts

1. **Card.** The host's app makes a card and signs it with a key made for that card. The
   card holds the address, the main key, the main key's signature on the card key, a key
   for locking first messages, up to four mailbox addresses, and start and end times. It
   holds no secret. The main key stays the same when a card is renewed, so full addresses
   and lists keep working.
2. **Fetch and check.** Once the person confirms, the guest's app fetches the
   card and runs the checks above.
3. **First message.** The guest's app locks one object to the card's key. Inside
   are the exact card's fingerprint, a request ID, a new one-use MLS KeyPackage,
   the message, a new mailbox for this chat, a reply key and an end time. It
   goes to one mailbox on the card.
4. **Review.** The host's app opens it. It refuses anything that does not name
   its own card, has expired, or repeats a request ID or KeyPackage. Repeats are
   checked against all of the host's cards whose opening keys still exist. Then it
   shows the message. Nothing in it proves who sent it.
5. **Accept.** The host creates a new two-person MLS group and adds that exact
   KeyPackage once. It locks one answer to the reply key: the MLS Welcome, the
   host's new mailbox for this chat, and a signed statement. A retry sends the
   same bytes. There is never a second answer.
6. **Join.** The guest ignores anything that does not unlock or lacks a valid
   statement, so junk cannot use up its one join attempt. It then checks once more that
   the card key [was not cancelled](#keys-and-what-happens-if-one-is-stolen). Only then does it open
   the Welcome and compare the group with the statement. A mismatch ends the
   attempt.
7. **Chat.** Each person reads from their own mailbox for this chat. Every
   object is locked again to the reader's key, because an MLS message shows its
   group ID.

**The statement** is signed by the card key. It covers a version
label, the end time, the host's mailbox, the group ID and epoch, both members'
keys, and fingerprints of the exact card, the exact locked first message and
the Welcome.

**What is new.** This keeps the two-person MLS group, the HPKE library and the
rule that a person must approve. The card, first message, answer and statement
are a new handshake made from standard parts. It needs an outside review and a
formal model before anyone relies on it. Approval, HPKE locking and storage in
the repository currently work only with a secret invitation, so those need
new code too.

## Rules

### Card and website

- Fetch only `https://<site>/.well-known/session-chat/<name>`. A site can have
  many names. With no name typed, use `default`.
- Use the standard public certificate checks. Do not follow a redirect to
  another site. Refuse more than 16 KiB.
- The address inside the card must equal the typed one. Show it as the person typed it.
  Never show a fingerprint that they did not type, because it could be a false card's.
  Refuse names that mix writing systems.
- A card lasts at most 14 days. Keep its opening key 7 more days for late
  messages, then destroy it. A backup can keep it longer. The host can destroy it earlier.
- **Someone who takes the host's device, or a copy of its data, and can open it
  has the card keys, the opening keys and the mailbox rights.** They can open
  first messages, recorded ones too, and answer as the host. The guest cannot
  tell until the host cancels those keys. The next part says how long this lasts.

### Keys, and what happens if one is stolen

| Key | Where it is | What it does |
| --- | --- | --- |
| **Main key** | On something the host can unplug. The app keeps no copy. | Signs card keys and cancel notices, and nothing else. The full address and the lists name it. |
| **Card key** | On the host's computer | Signs one card, and the answers to people who wrote to that card |

- **The main key is needed at least every four weeks.** Each time, the app prepares keys for the
  next two public cards and for some private ones. No card key works for more than 35 days: two
  cards of 14 days, and 7 days for late messages.
- The app asks for a passphrase for the main key, and warns if it is saved on the same disk as the
  app. It cannot know whether somebody left it plugged in. Then it protects nothing.
- **Open the main key only on a computer you trust.** If a thief controls the computer at that moment,
  they get the main key too, and only giving up the address helps. The key's file works on another
  computer.
- **Cancel.** With the main key, the host can cancel every card key made so far. The app makes a
  signed cancel notice and a new card that carries it. The host puts the new card on the website,
  and a list can carry the notice too. A cancelled card key is never valid again. People who wrote
  to an old card and have no answer yet must write again. A notice does not end a chat that has
  started.
- **When the guest's app looks.** It looks when it fetches a card, and again just before it joins.
  If a notice cancels the card key, it stops and says so. If it cannot look, it says that too, and
  the person decides.
- **Give up.** When the app makes a main key, it also makes a notice that ends that key for good.
  The host keeps it in another place. It is the way out if the main key is lost or stolen. The host
  then needs a new full address. Whoever finds the notice can end the address, but cannot pose as
  the host.

| Stolen | The thief can | What ends it |
| --- | --- | --- |
| The host's data, without the main key | Open first messages to the cards of that time, and answer as the host | The host cancels, or the card keys end after at most 35 days. **Recorded messages stay readable for the thief.** |
| The main key | Make cards that pass the full address and the lists, and cancel the host's own cards | The "give up" notice |
| Either one, and control of the website | The same, and hide every notice | Only a current list that carries the notice |

**A notice helps only a guest whose app sees it.** It comes from the website or a list. A website
that works with the thief can leave it out, and then a guest without a list is not told.

**This does not cover a website address that runs out.** Whoever registers it next can publish their
own card. The full address and a list catch that. The short address does not.

### Messages

- Every object on the wire has one fixed size that fits the smallest network.
  Start at 15,000 bytes and confirm it in the first test. Each message also carries
  [512 bytes beside it](#room-for-a-puzzle).
- A first message holds at most 2,000 characters. Show plain text only. Remove
  control and text-direction characters. Never open, preview or fetch links.
  Never show text supplied by a mailbox.
- The app checks duplicates, gaps, order, expiry and reuse of an ID with
  different content. It never relies on a mailbox for these. A mailbox can
  still hide the newest messages without either person knowing.
- Save a first message before confirming pickup.
- Use the real clock and allow 5 minutes of difference. While the time is unknown,
  do nothing that depends on it. The fixed clock used by RC10 stays with RC10.
- A first message waits at most 7 days, or up to 21 if it is dated later than the
  host's clock. A chat ends after 7 days without a message.
- **Longer-lived KeyPackages need a new decision.** [ADR 0041](../adr/0041-cap-total-leafnode-lifetime.md)
  limits every KeyPackage to one hour, so a host who was away longer could never
  accept. Add a separate limit of 7 days for this profile only. RC10 keeps one
  hour.

### Network

- Every connection goes through Tor, for both people. This includes the website
  and name lookup. If Tor fails, stop and say so. Never connect directly.
- One component opens every connection. No library may open its own.
- Use a separate connection and Tor circuit for each fetch and each mailbox.
  Never use one connection for two mailboxes, because that links them.
- Only connect out. Do not host.
- Before the first connection, say that a network or provider may be able to see
  that Tor is in use, and that some countries block it. Connect to nothing until the
  person has agreed. Save the answer.

### Hiding timing

- Send the first message after a random wait of up to 5 minutes, and say so.
- Check mailboxes at random intervals. Round any time that others can see.
- Offer the guest a short list of common mailboxes. Warn an unnamed guest that a
  rare or personal server could identify them.

### Mailboxes

Each adapter states these facts, and the app shows them in plain words before a
mailbox is chosen. All of them are the operator's promises, not proof.

| Fact | SimpleX | Nostr |
| --- | --- | --- |
| Deletes one message after pickup | Its rules say yes | Only if the relay supports the request |
| Erases a whole mailbox | On request. Some records may stay for a time. | Only if the relay supports the request |
| Holds an unread message | 21 days by default. The operator can change it. | Not promised |
| Who can copy the locked message | The server | Possibly anyone, unless the relay limits reading |
| Terms to accept | Yes, on the preset servers | Depends on the relay |

- An adapter that cannot do something says so. It must not return success.
- **SimpleX:** a card's queue must be the "contact" kind. With the other kind,
  the first visitor could lock everyone else out.
- **Nostr:** use only relays that refuse to show a mailbox to strangers. The app
  tests this by trying to read without logging in. Log in only with that
  mailbox's own key. Do not use a relay that needs a login to drop off.

### Flooding

Anyone can write to a public card. A SimpleX queue holds 128 messages by
default. A flood can keep new people out. It cannot open a message, and it should not reach a
chat that has started, because the addresses of its mailboxes are not public.

**Each card has its own limits.** A public card holds at most 200 waiting messages and a private
one at most 20. When a card is full, the app stops collecting for that card only. It collects for
private cards first, takes at most 50 messages from one mailbox in a row, and drops invalid ones
without showing them. A card may list several mailboxes, and the host can replace it.

**A simple script can still block a public card.** Its mailbox can be filled while the host is
away, and a new public card can be flooded too. The [front desk](#a-front-desk-later) is the answer
that we have tested so far. Do not let people at real risk depend on a public card before that.

#### Private cards

The host can make a card for one person they already know and give it to them directly. It is never
on the website. It has its own mailboxes and its own limits, so a flood on the public card does not
touch it.

- **It is an extra.** A stranger never needs one, and starting a chat still needs no second channel.
- The guest's app opens it as a file. If the guest does not also type the full address, the app
  says that only whoever gave them the file vouches for it.
- To look for a cancel notice, the guest's app asks the website, as it does for a public card.
- It lasts at most 14 days, like every card, and then has to be given again. A longer one, or a
  renewal inside a chat, is for later.
- At most 20 at a time, because each one is another mailbox to check over Tor.
- **Whoever is found with one can be linked to the host.** The app says so. The name that the host
  gives it stays on the host's computer and is never in the card.

#### Room for a puzzle

A puzzle makes each sender's computer do some work. We choose none now. Nostr's own puzzle
[does not help us](../MAILBOX_LESSONS.md#warnings-the-app-must-show-or-act-on) (W16). The formats
leave room, so that one can be added without breaking older apps:

- Each mailbox on a card says what it asks for. In version 1 that is always "nothing". An app that
  does not know what a mailbox asks for skips that mailbox, as it skips an unknown kind.
- Each message carries 512 more bytes beside the locked object, all zeros for now. A program that
  cannot open the message can still check a proof there. Every message has them, so the size says
  nothing. SimpleX has room for 992.
- A puzzle must cost a guest no more than an attacker for each message, give graphics cards little
  advantage, and be tied to one message and one mailbox.

#### A front desk, later

A small program that a host, or somebody they trust, runs on a computer that is always on. **It is
not in the first version.**

- It keeps emptying the card's mailbox, drops junk, and passes the rest to a private mailbox that
  no stranger knows. The host's app reads that one. Guests and mailbox servers change nothing.
- It has the right to read the card's mailbox. It has no opening key, card key or main key, so it
  cannot read a message or answer one.
- It can still hide, delay or copy locked messages, and it sees when they come.
- The host's app must keep note of which card the private mailbox serves, because each message is
  locked for the card's own mailbox.
- In [one test](../MAILBOX_LESSONS.md#warnings-the-app-must-show-or-act-on) (W17), 19 of 20 visitors
  got in during a flood, and none without it. That was without Tor, and it knew junk by a mark. It
  needs a real puzzle, or another way to tell junk.
- Hosts without one have only the limits and the private cards.

### Ending

Erase the local copy first, then ask the mailboxes to close. If Tor is down,
say which mailbox was not asked and when its messages should expire.

## Who can see what

| Who | Sees | Does not see |
| --- | --- | --- |
| The website | A Tor visitor fetched the card, and when. A second visit can show that an answer came. **The network address of anyone who opens its pages in an ordinary browser. It may match the two by time.** | The network address, from our app. **Content too, unless it swapped the card.** |
| The card's mailbox | Whose card it is, times, a fixed message size | Content, or the guest's network address |
| A chat mailbox | A random address, times, a fixed message size | Content, names, network addresses |
| The public, on an open Nostr relay | When messages reach a card | Content. We refuse such relays for this reason. |
| The guest's provider | That Tor is in use, unless hidden by other means | Whom they contacted |
| The host | The guest's words, reply times and choice of mailbox | The guest's network address, unless the host runs the website and matches the times as above |
| Someone watching both ends | May match timing | Content |

On Nostr, the message format and size may show that a message came from this app.

## What this does not solve

- **A lookalike address.** If a message tells the guest to use
  `news-example.com`, that site can publish its own card. Only a trusted list
  helps, and only if the guest notices that it is missing.
- **A website that swaps the card,** when the guest has neither a full address
  from somewhere they trust other than that website, nor a current list that
  names this address.
- **A thief who can open the host's data.** They can answer as the host until the keys end,
  or until the guest's app sees that they were cancelled.
- **The other person keeping a copy.**
- **A false copy of our program.**
- **Floods.** Private cards and separate limits only keep the damage small.

## Work

| Part | What | Needs first |
| --- | --- | --- |
| 1. Decisions and formats | ADRs, card, first message, answer, statement, limits, threat model, formal model | Owner approval |
| 2. Throwaway network test | One locked test message over Tor to someone offline, through each network. Settles message size, SimpleX certificates, start time and whether relays limit reading. Uses the repository's own dependency versions. Never shipped. | Owner approval |
| 3. Groundwork, one person | Empty crates, licence and coverage settings, the connection interface, mailbox facts and closing, a Tor profile, and one shared test set. Allows sending on one network and receiving on another. | 2 |
| 4. SimpleX adapter | Our own small client, from the public specification | 3 |
| 5. Nostr adapter | The `nostr` library for messages, our own connection | 3 |
| 6. Tor path | The one component that opens connections | 3 |
| 7. Host storage | Main key on another device, card keys, waiting messages for each card, used request IDs, a passphrase, key destruction | 3 |
| 8. Vouching | Website, full address, test list | 1 reviewed, 6 |
| 9. Joining and chat | Steps 3 to 7, headless, on an in-memory mailbox | 1 reviewed, 3 |
| 10. Putting it together | The new terminal program and the three mailbox pairings. One owner. | 4 to 9 |
| 11. Front desk | The program above, and a puzzle or another way to tell junk. Before people at real risk depend on a public card. | 10 |

**Part 1 has the [additions](#added-on-2026-12-28) now.** They changed the card, the statement, the
limits, the threat model and the formal model.

**Order.** Parts 1 and 2 start together. Parts 4 to 7 only carry or store locked
bytes, so they can run at the same time and do not wait for the outside review.
**Parts 8 and 9 wait for it.** Each part has its own crate. Shared files belong
to the owner of part 3. No more than four people or agents build at once, and
someone who did not write a part reviews it.

**Every part** also covers fuzzing of anything it parses, a run with two clocks
that differ, macOS, Linux and Windows, and a review of
[mailbox lessons](../MAILBOX_LESSONS.md).

**Test servers.** Use a SimpleX server and a Nostr relay that we run. The test
computer publishes them at Tor addresses with the standard Tor program. The
website check needs a test certificate authority or a test domain. Contact
public servers only after the owner accepts their terms, and only with invented
messages.

## Done when

1. A guest writes while the host is off. The host starts more than an hour
   later, accepts, and both chat.
2. That passes for SimpleX, Nostr and one of each, with the same formats. One
   locked object is byte-for-byte the same through both adapters.
3. Both adapters pass the shared tests, or report the exact fact they lack.
4. A mailbox that repeats, reorders, swaps or alters messages cannot change who
   is in the chat or the text shown. Dropped messages appear as a gap once a
   later one arrives.
5. Each of these is refused: a changed card, a wrong address, a full address
   that does not match, two different cards from one site, an expired card, a
   repeated first message, a first message for another card, and a false answer.
6. A website that swaps the card is caught by the full address, if the guest got
   it somewhere else, and by a current list that names this address. With neither
   a full address nor such a list, the app shows the warning above.
7. Packet captures of our program on macOS, Linux and Windows show connections
   only to Tor, including when Tor stops during a chat.
8. After `/end`, the chat's store cannot be opened again, and the app states
   what each mailbox was asked to do.
9. All existing RC10 tests pass unchanged.
10. A card or an answer signed with a cancelled, ended or uncertified card key is refused, also if
    the key was cancelled after the guest wrote.
11. A full public card does not stop the host's other cards.
12. A guest's app skips a mailbox that asks for something it does not know, and uses another one on
    the same card.

## First version limits

- **The guest must keep the app open until the host replies.** A guest that
  restarts loses its key and must write again. The repository already lists this
  as [unsolved](../specs/GUEST_WELCOME_RECOVERY_V1.md). It is the first thing to
  fix afterwards, because few people will wait with a window open.
- **An open chat ends if either app closes.** After a crash the other person is not told.
  The host's card and waiting messages do survive a restart.
- Desktop terminal only. No QR codes.

## Still to settle

| Question | Who decides |
| --- | --- |
| Who reviews the handshake from outside the project. Parts 8 and 9 wait for this. | Owner |
| Whether 7 days is the right wait for a first message | Owner, 7 days unless changed |
| Accept SimpleX's conditions, including the notice in the app | Owner, before any public server |
| Which group publishes the first real list | Owner, after the test list works |
| Which public relays limit reading, if any | Builder, in part 2 |
| Sizes and other limits above | Builder, in part 1 |
| The numbers in the additions: four weeks, 35 days, 200 and 20 waiting messages, 20 private cards | Owner, proposed here |
| 512 bytes beside each object, or 360. By our calculation, 512 makes each message on Nostr 33,315 bytes and not 27,851, and 360 does not. SimpleX has room for both. | Owner, 512 unless changed |
| Three more upgrades: a new opening key every day, new chat keys after joining and regularly, and a clock check against Tor's signed time | Owner, before the outside review |
| Whether a front desk may reach a server on its own computer without Tor | Before part 11 |

## If this is accepted

Update [product](../PRODUCT_V2.md), [roadmap](../ROADMAP_V2.md),
[transports](../TRANSPORTS.md), [threat model](../THREAT_MODEL.md) and
`AGENTS.md` in one change. `AGENTS.md` requires a confidential handoff and an
independent comparison. Those rules stay for secret invitations. Public cards
need their own rule. Tor moves from research to required, mixnets stay later,
and independent clients stay on the roadmap. Take new ADR numbers after 0042,
which an unmerged branch already uses.

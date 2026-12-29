# Proposed spec: public card v1

**Status: proposed, not in force. Not reviewed outside the project.** Nothing
here is built. No code for vouching or joining may be written until someone
outside the project has reviewed the handshake.

Date: 2026-12-28

This page gives the exact bytes, checks and states for starting a chat from a
public card. It carries out the [approved design](../plans/PUBLIC_CARD_CHAT.md), with
[changes](../plans/PUBLIC_CARD_CHAT.md#changed-since-the-approval) and
[additions](../plans/PUBLIC_CARD_CHAT.md#added-on-2026-12-28) that the owner has not approved in
detail yet. It follows
three proposed decisions:
[ADR 0043](../adr/0043-admit-a-guest-through-a-public-card.md),
[ADR 0044](../adr/0044-require-tor-and-separate-mailboxes-per-direction.md) and
[ADR 0045](../adr/0045-allow-longer-key-packages-for-public-cards.md). If this
page disagrees with one of them, that is a mistake here. "Must" says what an app
would have to do if this is adopted.

**With only a website vouching, that website can swap the card and read the
chat.** So can anyone who hacks it. This page claims no anonymity, deletion,
interoperability or production readiness.

A [formal model](../models/public-card/README.md) of the handshake finds that website
attack. **With no stolen key,** ideal cryptography, and an honest website or a full address,
it finds no way to read the first message or the chat. A
[stolen opening key](../models/public-card/README.md#a-stolen-opening-key-the-evidence-for-r4)
was run separately, with an honest website and a short address. The thief reads first
messages. It can also write to the host in a guest's place and read the chat that the host
then makes. The guest still joins only a chat with the card's owner, and the thief cannot
read that one. Theft of the [card keys, of everything that the host's app saves, and of the main
key](../models/public-card/README.md#stolen-keys-and-cancelling) was run too. For the second, it was
also run with a cancel notice that the guest sees.
The model takes a typed full address as the host's own. It says nothing about timing, storage,
real MLS or any program, and nobody outside the project has reviewed it.

## The handshake

```text
Website            Guest                       Mailboxes                     Host
                                                          main key signs card keys
                                                          makes card, keys, mailboxes
 card  --------->  checks card and vouching
                   locks first message  -----> card's mailbox ----->  checks, saves, shows
                                                                      a person accepts
                                                                      new group, one Add
                   checks statement     <----- guest's mailbox <----  locks one answer
 notice  -------->  looks for a cancel notice
                   joins, compares group
                   chat objects <-----> one mailbox for each reader <-----> chat objects
```

| Word | Meaning here |
| --- | --- |
| Card | A small signed file that anyone may read |
| Main key | Ed25519 key that stands for one address. It signs card key certificates and cancel notices, and nothing else. The full address and the lists name it. It is [kept apart](#the-main-key) from the host's app. |
| Card key | Ed25519 key that signs one card, and the statements for people who wrote to that card. Every card has a new one. |
| Certificate | The main key's signature that a card key belongs to the address, with a number and dates |
| Cancel notice | The main key's signature that every card key below a number is no longer valid |
| Public card, private card | A public card is on a website. A [private card](#private-cards) is given to one person as a file. |
| Opening key | X25519 key that opens first messages. Every card has a new one. |
| Mailbox | A server queue that holds locked objects until they are collected |
| Reader key | X25519 key that objects for one chat mailbox are locked to |
| Reply key | The guest's reader key. The answer and every later chat object for the guest are locked to it. |
| KeyPackage, Welcome | MLS objects ([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)). The guest sends the first so that it can be added once. The host sends the second so that the guest can join. |
| Member entry | MLS calls it a leaf. It holds one member's public keys and lifetime. |
| Request | One first message and everything that belongs to it |
| Digest | SHA-256 over exact bytes |
| Drop off, collect, confirm | Put an object in a mailbox, fetch it, and tell the mailbox that it may be deleted |

## Numbers and labels

These add to the [existing registry](PROTECTED_CAPABILITY_JOIN_V1.md#code-point-registry).

| Registry | Value | Meaning |
| --- | ---: | --- |
| Object type | 7 | `ContactCardV1`, public and signed |
| Object type | 8 | `FirstMessageV1`, only inside a locked object |
| Object type | 9 | `AnswerV1`, only inside a locked object |
| Object type | 10 | `AcceptanceStatementV1`, inside `AnswerV1` |
| Object type | 11 | `MailboxAddressV1` |
| Object type | 12 | `VouchListV1`, public and signed |
| Object type | 13 | `CardKeyCertificateV1`, inside `ContactCardV1` |
| Object type | 14 | `CancelNoticeV1`, public and signed, inside `ContactCardV1` or alone |
| Admission mode | 2 | Public card |
| Encryption suite | 2 | The suite 1 algorithms in HPKE base mode |
| Application protocol | 3 | Everything on this page |
| Transport value | 3 | Mailboxes reached through Tor |

These existing values are used unchanged: object type 1 (envelope), object type 6
(message body), signature suite 1, MLS version 1 and MLS ciphersuite 1.

| Label | Used for |
| --- | --- |
| `session-chat/contact-card/v1` | Card signature |
| `session-chat/card-key/v1` | Certificate signature, by the main key |
| `session-chat/cancel-notice/v1` | Cancel notice signature, by the main key |
| `session-chat/card-key-fingerprint/v1` | The part after `#`. The fingerprint is the main key's. |
| `session-chat/first-message-hpke/v1` | Locking a first message |
| `session-chat/answer-hpke/v1` | Locking an answer |
| `session-chat/chat-object-hpke/v1` | Locking each chat object again |
| `session-chat/acceptance-statement/v1` | Statement signature |
| `session-chat/vouch-list/v1` | List signature |

The values only work together. There is no negotiation and no fallback. An app
refuses every other value. The one exception is a mailbox in a card that is of an
[unknown kind or asks for something unknown](#unknown-kinds).

### Transport profile

The profile is named `session-chat.transport.public-card.v1`. The name is for
local settings and never travels in an object. The reserved
[`private-interactive.v1`](TRANSPORT_ABSTRACTION_V1.md#stable-profile-identity-versus-adapter-identity)
is close, but it says nothing about a website, a card's mailbox or a different
network for each direction. It stays reserved.

[ADR 0044](../adr/0044-require-tor-and-separate-mailboxes-per-direction.md#proposed-decision)
sets its network rules: Tor for every connection of both people, no fallback, one
component that opens them all, a separate connection and circuit for each fetch and
each mailbox, and one adapter for each mailbox. This page adds three:

- Every message in a mailbox is [15,512 bytes](#the-locked-object).
- A mailbox must hold objects while their reader is away.
- No side traffic: no previews, reports, update checks or notifications.

### Agreeing to use Tor

**The app makes no connection before the person has agreed once to use Tor.** When it starts
without a saved answer, it shows this, for a guest and for a host:

> This app uses Tor for every connection. Your network or internet provider may see that you use
> Tor. Some countries block it.
>
> This app saves a few settings and Tor's own files on this computer. They show that it has used
> Tor, and about when.
>
> [use Tor]  [not now]

Until the person chooses [use Tor], the app does not start Tor. It looks up no name, fetches no
[list](#who-vouches) and writes none of Tor's files. The answer [use Tor] is a saved
[setting](#what-is-saved), so a restart does not ask again. [not now] is not saved. The app then
asks again at its next start, or as soon as the person wants something that needs a connection. If
the setting is missing or cannot be read, the app asks again and connects to nothing until then.

## Encoding

Objects use the [restricted CBOR rules](PROTECTED_CAPABILITY_JOIN_V1.md#restricted-encoding-profile)
of [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949.html), in short:

- One array with a fixed number of items, in the order given. Items are unsigned
  integers, byte strings or nested arrays. Nothing else: no maps, tags, floats,
  text strings, null or indefinite lengths.
- Every integer and length uses its shortest form.
- Three fields are lists: a card's mailboxes, a card's notices and a vouch list's entries. A list
  is an array whose item count is in the stated range.
- Check the size limit before parsing. Nothing may follow the array. Decode,
  encode again and compare every byte.

"Bytes 32" means a byte string of exactly 32 bytes. Times are whole Unix
seconds. Random values come from the system's secure generator. A random value
of all zeros is refused.

**Signatures** use the construction of the
[signed invitation](PROTECTED_CAPABILITY_JOIN_V1.md#signed-capability-invitation-v2):

```text
Ed25519-Sign(private key, ASCII(label) || 0x00 || canonical_cbor(positions 0 to n-1))
```

Position n is the signature, always last. The signed array is a complete array
with one item fewer, so its first byte differs from the object's. Verification is
strict: refuse a signature whose S is not below the group order, refuse a public
key or R that does not decode under
[RFC 8032 section 5.1.3](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.3) or
has small order, and check the equation without multiplying by the cofactor.

**Digests** are SHA-256 over exact bytes, with no label:

| Digest | Over |
| --- | --- |
| Card digest | The whole card file, including its signature |
| Mailbox digest | One encoded [mailbox address](#mailbox-address-type-11), from its first byte `87` to its last, exactly as it stands inside the signed card. It is never encoded again, and never taken from what a mailbox or adapter reports. |
| First message digest | The 15,000 locked bytes, without the [512 beside them](#the-512-bytes-beside-it) |
| Welcome digest | The bytes of the Welcome field |

**Libraries differ.** An app must make these checks itself where its library does not.
Known cases include these two: `ed25519-dalek` 3.0.0 accepts some public keys that RFC 8032
refuses, because it reduces a y value that is too large. `mls-rs` 0.56.0 accepts a lifetime during
its end second. This page refuses both. The section on the [group](#group) names two possible ones
in `mls-rs`.

### X25519 public keys

A public key is 32 bytes. Read as a little-endian number, it must be below 2^255 − 19.
Before use, compute X25519 with a fresh random private key and refuse the public key if
the result is all zeros. Keys made in the normal way always pass.

The first rule is an input check by the app, made before a library sees the key. It is
stricter than [RFC 7748 section 5](https://www.rfc-editor.org/rfc/rfc7748#section-5),
which tells implementations to ignore the top bit and to accept and reduce larger values.
That gives one key several byte forms, and a guest could use them to pass the
[repeat check](#host-checks-a-first-message) twice with the same key. The rule stops
these other byte forms. It does not stop every related key, which is another key that
works with the same private key. No harm from those is known.

## Time

`now` is the app's own clock in whole Unix seconds, read again before each step
that depends on it.

### Starts and ends

Every start is set early, and every check is strict:

```text
early(now) = floor((now - 300) / 3600) * 3600
start      = early(now)        end = start + length
live while   start <= now < end
```

| Object | Longest `end - start`, seconds |
| --- | ---: |
| Card key certificate | 3,024,000 (35 days) |
| Card | 1,209,600 (14 days) |
| KeyPackage, first message, host's member entry | 604,800 (7 days) |
| Vouch list | 2,592,000 (30 days) |

Two clocks up to 300 seconds apart always agree that something has begun. A guest
whose clock is four minutes ahead writes at 14:03 on its own clock, when the
host's says 13:59. The KeyPackage starts at 13:00, and the host accepts it. Starting
early costs 300 to 3,899 seconds of the length. At the end second itself,
something has ended.

**A card must end at least 604,800 seconds before its certificate does.** A statement for the last
message to a card can come 7 days after the card's end, and the certificate must still count then.
35 days are two cards of 14 days in a row and those 7 days. A cancel notice has no dates.

**A guest's app always writes exactly `start + 604,800` as the end** of its first message and
its KeyPackage. A length that someone chose would mark the person or the app version. The host
still accepts 1 to 604,800.

If the clocks are further apart, a first message can arrive before its own start. The
host's app [keeps it](#a-message-dated-later) and does not accept it yet.

### The clock rule

`now` never goes down by itself. If the clock reads less than the last value used, use
the last value. **Time is unknown** if one of these holds:

- The clock cannot be read, or is more than 300 seconds below the last value used.
- The host's app has [data](#what-is-saved), but the saved value is missing or unreadable.
- The host's app cannot save the value.

**The host's app saves the last value used, and saves it before acting on it.** So the rule
also holds after a restart. If the app stops between the two, no message is lost: it does the
step after the restart. Only an acceptance needs a new decision. The guest's app does not save
the value, so its last value counts for one run.

**How the host's app knows its first run:** it has no data at all. **Data** means everything that
[only the host's app saves](#what-is-saved). Settings and Tor's own files are not data. An app that
was used only as a guest has nothing else, so it is still on its first run as a host. Only on a
first run does the app take any clock that it can read. It saves the first value in the same step
in which it makes its data. So data without a readable value is never a first run. If someone
deletes all of the data, no card, key or message is left for an old clock to bring back.

### What this rule cannot notice

**It notices only a clock that is slower than the last value used.** A clock that is slow but
above that value is taken as right. An example: the app last ran at 09:00. The computer starts
at 17:00 with its clock at 12:00. The app counts from 12:00. Then:

- A request that has ended can pass, and could be accepted.
- Keys live longer than this page says.
- A new first message can be dated later than `now`. It is [kept](#a-message-dated-later).

**A clock that is far ahead looks the same as a computer that was off for a long time.** The
app then finishes cards and erases messages and keys that were good. It cannot prevent that.

**Someone who controls the host's clock controls every time limit that the host's app checks.**
That can also be someone on the host's network. Computers usually set their clock over a connection
that is not authenticated and does not go through Tor. The app takes the time from no mailbox,
website or message, because a stranger would then have this power.

**An old copy of the app's data brings back what it held:** the old clock value, keys that
were destroyed since, and erased messages. What was recorded since is missing. So a request
that was already accepted can be shown and accepted again. The app cannot notice this. It
goes on by the clock. Cards past their end plus 7 days are finished at once. A card that ended
yesterday is Late.

### What has ended stays ended

When the app first sees that a card has ended, it saves that with the card. When a waiting
message has ended, the app erases it and keeps its record, in one step. No later clock value
reverses either. **A card never goes from Late back to Live.** For one run, the same holds
for an answered request and a guest's request. **A cancel notice never ends either.** Neither a
clock nor a later notice makes a cancelled card key valid again.

**The guest's app remembers, for one run, the highest number that it has seen in a valid notice or
list** for each site, name and main key. C9 and L use that number too. So a website that showed a
notice once cannot take it back by showing an older file.

**A vouch list that the app has seen past its end never shows "yes" again in that run.** If the
clock later puts the list within its dates again, the list still [refuses a card](#who-vouches)
when it names another key. Otherwise a clock jump would switch off that check for the rest of
the run. With a short address, only a list stops a website that swaps the card.

This covers what the app keeps. An object that was refused because it came too late leaves no
record, so nothing marks it as ended.

### While time is unknown

**The app does nothing that depends on time.** It contacts nothing. It does not collect, send,
accept or confirm pickup. It erases only what the person asks it to, such as with [ignore],
`/end` or [destroying a card](#destroying-a-card-early). An acceptance that is not saved yet
([A6](#host-accepts)) is gone, with the group made for it. An open chat waits. An object that was
fetched but not handled is not confirmed, so the app can fetch it again. The app says, with both
times:

> This computer's clock says 27 December 2026, 14:02. The last time that this app used is
> 28 December 2026, 14:05. One of them is wrong. Check the date and time somewhere else.
>
> If the computer is wrong, set its clock. This app then goes on.
> If the computer is right: [the computer's clock is right]
>
> Since this app noticed the difference, it has collected and accepted nothing, and erased no
> message by itself.

**If the value cannot be saved,** no time has to be wrong. The app then says this instead:

> This app cannot save the time, so it has stopped collecting, sending and accepting. This does
> not mean that the clock is wrong. The disk may be full, or this app may not be allowed to write
> to it. This app goes on once it can save again. Until then it erases no message by itself.

**If the clock cannot be read,** there is no time to show or to confirm. The app then says this
instead:

> This app cannot read this computer's clock, so it collects, sends and accepts nothing. Check the
> computer's date and time settings. This app can go on only when it can read the clock again.
> Until then it erases no message by itself.

| What is wrong | The way out |
| --- | --- |
| The clock is slow now | The person sets it. The app goes on once it is at most 300 seconds below the last value used. |
| The clock was far ahead before, so the last value is wrong | The person [confirms the clock](#confirming-the-clock) |
| The clock cannot be read | It has to work again. The app shows the third message above. There is nothing to confirm, and the app does not offer it. |
| The saved value is missing or unreadable | The person confirms the clock. The app says "This app cannot read the last time that it used" in place of that time and of "One of them is wrong". |
| The value cannot be saved | Saving has to work again. The app shows the second message above. Confirming does not help, and the app does not offer it. |

### Confirming the clock

Only the person at the app can do this. The app never does it by itself, or because a
mailbox, a website or a message says so. The host's app first warns, with the new value:

> This app will count from 27 December 2026, 14:02. Do this only if you checked the date and
> time somewhere else.
>
> Every card that starts later than that will be finished now. Its waiting messages are
> erased, and this app cannot open new ones. A copy or backup of the card's key still can.
>
> If this time is wrong, you can lose good cards and messages. Keys are kept longer than they
> should be. A message that has already ended can look current, and you could accept it.

Then the host's app does this in one step:

1. It saves the clock's value as the last value used, whether that is lower or higher.
2. **It finishes every card whose start is after the new value.** It destroys the card's opening
   key and records, and erases the card's waiting messages.
3. It starts the [7 days](#ending) of each answered request and open chat again at the new value.

After that it asks the mailboxes of the finished cards to close. If that fails or the app stops
first, it asks again after a restart. The same holds for a card that is finished in the ordinary
way, 7 days after its end. The app tells the host to take each finished card's file off the
website and to make a new card.

**Why it finishes those cards.** A card made while the clock was far ahead starts in the future.
Guests refuse it until then (C7), and its opening key would live for years. For the same reason the
app destroys every [prepared card key](#making-and-publishing-a-card) whose certificate starts after
the new value, and asks for the main key again. **The signed file
cannot be recalled.** If somebody serves it when its time comes, guests can accept it as valid,
but this app cannot open what they write. A copy or backup of the key still can.

**Confirming reverses nothing.** What the app erased, finished or destroyed stays gone, and what
it [marked as ended](#what-has-ended-stays-ended) stays ended. **But if the confirmed time is
too early, this remains possible:**

- The remaining keys live longer, by as much as the clock is slow.
- An ended request can be shown and accepted if the app has no record of it. Either it had never
  arrived, or the app refused it as too late and its mailbox delivers it again. A late chat
  message can be shown in the same way.
- Good cards that start after the confirmed time are lost, with their waiting messages.

**A guest can confirm too,** in memory only. The guest has no card to finish. Its warning says
that keys may be kept too long, and that a card or an answer that has ended can look current.

## The locked object

Every message in a mailbox is exactly 15,512 bytes: one locked object and 512 bytes beside it.
**It has no visible header, type, version or ID.**

| Bytes | Content |
| ---: | --- |
| 0–31 | HPKE encapsulated key |
| 32–14,999 | Ciphertext: 14,952 bytes of plaintext and a 16-byte tag |
| 15,000–15,511 | [Beside it](#the-512-bytes-beside-it): 512 zeros in this version |

The plaintext is a 2-byte big-endian length from 1 to 14,950, then one canonical
object of that length, then zeros. The reader checks that every padding byte is
zero.

#### The 512 bytes beside it

**This version writes zeros and reads nothing here.** The space is for a later proof, such as a
solved puzzle, that a program without the opening key can check. Every message has it, chat objects
too, so its presence says nothing about a message.

- A sender always writes 512 zeros. The reader checks the length of the whole message, and then
  throws these bytes away. It refuses nothing because of them, so that older apps still work when a
  later version uses them.
- **Nothing protects them.** A mailbox can change them, and the reader does not notice. No digest
  covers them. So the same object with other bytes beside it is the same object: a first message
  is still a repeat (H9), and a chat object too (M5).
- What a sender must put here comes from the [mailbox's address](#mailbox-address-type-11). In this
  version every mailbox that an app uses asks for nothing.

#### The lock

[HPKE, RFC 9180](https://www.rfc-editor.org/rfc/rfc9180), encryption suite 2:

| Part | IANA value | Algorithm |
| --- | ---: | --- |
| KEM | `0x0020` | DHKEM(X25519, HKDF-SHA256) |
| KDF | `0x0001` | HKDF-SHA256 |
| AEAD | `0x0001` | AES-128-GCM |
| Mode | `0x00` | Base |

Each object is one single-shot seal with a new ephemeral key. The context is
used once and dropped. The reader refuses an all-zero X25519 result, as RFC 9180
section 7.1.4 requires.

**Base mode does not prove who sent an object.** Anyone who has the reader's public
key and the `info` values can lock one. For a first message all of these are
public. The answer is authenticated by its signed statement, and a chat object by
MLS.

`aad` is empty for all three. The bytes beside an object say nothing in this version, so there
is nothing extra to protect. RFC 9180 section 8.1 also tells single-shot users to
put such data in `info`. `info` is raw bytes, not CBOR:

```text
common       = 00 02 | 00 02 | 00 03 | 00 03      suite, admission mode, application, transport

first message  ASCII("session-chat/first-message-hpke/v1") || 00 || common ||
               card digest[32] || opening key[32] ||
               mailbox digest[32] of the card mailbox that the guest chose

answer         ASCII("session-chat/answer-hpke/v1") || 00 || common ||
               card digest[32] || first message digest[32] || request ID[16] || reply key[32]

chat object    ASCII("session-chat/chat-object-hpke/v1") || 00 || common ||
               group ID[32] || reader key of the receiving mailbox[32]
```

They are 139, 148 and 105 bytes long.

| Moved from | To | Why it fails |
| --- | --- | --- |
| First message for one card | Another card | Other opening key and card digest |
| First message | A chat mailbox | Other key and label |
| Answer to one request | Another request | Other reply key, first message digest and request ID |
| Answer | The guest's own mailbox after joining | Same key, other label |
| Chat object from one direction | The other direction | Each direction has its own reader key |
| Chat object from one chat | Another chat | Other reader key and group ID |
| First message | Another mailbox of the same card | Other mailbox digest |

**The reader knows which label to try.** A card's mailbox holds only first
messages for that one card. A guest's mailbox uses the answer label until the
guest joins, and the chat label after that. A chat object that the guest's app handles
before it joins is therefore dropped. A host's chat mailbox uses only the chat label.
For a first message, the host uses only the address of the mailbox that it collected the
object from. Never try a second label, key or address. A wrong key, label, address, tag,
padding or encoding all have the same result: the object is dropped.

## Objects

The last column lists what to refuse besides a wrong item type or size. It is
part of the [refusal cases](#refusal-cases). A **size** is the length of a byte string or
the number of items in an array. The value of an integer is not a size.

### Contact card, type 7

A file of at most 16,384 bytes. 16 items. The card key signs it.

| Position | Field | Type and size | Refuse |
| ---: | --- | --- | --- |
| 0 | Schema version | 1 | Any other |
| 1 | Object type | 7 | Any other |
| 2 | Signature suite | 1 | Any other |
| 3 | Encryption suite | 2 | 1, any other |
| 4 | Admission mode | 2 | 1, any other |
| 5 | Application protocol | 3 | 1, 2, any other |
| 6 | Transport value | 3 | 1, 2, any other |
| 7 | Site | Bytes 1–253 | Not in [normal form](#address), or not the typed site |
| 8 | Name | Bytes 1–64 | Not in normal form, or not the typed name |
| 9 | Certificate | Nested array, [type 13](#card-key-certificate-type-13) | A refused certificate, or one whose site or name differs from positions 7 and 8 |
| 10 | Opening key | Bytes 32 | Breaks the [X25519 rule](#x25519-public-keys) |
| 11 | Mailboxes | List of 1–4 [mailbox addresses](#mailbox-address-type-11) | 0 or 5 items, two equal items, any item that is refused. An [unknown kind](#unknown-kinds) is skipped, not refused. |
| 12 | Start | Integer, below 2^64 | After `now`, or before the certificate's start |
| 13 | End | Integer, below 2^64 | Not after the start, more than 1,209,600 later, not after `now`, or less than 604,800 before the certificate's end |
| 14 | Notices | List of 0–4 [cancel notices](#cancel-notice-type-14) | 5 items, a refused notice, one for another site or name, or two with the same main key |
| 15 | Signature | Bytes 64 | Not valid for the certificate's card key under the card label |

A notice for the card's own main key cancels older card keys. A notice for another main key tells
people with an older full address that the owner [gave it up](#giving-up-an-address).

### Card key certificate, type 13

11 items. The main key signs it. At most 486 bytes.

| Position | Field | Type and size | Refuse |
| ---: | --- | --- | --- |
| 0 | Schema version | 1 | Any other |
| 1 | Object type | 13 | Any other |
| 2 | Signature suite | 1 | Any other |
| 3 | Site | Bytes 1–253 | Not in [normal form](#address) |
| 4 | Name | Bytes 1–64 | Not in normal form |
| 5 | Main key | Bytes 32 | Does not decode, or small order |
| 6 | Card key | Bytes 32 | Does not decode, small order, or equal to the main key |
| 7 | Number | Integer 1 to 2^64 − 2 | 0 and 2^64 − 1. [Cancelled](#cancel-notice-type-14) if a notice or a list says so. |
| 8 | Start | Integer, below 2^64 | After `now` |
| 9 | End | Integer, below 2^64 | Not after the start, more than 3,024,000 later, or not after `now` |
| 10 | Signature | Bytes 64 | Not valid for position 5 under the certificate label |

### Cancel notice, type 14

8 items. The main key signs it. At most 434 bytes. It stands in a card, or alone in a file.

| Position | Field | Type and size | Refuse |
| ---: | --- | --- | --- |
| 0 | Schema version | 1 | Any other |
| 1 | Object type | 14 | Any other |
| 2 | Signature suite | 1 | Any other |
| 3 | Site | Bytes 1–253 | Not in [normal form](#address) |
| 4 | Name | Bytes 1–64 | Not in normal form |
| 5 | Main key | Bytes 32 | Does not decode, or small order |
| 6 | Lowest number that still counts | Integer 1 to 2^64 − 1 | 0 |
| 7 | Signature | Bytes 64 | Not valid for position 5 under the notice label |

- **It cancels every certificate of that main key, site and name with a lower number.** 1 cancels
  nothing.
- **A first notice with number 1 is made with the main key.** It lets a host without a public card show
  that nothing is cancelled.
- **2^64 − 1 gives the main key up.** No certificate can have a number that high, so none counts.
- **It has no date and never ends.** Of several notices for one main key the highest number that the
  app has seen counts, so an older notice takes nothing back. But a website can serve an older notice in
  place of a newer one, and an app that never saw the newer one cannot tell.
- Anyone may copy it and pass it on. Whoever has a notice can publish it, but cannot make one.

### First message, type 8

13 items.

| Position | Field | Type and size | Refuse |
| ---: | --- | --- | --- |
| 0 | Schema version | 1 | Any other |
| 1 | Object type | 8 | Any other |
| 2 | Admission mode | 2 | 1, any other |
| 3 | Application protocol | 3 | Any other |
| 4 | Transport value | 3 | Any other |
| 5 | Card digest | Bytes 32 | Not the card whose key opened it |
| 6 | Request ID | Bytes 16, random | All zeros, or [seen before](#host-checks-a-first-message) |
| 7 | KeyPackage | Bytes 1–4,096 | See [KeyPackage](#keypackage), or its init key was seen before |
| 8 | Text | Bytes 1–8,000, UTF-8 | See [text](#text) |
| 9 | Guest's chat mailbox | [Mailbox address](#mailbox-address-type-11) | A refused address, or a kind that the card does not list |
| 10 | Reply key | Bytes 32 | Breaks the [X25519 rule](#x25519-public-keys) |
| 11 | Issue time | Integer, below 2^64 | Not the KeyPackage's start, or not before the card's end. After `now`: [kept, but not accepted yet](#a-message-dated-later). |
| 12 | End time | Integer, below 2^64 | Not the KeyPackage's end, or not after `now` |

### Answer, type 9

6 items.

| Position | Field | Type and size | Refuse |
| ---: | --- | --- | --- |
| 0 | Schema version | 1 | Any other |
| 1 | Object type | 9 | Any other |
| 2 | Application protocol | 3 | Any other |
| 3 | Transport value | 3 | Any other |
| 4 | Welcome | Bytes 1–4,096 | Digest is not statement position 8. See [guest checks an answer](#guest-checks-an-answer). |
| 5 | Statement | Nested array, type 10 | A refused statement |

### Acceptance statement, type 10

17 items. The card key signs it.

| Position | Field | Type and size | Refuse |
| ---: | --- | --- | --- |
| 0 | Schema version | 1 | Any other |
| 1 | Object type | 10 | Any other |
| 2 | Signature suite | 1 | Any other |
| 3 | Admission mode | 2 | 1, any other |
| 4 | Application protocol | 3 | Any other |
| 5 | Transport value | 3 | Any other |
| 6 | Card digest | Bytes 32 | Not the card the guest used |
| 7 | First message digest | Bytes 32 | Not the exact bytes the guest sent |
| 8 | Welcome digest | Bytes 32 | Not the Welcome in this answer |
| 9 | Group ID | Bytes 32, random | All zeros, or not the joined group's |
| 10 | Epoch | 1 | Any other, or not the joined group's |
| 11 | Host's member signature key | Bytes 32 | Does not decode, small order, the guest's own key, the card key, the main key, or not leaf 0's |
| 12 | Guest's member signature key | Bytes 32 | Not the guest's own key, or not leaf 1's |
| 13 | Host's chat mailbox | [Mailbox address](#mailbox-address-type-11) | A refused address, the guest's own mailbox, or a kind that is [neither of the two allowed](#host-accepts) |
| 14 | Reader key for that mailbox | Bytes 32 | Breaks the [X25519 rule](#x25519-public-keys), or the guest's own reply key |
| 15 | End time | Integer, below 2^64 | Not the request's end time, or not after `now` |
| 16 | Signature | Bytes 64 | Not valid for the card key under the statement label |

The guest's own mailbox and reply key are covered through position 7. Everything in the
last column for positions 9 to 15 belongs to [check R5](#guest-checks-an-answer), not to
parsing.

### Mailbox address, type 11

It grants one right: to drop off. Every kind has the same seven outer items, so an app
can step over a kind that it does not know. At most 512 bytes.

| Position | Field | Type and size | Refuse |
| ---: | --- | --- | --- |
| 0 | Schema version | 1 | Any other |
| 1 | Object type | 11 | Any other |
| 2 | Transport value | 3 | Any other |
| 3 | Kind | Integer 1–65,535. 1 is SimpleX, 2 is Nostr. | 0 and 65,536. For the rest, see [unknown kinds](#unknown-kinds). |
| 4 | Details | Bytes 1–433 | 0 and 434 bytes. For kinds 1 and 2, any details that the next table refuses. |
| 5 | What it asks for | Integer 0–65,535. 0 is nothing. | 65,536. In a first message or a statement, any value but 0. For a card, see [unknown kinds](#unknown-kinds). |
| 6 | Terms | Bytes 0–64 | 65 bytes, or not empty although position 5 is 0 |

**Position 5 leaves room for a puzzle.** It says what the owner of the mailbox wants to find in the
[512 bytes beside each object](#the-512-bytes-beside-it), and position 6 can hold a setting for it.
This version defines only "nothing", with empty terms.

The details of kinds 1 and 2 are one more canonical array inside that byte string, with
nothing after it. **Both are provisional.** The
[network test](../plans/PUBLIC_CARD_NETWORK_TEST.md) will show the real field sizes.

| Position | Kind 1, SimpleX, 5 items | Kind 2, Nostr, 3 items | Refuse |
| ---: | --- | --- | --- |
| 0 | Server name, bytes 1–253 | Same | Breaks the [server name rule](#server-names) |
| 1 | Port, 1–65,535 | Same | 0 and 65,536 |
| 2 | Server identity, bytes 32 | Mailbox public key, bytes 32 | Kind 1: all zeros. Kind 2: not the x coordinate of a secp256k1 point. |
| 3 | Queue's sender ID, bytes 16–24 | — | 15 and 25 bytes |
| 4 | Queue's X25519 key, bytes 32 | — | Breaks the [X25519 rule](#x25519-public-keys) |

Two addresses are equal if their encoded bytes are equal. An app **can use** a kind if it
has an adapter that can drop off in such a mailbox and can also make one. An address of
kind 1 or 2 that the app cannot use is still well formed.

#### Unknown kinds

An address is **unknown** if its kind is neither 1 nor 2, or if it asks for anything but 0.

| Where | What the app does with an unknown address |
| --- | --- |
| Card | **Skips that address.** It checks the seven outer items, never reads the details or the terms, and tells the person how many mailboxes it skipped. It refuses the card only if no mailbox that it can use is left (C10). |
| First message | Refuses it, like every kind that the [card does not list](#guest-sends-a-first-message) |
| Statement | Refuses it, like every kind that is [neither of the two allowed](#host-accepts) |

**This is the one exception to the rule that an unknown value is refused.** It lets old
apps keep working when a later version of this page adds a kind or a puzzle. Neither needs a new
card version. A host who asks for a puzzle can keep a second mailbox on the card that asks for
nothing, for people with older apps. The exception is safe in a card because:

- The card's signature covers every byte of the address, skipped or not. Nobody else can
  add, change or remove one.
- The app acts on nothing inside a skipped address.
- The card's owner offers all the mailboxes as equal choices. Skipping one leaves fewer
  choices. It changes no key, no check and no network path.

A broken address of kind 1 or 2 that asks for nothing still refuses the whole card.

### Vouch list, type 12

A public file of at most 524,288 bytes. 8 items.

| Position | Field | Type and size | Refuse |
| ---: | --- | --- | --- |
| 0 | Schema version | 1 | Any other |
| 1 | Object type | 12 | Any other |
| 2 | Signature suite | 1 | Any other |
| 3 | List key | Bytes 32 | Not the key in the app's own settings |
| 4 | Start | Integer, below 2^64 | After `now`, earlier than a copy the app already has, or [the same start with other bytes](#who-vouches) |
| 5 | End | Integer, below 2^64 | Not after the start, or more than 2,592,000 later. If it is not after `now`, the list is [out of date](#who-vouches). |
| 6 | Entries | List of 1–1,000 `[site, name, main key, lowest number]` | 0 or 1,001 entries, or wrong order |
| 7 | Signature | Bytes 64 | Not valid for position 3 under the list label |

An entry's first three items follow certificate positions 3 to 5. The fourth is an integer below
2^64: the lowest number that still counts, as in a [cancel notice](#cancel-notice-type-14), or 0 if
there is no notice. **The publisher takes it only from a notice whose signature it has checked.**
Entries are sorted by site, then name, comparing bytes, with a shorter value before a longer one
that starts with it. The same site and name may not appear twice.

### Chat object

The plaintext is the existing [envelope v1](LOCAL_STREAM_PROFILE_V1.md#envelope-v1), with
narrower values. 5 items.

| Position | Field | Type and size | Refuse |
| ---: | --- | --- | --- |
| 0 | Envelope version | 1 | Any other |
| 1 | Object type | 1 | Any other |
| 2 | Envelope ID | Bytes 16, random | All zeros, or [used before](#both-check-a-chat-object) with another payload |
| 3 | Expiry | Integer, below 2^64. The sender writes exactly `early(now) + 604,800`. | Not after the receiver's `now`. The receiver accepts any later value. |
| 4 | Payload | Bytes 1–14,918: one MLS PrivateMessage | 0 and 14,919 bytes, or [not a valid message](#both-check-a-chat-object) |

Inside MLS is the existing [message body](LOCAL_STREAM_PROFILE_V1.md#messages), type
6, with this page's values:

| Position | Field | Value |
| ---: | --- | --- |
| 0 | Body version | 1 |
| 1 | Object type | 6 |
| 2 | Application protocol | 3 |
| 3 | Transport value | 3 |
| 4 | Sequence number | 0–1,023. Each sender counts its own from 0. |
| 5 | Kind | 1 `ready`, 2 `text`, 3 `close` |
| 6 | Content | `text`: 1–1,024 bytes of UTF-8. The others: empty. |

### Text

A **character** is one Unicode scalar value: any code point except the surrogates
U+D800–DFFF. It is not a letter as a reader sees it. One emoji can be several. A
scalar value takes 1 to 4 bytes in UTF-8, so 2,000 take at most 8,000.

The **unsafe characters** are U+0000–001F, U+007F–009F, U+061C, U+200E–200F,
U+2028–202E and U+2066–2069: controls and text direction marks. To **clean** a text,
replace each CR LF pair, CR, LF, tab, U+2028 and U+2029 with one space, then remove
every other unsafe character. Change nothing else. The **spaces** are U+0020,
U+00A0, U+1680, U+2000–200A, U+202F, U+205F and U+3000.

**The receiver counts the characters and bytes of the text exactly as it arrived, before
any cleaning.**

| | First message | Chat text |
| --- | --- | --- |
| Limit | 2,000 characters and 8,000 bytes | 1,024 bytes |
| Sender | Cleans the text, shows the result, then counts and locks it | Same |
| Receiver, unsafe characters | Cleans the text again before showing it | Refuses, as body type 6 does today |
| Both refuse | Invalid UTF-8, too long, or only spaces or nothing left after cleaning | Invalid UTF-8, too long, empty or only spaces |

**Known gap: some characters show nothing.** The unsafe list leaves out U+00AD,
U+200B–200D, U+2060, U+FEFF, the tag characters U+E0000–E007F, characters that look blank
such as U+115F, U+2800 and U+3164, long runs of combining marks, and others. Real languages
and emoji need some of them, so the app does not remove any. A message can therefore look
empty, hide characters or spill out of its line. The app must show each first message and
each chat text inside a frame of its own, with the number of characters that arrived, so
that one that looks empty is still seen as a message.

Show plain text only. Never open, preview or fetch a link. Never show an error text or
a reason that a mailbox or website supplied.

### Sizes

The largest object of each kind fits. Room is 14,950 bytes. Times and numbers are counted at 9
bytes and mailbox addresses at their 512-byte limit, so real objects are smaller.

| Part | First message | Answer | Chat object |
| --- | ---: | ---: | ---: |
| Array head and small integers | 6 | 5 | 3 |
| Text | 8,003 | — | — |
| KeyPackage or Welcome | 4,099 | 4,099 | — |
| Digests, IDs and keys | 85 | — | 17 |
| Mailbox address | 512 | — | — |
| Times | 18 | — | 9 |
| Statement | — | 833 | — |
| MLS message with 1,024 bytes of text | — | — | 1,377 |
| **Largest** | **12,723** | **4,937** | **1,406** |
| Left over | 2,227 | 10,013 | 13,544 |

- The statement is 7 bytes of head and small integers, 102 of digests, 34 of
  group ID, 1 of epoch, 68 of member keys, 512 of mailbox, 34 of reader key, 9 of
  time and 66 of signature.
- 2,000 characters of 4 bytes are the 8,000 bytes counted above. Chat text is
  smaller because body type 6 allows 1,024 bytes. If a later version allowed 8,000,
  the MLS message would take 8,286 bytes and the object 8,318, which still fits.
- The largest addresses that these layouts allow are 363 bytes for SimpleX and 303
  for Nostr. Our own KeyPackages are 304 bytes.
- The largest card is 4,719 bytes: 8 of head and small integers, 321 of site and name, 486 of
  certificate, 34 of opening key, 2,049 of mailboxes, 18 of times, 1,737 of notices and 66 of
  signature. The largest vouch list is 365,125.

## Address

```text
site[/name][#fingerprint]          news.example/anna#67TP-JFTV-TSKW-5XMS-7XR4-10ZR
```

An address without the part after `#` is a **short address**. One with it is a
**full address**.

### Read what the person typed

Stop at the first failure and say what to fix. Nothing has been contacted yet.

1. Refuse more than 1,024 bytes of UTF-8. Remove U+0020, U+0009, U+000A and U+000D at both
   ends. Remove no other kind of space. The steps below refuse it.
2. Split at the first `#`. If there is one, the rest is the fingerprint. **A
   missing or broken fingerprint after `#` is refused.** Never go on as if the
   address were short.
3. Split what is before `#` at the first `/`. If there is one, the rest is the name.
   An empty name and a second `/` are refused. With no `/`, the name is `default`.
4. **Name.** Change A–Z to a–z. Accept 1 to 64 characters from a–z, 0–9 and `-`,
   with a letter or digit at both ends. Refuse everything else.
5. **Site.** Refuse a dot at the end. Apply ToASCII from
   [UTS #46](https://www.unicode.org/reports/tr46/) with CheckHyphens, CheckBidi,
   CheckJoiners, UseSTD3ASCIIRules and VerifyDnsLength true, and
   Transitional_Processing false. Any error refuses. This lowers the case and turns an
   international name into its `xn--` form. The result must meet the
   [server name rule](#server-names).
6. **Writing systems.** Decode each part of the site that starts with `xn--`. Each
   part, between dots, must be single-script as defined in
   [UTS #39 section 5.1](https://www.unicode.org/reports/tr39/#Mixed_Script_Detection).
7. **Fingerprint.** Change a–z to A–Z and remove every `-`. Then change `O` to `0`, and
   `I` and `L` to `1`. Exactly 24 characters from the alphabet below must be left.
   `U` and everything else is refused.

The results are the **normal form**. A stored value is in normal form if these rules
turn it into the same bytes. Site and name are ASCII bytes. Compare them with card
positions 7 and 8 byte by byte. `www.news.example` and `news.example` are
different sites. Apps with different Unicode versions may disagree about whether to
refuse a new international name.

Show the whole address before anything is written, with a fingerprint only if the person
typed one. Leave out the name `default`. If the site has an `xn--` part, show both forms.

| Typed | Result |
| --- | --- |
| `News.Example/Anna` | `news.example`, `anna` |
| `news.example` | `news.example`, `default` |
| `news.example/anna#67tpjftvtskw5xms7xr4lozr` | The same key as the example above |
| `https://news.example/anna`, `news.example:443`, `me@news.example` | Refused: no `https://`, port or user name |
| `news.example/`, `news.example/anna/x`, `news.example/anna?x` | Refused |
| `news.example/anna#`, or one character missing after `#` | Refused, not treated as a short address |
| `localhost`, `192.0.2.1`, `[2001:db8::1]` | Refused |

#### Server names

A site or a mailbox's server name in normal form has at most 253 bytes and at least
two parts separated by dots. Each part has 1 to 63 characters from a–z, 0–9 and
`-`, with no `-` at either end. The last part starts with a letter. This excludes IP
addresses and names without a dot. Mailbox server names are always given and
shown in this form.

### Fingerprint

```text
input       = ASCII("session-chat/card-key-fingerprint/v1") || 0x00 || main key[32]
fingerprint = the first 15 bytes (120 bits) of SHA-256(input)
```

Read the 120 bits from the front, five at a time. Write each value as one character
of the [Crockford base32](https://www.crockford.com/base32.html) alphabet, and put a
`-` after every fourth, except at the end:

```text
value      0         10        20        30
           0123456789ABCDEFGHJKMNPQRSTVWXYZ
```

All 24 characters must match the main key in the card's certificate. There is no shorter form and
no check character. The full address stays the same for every card, as long as the main key does.

**Worked example.** The key is the public key of
[RFC 8032 section 7.1, test 1](https://www.rfc-editor.org/rfc/rfc8032#section-7.1).
Its private key is published too, so never use it for a real card.

```text
main key       d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
label          36 bytes
input          69 bytes
               73657373696f6e2d636861742f636172642d6b65792d66696e6765727072696e742f7631
               00
               d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
SHA-256        31f5693f5bd667c2f6993f704083f81ee03319a21a8c82e354c949220d1795ab
first 15       31f5693f5bd667c2f6993f704083f8
values         6 7 26 22  18 15 26 27  26 25 19 28  5 29 20 25  7 29 24 4  1 0 31 24
fingerprint    67TP-JFTV-TSKW-5XMS-7XR4-10ZR
full address   news.example/anna#67TP-JFTV-TSKW-5XMS-7XR4-10ZR
```

## Making and publishing a card

### The main key

**An address has one main key at a time.** It is saved in a file under a passphrase, on something
that the host can unplug. The host's app never saves the key itself, only the public half.

When the app makes a main key, it also does this:

- It warns if the file is on the same disk as the app's own data: "Someone who copies this computer
  would copy this key too. Put it on something you can unplug."
- **It makes the [give-up notice](#giving-up-an-address) at once,** and asks the person to keep it
  somewhere else than the main key. "If you lose the main key, or someone steals it, this file is
  the only way to end this address. Whoever finds it can end your address, but cannot pose as you."
  The app keeps no copy of it.
- It makes a first [cancel notice](#cancel-notice-type-14) with number 1, which cancels nothing.

**The file also holds the highest number used and the newest cancel notice.** So the host can go on from
another computer with the file alone.

The app cannot know whether the key stays plugged in. If it does, keeping it apart protects nothing.
**Opening it on a computer that someone else controls gives it to them.** The app can hide it from later
copies of the disk, but not from a program that is watching. So each time it says: "Open your main key
only on a computer that you trust."

**Preparing card keys.** The app needs the main key at least every four weeks, and sooner if the host
replaces cards early. Each time it does this:

1. It opens the file with the passphrase, and compares the public half with the one that it saved. If
   the file has a newer cancel notice than the app, the app first
   [takes that notice over](#cancelling-stolen-keys).
2. It makes new card keys: two for public cards, and as many for
   [private cards](#private-cards) as the person asks for, up to 20.
3. Each gets the next number. That is 1 more than the highest number in the main key's file and in
   the app's own data. **The app saves the new highest number in both places before it uses a
   signature.** So a number is not used twice, also after an old copy of one of the two came back.
4. It signs one certificate for each. All start at `early(now)` and last 3,024,000 seconds.
5. It saves the card keys and certificates in one step, and destroys card keys from earlier times
   that no card uses. **It keeps every certificate until its end,** also when it has destroyed the
   card key, so that it knows its own (W3). A certificate holds no secret.
6. It erases the main key from memory and says: "You can unplug your main key now."

The app reminds the person when the last prepared key for a public card is in use and that card has
7 days left. Without the main key the current card goes on until its end, but no new card can be made.

### Making a card

The host's app does this in order. It stops at the first failure.

1. The person has [agreed to use Tor](#agreeing-to-use-tor), time is known and Tor works. The
   address is in normal form and has no `#`. The app [checks its own website](#the-hosts-check-of-its-own-website)
   once. If it finds W2, the person decides about that first. Otherwise an app with old data could
   make a card with a cancelled key.
2. Take a [prepared card key](#the-main-key) that no card has used. If none is left, or its
   certificate ends too soon, ask for the main key. **A card key signs one card only.**
3. Make a new opening key and one new mailbox on each of the 1 to 4 servers that
   the person chose. **A mailbox belongs to one card only.** It is never on two, and the
   card gives it only one address. A message locked for one address of a mailbox would
   not open under another. The app compares the mailboxes themselves, by queue ID or
   mailbox key and not only by address bytes. If one is there twice, it makes no card. **If a
   later mailbox cannot be made, the app asks those that it already made to close,** and makes no
   card.
4. Sign the card with the card key. It lasts 1,209,600 seconds (14 days), unless the person picks
   fewer days, and always ends at least 604,800 seconds before its certificate. It carries the
   newest cancel notice of its own main key, if that cancels anything, and the give-up notices of earlier
   main keys for the same site and name, the newest first, up to 4 in all. Run the guest's checks C3
   to C8 on it.
5. Save the card, both private keys and the rights to its mailboxes in one step. With
   each right, save which address on the card it belongs to.
6. Only then give the person the file and the full address. For a [private card](#private-cards)
   the next lines do not apply. Say, with the site's own name: "The
   full address lets people check news.example. Do not publish it only there. Print it, or put it
   somewhere else too."

The file is the card's exact bytes. The person puts it at
`https://<site>/.well-known/session-chat/<name>`, with no file extension.
**A host who has no public card puts the newest cancel notice there, alone.** Otherwise people with a
[private card](#private-cards) are told each time that the app could not check it. The app gives the host
that file too.

**Replacing a card does not end the old one.** The app keeps collecting from the old
card's mailboxes and opening its messages until 7 days after the *old* card's own
end. A first message that was waiting still opens. This page sets no limit on the number of live
public cards. To end an old card, the host has to [cancel its key](#cancelling-stolen-keys).

### The host's check of its own website

The host's app fetches its own card the way a guest does, when it starts and then
at a random time about once a day. The request contains nothing that says who asks.
A website that guesses correctly can still show the host the true card.

The app compares exact bytes with the cards and notices that it saved for this address, private and old
ones included. If the website gives the host a card made with a stolen key, this finds it (W2, W3).
A website that gives that card only to guests stays unnoticed. The first row that fits counts:

| No. | The website gives | The host sees |
| --- | --- | --- |
| W1 | The current card, twice, and it is not finished. If the address has no public card: its newest cancel notice, twice. If it was given up: the give-up notice. | Nothing |
| W2 | In either fetch, a certificate or a notice with a valid signature by this address's main key, that this app has no record of. Certificates that have ended do not count. Or a current list has a higher lowest number for that main key than this app does. | The message about the main key, below |
| W3 | In either fetch, a card for this address that is not one of these cards, with a valid signature by a card key whose [certificate](#the-main-key) this app made, even if it has destroyed that key | The message about a card key, below |
| W4 | In either fetch, any other file that is not one of these | "Your website shows a file that this app did not make. Someone may be reading messages meant for you. Put your card's file on the website again. If this comes back, someone else can change your website. Until that stops, give people the full address, and not through this website." |
| W5 | In either fetch, a private one of these cards | "Your website shows a private card. Take it off now. Everyone can write to it, and it can show who you gave it to. Then destroy it and make a new one for that person." |
| | In either fetch, an older one of these cards, a finished one, an older notice, or a notice alone although the address has a current public card | "Your website shows an old card. Put the new file there, or take the old one off." If that card is finished: "This app destroyed its key and cannot open what guests write to it. A copy or backup of the key still can." If it is not finished, but this app saw it end: "By this computer's clock it has ended. Guests whose clock agrees refuse it." If the other copy differs: "It gave two different cards, so guests are refused." If a newer card has a notice that the old one lacks: "Guests cannot see that you cancelled your old keys." |
| W6 | Anything else: no answer, an error, or a fetch that C1 refuses | "Could not check your card." |

For W2 the app says:

> Your website or a list shows something that was signed with your main key, but this app has no
> record of it.
>
> Did you use your main key on another computer, or restore an old copy of this app's data? Then it
> may be your own. Open your main key here, so that this app can take over what is newer.
> [open my main key]
>
> If not, someone else has your main key. New cards and cancelling do not help. You need a new
> address. [give up this address]

For W3 the app says:

> Your website shows a card that was signed with a key from this computer, but this app has no record
> of making it.
>
> Did you restore an old copy of this app's data, or use the data on two computers? Then the card
> may be your own. This app cannot open messages to it. Make a new card and put it on your website.
>
> If not, someone has copied this app's data. A new card alone does not stop them. You need your main
> key. [cancel all keys so far]

The app cannot tell the cases apart, so it names them all. The result of a check changes nothing
else. The app keeps its cards and keys and goes on collecting until the person decides.

### Cancelling stolen keys

**The host does this when someone may have copied the computer or the app's data.** It needs the main
key. The app warns first:

> Cancel all keys that this app has made so far? You need your main key.
>
> Every card that you gave out until now stops working, private cards too. Waiting messages are erased.
> People who are still waiting for an answer have to write again. Chats that have started go on.
>
> Whoever copied your keys can still open the messages that they recorded.
>
> Do this only on a computer that you trust. If someone still controls this one, they get your main key
> as soon as you open it here. Then only giving up your address helps. Use another computer: this app
> there needs only the file with your main key.
>
> [cancel all keys so far]  [stop]

1. The app opens the main key as when [preparing card keys](#the-main-key). It takes the next number
   as the lowest number that still counts, saves it in both places, and signs the
   [cancel notice](#cancel-notice-type-14). Then it prepares new card keys, from that number up.
2. In one step, it saves the notice and the new keys, and does for every card with a lower number
   what [destroying a card](#destroying-a-card-early) does. It destroys their card keys too.
3. It makes a new card, which carries the notice. The person puts it on the website and sends the
   notice to every list that names the address. The old mailboxes are asked to close.

**The notice goes on every later card of this main key,** and into the main key's file. A cancelled number
never counts again.

**Taking over a notice.** If the main key's file has a newer notice than the app's data, step 2 is done
with that notice. That happens after the host cancelled on another computer, or restored an old copy of
the data. The app asks first, because it finishes cards and erases their waiting messages.

**Who is told:** a guest whose app sees the notice, on the website or through a list, when it
fetches a card or [just before it joins](#looking-for-a-cancel-notice). **A website that works with the
thief can hold the notice back.** Then only a list helps, and otherwise the old keys go on working
until their certificates end, at most 35 days after they were made. A chat that has started does not
use these keys, and a notice does not end it.

### Destroying a card early

The host may want to end one card at once, for example because of a flood, or because a private card
got into the wrong hands. This needs no main key. **Guests are not told, and it does not stop someone
who has copied the card's keys.** Against that, the host must [cancel them](#cancelling-stolen-keys).
The app offers it for every card that is not finished, and warns first:

> Destroy this card now? This app destroys its key and erases its waiting messages. It can never
> open a message to this card again.
>
> Guests may still see the card and write to it. You will not get those messages. A copy or backup
> of the key can still open messages that someone recorded. A disk can also keep traces of what this
> app erased.
>
> If someone may have copied your keys, do not stop here. Cancel them.
>
> [destroy this card now]  [keep it]

1. In one step, the app marks the card as finished, destroys its opening key, card key and records,
   and erases its waiting messages. **It says that the card is destroyed only after it knows that this
   was saved.** Otherwise it says: "This card is not destroyed yet. This app could not save the
   change." It then collects nothing for this card, and tries again.
2. It asks the card's mailboxes to close. If that fails or the app stops first, it asks again after
   a restart.
3. It tells the host to take the card's file off the website. The file cannot be recalled.

Step 1 also works while time is unknown or Tor is down. Step 2 then waits. A chat that was already
accepted does not need the card and goes on.

### Giving up an address

**This is the way out if the main key is lost or stolen.** It needs only the give-up notice, which is a
[cancel notice](#cancel-notice-type-14) with the number 2^64 − 1. The app warns first:

> Give up this address for good? No card can ever be made for it again. The full address that you gave
> out stops working. You need a new one, and have to give it to people yourself.
>
> [give up this address]  [keep it]

1. The person opens the give-up notice in the app. The app checks that it is for this address's main
   key. With the main key itself, the app can make the same notice again.
2. In one step, the app saves that the address is given up, does for all of its cards what
   [destroying a card](#destroying-a-card-early) does, and destroys all of its card keys.
3. The person puts the notice on the website and sends it to every list that names the address. **It can
   stand there alone, as the whole file.** If the host makes a card with a new main key for the same
   site and name, that card carries the notice.

A later card for the same site and name has a new main key, and so a new full address. **That is what
"a new address" means on this page.** A guest who types the old full address is told that it was given
up, if the website shows the notice. A signed list that still names the old key makes guests refuse the
new card (C9), until the list changes.

If the host has neither the main key nor the notice, the app can only destroy the cards and card keys.
Nobody is told. A thief of the main key can go on for good.

### Private cards

**A private card is for one person whom the host already knows.** The host gives them the file directly.
It is never on the website. So a flood on the public card does not reach it. A stranger never needs one.

- It is an ordinary [card](#contact-card-type-7) with its own card key, opening key and mailboxes.
  **Nothing in it says that it is private or whom it is for.** The host can give it a label. The label
  stays in the host's app.
- Its [limit](#host-checks-a-first-message) is 20 waiting messages, and the app collects for it first.
- A host has at most 20 private cards that are not finished, because each one is another mailbox to
  check over Tor.
- Like every card it lasts at most 14 days, and then the host has to hand over a new one. **One that is
  made late in the four weeks ends sooner,** because its card key does. The app shows the end first.

The app says when it makes one:

> Give this file only to the person it is for. Whoever has it can write to you, and it shows that its
> owner knows you. How you send it can show that too.

**The guest opens the file in the app.** The app first reads it without any connection. Then it shows:

> This card says that it is for news.example/anna. Nobody has checked that. If you have the full
> address, with the part after #, type it here.
>
> This app asks news.example through Tor whether the owner has cancelled this card.
>
> [go on]  [stop]

After [go on] come the [card checks](#guest-checks-a-card), without the two fetches. C9 then includes a
[look for a cancel notice](#looking-for-a-cancel-notice). If the person typed no full address and no
current list says "yes", the app says: "Only whoever gave you this file vouches for this card. If you
did not get it from the owner directly, it could be false."

## Fetching a card

When a guest has typed an address that [reads correctly](#read-what-the-person-typed), the app
shows this, with the site's own name:

> This app gets the card through Tor, so it does not show news.example your network address. An
> ordinary browser does show it, and news.example can match the two by time. If you just visited
> that website in an ordinary browser, stop and come back later. Next time, use Tor Browser for it.
>
> [get the card]  [stop]

**Until the person chooses [get the card], the app makes no connection and no name lookup for this
address.** It asks each time that someone types an address. After [stop] it keeps nothing.

**Tor hides only what goes through it.** A guest who opened the host's web page in an ordinary
browser has already shown the website their network address. If the app fetches the card soon
after, a website with few visitors can match the two by time. So can a host who runs the website.
The app cannot prevent that, and this page cannot say how much later is enough. Whether the app
should also [wait by itself](#for-the-owner-to-decide) is open.

The app fetches `https://<site>/.well-known/session-chat/<name>` twice, on two
connections and two Tor circuits. Each request is the same:

```text
GET /.well-known/session-chat/<name> HTTP/1.1
Host: <site>
Accept-Encoding: identity
Connection: close
```

Send no other header, cookie or login. Use port 443 and TLS 1.2 or 1.3. Check the
certificate against the public authorities for `<site>`. Only status 200 counts.
**Follow no redirect.** The body may have a length, come in chunks or end with the
connection. Refuse a `Content-Encoding`. Stop reading and refuse if the body has more
than 16,384 bytes.

**The file can also be one [cancel notice](#cancel-notice-type-14) alone.** Its second item says so.
The app then has no card and stops at C3.

### Looking for a cancel notice

The fetch of a public card is also the first look for a notice. **The guest's app looks again just
before it joins, for every card (check L).** For a private card it also looks right after the person
opens the file. It fetches the same path with the same request, once. One fetch is enough,
because a notice is signed. It also checks every list that it has, by the rules of
[who vouches](#who-vouches), and the numbers that it has
[seen in this run](#what-has-ended-stays-ended).

| What it finds | Result |
| --- | --- |
| A valid notice for the card's site, name and main key, alone or in a card, or a list, also an ended one, or a number seen earlier, that [cancels](#cancel-notice-type-14) the card's key | **Cancelled.** The app stops. |
| A current list that names another main key for this address | **Refused,** as in C9 |
| A card or a notice for the same site, name and main key that passes C3 to C5, a card also C7, and nothing that cancels the number | The app goes on |
| Anything else: no answer, an error, a broken file, or a card with another main key | **Could not check.** The person decides. |

Before joining, the app says for "cancelled":

> The card's owner has cancelled the key that signed this answer. Someone else may have it, and may
> have read your message. This app did not join. Get the new card and write again.

And for "could not check":

> This app could not check whether the owner has cancelled this card's key. If someone stole that key,
> they could be the one who answered.
>
> [try again]  [join anyway]  [stop]

If the website shows a card with another main key, the app says that first: "The website now shows
another key for this address." When a private card is opened, the words are "write" and "wrote" in
place of "join" and "answered".

- **A website can hide a notice,** by giving an old card, an older notice or no answer. The app cannot tell a hidden
  notice from none, unless a current list has it.
- **The website sees one more Tor visit, soon after the host answered.** Someone who runs both the
  website and a mailbox, or watches both, can match the two by time. This page accepts that, because
  otherwise a stolen key works until the end of its certificate, also against people who are waiting.

### Who vouches

| Voucher | Result | What the guest's app does |
| --- | --- | --- |
| Website | The card came from it | Shows it as "yes". It is always the weakest. |
| Full address | Fingerprint matches | Shows "matches the address you typed". Below it: "This helps only if you got the address from somewhere you trust other than news.example", with the site's own name. |
| | Fingerprint differs | Refuses the card |
| Signed list, valid and current | Names this address with this main key, and its lowest number does not cancel the card's key | Shows the list's name and "yes" |
| | Names this address with this main key, and its lowest number cancels the card's key | Refuses the card |
| | Names this address with another main key | Refuses the card |
| | Does not name this address | Shows "not on this list" |
| Signed list, past its end now | Names this main key, and its lowest number cancels the card's key | Refuses the card. A cancelled key never counts again, so this stays true in an old list. |
| | Anything else, even an old main key | Shows **"out of date"**. Never "yes", and never a refusal. |
| Signed list, within its dates now, but seen past its end [earlier in this run](#what-has-ended-stays-ended) | Names this address with another main key, or cancels the card's key | Refuses the card |
| | Anything else | Shows **"out of date"**. Never "yes". |
| Signed list, unreadable, wrongly signed, not begun, not reachable or in conflict | — | Shows "could not check" |

If there is no matching fingerprint and no current list says "yes", the app must
say this before the person can write, with the site's own name:

> Only news.example vouches for this card. Whoever runs that website, breaks into it or takes
> over its domain could give you a false card, read what you write and answer as the card's
> owner. To guard against that, get the full address, with the part after #, from somewhere
> you trust other than news.example.

**A full address protects only if the guest got it from somewhere they trust other than that
website.** A website that gives a false card can also show the full address that fits it.

**Lists.** An app trusts only the lists in its own settings. Each has a name to show,
an Ed25519 key and an HTTPS address. A card, a message or a website can never add
one. Once the person has [agreed to use Tor](#agreeing-to-use-tor), fetch the whole list
when the app starts and then about once a day, with the request and rules above, its own
path and its own size limit. Keep the copy in memory only. One fetch is enough,
because the list is signed. Never fetch it because someone typed an address, which
would tell its server when a guest is looking. The first list is a test list for invented
sites.

Keep the copy with the latest start and refuse an earlier one. Two valid lists with the same
start and different bytes are **in conflict**, because nothing shows which is newer. Use
neither, remember that start, and wait for a list with a later one. Starts are whole
hours, so a publisher must wait for the next hour before it publishes again.

## MLS rules

MLS 1.0 with ciphersuite 1, `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`. These are
the [local stream choices](LOCAL_STREAM_PROFILE_V1.md#mls-choices) with longer
lifetimes.

### KeyPackage

The field holds the MLS message form. Its first four bytes are `00 01 00 05`. The
**KeyPackage reference** is the RFC 9420 section 5.2 hash of the bytes after those
four. The host accepts only a package with all of these:

- Nothing left over, MLS 1.0, ciphersuite 1, and valid signatures on the package and
  its member entry.
- An init key and an encryption key that pass the [X25519 rule](#x25519-public-keys) and
  differ from each other. The **init key** is the one-use key that the Welcome is locked to.
- A Basic credential of 32 random bytes that are not all zero.
- Capabilities of exactly MLS 1.0, ciphersuite 1 and Basic. No extensions, no
  proposals and no unknown value, in the package or its member entry.
- A signature key that decodes and is not of small order.
- A lifetime where start <= `now` < end and end − start is 1 to 604,800. A guest's app always
  writes [604,800](#starts-and-ends). The library's own
  check [may be looser](#encoding). When a first message arrives or is loaded again, a start after `now` is
  [not refused yet](#a-message-dated-later). Before the Add it is always refused.

The host takes these values from the exact package that it will add. It never takes
them from another part of the message.

**The app must set both dates exactly.** This was read in `mls-rs` 0.56.0, not run. Its helpers
`Lifetime::seconds`, `days` and `years` move the start back by one hour, so the app must not use
them. The library's own client does not use them. It takes the start from the time that the app
passes to `generate_key_package_message` or `create_group_with_id`, and the length from
`key_package_lifetime`, which is a year unless the app sets it. So the app passes the intended start
as that time, sets the length to 604,800 seconds, and compares both dates in the result with the
intended ones before it uses it.

### Group

| Topic | Rule |
| --- | --- |
| Host's keys | New identity and member keys for this chat. Member entry starts at `early(now)` and lasts at most 604,800 seconds. |
| Group | New random 32-byte ID. No group extensions. |
| Add | One Add of the exact KeyPackage. No path and no pre-shared key. The Commit is never sent. |
| Welcome | One recipient. MLS message form, first bytes `00 01 00 03`. The ratchet tree is the only GroupInfo extension. |
| Afterwards | Epoch 1 until the chat ends. No commit, proposal, update, removal or external join. |
| Messages | PrivateMessage with empty authenticated data. Any valid padding is accepted. None is needed, because the locked object already hides the length. |

**First, the checks of MLS itself.** When the guest opens the Welcome, the MLS library, or our app
where the library does not, must make every check that
[RFC 9420 section 12.4.3.1](https://www.rfc-editor.org/rfc/rfc9420#section-12.4.3.1)
requires of a new member. They include the signature on the GroupInfo, the KeyPackage's
ciphersuite, a group ID that the app does not already have, the tree hash, the parent hashes, each
leaf, a leaf that is identical to the guest's own, and the confirmation tag. If one fails, opening
the Welcome (R7) fails. The group check below comes on top and replaces none of them. The
[joining part](../plans/PUBLIC_CARD_CHAT.md#work) must show with test vectors that each one is made.
The join code of `mls-rs` 0.56.0 was read, not run. By that reading, it compares neither the
Welcome's nor the GroupInfo's ciphersuite with the KeyPackage's, and does not check that the group
ID is new.

**The group check.** The host runs it after the Add and before saving. The guest runs
it after opening the Welcome and before using the group.

- Group ID and epoch 1 equal the statement's.
- Exactly two members. Leaf 0 is the host, and signed the GroupInfo. Leaf 1 is the
  guest.
- Their signature keys equal statement positions 11 and 12. The two keys and the
  two identities differ.
- The app's own leaf has its own identity and keys. On the host, leaf 1 is exactly
  the accepted KeyPackage's.
- Both leaves come from KeyPackages, so both carry a lifetime. Both meet the rules
  above for credential, capabilities, encryption key, signature key and lifetime.
- No group extensions.

**The cost of one epoch.** If someone copies an app's chat state, they can read every
later message in that chat. No key update ends their access. Whether to add updates is
[for the owner to decide](#for-the-owner-to-decide).

## Mailboxes

### What a drop-off can result in

| Result | Meaning |
| --- | --- |
| Accepted | The mailbox said that it took the object. This does not mean that anyone read it. |
| Full, refused | The mailbox said clearly that it kept nothing, and **no earlier try of the same object was unclear** |
| Unclear | Everything else: no connection, a lost connection, a timeout, an unknown reply, or "full" after an earlier unclear try |

**All of these are the mailbox's word.** A mailbox that says "full" may have kept the
object. One that says "accepted" may have dropped it. An adapter never reports
success for something it could not do.

A retry sends the same bytes to the same mailbox, never to another. Confirm pickup
only after the object is handled, and save a first message before that. Confirm junk
too, or it blocks the next object on some networks.

Collect at random intervals. This page suggests 30 to 90 seconds between checks and
between automatic retries. The choice does not affect the other app.

### What a mailbox must do

Before a person chooses a mailbox, the app shows its
[five facts](../adr/0044-require-tor-and-separate-mailboxes-per-direction.md#proposed-decision)
in plain words. It offers a guest a short list of common servers of the kinds that the
card lists, and warns that a rare or personal one could identify them.

**This table is provisional and not enough to write an adapter.** It records the
network test's choices so that a reviewer can see what an object travels in. Two
apps can work together on a real network only after the test has fixed these bytes.

| | SimpleX | Nostr |
| --- | --- | --- |
| Connection | SMP version 19 over TLS 1.3. The server's certificate must match the server identity in the address. | WebSocket at path `/`. TLS with a public certificate, or none if the server name ends in `.onion`. |
| Mailbox | A queue of the "contact" kind. With the other kind, a visitor could lock others out. | A new key pair. The relay must refuse to show the mailbox to anyone else. The app tests that by reading without a login. It logs in only with that mailbox's own key. It uses no relay that needs a login to drop off. |
| One object | The 15,512 bytes in one message, with a new sender key and no authorization | One event of kind 1059 with a new signing key, a `p` tag and an `expiration` tag. The object is inside as base64, in NIP-44 version 2. |
| "Full" | `ERR QUOTA` | None known |
| "Refused" | `ERR AUTH` | `OK` with `false` |
| Any time that others can see | None in the message | Rounded with `early`, plus 604,800 for the expiration |

## Checks

Each app runs its checks in the order given and stops at the first failure. The
words shown may differ, but not their meaning. "Nothing" under "left behind" means no
key, record, group or outgoing message. It never means that a server kept nothing.

### Guest checks a card

| No. | Check | If it fails, the guest sees | Left behind |
| --- | --- | --- | --- |
| C0 | The person has [agreed to use Tor](#agreeing-to-use-tor), the [address](#read-what-the-person-typed) reads correctly, the person has [confirmed the fetch](#fetching-a-card), time is known and Tor works | The question about Tor, what to fix, the [clock message](#while-time-is-unknown), or "Tor is not available. Nothing was sent. Check this computer's date and time." | Nothing. No contact except with Tor, and none at all before the person has agreed. |
| C1 | Both [fetches](#fetching-a-card) succeed | "No card could be fetched from this address" | Nothing. The website saw one or two Tor visitors, as in every row below. |
| C2 | The two files are identical | "This website gave two different cards. It may be updating, or someone may be swapping it." | Nothing |
| C3 | Encoding, versions, suites, mode, pair, certificate, notices and mailbox list. Unknown mailboxes are [skipped](#unknown-kinds). | "This is not a card that this app can read". For a [notice alone](#cancel-notice-type-14) that passes C4 and C5, see [below](#a-notice-in-place-of-a-card). | Nothing |
| C4 | Site and name of the card, its certificate and its notices equal the typed ones. For a private card without a typed address, they only have to equal each other. | "This card is for another address", with both shown | Nothing |
| C5 | The certificate's signature is valid for its main key, the card's for the certificate's card key, and each notice's for its own main key | "This card is damaged or false" | Nothing |
| C6 | With a full address: the fingerprint matches the certificate's main key | "This card does not belong to the full address you typed. The website may have swapped it." If the fingerprint matches a notice on the card that gives its main key up: "The owner has given up the full address you typed. This app cannot tell whether this new card is theirs. Ask them for the new full address." | Nothing |
| C7 | The card is live and lasts at most 14 days. The certificate is live, lasts at most 35 days, starts no later than the card and ends at least 604,800 seconds after it. | "This card has ended", or "is not valid yet" | Nothing |
| C8 | The opening key passes the X25519 rule | As C5 | Nothing |
| C9 | No notice on the card, no [list](#who-vouches) and no number [seen earlier in this run](#what-has-ended-stays-ended) cancels the card's key. For a private card, the first [look](#looking-for-a-cancel-notice) belongs here too. | "The owner has cancelled this card's key. Someone else may have it. Get the new card." | Nothing |
| | No current list names another main key. A list that is now within its dates, but was [seen past its end](#who-vouches) earlier in this run, counts here too. | "[List] names a different key for this address. The card may have been swapped." | Nothing |
| C10 | At least one mailbox on the card was not [skipped](#unknown-kinds) and has a kind that the app can use | "This app cannot use any mailbox on this card. A newer app might." | Nothing |

After a refusal the app sends no message. The person can start again. Otherwise the
app shows the whole address as the person typed it, or as the private card gives it, [who vouches](#who-vouches), how many
mailboxes it skipped, and the warning if it applies. **It never shows a fingerprint that the
guest did not type,** here or in a refusal. The guest could save the fingerprint of a false card.
For a private card, C0 has its [own question](#private-cards), and C1 and C2 do not apply.

#### A notice in place of a card

| The guest typed | The guest sees |
| --- | --- |
| A full address, and its fingerprint matches the notice's main key | "The owner has no card here now", or, if the notice gives the main key up: "The owner has given up this address. Ask them for the new one." |
| A full address that does not match | The message of C6 |
| A short address | "news.example has no card here now", or "news.example says that this address was given up. Only that website says so.", with the site's own name |

Anyone can make a notice for a main key of their own. So without a matching fingerprint, the app never
says that the owner did it.

**A wrong clock can also stop Tor.** Arti, the Tor library, accepts the public Tor directory only
near its own dates. The default is from 1 day before the directory starts to 3 days after it ends,
by this computer's clock. This was read in the source of `arti-client` 0.49.0 and its parts, not
run. So wherever the app says that Tor is not available, it adds: "Check this computer's date and
time."

**An older card that is still live passes.** The guest cannot know that a newer one
exists. The host can still open messages to it, unless its key was
[cancelled](#cancelling-stolen-keys).

### Guest sends a first message

| No. | Step or check | If it fails, the guest sees | Left behind |
| --- | --- | --- | --- |
| S1 | The person writes the text, picks one mailbox on the card that the app can use and one server for replies. The text meets the [rules](#text). **The server for replies is of a kind that the card lists and the app can use.** | What to fix, such as "The card's owner may not be able to answer there. Choose another server for replies." | The text on screen. No mailbox was made or contacted. |
| S2 | Make a new chat mailbox | "Could not make a mailbox for replies. Nothing was sent." | Perhaps an empty mailbox. The app asks it to close. |
| S3 | Make a new request ID, member identity, KeyPackage and reply key. The KeyPackage and the message both end [exactly 604,800 seconds](#starts-and-ends) after their start. Lock the object for the chosen mailbox. Keep the exact 15,512 bytes. | "Something went wrong. Nothing was sent." | As S2 |
| S4 | Wait a random 0 to 300 seconds, and say so | — | The person can cancel, as S2 |
| S5 | Time is known, and the card and the request are live | "This card has ended. Nothing was sent." If the request starts after `now`: "This computer's clock was changed. Nothing was sent. Write again." While time is unknown, the app waits. | As S2 |
| S6 | Drop off the bytes in the chosen mailbox | See the [guest's states](#guest-one-request) | See there |

**Why the card limits the kind.** The host's app made the mailboxes on its card, so it can
use their kinds and can answer there. C10 already found one that the guest's app can use
too, so a choice always exists. It need not be the kind of the card mailbox that the
guest writes to. **The cost: a guest cannot bring in a network that the card does not
list.**

### Host checks a first message

**The limits are checked before each object, not once for each collection.** The app takes
the next object only if the card's opening key exists, this card has fewer waiting messages than its
limit, and fewer than 100,000 records. **The limit is 200 for a public card and 20 for a private
one. No card uses another's places.** The app collects for private cards first. It asks for at most
50 objects from one mailbox before it turns to the next.

If a limit is reached inside a batch that was already fetched, the app does not open, record
or confirm the rest. It erases its own copies of them. As far as the app knows they are
still in the mailbox. After the limit of 200 or 20 they are collected again once there is room.
After the limit of 100,000 they never are, because that card has stopped.

For every failure below the host sees no message, only a count of unusable ones. The
app confirms pickup, so the mailbox is asked to delete the object. It keeps no
record and sends nothing. **The guest is not told.**

| No. | Check |
| --- | --- |
| H1 | Exactly 15,512 bytes. The [last 512](#the-512-bytes-beside-it) are thrown away. |
| H2 | Opens with the opening key and `info` of the card that this mailbox belongs to, and with this mailbox's address as it stands in that card. No other address is tried. |
| H3 | Padding and encoding. The fixed values at positions 0 to 4. For every other item only its type and size, and for the address only those of its seven outer items. |
| H4 | The card digest is that card's |
| H5 | `now` < end, end − issue is 1 to 604,800, and issue is before the card's end. If all this holds but issue is after `now`, the message does not fail. It is [dated later](#a-message-dated-later). |
| H6 | The [text](#text) |
| H7 | Every other rule for the mailbox address and the reply key. **The address's kind is the kind of a mailbox on that card.** It need not be the one that this message came through. The app does not contact the guest's mailbox. |
| H8 | The [KeyPackage](#keypackage). Its start and end equal the message's issue and end times. If the message is dated later, so is its KeyPackage, and that alone does not fail either. |
| H9 | **Repeats.** Neither the request ID nor the KeyPackage's init key is in a record of *any* of the host's cards whose opening key still exists |

If all pass, the app saves two things in one step: the 15,000 locked bytes with the card
and mailbox that they came from, and a record of the request ID and the init key. Then it
confirms pickup and shows the message:

```text
1 new message from someone unnamed. Nothing proves who sent it.
  | Message, 40 characters
  | Can we talk about the bridge inspection?
  Your mailbox for this chat: relay2.example (SimpleX)  [its five facts]  [choose another]
  [accept]  [ignore]
```

**The host chooses the server for their own mailbox in this chat, before [accept].** The app shows
the server's [five facts](#what-a-mailbox-must-do). It proposes a server from its settings that is
of an [allowed kind](#host-accepts) and is not on this card. A server on the card already knows
whose card it is, so it could tell that the chat is the host's. If the settings have no such server,
the app proposes one that is on the card and says: "This server knows whose card this is. It could
tell that this chat is yours."

The record holds the init key and not the KeyPackage's bytes, because a guest can sign the
same keys again and get other bytes.

- **The same first message twice in one mailbox:** the second fails H9. The host sees it
  once.
- **A copy in another mailbox of the card:** fails H2 there, whichever arrives first.
  The host sees no message, only the count of unusable ones, and no record is kept. The
  original still opens in its own mailbox.
- **One request ID or one KeyPackage in two requests:** the second fails H9, also if they
  went to two mailboxes or two cards.
- **A message to a card that was replaced:** H2 uses that card's own opening key, so
  it still opens.

**What the operator of a card's mailbox can still do:** delay a first message, drop it,
repeat it in its own mailbox, or give the locked bytes to others. They cannot open them
without the card's opening key.

**Ignore all waiting messages of a card.** The app must offer this for each card, because a flood can
fill all of its places. It says how many messages it would erase and asks once. It covers exactly the
messages that it counted, and none that arrive later. Each is ignored as if alone: the
message is erased, its record stays and nothing is sent. Real messages among them are
lost, and their writers are not told. The places are free at once, and anyone can fill
them again. 500 rounds of 200 on one card also use up its 100,000 records.

**A simple script can still keep people out of a public card.** It fills the card's mailbox while the
host's app is away, or its 200 places. The limits only keep that from reaching other cards. The
[design](../plans/PUBLIC_CARD_CHAT.md#flooding) says what may help later.

#### A message dated later

**A first message whose only fault is an issue time after `now` is not unusable.** It passes
every other check. Starts are set early, so either the two clocks are more than 300 seconds apart,
or the sender wrote a false date. Refusing it could silently lose a good message. The app
saves, records, confirms and shows it like any other, with a note:

```text
1 new message from someone unnamed. Nothing proves who sent it.
  It is dated 28 December 2026, 16:00. This computer's clock says 28 December 2026, 12:01.
  This clock is slow, or the sender's is fast, or the sender wrote a false date.
  Do not change your clock because of this message. Check the time somewhere else.
  | Message, 40 characters
  | Can we talk about the bridge inspection?
  [ignore]
```

- **It cannot be accepted until `now` reaches its issue time.** Then the note goes and [accept]
  appears. A2 and A4 check the issue time and the KeyPackage's start again, in full.
- It can be ignored. It takes one of its card's places. It ends at its own end time.
- **By a correct clock it can wait up to 21 days:** its issue time can be up to 14 days away,
  just before its card's end, and it lasts up to 7 days from then. This is the one exception to
  the design's [7 days for a first message](../plans/PUBLIC_CARD_CHAT.md#messages). Ending it 7
  days after it arrived would erase good messages when a slow clock is corrected.
- **It never makes time unknown and never changes the last value used.** Otherwise a stranger
  could stop the app with one message.
- Its issue time is before its card's end. A message dated later than that fails H5.

### Host accepts

| No. | Step or check | If it fails, the host sees | Left behind |
| --- | --- | --- | --- |
| A0 | The app can still use the guest's kind of mailbox. It could when it made the card, so this fails only if it has lost that adapter since. Checked before [accept] is offered. | The message, with "This app cannot use their mailbox, so you cannot answer", and only [ignore] | The message waits. Its KeyPackage is unused. |
| A1 | A person accepts this one message, in a review that this run opened. Not offered while time is unknown or the message is [dated later](#a-message-dated-later). | — | Ignoring erases the message, keeps the record and sends nothing |
| A2 | Run H5 and H8 again, now in full: **the issue time and the KeyPackage's start must also be at or before `now`** | "This message has expired", or the note that it is dated later | Expired: the record, and the message is erased. Dated later: as A3. |
| A3 | Make the host's chat mailbox on the [server that the host chose](#host-checks-a-first-message), and its reader key. **The mailbox is of the kind of the guest's chat mailbox, or of the card mailbox where the first message opened.** | "Could not make a mailbox. Nothing was sent." | The message waits again. **The acceptance is gone** and the person must decide again. |
| A4 | Run H5 and H8 again, in full as in A2. Make a new identity and group. Add the exact KeyPackage once. Run the [group check](#group). | "This message cannot be accepted" | As A3. The group is erased. |
| A5 | Sign the statement with the card key of the card that the guest wrote to. Its end time is the request's. Lock the answer once. | As A4 | As A4 |
| A6 | Save the ["used" mark](#the-used-mark) with the right to close the chat mailbox, and erase the waiting message, in one step. Its text stays on the host's screen, in memory only, until the chat ends. **No byte of the answer leaves before the save is known to have worked.** | "Checking whether this was saved" | Ask the store. Not saved: as A3. Saved: go on. Never add again on a guess. |
| A7 | Drop off the answer in the guest's mailbox | See the [host's states](#host-one-request) | See there |

**Why the guest limits the host's kind.** The guest's app reads from the first of these two
mailboxes and has written to the second, so it can use both kinds. The host knows the
second for certain, because a first message opens only in the mailbox that it was locked
for. The two people can still read from different networks, if the card lists both kinds.

### Guest checks an answer

| No. | Check | If it fails, the guest sees | Left behind |
| --- | --- | --- | --- |
| R1 | Exactly 15,512 bytes. The [last 512](#the-512-bytes-beside-it) are thrown away. | Nothing | **The guest keeps waiting. The join attempt is unused.** Pickup is confirmed. The same applies up to R4. |
| R2 | Opens with the reply key and the answer `info` of this request | Nothing | As R1 |
| R3 | Padding and encoding. The fixed values at answer positions 0 to 3 and statement positions 0 to 5. For every other item only its type and size, and for the address only those of its seven outer items. | Nothing | As R1 |
| R4 | The statement's signature is valid for the card key in this card's certificate. Its card, first message and Welcome digests match. | Nothing | As R1 |
| R5 | Every other rule for [statement](#acceptance-statement-type-10) positions 9 to 15 that can be checked before joining, including all rules for the address. **The host's mailbox is of the kind of the guest's own chat mailbox, or of the card mailbox that the guest wrote to.** Any other kind is refused, even if the app can use it. | "Your message was accepted, but this chat cannot start", with the reason, such as "their app chose a kind of mailbox that this chat does not allow" or "it came too late" | The request ends. The join attempt is unused. |
| L | A second [look for a cancel notice](#looking-for-a-cancel-notice) finds that the card's key is not cancelled, or the person chose [join anyway] | See there | As R5. While the app asks, the request goes on until its end. |
| R6 | The Welcome starts with `00 01 00 03`, uses ciphersuite 1 and names one recipient: the guest's own KeyPackage reference | "The reply does not fit your message. This chat cannot start." | As R5 |
| R7 | `now` is before the request's end. Open the Welcome. **This uses the one join attempt.** | As R6 | The request ends. The host may show two members. |
| R8 | The [group check](#group) | As R6 | As R7. The group is erased. |

**Why R1 to R4 only ignore.** The reply key was sent only inside the locked first
message. A mailbox does not know it, so its junk fails R2. Someone who stole only the
host's opening key can read the reply key but cannot sign, and fails R4. From R5 on,
the card's owner has signed this exact answer. There is never a second one, so
waiting longer would not help.

### Both check a chat object

| No. | Check | If it fails |
| --- | --- | --- |
| M1 | Exactly 15,512 bytes. The [last 512](#the-512-bytes-beside-it) are thrown away. | Drop it. Show nothing. The chat goes on. The same applies up to M7. |
| M2 | Opens with the app's own reader key and the chat `info` | Drop |
| M3 | Padding and envelope. The ID is not all zeros. | Drop |
| M4 | `now` is before the expiry | Drop. The app has not read its number, so it shows nothing yet. If a later number arrives, the [gap is marked](#chat). |
| M5 | The envelope ID was not used by an accepted object | Same payload: a repeat. Drop it. Other payload: a conflict. Drop it, as in M4. |
| M6 | The payload starts with the 47 bytes `00 01 00 02`, `20`, the group ID, `00 00 00 00 00 00 00 01`, `01`, `00`. MLS opens it, and MLS has not seen it before. | Drop |
| M7 | The sender is the other member | Drop |
| M8 | The body is canonical, has this page's pair, an unused number, and content that fits its kind | **End the chat:** "The other app broke the rules of this chat" |

Up to M7, a mailbox could have caused the failure, so it changes nothing. A failure at
M8 can only come from the other member. Pickup is confirmed in every row.

## Chat

- **The guest** sends `ready` once, right after joining. It is always the guest's
  number 0, and nothing else may be. Text may follow at once. Until the guest's app has
  accepted a message from the host, the guest sees: "You joined. Nobody has answered yet."
- **The host** sends no text until it has accepted a valid message from the guest,
  whatever its number. Only a guest that joined can send one.
- **The host may send `close` before that, and it can be lost.** The guest's app drops
  every chat object that it handles before it joins. If the `close` was one of them, the
  guest joins a chat that has already ended, and sees "Nobody has answered yet". The chat
  ends when the guest ends it, or after 7 days.
- **If the other person's mailbox refuses,** the app says: "Their mailbox refuses your
  messages. Their app may have stopped, or they may have ended this chat. [end this chat]" It
  goes on trying. A mailbox that was asked to close may also go on accepting, or give no
  answer. Then there is no such sign.
- Each number is one higher than the sender's last. **Number 1,023 is reserved for `close`,**
  so 1,022 is the last text. When 20 texts are left, the app says: "You can send 20 more
  messages in this chat." Nothing follows `close`.
- Drop off one object at a time, in order. Keep the locked bytes until the mailbox
  accepts them. "Full" and "refused" are retried like "unclear". Until one is accepted, its
  sender sees "not delivered yet".
- **Mailboxes may reorder, repeat, delay and lose objects.** After each collection,
  show the messages in number order. Mark every missing number below the highest one
  seen: "1 message is missing". If it arrives later, show it in its place, marked
  "arrived late".
- **Nobody can see that the newest messages are missing.** A mark appears only when a
  later number arrives.
- Two equal texts with different numbers are two messages.

### Ending

| Cause | What the app does | The person sees |
| --- | --- | --- |
| The person types `/end`, or closes the app after it has asked "Closing this app ends this chat. [close]  [stay]" | Lock one `close`. Erase the chat's keys and text. Then drop off the `close` and ask its own chat mailbox to close. | What was asked of which mailbox |
| `close` arrives | Show any missing numbers. Erase the keys and text, then ask its own mailbox to close. Send nothing. | "They ended the chat" |
| 604,800 seconds pass since the last of these to happen: it sent or accepted an object, the Add or join, or the person [confirmed the clock](#confirming-the-clock) | As `/end` | "This chat ended after 7 days without a message" |
| Broken rules (M8) | As `/end`, without a `close` | The reason |
| The person sends number 1,022, the last text | Sends no more text. Keeps number 1,023 for `close`. The chat stays open for the other person's messages, until one of the causes above ends it. | "That was your last message in this chat. You can still read. To write more, you need a new chat." |
| One of these while Tor is down or [time is unknown](#while-time-is-unknown) | Erase first in every case. Send nothing. Never connect another way. | "Not asked to close:" each mailbox, and when its objects should expire |

**When a chat ends, the host's app first saves "ended" in the [used mark](#the-used-mark).** Then it
asks its mailbox to close. If that fails, it asks again, also after a restart. The guest's app has
nothing saved, so it can ask only while it runs.

Unknown time alone does not end a chat. The chat waits until time is known again or the
person ends it. If the 7 days have passed by then, it ends at once.

Each app can close only its own mailbox. "Erase" means that the app deletes what it
has. It is not proof that a disk or a mailbox kept nothing. Say "asked to close",
never "deleted".

## States

### Guest, one request

An app has at most one live request. Everything here is in memory only, except the answer about Tor.

| State | Event | What the app does | The guest sees | Next |
| --- | --- | --- | --- | --- |
| None | The app starts without a saved [answer about Tor](#agreeing-to-use-tor), or the person chose [not now] | Does not start Tor. No connection, no name lookup and no list. | The question, with [use Tor] and [not now] | None |
| | [use Tor] | Saves the answer. Starts Tor and fetches the lists in its settings. | Where to type an address | None |
| | The person types an address that [reads correctly](#read-what-the-person-typed) | No connection and no name lookup for it | The [line about ordinary browsers](#fetching-a-card), with [get the card] and [stop] | Asking |
| | The person opens a [private card](#private-cards) | Reads the file. No connection. | The [question for a private card](#private-cards) | Asking |
| Asking | [stop] | Keep nothing | Nothing | None |
| | [get the card], or [go on] for a private card | The rest of the [card checks](#guest-checks-a-card), then steps S1 to S3 | See there | Ready, if all pass, otherwise None |
| Ready | The wait of S4 ends, and S5 passes | First try. Start collecting from its own chat mailbox. | "Sending" | Sending |
| Sending | Accepted | Nothing more is sent | "Sent. Locked to the key on this card. This does not mean it was read. Keep this window open. If you close it, you cannot read a reply." If the [website warning](#who-vouches) applies, also: "Only news.example vouches for that key." | Waiting |
| | Full | Erase this request's keys. Close its chat mailbox. | "This mailbox says it is full and kept nothing. You can write to another mailbox on this card." | Ended |
| | Refused | The same | "This mailbox refused your message and says it kept nothing. You can write to another mailbox on this card." | Ended |
| | Unclear | Keep the bytes | "It may not have arrived. [try again]  [give up]" | Unclear |
| Unclear | Try again | **The same bytes to the same mailbox.** Never another one. | "Sending" | Sending |
| Sending, Unclear, Waiting, Looking | Give up | Warn first: "The host may still read this message and may see two if you write again. You could not read a reply to this one." Then stop any try, erase the keys and close the mailbox. | The warning | Ended |
| Ready, Sending, Unclear, Waiting, Looking | The person closes the app | Ask first. [stay] changes nothing. After [close]: as Give up, without its warning, and the app stops. | "If you close this app, you cannot read a reply. [close]  [stay]" | Same or Ended |
| Sending, Unclear, Waiting | An object fails R1 to R4 | Ignore it | Nothing | Same |
| | An answer fails R5 | Stop any try. Erase the keys. Close the mailbox. | See R5 | Ended |
| | An answer passes R1 to R5 | Stop any try. Keep the answer in memory. [Look for a cancel notice](#looking-for-a-cancel-notice) (L). | "They accepted. Checking that their key still counts." | Looking |
| Looking | Nothing cancels the key, or [join anyway] | Check R6. Use the join attempt, R7 and R8. | "Joining." | Chatting or Ended |
| | The key is cancelled, or a list names another main key | Erase the keys. Close the mailbox. | See [L](#looking-for-a-cancel-notice) | Ended |
| | The look gives no answer | Wait for the person. [try again] looks once more. [stop] is as Give up. | See [L](#looking-for-a-cancel-notice) | Looking or Ended |
| Sending, Unclear, Waiting, Looking | The request's end | Stop any try. Erase the keys. Close the mailbox. | "No reply came in time" | Ended |
| Ready, Sending, Unclear, Waiting, Looking, Chatting | [Time is unknown](#while-time-is-unknown) | Stop any try. It counts as unclear. Start none, and collect nothing. Keep the keys and the bytes. Give up and `/end` still work, and send nothing. | The clock message | Same, but Sending becomes Unclear |
| | The clock is right again | Go on. What has ended by now ends as in the other rows. | The message goes | Same |
| | The person [confirms the clock](#confirming-the-clock) | Go on from the new value, in memory only | If the request starts after the new value: "Your message is dated later than this clock. The card's owner cannot accept it before then. [give up]" | Same |
| Chatting | See [chat](#chat) | | | Ended |
| Any | The app stops in another way, such as a crash | The keys are gone. A reply can no longer be read. Its chat mailbox is not asked to close. | Nothing about it at the next start. The app [saved nothing](#what-is-saved) about the request, so it cannot know. | None |

**An answer can arrive while a try is still running,** because an earlier try may have
reached the host. The guest handles it at once. After joining, the result of a drop-off of
the first message changes nothing.

If a mailbox lies when it says "full" or "refused", the host may see two messages.

**A new request shares nothing with the old one:** new request ID, identity,
KeyPackage, chat mailbox, reply key and locked bytes. The app never starts one by
itself. It offers one only after "full" or "refused", or after the warning.

### Host, one card

| State | Event | What the app does | The host sees | Next |
| --- | --- | --- | --- | --- |
| Live | — | Collects from all of the card's mailboxes. Checks its own website copy. | "Works until" the end, with a reminder 7 days before if the card lasts longer than that | — |
| | A newer card is made | Keeps collecting for both | Both cards | Live |
| | The card's end, by this app's clock | Saves that the card [has ended](#what-has-ended-stays-ended). Guests whose clock agrees refuse it. Goes on collecting. | "Ended. Still collecting late messages until" the end plus 7 days | Late |
| Live, Late | The 200th message waits, or the 20th for a private card | Takes no further object for this card until fewer wait. Leaves the [rest of the batch](#host-checks-a-first-message). Other cards go on. | "200 messages are waiting on this card. Accept or ignore some. [ignore all]" | Same |
| | The 100,000th record | Stops collecting for this card for good. Keeps every record. Other cards go on. | "This card has reached its limit. Publish a new card." | Stopped |
| Live, Late, Stopped | The app has no saved [answer about Tor](#agreeing-to-use-tor) | Contacts nothing. What needs no connection goes on. | The question, with [use Tor] and [not now] | Same |
| | [Time is unknown](#while-time-is-unknown) | Collects nothing, and finishes nothing by itself. Erases only what the person asks. | The clock message | Same |
| | The person [destroys the card](#destroying-a-card-early) | In one step: marks it finished, destroys the opening key, the card key and this card's records, and erases its waiting messages. Then asks its mailboxes to close. | Once this is saved: "This card is destroyed. Take its file off your website. The file cannot be recalled." | Finished |
| | The person [cancels all keys so far](#cancelling-stolen-keys) | The same for every card whose key has a lower number, in one step. Makes a new card with the notice. | The same for each card. "Put the new card on your website, and send the notice to the lists that name you." | Finished |
| | The person [gives up the address](#giving-up-an-address) | The same for every card of the address, in one step | The same for each card, and that the full address has stopped working | Finished |
| | The person [confirms the clock](#confirming-the-clock), and this card starts after the new value | Destroys the opening key and this card's records. Erases its waiting messages. Asks its mailboxes to close. | "This card starts later than your clock says, so it is finished. Take its file off your website and make a new card. The file cannot be recalled." | Finished |
| | The person confirms the clock, any other card | Goes on by the new value | A card that was seen as ended is still shown as ended | Same. Never from Late to Live. |
| | 604,800 seconds after the card's end | Destroys the opening key, the card key and this card's records. Asks its mailboxes to close, and asks again after a restart if that failed or the app stopped first. | "This card is finished" | Finished |

No waiting message can outlive its card's opening key. H5 requires it to start before the
card's end and to last at most 7 days, and a card that is finished early erases its own. A
chat that was already accepted does not need the card and goes on.

A new card starts its own count of records and has its own waiting places. The repeat check H9 covers
every card whose opening key still exists. A new public card can be flooded like the old one.

### Host, one request

| State | Event | What the app does | The host sees | Next |
| --- | --- | --- | --- | --- |
| Waiting | Ignore, or [ignore all](#host-checks-a-first-message) | Erases the message. Keeps the record. Sends nothing. | Gone from the list | Closed |
| | The app can no longer use the guest's kind of mailbox (A0) | Offers no [accept] | The message, and that it cannot be answered | Waiting |
| | Accept | A2 to A6 | "Accepted. Waiting for them to join." | Answered |
| | It is [dated later](#a-message-dated-later) | Offers no [accept] until `now` reaches its issue time | The message, with the note about both times | Waiting |
| | [Time is unknown](#while-time-is-unknown) | Keeps it. Offers no [accept]. [ignore] still works. | The message, if this run has already shown it, and the clock message | Waiting |
| | Its card is finished early, by [confirming the clock](#confirming-the-clock), [destroying it](#destroying-a-card-early), [cancelling its key](#cancelling-stolen-keys) or [giving up the address](#giving-up-an-address) | Erases the message. Its record goes with the card. | "A waiting message was erased with its card" | Closed |
| | The request's end | Erases the message. Keeps the record. | "Expired" | Closed |
| | The app restarts | Shows nothing until [time is known](#while-time-is-unknown). Then loads the saved bytes, and the card and mailbox that they came from. Runs H1 to H8 again. Skips H9, because loading is not a repeat. Opens a fresh review. | The message again, with the note if it is dated later | Waiting |
| | One of H1 to H8 fails after a restart | Erases the message. Keeps the record. Sends nothing. | "A waiting message has expired or cannot be read" | Closed |
| Accepting, before A6 is saved | The app restarts | Finds no "used" mark. The guest was not added in any group that left the app. **The acceptance is gone.** | The message again, for a new decision. An empty chat mailbox may be left on its server. | Waiting |
| | Time becomes unknown | Stops, sends nothing and erases the group. **The acceptance is gone.** If the save of A6 had begun, first finds out whether it worked. If it did: Answered. | The message again, and the clock message. As above for the mailbox. | Waiting |
| Answered | Drop-off accepted | Sends the answer no more | "Waiting for them to join" | Answered |
| | Any other result | Retries **the same bytes** to the guest's mailbox until the request's end | "Could not deliver your answer yet" | Answered |
| | A valid message from the guest | Opens the chat | "They joined" | Chatting |
| | The request's end | Stops retrying. A guest that joined in time may still write. | "They have not joined. They may have to write again." After a [cancel](#cancelling-stolen-keys) this is what to expect: their app refuses the old key. | Answered |
| | 7 days without a message | [Ends](#ending) | "This chat ended" | Closed |
| | The person types `/end` | Stops any retry of the answer. The rest is as for [every `/end`](#ending), so its own mailbox is asked to close. | "This chat ended" | Closed |
| Answered, Chatting | Time is unknown | Stops any try. Sends and collects nothing. Keeps the keys and the locked bytes. Goes on with the same bytes when time is known. `/end` still works, and sends nothing. | The clock message. "This chat is waiting." | Same |
| | The person confirms the clock | Goes on. The [7 days](#ending) start again at the new value. An answer whose request was already seen as ended is not sent again. | The message goes | Same |
| | The app restarts and finds a "used" mark without "ended" | The chat was cut off. The group was in memory only. Never adds or answers again. Saves "ended". Asks the chat mailbox to close, once time is known and Tor works. | "This app stopped during a chat. That chat cannot go on. They were not told, and have to write again." | Closed |
| Closed | The app restarts and finds a "used" mark with "ended" | Asks the chat mailbox to close again if it has not answered yet | Nothing | Closed |

**One request gets at most one answer.** The app locks it once and keeps those bytes.
Locking the same answer again would give other bytes, and is not a retry.

#### The used mark

The host's app saves one "used" mark for each accepted request (A6). It is separate from the card's
records, because a chat can outlive its card.

- **It holds** the request ID, the server and the right to close the host's chat mailbox, and
  whether and when the chat ended. It holds no text, no key of the chat, no reader key and nothing
  about the guest's mailbox.
- **It is erased** when the chat has ended and the mailbox has answered the request to close. If the
  mailbox never answers, it is erased 604,800 seconds after the chat ended. The mark is not needed
  against a second Add: the waiting message is gone since A6, and H9 refuses a repeat.
- **The saved right can do more than close.** On SimpleX the same key also collects the locked
  objects. On Nostr the mailbox's own key logs in to read, and also asks for deletion. (Read, not
  tested: [mailbox lessons](../MAILBOX_LESSONS.md), F1 and F2.) So whoever copies the saved data can
  take objects out of the mailbox of a chat that is still open. The reader key is not saved, so the
  saved data opens none of them.

**If the host's app stops during a chat, nobody tells the guest.** The guest sees "Nobody has
answered yet", or no new messages. After the host's app has started again and its mailbox has
closed, the guest [may see that it refuses](#chat).

## What a hostile party can do

| Who | Tries to | Result |
| --- | --- | --- |
| Website | Swap the card, with a short address and no current list that names this address | **It works.** The guest was warned. The website can read the whole chat and answer as the host. |
| | Swap it, when the guest has a full address from somewhere they trust other than the website, or a current list that names this address | Refused at C6 or C9 |
| | Say falsely that the address was given up | Refused with a full address. With a short one the app says that [only the website says so](#a-notice-in-place-of-a-card). |
| | Hide a cancel notice, by giving an older card that is still live, an older notice, or nothing at the second look | **It works** for a guest who has not seen the notice in this run and has no list with it. If the look got no answer, the guest is told that and decides. |
| | Swap it, and show guests a full address that fits the false card | **It works,** if the guest took the full address from this website and no current list names the address |
| | Add, change or remove a mailbox on a real card | Fails C5 |
| | Put the real opening key and mailboxes in a false card | The guest locks to the false card's digest. The host cannot open it (H2). |
| | Give an older card that is still live | Works. The host still collects its messages, unless that card has reached its record limit or was [destroyed](#destroying-a-card-early). **A host cannot recall a card's file before its end,** only [cancel its key](#cancelling-stolen-keys) for guests who see the notice. |
| | Give different cards, a redirect, a huge or compressed file | C1 or C2 |
| | Refuse, or note when a Tor visitor came | Cannot be stopped. The [second look](#looking-for-a-cancel-notice) also shows it about when a guest joins. |
| | Match a visit in an ordinary browser with the fetch, by time | **Possible, and it can show who the guest is.** The app [says so](#fetching-a-card), and fetches nothing until the person confirms. |
| Card's mailbox | Read or change a first message | Fails H2 |
| | Change the [512 bytes beside it](#the-512-bytes-beside-it) | Possible, and nobody notices. They mean nothing in this version. |
| | Repeat it in its own mailbox | H9 shows it once |
| | Put a copy in another mailbox of the card, or give the locked bytes to others | It does not open there (H2). Nobody can open it without the card's opening key. Someone who puts it back in the right mailbox only repeats it (H9). |
| | Say "full" and keep it | The guest may write again. The host may see two messages and could accept both. The guest can no longer read a reply to the first. |
| | Say "accepted" and drop it, or hold it back | The guest waits in vain. Neither person can tell. |
| | Fill the queue, or let others do so | Real people are blocked. This stays the largest open problem. |
| Chat mailbox | Put in junk, or copies of old objects | Dropped at R1 to R4 or M1 to M7. No join attempt is used. |
| | Fill it with junk | The app collects at most 50 in a row. The true answer or message may be late or lost. |
| | Reorder, repeat or drop messages | Order is restored. Repeats are dropped. A gap shows once a later number arrives. |
| | Link the two people | One operator that runs both mailboxes may match times. The objects hold no shared value that it can see. |
| | Learn whose chat it is | A server that is also on the card knows the host. The app [proposes another one](#host-checks-a-first-message). The operator still sees when the mailbox is used. |
| Guest, or anyone with the card | Send many valid messages | **It works, and it is cheap.** 200 messages, about 3 MB, stop collection for that card until the host clears them. The sender can refill at once. A full mailbox also turns real people away. 100,000 messages, about 1.6 GB, stop one card for good. Other cards go on, private ones included. |
| | Hide controls or links in the text | Cleaned, plain text, no link is opened |
| | Send text that looks empty, hides characters or spills over | [Possible](#text). The frame and the count show that a message is there. |
| | Offer a bad, long-lived or reused KeyPackage | H8 or H9, while the old card's opening key exists. After that the old KeyPackage has ended, unless the host's clock is or was wrong, or the host destroyed the card early. The same keys signed again with new dates [are not noticed](../adr/0045-allow-longer-key-packages-for-public-cards.md#consequences-and-limits). The host still has to accept. |
| | Date a message later than now | It is [kept with a note](#a-message-dated-later) and cannot be accepted before then. It holds one of its card's places, by a correct clock for up to 21 days and not 7. It never changes the app's time. The note tells the host not to change the clock because of it. |
| | Name someone else's mailbox, or its own server | The host contacts it only after a person accepts, only through Tor, and sends only the same 15,512 bytes. The server learns when the host was active. |
| | Pretend to be someone | Possible. Nothing in a first message proves who sent it. |
| | Show others that the host accepted, and what the host wrote | **Possible.** The card key signs the statement, the main key signed the card key's certificate, and the statement names the host's member key for this chat. That member key signs every MLS message, over its text, group and epoch ([RFC 9420 section 6.1](https://www.rfc-editor.org/rfc/rfc9420#section-6.1)). So a guest who keeps an opened message with its signature, and the full group context, can show others that the host's key signed those words. A changed app that keeps the one-time secret of its HPKE lock can also prove the text of the first message that the host accepted, because statement position 7 is the digest of those locked bytes. |
| Host, or anyone with the card's private keys | Learn the guest's network address | The protocol does not send it. A host who runs the website may still [match it by time](#fetching-a-card) with a visit in an ordinary browser. The words, reply times and mailbox choice may also say a lot. |
| | Steer the guest to one network by listing only that kind | Possible. The guest sees that network's five facts, picks the server, and can decide not to write. |
| List | Vouch for a false key, or block an address | Possible. The list is wrong or hacked. The app names it. |
| | An outsider serves an old copy | "Out of date" after its end. An app that got a newer copy in this run refuses it. |
| Thief of an opening key | Read recorded first messages to that card | **It works**, until the key is destroyed. With this key alone it cannot answer as the host (R4). |
| | Write to the host in a guest's place | **It works.** It knows the guest's text and request ID. If the host accepts, the thief reads that chat. |
| Thief of a card key alone | Answer a waiting guest | Fails. The answer must also be locked to the guest's reply key, which only the card's opening key shows. |
| | Publish a false card with it | **It works** on a guest who gets that card, and passes the full address and the list. It ends when the guest's app sees a [cancel notice](#cancelling-stolen-keys), or with the certificate, at most 35 days after it was made. The host's own check (W3) shows it only if the website gives that card to the host too. |
| Thief of the main key | Make card keys and cards | **It works**, passes the full address and the list, and does not end by itself. Only the [give-up notice](#giving-up-an-address) ends it, for guests who see it. The host's own check is W2. |
| | Cancel the host's own cards, or give up the address | **It works.** The host then needs a new full address anyway. |
| Whoever controls the host's computer while the main key is open | Take the main key | **It works.** The passphrase does not help, because it is typed there. |
| Whoever finds the give-up notice | End the address | **It works.** They cannot pose as the host. |
| Thief of [everything that the host's app saves](#a-copy-of-everything-that-the-hosts-app-saves) | Collect first messages, answer as the host, and write to the host in a guest's place | **It works** until the guest's app sees a [cancel notice](#cancelling-stolen-keys), or the certificates end. Until then every check of the guest passes. The host may see nothing. |
| | Take locked objects out of the mailbox of an open chat, or close it | **It works,** with the right in the ["used" mark](#the-used-mark). The saved data opens none of them. |
| Someone who examines the guest's computer | Find out what the guest did | [Settings and Tor's own files](#what-is-saved) show that the app used Tor, and about when. The app saves no address, card, message or key. What the computer itself keeps, such as memory written to disk, is outside this page. |
| Someone who controls the host's clock | Keep keys longer, revive ended requests, or make the app finish cards early | **It works.** [Every time limit in the host's app](#what-this-rule-cannot-notice) follows that clock. |

The owner of a card could make two main keys with the same fingerprint, with about
2^60 work. Finding a second key for someone else's fingerprint takes about 2^120.

### A copy of everything that the host's app saves

The host's app [saves](#keys) the card keys, the opening keys and the mailbox rights together,
with the card keys that are prepared for later cards. **It does not save the main key.** So a thief who
copies the host's device or the app's data, and can open the copy, has all of the first and not the
second, unless the main key was plugged in and its passphrase known. **A backup or a snapshot is such a
copy.** It also keeps keys that the app has destroyed since.

- The thief can collect first messages, open them, and answer as the host through the real card.
  Every check of the guest passes, because the card key is the right one.
- The thief can also write to the host in the guest's place, and pass messages between the two.
- The host may see nothing. The website takes no part, so the host's check of its own card (W3)
  does not help.
- **[Cancelling](#cancelling-stolen-keys) ends this for every guest whose app sees the notice,** before
  the guest writes, or just before it joins. The website must show it, or a list carry it.
- Without a cancel it ends by itself when the last stolen certificate does, at most 35 days after the
  host last used the main key. Making a new card, or destroying the old one, does not end it.
- **Recorded first messages to the cards of that time stay readable** for as long as the copy exists.
  A message that a guest wrote to an old card before the notice can be among them.
- **A thief who still controls the host's computer gets the main key too, as soon as the host opens it
  there,** to cancel or just to prepare new card keys. After that, cancelling does not help, not even from
  another computer. The host has to [give up the address](#giving-up-an-address).

What this page says about a thief of an opening key holds only if that thief has nothing else. The
[model](../models/public-card/README.md#stolen-keys-and-cancelling) has a run for this case, without
the mailbox rights and without time.

## Keys

| Key | Made by, for | Erased |
| --- | --- | --- |
| Main key | Host, one address. In a file under a passphrase, [apart from the app](#the-main-key). | The app erases it from memory after each use. The file is the host's to destroy. |
| Card key | Host, one card. Prepared before the card is made. | With the card's opening key. If no card used it: when its certificate ends, or when the host prepares new ones, [cancels](#cancelling-stolen-keys) or [gives up the address](#giving-up-an-address). |
| Opening key | Host, one card | 604,800 seconds after the card's end. Earlier if [confirming the clock](#confirming-the-clock) finishes the card, or if the host [destroys it](#destroying-a-card-early), cancels its key or gives up the address. |
| Reader key of a chat mailbox | Host, one accepted request | When the chat ends |
| Reply key | Guest, one request. Used for the answer and the guest's chat mailbox. | When the request or chat ends |
| MLS identity and member keys | Each app, one request | Same |
| HPKE ephemeral key | The sender, one object | Right after locking |
| List key | The group that publishes the list | Outside this page |

No key in this table is derived from another.

### What is saved

Only this is saved. Everything else is in memory only.

| Saved | By | What it holds |
| --- | --- | --- |
| Settings | Both apps | The [answer about Tor](#agreeing-to-use-tor), and the name, key and address of each trusted list. For a host also the servers for chat mailboxes. |
| Tor's own files | Both apps | See below |
| Addresses | Host's app | Each address's main key, public half only, the highest number used, every certificate until its end, and its newest cancel notice. The give-up notice only after it was used. |
| Cards | Host's app | Each card's bytes, with "ended" and "finished" marks, whether it is private, and the host's label for it |
| Keys | Host's app | Card keys, with their certificates, and opening keys |
| Mailbox rights | Host's app | For each mailbox on a card, until it was asked to close |
| Records | Host's app | The request ID and init key of each first message that the app kept |
| Waiting messages | Host's app | The locked bytes, with their card and mailbox |
| ["Used" marks](#the-used-mark) | Host's app | One for each accepted request, with the right to close the chat mailbox |
| [Last clock value used](#the-clock-rule) | Host's app | One time |

**The guest's app saves nothing about cards, requests or chats.** The [storage
part](../plans/PUBLIC_CARD_CHAT.md#work) decides how the host's app stores its data, and how the main
key's file is locked with the passphrase.

**Only one running copy may use the host's data.** Before it reads the data, the app takes a lock on it.
A second copy says "This app is already open", reads and changes nothing, and contacts nothing.
Otherwise the second copy would take the open chat of the first for one that was
[cut off](#host-one-request), and ask its mailbox to close.

**Settings and Tor's own files show that the app used Tor, and about when.** The app says so
[before it writes them](#agreeing-to-use-tor). This was read in the source of `arti-client` 0.49.0
and its parts, not run:

- The state folder holds `guards.json`: the entry relays, with their addresses and rough dates. It
  also holds `circuit_timeouts.json`, which has only waiting times.
- The cache folder holds the public Tor directory, in `dir.sqlite3` and `dir_blobs`. It has the
  dates of the last directory that was fetched.
- No name of a website or mailbox was found in what these parts save.
- The default folders are shared by all programs that use Arti. The app must use its own.

**Why the app does not start afresh each time.** An entry relay sees the person's network address.
With new entry relays at every start, more and more strangers would see it, and sooner or later one
of them would be hostile. That is worse than these files.

## Limits

| Limit | Last accepted | First refused |
| --- | --- | --- |
| Message in a mailbox | 15,512 bytes | 15,511 and 15,513 |
| Object inside it | 14,950 bytes | 14,951, and 0 |
| Envelope payload | 14,918 bytes | 14,919, and 0 |
| Mailbox details | 433 bytes | 434, and 0 |
| Mailbox terms | 64 bytes | 65 |
| Card file | 16,384 bytes | 16,385 |
| Mailboxes on a card | 1 and 4 | 0 and 5 |
| Notices on a card | 0 and 4 | 5 |
| Certificate number | 1 and 2^64 − 2 | 0 and 2^64 − 1 |
| Certificate number under a notice for number N | N | N − 1 |
| First message text, as it arrived | 2,000 characters | 2,001 |
| Chat text | 1,024 bytes | 1,025 |
| KeyPackage, Welcome | 4,096 bytes | 4,097 |
| Card key certificate lifetime | 3,024,000 s | 3,024,001 |
| Card lifetime | 1,209,600 s | 1,209,601 |
| Card's end before its certificate's end | 604,800 s | 604,799 |
| KeyPackage and member entry lifetime | 604,800 s | 604,801 |
| Vouch list lifetime | 2,592,000 s | 2,592,001 |
| Any start, except a first message's when it arrives | `now` | `now + 1` |
| A first message's issue time when it arrives | 1 second before the card's end | The card's end |
| A card's start when the person confirms the clock | The new value: the card goes on | 1 second later: it is finished |
| Any end | `now + 1` | `now` |
| Opening key and card key after the card's end, if not destroyed earlier | 604,799 s | 604,800 |
| "Used" mark after the chat's end, if the mailbox never answers | 604,799 s | 604,800 |
| Clock below the last value used, saved or not | 300 s | 301 |
| Collected from one mailbox in a row | 50 | 51 |
| Waiting first messages on one public card, checked before each object | 200 | 201 |
| Waiting first messages on one private card, checked before each object | 20 | 21 |
| Private cards of a host that are not finished | 20 | 21 |
| Records, each card, checked before each object | 100,000 | 100,001 |
| Sequence number of a text | 1,022 | 1,023 |
| Sequence number of `close` | 1,023 | 1,024 |

## Refusal cases

A later test must contain at least these, and each needs a passing control first.
After each refusal, compare the message shown, the join attempt, the records, the
objects sent and the connections made with the tables above.

**For every object, types 1, 6 and 7 to 14, and the details of mailbox kinds 1 and 2:** one
item too few and too many, two items swapped, a longer form of an integer and of a length,
an indefinite length, a text string, map, tag, float and null in place of an item, a byte
after the end, each fixed-size byte string one byte shorter and longer, and each other
object type.

**For every field:** each entry in the "Refuse" column of its table. For every X25519 key,
also the same key with its top bit set.

**For every signature:** one changed bit in every signed position and in the
signature, the label of each other signature, a missing zero byte, another key, S plus
the group order, and a small-order key.

**For every message in a mailbox:** 15,511 and 15,513 bytes, and 15,000 without the bytes beside it. The
same object with other bytes beside it is accepted once, and is then a repeat.

**For every locked object:** one changed byte at 0, 31, 32 and 14,999, each `info`
value changed, each other label, HPKE suite 1 or PSK mode, a non-empty `aad`, a
padding byte that is not zero, and an all-zero encapsulated key.

| Check | Cases |
| --- | --- |
| Agreeing to use Tor | **First start with a trusted list in the settings, and nobody answers: no connection of any kind, no name lookup, no list and none of Tor's files, also after 10 minutes and after [not now].** The same for a typed address and for making a card. After [use Tor] and a restart: not asked again. The setting is missing or unreadable while a host has cards: asked again, and nothing is collected until then. |
| What is saved | A guest types a full address, writes, chats and ends. The app's folders hold only settings and Tor's own files. A search in them finds no part of the address, card, text, keys or mailboxes. The same after a crash while waiting, and the next start says nothing about a request. |
| Clock, noticed | On the host, at a restart and between two collections: 300 seconds below the last value (goes on with the last value) and 301 (unknown). **No readable clock, with and without a saved value: unknown, the app says that it cannot read the clock, shows no time and offers no confirming.** **A restart with the clock a day slow: no message is erased, nothing is collected, accepted or confirmed, and no connection is made. With the clock right again, the same messages are shown.** An acceptance given just before time became unknown is not used, and a save that had begun is looked up. [ignore], "ignore all" and `/end` work. A mailbox, a website and a message each claiming another time change nothing. |
| Clock, not noticed | Last value 09:00, true time 17:00, clock at 12:00: time is known. **A message with issue time 16:00 is kept, recorded, confirmed and shown with the note, and has no [accept]. It can be accepted once the clock is right.** A request that ended at 15:00 passes. This is the known limit. |
| Clock, saved value | Missing, unreadable, and impossible to save, each with data present: unknown, and confirming is offered only in the first two. No data at all: a first run, any readable clock is taken. **A stop after the value is saved and before the app acts on it, for collecting, erasing and finishing a card: after the restart the step is done once, and no message is lost. For accepting: the message waits, and the person decides again.** An old copy of the app's data: cards past their end plus 7 days are finished at once, a card that ended yesterday is Late, and a repeated request that was accepted since is shown again. This is the known limit. |
| Clock, far ahead | A saved value four years ahead: still unknown after a restart, until the person confirms the clock. After that nothing erased comes back. **A computer that was off for a month: time is known and nothing is asked. Cards past their end plus 7 days are finished before anything is collected, and waiting messages that ended are erased, with their records kept if the card still has its key.** |
| Clock, confirming | A card that starts at the new value (goes on) and 1 second later (finished: key and records destroyed, waiting messages erased, mailboxes asked to close, the host told to take the file down). The app stops during the step: either all of it is saved or none. An open chat started from a finished card goes on. **A clock 10 days slow is confirmed: a Late card stays Late, an ended waiting message does not come back, a repeated ended request without a record is shown.** The finished card's file is served when its time comes: a guest accepts it, and the host cannot open the message. |
| Clock, chat | Time becomes unknown in Answered and in Chatting: the try stops, nothing is sent or collected, and the chat stays open. Known again: the same bytes go to the same mailbox. More than 7 days have passed: it ends at once. After confirming: 7 days are counted from the new value. `/end` while unknown: erased, and no connection. |
| Clock, guest | Set back 301 seconds in Ready, Sending, Unclear, Waiting and Chatting: no connection, keys kept, and Sending becomes Unclear. Confirmed: nothing is saved, and the app goes on. A request that starts after the new value: not sent if still in Ready, otherwise the guest is told. **A list seen past its end, then within its dates again because the clock was confirmed: "out of date" if it names the right key, and refused at C9 if it names another.** After a restart no last value is known. |
| Making a card | One mailbox under two addresses with different bytes, such as one SimpleX queue under two server names. The same mailbox on two cards. In both, no card is saved or shown. **The second of three mailboxes cannot be made: the first is asked to close, and there is no card.** A card for 14 days and one for fewer. No prepared card key, and one whose certificate leaves only 5 days: 5 days, or the app asks for the main key. The same card key is never on two cards. |
| The main key | **The app's data after the main key is made: no give-up notice in it.** A wrong passphrase, and a main key of another address: nothing is signed. The file on the app's own disk: the warning. **An old copy of the app's data with the current key file, and an old copy of the key file with the current data: the next number is higher than every number used.** A stop after the number is saved and before a certificate is signed: that number is skipped. The app's data, its memory after the step and its logs hold no part of the main key. |
| Cancelling | Two live public cards, a private one, an open chat, a request in Answered and unused prepared keys. After it, all of these cards are finished in one step, their keys and the prepared ones are gone, the chat goes on, and the new card carries the notice and passes C1 to C10. A stop in the middle: all or none. The request in Answered: the guest's second look stops it. A second cancel later: only the higher number is on the next card. **An old copy of the data from before the cancel: the app finds W2 before it makes a card, and takes the notice over from the main key's file. From another computer with only the file: the same cancel, with a number above every one used.** |
| Private cards | The 20th and the 21st. The file has no mark or label. 20 messages wait on it: only this card stops. **200 messages wait on a public card: a private card and a second public one go on.** The guest opens the file and chooses [stop]: no connection. Without a typed address: the warning about who gave the file. A host with only private cards and the first notice on the website: the look finds nothing cancelled and asks nothing. |
| One running copy | A second copy is started during an open chat: it says that the app is already open, the data does not change, and the chat's mailbox stays open. After the first copy crashed: the next start can take the lock. |
| Destroying a card | With waiting messages, with an open chat that started from it, with a second live card, while Tor is down and while time is unknown. The opening key, card key and records are gone and the messages erased in one step. **The disk is full: the app does not say "destroyed", and collects nothing for the card.** Mailboxes are asked to close later if they could not be asked at once, also after a restart. The chat and the second card go on. A guest that still gets the file is not told, and the host cannot open the message. A KeyPackage from the destroyed card in a new message to another card: shown, because its record is gone. This is a known limit. |
| Giving up an address | With the main key, and with only the notice. A notice for another main key, and a cancel notice with a lower number: refused. Two live cards: both are finished and all card keys are destroyed, in one step. A new card for the same site and name: a new main key, "given up" at C6 with the old full address, and refused at C9 with a list that names the old key. The notice alone on the website: no card, and the guest is told. |
| W1 to W6 | The current card (nothing shown). A notice alone, while the address has a public card (W5) and while it has none (W1). An older card of the same app, still live, ended, and finished. A foreign file. **A card by a known card key that this app did not make (W3), a certificate by the main key that it did not make (W2), and a notice by the main key that it did not make, on the website and in a list (W2). The same after an old copy of the data was restored and the card is the host's own. A card by a prepared key that was destroyed unused: W3, not W2. A private card: its own message.** A card with a wrong signature that names these keys (W4). The current card in one fetch, with a foreign file, an older card or no answer in the other. A card finished by confirming the clock and one that was destroyed, each with and without a newer card. A card that ended only because the clock was ahead: no message says that guests are refused. Status 404 and a redirect. Collecting goes on in every case. |
| C0 | Every refused row of the [address table](#read-what-the-person-typed). A site part that mixes Latin and Cyrillic. `U` in the fingerprint. 23 and 25 characters. U+00A0 at the end of the address. No clock. A clock set back 301 seconds during a run. Tor off. **An address is typed and nobody chooses [get the card]: no connection and no name lookup for it, through Tor or not, also after 10 minutes and after [stop].** Tor off, and Tor that refuses the directory because the clock is wrong by 10 days: the message names the date and time. **A short address: no fingerprint is shown, in a success or in any refusal.** |
| C1 | Bad certificate, certificate for another name, status 404 and 301, redirect to the same and another site, 16,385 bytes, a compressed body, one of two fetches failing |
| C2 | Two valid cards from the same host that differ, and two that differ in one byte |
| C3 | **A notice alone by another main key: "given up" is never shown for a full address, and only as the website's word for a short one.** Each version, suite, mode and pair value of the other profiles. A notice alone. Five notices, two for one main key, and one for another name. Mailbox kind 0. A broken kind 1 address beside a good one (refused). Two equal addresses of an unknown kind (refused). **Kind 3 with any details beside a kind 1 mailbox: accepted, with "1 mailbox skipped". The same for kind 1 that asks for 7, whatever its details.** Kind 1 that asks for nothing but has terms (refused). |
| C4 | Card for another site, another name, and `www.` added. The same for the certificate alone and for a notice alone. |
| C5, C6 | A card signed by the main key, a certificate signed by the card key, a certificate moved to another card, and a card key equal to the main key (all refused). A new certificate and card by another main key, first with a short address (**accepted, with the warning**), then with a full one (refused). A full address that fits: "matches the address you typed", never "yes". A typed full address whose main key a notice on the card gives up: "given up", and only then. |
| C7 | One second before the start, at the end, and 14 days plus one second. The same for the certificate with 35 days. A card that starts 1 second before its certificate, and one that ends 604,799 seconds before it. Clocks 300 seconds apart each way must pass. |
| C8 | An all-zero and another small-order opening key |
| C9 | **A notice seen once, then an older card without it in the same run: refused.** **A notice on the card for number N: a card key with N − 1 is refused and one with N is not. The same with a list, also one past its end. A notice for another main key changes nothing.** Current list with another key: refused. A wrongly signed list and two lists in conflict, each with another key: "could not check", and no refusal. **An ended list with the old key, and one with the right key: "out of date" and the website warning.** Each list field. An older copy after a newer one. Two lists with the same start and other bytes: neither is used, then a later one is. |
| C10 | A card whose only mailbox is of kind 1 and asks for 7. A card with only unknown kinds, one with only a known kind that this app cannot use, and one with both |
| S1 | Empty, spaces only, 2,001 characters, 2,000 characters of 4 bytes (accepted), controls only. A server for replies of a kind that the card does not list: refused, nothing made or sent. **A card that lists both kinds: all four pairs of card mailbox and reply mailbox are accepted.** |
| S2, S3 | No chat mailbox. No random numbers. In both, nothing is sent. **The end of every first message and KeyPackage that a guest's app makes is its start plus 604,800, and no setting changes that.** The dates in the finished KeyPackage are compared with the intended ones. |
| S4, S5 | Cancel during the wait. The card ends during the wait. |
| S6 | **"Sent" after a short address with no list names the website. With a full address that fits, it does not.** Closing the app while waiting: asked first, and [stay] changes nothing. Lost connection, then a retry: same bytes, same mailbox. **The true answer arriving while that retry runs, in both orders with its result.** "Full" and "refused" at the first try, and "full" after an unclear one. No other mailbox is ever contacted without a person. |
| H1 to H4 | Random bytes, 14,999 bytes, an answer or chat object in a card's mailbox, a message for a second card of the same host, a foreign digest inside a well-locked object. **A copy of a first message in the card's other mailbox, before and after the original arrives: the copy shows no message, adds one to the count of unusable ones and leaves no record, and the original opens.** An object locked for an address that is on no card of this host. |
| H5 | Guest clock 4 minutes and 300 seconds ahead (accepted). Issue one second after `now`, and 1 second before the card's end (each kept, dated later). **The same with one other fault, such as 604,801 seconds, a bad KeyPackage or a repeated ID: refused.** A dated message while 199 wait (it takes the last place). End at `now`. 604,801 seconds. Issue at the card's end. **A message to a replaced card, up to the last second (accepted, and the certificate still covers the statement).** |
| H6 | Invalid UTF-8, a surrogate, 2,001 characters. Text with controls and direction marks is shown cleaned. 2,001 characters that cleaning would cut to 2,000 (refused). U+200B alone and U+3164 alone (accepted, and visible as a message). |
| H7 | Each address refusal. Kind 3. Kind 2 when this card lists only kind 1, also if another live card of the same host lists kind 2. Kind 2 through a kind 1 mailbox when the card lists both (accepted). A small-order reply key. The guest's server must see no contact before an acceptance. |
| H8 | Each KeyPackage rule broken alone. A lifetime of 1 second, checked inside that second (accepted), and of 604,801 seconds. Times that differ from the message by one second, also when it is dated later. A 7-day package offered to another profile. |
| H9 | **The same bytes twice in one mailbox: shown once.** The same ID with other text, the same KeyPackage with another ID, and the same init key signed again in a new KeyPackage. Each in the same mailbox, in the card's other mailbox, on a second live card and after a restart. |
| Limits | **199 waiting, then a batch of 50 valid messages: one is taken and 49 are not opened, recorded or confirmed.** The next is collected after one is ignored. 99,999 records, then a batch of 50. The same with 19 and 20 for a private card. At 200 waiting on one card, a second card goes on. At 100,000 records a second card goes on. "Ignore all" with a message arriving meanwhile, which stays. |
| Restart | A waiting message that ended while the app was closed, one whose saved bytes were changed, and one whose saved mailbox was changed: erased, record kept. Two messages from two mailboxes of one card: both open again. A message that is dated later: shown again with its note. |
| A0 | The host's app loses the adapter for a kind on its card while a message waits: shown, no [accept], KeyPackage unused |
| A1 | An acceptance from before a restart, for another message, or given twice |
| A2, A4 | The request ends during the review, and between A2 and A4. A message whose issue time is one second after `now`: no Add, and it waits again. At `now`: accepted. |
| A3, A5 | The mailbox or the lock fails: no Add is saved and the person decides again. The guest wrote to kind 1 and reads from kind 1, and the card lists both: the host's app does not make a kind 2 mailbox. **The proposed server is not on the card. If the settings have only servers that are on the card, the app says what that server knows.** The five facts are shown before [accept]. |
| A6 | A stop just before and just after the save. **After it, the "used" mark holds the right to close the chat mailbox, and no reader key, chat key or text.** An unknown result. No answer byte before the save, and never a second Add. |
| A7 | Retries carry identical bytes to one mailbox, and stop at the request's end and at `/end`. After `/end` the chat mailbox is asked to close. |
| Cut-off chat | **The host's app stops while Answered and while Chatting. After the restart the host is told, and the mailbox is asked to close, once.** With Tor down or time unknown at the restart: asked later. The card was finished meanwhile: the same. A chat that ended normally: nothing is shown. The mailbox never answers: the mark is gone after 604,800 seconds. The guest sees that the mailbox refuses, if it does. |
| R1 to R4 | 1,000 junk objects, a statement with a wrong item type, an answer to another request, a statement by another key, each digest changed. **Then the true answer still joins.** |
| R5 | Each position from 9 to 15 changed and signed again by the true key. Mailbox kinds 0 and 3, a bad server name, and a kind that the guest used for neither mailbox although its app can use it. All of these end the request. **A guest that wrote to kind 1 and reads from kind 2 accepts a host's mailbox of either kind.** |
| L | **The website shows a notice that cancels the key: no join, and the join attempt is unused. The same through a list only.** A card with the same main key and no notice: joins. No answer, a broken file, an ended card and a card by another main key: the question, with each of its three answers. The request ends while the question is open. Time becomes unknown and Tor stops during the look. Exactly one fetch for each look. |
| R6 | Another recipient, two recipients, another MLS message type |
| R7 | At the request's end. A damaged Welcome with a matching digest. A second try with the same KeyPackage. **From test vectors, each alone: a wrong GroupInfo signature, tree hash, parent hash, leaf signature and confirmation tag, no leaf that is identical to the guest's own, a ciphersuite other than the KeyPackage's, and a group ID that the app already has.** |
| R8 | Each line of the group check broken alone, with a statement that hides it where possible. |
| M1 to M7 | Junk, an object from the other direction, from another chat, an expiry at `now` and one second later (accepted), a payload of 0, 14,918 (accepted) and 14,919 bytes, an all-zero envelope ID, a repeat, the same ID with another payload, a commit, another epoch, the app's own message sent back. The chat goes on each time. |
| M8 | Each body field wrong, a used number, 1,024, text as number 1,023, `close` as number 1,023 (accepted), text after `close`, `ready` from the host, a second `ready`, a guest's number 0 that is not `ready`, unsafe characters |
| Chat | **Text number 1,002: 20 are left, and the app says so. Number 1,022 is sent, and the person sees that it was the last. Another text is not sent. Messages from the other person still arrive, and `/end` sends `close` as 1,023.** A guest who joined and got nothing sees "Nobody has answered yet". Numbers arriving as 0, 2, 1. Number 1 never arriving. `ready` lost, text 1 arriving. The newest one withheld, where nothing is shown. The host ending before the guest joins: its `close`, number 0, handled before the answer (lost) and after it. |
| Ending | Each cause, with and without Tor. No connection outside Tor in any case. |

## Byte examples

Synthetic values, worked out from this page and not captured from an app.

```text
Card begins              90 01 07 01 02 02 03 03          signed array begins 8f
Certificate begins       8b 01 0d 01                      signed array begins 8a
Cancel notice begins     88 01 0e 01                      signed array begins 87
First message begins     8d 01 08 02 03 03 58 20
Answer begins            86 01 09 03 03
Statement begins         91 01 0a 01 02 03 03 58 20       signed array begins 90
Vouch list begins        88 01 0c 01 58 20                signed array begins 87
Text "hi", number 1      87 01 06 03 03 01 02 42 68 69

SimpleX address, 121 bytes: relay.example, port 5223, identity 32 x 11, ID 24 x 22, key 32 x 33
  87 01 0b 03 01 58 70                                     seven items, 112 bytes of details
  85 4d 72 65 6c 61 79 2e 65 78 61 6d 70 6c 65 19 14 67
  58 20 <32 x 11>  58 18 <24 x 22>  58 20 <32 x 33>
  00 40                                                    asks for nothing, no terms
  mailbox digest 2599410223fdad8fc288f2253d1f260fac7438f71c887916175d509e5c5476a7
Nostr address, 61 bytes: nostr.example, port 443, key 32 x 44 (not checked as a real point)
  87 01 0b 03 02 58 34                                     seven items, 52 bytes of details
  83 4d 6e 6f 73 74 72 2e 65 78 61 6d 70 6c 65 19 01 bb
  58 20 <32 x 44>  00 40
Unknown kind 3, 11 bytes: skipped in a card, whatever its 3 bytes of details mean
  87 01 0b 03 03 43 aa bb cc 00 40
Kind 1 that asks for 7 with terms 05, 12 bytes: skipped in a card, details not read
  87 01 0b 03 01 43 aa bb cc 07 41 05

Give-up notice for news.example/anna and the main key of the fingerprint example, signed part
  87 01 0e 01  4c 6e 65 77 73 2e 65 78 61 6d 70 6c 65  44 61 6e 6e 61
  58 20 <the main key>  1b ff ff ff ff ff ff ff ff

First message info, 139 bytes
  0–33 label   34 zero byte   35–42 common   43–74 card digest   75–106 opening key
  107–138 mailbox digest

early(1,800,000,000)     1,799,996,400
A 300-byte object        01 2c, then 300 bytes, then 14,650 zeros
Certificate 35 days      1,799,996,400 to 1,803,020,400
```

## Open items

| Item | Settled by |
| --- | --- |
| **Which kinds every app must support.** An app that has no kind in common with a card cannot write to it (C10). No kind is required yet. | The network test |
| The sizes of 15,000 and 512 bytes, both mailbox address layouts and the [bytes on each network](#what-a-mailbox-must-do) | The network test |
| The path name under `/.well-known/` is not registered with IANA | Before any public use |
| A code that two people may compare as an extra. The design allows one. This page defines none. | After the outside review |
| The first real vouch list | The owner |
| Who reviews this page | The owner |

### For the owner to decide

This page chooses none of these.

| Question | Today |
| --- | --- |
| Are these numbers right: the main key at least every four weeks, certificates of 35 days, 200 and 20 waiting messages, 20 private cards? | The numbers on this page. They are proposals. |
| Should the space beside an object be 360 bytes and not 512? | 512, as in the design. Our calculation: with 512, one message on Nostr grows from 27,851 to 33,315 bytes, because Nostr's encryption rounds sizes up. With up to 360 it stays at 27,851. On SimpleX both fit. |
| Should there be a new opening key for each day? | One opening key serves a card for up to 21 days by a correct clock. One theft of it opens every recorded message to that card. A backup keeps the key longer. |
| Should a chat be deniable, so that neither person can prove to others what was said? | It is not. The signed statement and the signature on each message prevent it. |
| Should the keys be updated right after joining, and regularly after that? | No update. A chat that can last for weeks stays in one MLS epoch. The guest adds no randomness to the chat key, so a weak random generator on the host exposes the chat. The [local stream profile](LOCAL_STREAM_PROFILE_V1.md#the-group-both-sides-check) says that a longer session needs encrypted key updates. |
| May the app take the time from the signed Tor directory, which its Tor client fetches anyway? | Only the computer's own clock counts. Someone on the host's network may control it too, because computers usually set their clock over a connection that is not authenticated and does not go through Tor. |
| Should each first message have a cost for its sender? | No cost. The [512 bytes](#the-512-bytes-beside-it) and what a [mailbox asks for](#mailbox-address-type-11) leave room for one. |
| Should the app also wait by itself before it fetches a card, so that the time says less? | It connects to nothing for a typed address until the person confirms, and then fetches at once. It tells a person who just visited the website in an ordinary browser to come back later. The only wait of its own is before the first message is sent. |
| Should a guest's keys stay only in memory for up to 7 days, or be saved under a passphrase? | Only in memory. A guest who closes the app must write again. |

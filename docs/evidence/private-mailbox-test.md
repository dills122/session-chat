# Public card chat: test results and where we are

Date: 2026-12-28

**The idea works in a test. The app is not built.** A program left a locked message
over Tor for another program that was not running. That worked through a SimpleX
server and through a Nostr relay, both run by us, with the same 15,000 bytes.

The owner stopped the work on this date, before the
[network test plan](../plans/PUBLIC_CARD_NETWORK_TEST.md) was finished. This page says
what is known, what is not, and what has to be decided next.

## Where each part is

| Part | State |
| --- | --- |
| [Design](../plans/PUBLIC_CARD_CHAT.md) | Approved. The [later changes](../plans/PUBLIC_CARD_CHAT.md#changed-since-the-approval) are not approved yet. |
| [Exact formats](../specs/PUBLIC_CARD_V1.md), decisions and threat model | Written and reviewed by the project's own agents, with the additions of 2026-12-28. The fixes after the last review had no second one. |
| [Checked model](../models/public-card/README.md) of the handshake | 17 of 17 runs give the expected result |
| Tor, SimpleX and Nostr clients for the test | Work on our own servers. Reviewed, except for a last commit of small fixes. |
| Message for somebody who is offline, over Tor | Works. **The test code is not finished or reviewed.** |
| Review by somebody outside the project | Not started. The [request](../plans/PUBLIC_CARD_REVIEW_REQUEST.md) is a draft. |
| [Plan for the groundwork and SimpleX](../plans/PUBLIC_CARD_GROUNDWORK.md) | Written, not approved yet |
| The real app | Not started |

The test program is in [`spikes/private-mailbox-test`](../../spikes/private-mailbox-test/README.md).
It is thrown away afterwards, and no Session Chat crate may use it.

## The main test

Each run used three separate programs. The first made a mailbox and ended. The second
left a message and ended. A minute later the third collected it. The visitor had an empty
Tor folder every time, like somebody who uses the app for the first time.

| | SimpleX | Nostr |
| --- | --- | --- |
| Messages that arrived, unchanged | 14 of 15 | 15 of 15 |
| Visitor, from start to "arrived": middle | 14 s | 12 s |
| Visitor, slowest | 23 s | 15 s |
| Owner, from start to reading: middle | 10 s | 14 s |
| Owner, slowest | 50 s | 75 s |

- **The missing message was reported honestly.** The connection was slow, and the visitor
  was told that the message may not have arrived. It had not.
- **Tor cut off during a send:** the program said "may not have arrived" on both networks
  and never "arrived". The last run of this test was stopped before its end.
- **No connection outside Tor was seen.** In the last two runs, every address that a
  program connected to belonged to a Tor relay, either from the directory that it had
  saved or from the list built into the Tor library. The first run flagged one address in
  some programs, before that built-in list was part of the check. Those programs had used
  three relays from the list, which fits, but that run cannot be checked again. The check
  looks at open connections twice a second. It is not a packet capture.

These are the results of three runs of five on one computer and one network connection.

## What we learned about each network

Tested on `simplexchat/smp-server` 7.2.2 and `nostr-rs-relay` 0.10.0. Other servers may
behave differently. [Mailbox lessons](../MAILBOX_LESSONS.md) has the full list.

| Question | SimpleX | Nostr |
| --- | --- | --- |
| Largest content | 15,992 bytes | 131,072 bytes for the whole message. Ours takes 27,851. |
| Deleting | The owner confirms, and the server moves on to the next message | **Two kinds of request got "OK", and nothing was deleted.** Anybody can read those requests. |
| Expiry | Not tested | Not served from that second on, and out of the database within about 10 minutes |
| Can a stranger see messages? | No, reading needs the owner's key | Not on our relay. It showed no hint that any exist. |
| Is "empty" reliable? | Yes, with the right command | Only after a login. Without one, a full mailbox looks empty. |
| Flooding | Full after 128 messages. The owner can clear it by collecting all of them. | Junk can hide a real message, and the owner cannot delete it |

**Recommendation: build SimpleX first and Nostr second.** SimpleX fits a mailbox better.
Nostr is still needed to show that the parts can be swapped. Two things stand in the way
of SimpleX: its public servers have conditions that the owner has not accepted, and
servers that use Ed448 certificates do not work with our TLS library.

**Flooding is the largest open problem.** Anyone who has a card can block its mailbox.
Neither network solves this.

We also tried Nostr's own puzzle for senders on 2026-12-28. Our relay took a message without
it although its setting asked for one. The puzzle would also cost a real visitor about 330
times more work than somebody who sends junk. A small program that empties the mailbox all
the time did help, with an unchanged SimpleX server: 19 of 20 visitors got in during a flood,
and none without it. See lessons W16 and W17 in [Mailbox lessons](../MAILBOX_LESSONS.md).

## Not shown

- A chat in both directions, or with one person on each network
- The card, the joining step and the encryption of the chat. Only one locked message was
  sent.
- Any public server or relay
- Phones, Windows and Linux
- Anonymity. Using Tor is not proof that nobody can tell who is talking.

The plan also asked for a look at the limits of 30 public relays. That was not done.

## Decisions for the owner

1. **The changes since the approval,** and the
   [additions of 2026-12-28](../plans/PUBLIC_CARD_CHAT.md#added-on-2026-12-28). Both are
   listed on the [design page](../plans/PUBLIC_CARD_CHAT.md#changed-since-the-approval).
   The additions are a main key kept apart from the computer, a way to cancel a stolen key,
   own limits for each card, private cards, room for a puzzle, and a front desk as a later
   part. The specification, the decision record, the threat model and the formal model have
   them now. The numbers are proposals. One to look at: with 512 bytes beside each object, a
   message on Nostr would grow from 27,851 to 33,315 bytes, and with 360 it would not. That is
   worked out from Nostr's rounding rule, not measured.
2. **Three more upgrades, recommended before an outside review:**
   - A new opening key for the card every day
   - New chat keys right after joining, and regularly after that
   - A clock check against the time that Tor's directory is signed with

   They limit the damage if a host's keys are stolen. Related: whether a guest should be
   able to prove to others what the host wrote.
3. **Flooding.** Which puzzle a front desk asks for, or how else it tells junk. This can wait
   until that part is built.
4. **Message dates on Nostr.** Rounding to the full hour shows a stranger where to aim
   junk. A random moment in the past may be better. Not tested.
5. **An outside reviewer:** who, the fee, the dates and who decides on the findings.
6. **SimpleX's conditions,** before any use of its public servers.
7. **[Direction](../DIRECTION.md)** still says "draft".

## Open points

**In the formats.** The five points listed here before were settled on 2026-12-28. The
[specification](../specs/PUBLIC_CARD_V1.md) now allows only one running copy, says "destroyed"
only after that was saved, warns about traces on the disk, and says that destroying a card does
not stop someone who already copied its key.

**In the test.** The commit "settle open points in the mailbox clients" and the offline
test have had no review. The test that cuts Tor off has not run to its end.

## What comes next

**Where we stopped on 2026-12-28.** The [work plan](../plans/PUBLIC_CARD_GROUNDWORK.md) for the
shared groundwork and the SimpleX connection is written. The owner has not approved it yet, and
none of it is built.

To go on:

1. The owner approves the plan with its
   [three choices](../plans/PUBLIC_CARD_GROUNDWORK.md#three-choices-to-approve), or changes it.
2. Build its six tasks in order, with one review at the end by somebody who did not write them.
3. Write a plan for the Tor path and one for host storage. Both can start after task 2. Nostr
   follows.

None of the decisions above holds up that plan. The size beside each object can still change,
because the plan keeps it in one place. More questions for the owner are in the
[specification](../specs/PUBLIC_CARD_V1.md#for-the-owner-to-decide).

The parts that let a stranger join and check a card wait for the outside review. The order of
all parts is in the [design](../plans/PUBLIC_CARD_CHAT.md#work).

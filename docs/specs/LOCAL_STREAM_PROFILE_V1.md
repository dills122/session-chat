# Proposed spec: local stream profile v1

Proposed under [ADR 0040](../adr/0040-require-a-complete-profile-for-interoperability.md),
checked against source at `94b882e`. **Not adopted.**
"Must" describes what a client would have to do if it is adopted.

It is the smallest complete profile for one experiment: two clients, written
separately, hold one short conversation on one computer. Both are headless
and use synthetic data. It covers no network, relay, mailbox or account, and
it is not the Private transport. It answers [gaps G1–G4 and G6](OPEN_PROTOCOL_PROFILE_V1.md#gaps)
for this case only and sets the [evidence](#evidence-before-any-claim) for G5.

To write a client from this page, start with [the pair](#the-pair) and read
in order. The [synthetic examples](fixtures/local-stream-v1/README.md) cover its
bytes, message order and times. Only the bytes on the stream, the
invitation and the comparison are the contract. Pipes, tags, flags and exit codes
used by our launcher [are not](#laboratory-controls-are-not-the-profile).

Existing sessions do not change. Application 1 with transport 1, RC10, the
terminal and the update and removal tests keep their current behavior.

### In-memory experiment under ADR 0040

The [headless example](../../apps/sessionctl/README.md#headless-local-stream-lab)
exercises both roles in separate processes with
synthetic data. This tests a subset of the proposal. It grants no storage,
network or identity authority and cannot demonstrate interoperability.

- Each role must opt in locally, use actual private anonymous pipes supplied
  by a trusted parent and check the authenticated (2,2) pair. None of those
  checks implies either of the others. No probing another profile on error.
  The parent may allocate pipes before startup. Neither role may use a peer
  stream until its own checks pass. Private control phases must be isolated
  from peer frames, including on short reads, refusal and shutdown.
- Each role owns a separate Unix and elapsed clock history. Use its raw
  `U` for issue and future checks and to start waits, guarded `now` for
  expiry. Require the request and response endpoint to end together before
  reservation. A shorter endpoint also fails.
- Only the current verified request can open a prompt. The parent must
  obtain the comparison from the guest independently and answer once after
  that prompt. Bind the response to this prompt on the private channel.
  Reject even a partial early answer, queued answers, extra bytes, a wrong
  comparison or timeout. Discard the reservation on refusal. No Add or
  Welcome. No second attempt.
- Stage one Add of the reviewed package. Commit membership and consume the
  invitation together only after the exact group passes and the final time
  and policy check succeeds. Discard a failed candidate without publishing
  it. After commit a failed send, import or missing `ready` cannot undo it.
  A failed import produces no `ready`. Never release rejected text.
- Flush the final `close` then half-close that direction. Continue reading
  independently until the peer's `close` and actual EOF. A parent forwarding
  frames must close the corresponding pipe writer and check for trailing
  output. A stall, early EOF or any byte after `close` prevents a clean result.
  A shorter laboratory watchdog may abort any phase, never extend it.

## The pair

| Field | Value | Meaning |
| --- | ---: | --- |
| Application protocol | `2` | Everything on this page: message body, MLS choices, times and limits |
| Transport value | `2` | One private local byte stream in each direction, as defined here |
| Nested object type | `6` | Message body, only ever inside an MLS message |

The pair is valid only together. There is no negotiation and no fallback.
Refuse (1,1), (1,2), (2,1) and anything unknown.

Every other field, layout, domain string and size limit stays as written in
the [protected join spec](PROTECTED_CAPABILITY_JOIN_V1.md). Encoding follows
[ADR 0005](../adr/0005-use-deterministic-cbor-for-v2-wire-objects.md). The pair
already has a place in each authenticated object:

- **Host to guest:** signed invitation, positions 5 and 6.
- **Guest to host:** the HPKE `info`, inner request positions 18 and 19, and
  response endpoint position 2.
- **Both, after joining:** every message body, inside MLS.

The invitation signature shows that the bytes were not changed. It does not
say who the host is.

The pair says nothing about storage and grants no right to it. A guest keeps
its identity, KeyPackage and group in memory only.

## Before any contact

Contact means the first read or write on a stream. Each client decides alone.
Until its checks pass it must not open a stream or create keys, a KeyPackage
or a group.

| Step | Host | Guest |
| ---: | --- | --- |
| 1 | Local policy allows this exact profile | Local policy allows this exact profile |
| 2 | Time is [known](#one-clock-rule) | Time is known |
| 3 | Create fresh keys and sign a (2,2) invitation | Invitation is 1–512 bytes |
| 4 | Hand the exact invitation bytes to the guest over a separate confidential channel that authenticates the sender | First 9 bytes are `92 02 02 01 01 01 02 02 50`. **A foreign pair stops here.** |
| 5 | Open the stream and wait | Complete canonical structure |
| 6 | | Strict signature check |
| 7 | | [Invitation times](#limits-and-boundaries) |
| 8 | | Recheck policy and time, then create keys, open the stream and send |

Stop at the first failure. A policy that requires Private or Fast refuses
this profile. The invitation has no wrapper and never travels on the stream.

An existing client given a (2,2) invitation also refuses it.
[Its decoder](../../crates/session-protocol/src/invitation.rs) rejects the
unknown application value before it checks the signature.

## The stream

A parent process gives the two clients one byte stream in each direction,
such as inherited pipes. Do not use a socket, a named pipe or anything
another process can open by name. Logs, prompts and results must go elsewhere.

**Frame.** A 4-byte big-endian length, then that many bytes. A frame holds
exactly one canonical object. Check the length before allocating. Zero, too
large, cut short or left over is a failure.

The length counts the object only, not itself. Nothing comes before the first
frame, between frames or after the last. No byte names the object, so the
receiver knows from the step which one and which limit to expect. Reads can
split or join frames anywhere. The stream may end only between frames, and only
where [closing](#closing) allows it. A frame has arrived when its last byte has,
so read the clock again after that byte.

| # | Sender | Object | Largest object, bytes | Receiver stops waiting at |
| ---: | --- | --- | ---: | --- |
| 1 | Guest | Protected join request | 32,768 | Invitation end |
| 2 | Host | Envelope v1 holding the Welcome | 65,536 | Request end |
| 3 | Guest | Envelope v1 holding `ready` | 4,096 | [Ready end](#ready-end) |
| 4 | Either | Envelope v1 holding `text` or `close` | 4,096 | Session end |
| 5 | The other side | Envelope v1 holding `close` | 4,096 | 5 s after its own `close` |

The guest always goes first. The host sends nothing before step 2. Each step
happens once, except that step 4 repeats. There is no version greeting,
acknowledgement or error frame. A client must keep reading while a write is
blocked, or two full pipes can deadlock.

### Envelope v1

Frames 2 to 5 each hold one envelope. The layout is the existing
[opaque envelope v1](../../crates/session-protocol/README.md#version-1-opaque-envelope),
unchanged. It is repeated here because [ADR 0005](../adr/0005-use-deterministic-cbor-for-v2-wire-objects.md)
defines only the encoding rules. The last column is narrower than v1 itself.

| Position | Field | Bytes | In this profile |
| ---: | --- | --- | --- |
| | Array of five | `85` | |
| 0 | Envelope version | `01` | |
| 1 | Object type | `01` | |
| 2 | Envelope ID | `50`, then 16 bytes | Fresh, random, not all zero |
| 3 | Expiry, Unix seconds | Shortest integer. `1a` and 4 bytes until 2106. | Exactly the request end for the Welcome, exactly the session end for a message |
| 4 | Payload | Shortest byte string head, then at most 61,440 bytes | The MLS message, including its 4-byte header |

Every length and integer uses its shortest form: up to 23 inside the first byte,
then 1, 2, 4 or 8 more bytes. Refuse a longer form, another item count or
type, an indefinite length and any byte left over. The payload is
one byte string. Do not add a second length inside it.

### Sizes

Check the frame limit first, then the limits inside. Overheads assume times
before 2106.

| Object | Frame limit | Limit inside | Largest that can be valid |
| --- | ---: | --- | ---: |
| Request | 32,768 | Decrypted request 24,576. KeyPackage 16,384. | 24,667: 75 bytes, the inner request and a 16-byte tag |
| Welcome envelope | 65,536 | Payload 61,440 | 61,468: 28 bytes and the payload |
| Message envelope | 4,096 | Body 1,036. Text 1,024. | 4,096, with an MLS message of 4,068 |

The invitation is exactly 256 bytes with such times. Its limit stays 512. The
envelope overhead is 27 bytes for a payload of 24 to 255 bytes and 28 from
256 up.

### Welcome delivery

The host sends one frame: an envelope whose ciphertext is the MLS Welcome.
Nothing accompanies it. **Holding the stream is the only right to deliver.**

The request schema still requires a response endpoint. The guest fills its
two identifiers and its secret with fresh random nonzero bytes. They name no
mailbox and open nothing. Neither side may send them outside the encrypted
request, print them or log them. A durable host keeps them only as the
destination field its store already requires.

The guest checks the Welcome in this order:

1. The envelope is canonical, its ID is not zero and its expiry equals the
   expiry in the guest's own response endpoint.
2. The payload starts with the MLS header `00 01 00 03`.
3. The Welcome lists exactly one recipient, and that KeyPackage reference is
   the guest's own.
4. The request has not ended. Import once, with this run's one-time identity.
5. The [joined group](#the-group-both-sides-check) matches exactly.

Step 3 needs no secret, because MLS sends recipient references in clear. It
catches a misdirected Welcome but proves nothing about the sender. A
successful import does. Only someone who read this KeyPackage could encrypt to
it, and it was sent only inside the encrypted request.

### What someone reading the stream can see

| Visible | Encrypted or never sent |
| --- | --- |
| Direction and time of each frame, frame sizes, fixed version fields, and when the stream ends | The invitation, its secret and the pair fields |
| Request: invitation ID, encryption key ID, one-time HPKE public value | KeyPackage, session identities and every response endpoint field except its expiry |
| Welcome: envelope ID, request end, recipient KeyPackage reference | Group ID, member list and keys |
| Messages: envelope ID, session end, group ID, epoch 1, message type | Sender leaf, sequence number, message kind and text |

**Encrypted does not mean unknown.** Anyone who knows this page can work out:

- **The profile in use**, from the order and shape of the frames.
- **The sender of every message.** Direction shows host or guest, and the
  roster is fixed: the host is leaf 0 and the guest is leaf 1.
- **The sequence number**, by counting frames in each direction.
- **The kind of every message, once a run closes cleanly.** The guest's first is
  `ready`, the last from each side is `close`, and the rest are text.
- **How far joining got.** A Welcome shows that the host approved and added
  the guest. A first guest message suggests that the guest joined.
- **The issue time**, from the session end, and roughly how long a text is.

What stays secret is the text itself, the keys, the invitation and the
identities. The KeyPackage reference appears only after approval, so the stream
cannot supply the value the host must compare. The parent process, the
operating system and anyone with the same privileges can read the stream.

## Joining

### Host checks, in order

1. Frame length, then canonical outer request.
2. Invitation ID and key ID match the one live invitation.
3. Time is known and the invitation has not ended.
4. HPKE opens with the (2,2) `info`. **A request made for another pair fails
   here**, and looks the same as a wrong secret.
5. Inner fields in position order. This catches a foreign pair at 18, 19 or 20.
6. Every repeated value matches the invitation, outer request and `info`.
7. [Request times](#limits-and-boundaries).
8. The exact KeyPackage: MLS header `00 01 00 05`, signature, suite, closed
   capabilities, reference, identity and leaf key, then the
   [leaf lifetime](#limits-and-boundaries).

Only then reserve the request and ask for approval. Any failure before that
leaves no reservation, prompt or membership.

The KeyPackage field holds the MLS message form, including its 4-byte header.
The KeyPackage reference is the RFC 9420 hash of the package without it.
There is one [worked example](fixtures/local-stream-v1/README.md#what-the-file-holds).

### Approval

The guest outputs its full KeyPackage reference as 64 lowercase hex digits.
Someone, or the test harness, carries it to the host over a separate channel
that authenticates the guest. It must not come from the host's own output, so
the host must not show the pending value before it has the answer.

The host gives one answer within 60 seconds. Those exact 64 digits approve
that one pending request. Anything else refuses: another value, uppercase,
extra spaces, an empty or late answer, end of input, or an answer that was
already waiting before the prompt.

Read `U` just before showing the prompt. The approval end is `U + 60`, and the
request end applies if it comes first. The whole answer must have arrived while
`now` is below both. Then read the clock again before the Add.

| Prompt at | Request end | Approval end | Last good answer |
| ---: | ---: | ---: | ---: |
| 10 | 120 | 70 | 69 |
| 100 | 120 | 120, the request end | 119 |
| `U` = 100, `now` = 101 | 600 | 160, from `U` | `now` = 159 |

A client may give up sooner. The example host waits only 4 seconds. That
is a laboratory choice and another client must not rely on it.

The comparison ties approval to that one package and nothing else. It does not
identify a person, a host or a desk, and the host cannot tell whether the two
values came from independent channels. The guest learns only that the other
side opened this invitation's request. Both clients must say that the peer's
identity is not verified. Recipient checks stay open in
[#512](https://github.com/dills122/session-chat/issues/512). The terminal's
12-digit code is unchanged and does not approve here.

### Add and commit

After approval, recheck policy, time, invitation end and request end. Then
create the group, add that exact KeyPackage once, make the
[group check](#the-group-both-sides-check) and commit. No Welcome byte may
leave before the commit is known.

| Host knows | How | What it does |
| --- | --- | --- |
| Not committed | Refused before the Add, or the store proves that this exact transaction is absent | Send nothing. End the run. |
| Committed | The in-memory Add and group check succeeded, or the store returned the exact committed transaction | Send the Welcome once, if both the request end and the [ready end](#ready-end) are still ahead |
| Unknown | Durable host only. The commit call ended without a clear result. | Send nothing yet. Ask the store for that exact transaction, until the ready end. **Never repeat the Add.** |

If the store proves the commit in time, the same process may send the stored
Welcome once on the same stream. Otherwise it sends nothing, reports "commit
unknown" or "committed, guest not ready", and ends. A failed send does not undo
membership. Only `ready` shows that the guest joined.

#### Ready end

The ready end is a [wait](#one-clock-rule) of 30 seconds. It starts just before
the Add in memory, or just before the durable commit call. The host keeps the
end in memory and never moves it, however long the commit or the store's answer
takes.

From the ready end on, the host neither sends a Welcome nor accepts `ready`,
even if the request is still live. Otherwise a guest could join a group whose host
has stopped waiting. The [store's recovery call](../../crates/storage-sqlcipher/src/lib.rs)
does not return a commit time. A host that has lost the ready end must not
send the Welcome or make up a new end.

Example: the request ends at 120 and the commit call starts with `U` = 10, so
the ready end is 40. A store answer handled at 39 allows the Welcome. At 40 or
45 it does not, and the host reports "committed, guest not ready".

## Messages

The body is a seven-item array: `[1, 6, 2, 2, sequence, kind, content]`. The
items are body version, object type, the pair, the sequence number, the kind
and a byte string.

**Sequence.** Each sender counts its own messages from 0 and adds one each
time. The receiver accepts only the next number from the other member. A
repeat, a gap or a lower number ends the run. Number 1023 is the last and must
be `close`. MLS already refuses a replay, but the pinned library accepts gaps
of up to 1,024 messages without reporting them. This number makes them visible.

| Kind | Name | Content | Rules |
| ---: | --- | --- | --- |
| 1 | `ready` | Empty | Guest only, once, as its number 0. The host sends no message before it. |
| 2 | `text` | 1–1,024 bytes of UTF-8 | After `ready`. Never after your own `close`. |
| 3 | `close` | Empty | Once per side. Nothing follows it. |

**Text.** Refuse invalid UTF-8, control characters (U+0000–001F, U+007F–009F),
U+061C, U+200E–200F, U+2028–202E and U+2066–2069. Refuse text made only of
spaces (U+0020, U+00A0, U+1680, U+2000–200A, U+202F, U+205F, U+3000).
Otherwise deliver the exact bytes. Never trim, repair or normalize them.

**Envelope.** The sender gives every message envelope a fresh random nonzero
ID and an expiry of exactly the session end, `I + 1800`. Both fields sit
outside MLS, so whoever holds the stream can change them. They grant nothing.

Before MLS sees a message, the receiver checks that the envelope is canonical,
its ID is not zero and its expiry is exactly the session end it computed
itself. Anything else ends the run. **Do not refuse a repeated envelope ID.**
MLS and the sequence number already refuse a repeated message, and the ID is
not authenticated. Every client must treat it the same way.

**The body does not name its sender.** Each side counts from 0, so the host's
number 1 and the guest's number 1 can be the same bytes. Only the MLS sender
leaf tells them apart. Check that leaf before reading the body.

**Equal texts are separate messages.** If someone sends `again` twice, deliver
it twice. The numbers differ, so nothing is a repeat. Never drop a
message because its text, or its envelope ID, was seen before.

### Closing

After sending `close`, keep accepting text until the peer's
`close`. On receiving one, answer once if you have not sent yours, then
finish writing. The peer's `close` and the end of the stream must both arrive
within 5 seconds of your own `close`, and before the session end. The
conversation closed cleanly only if both sides sent `close` and the stream then
ended. Any other end is abnormal and must not be shown as the peer closing. A
`close` with the next number also shows that no earlier text from that side is
missing.

Either side may close first, at any time after `ready` has been sent (guest) or
accepted (host). "Finish writing" means closing your writing end, so that the
peer reads a real end of stream. The other direction stays open until the peer
does the same.

| You have | You may still send | You still accept |
| --- | --- | --- |
| Neither sent nor received `close` | Text, or `close` | Text, or `close` |
| Sent yours only | Nothing | Text, or `close`, until your close end |
| Received the peer's only | `close`, once | End of stream only |
| Both | Nothing | End of stream only, until your close end |

- **Answer a `close` at once.** Your only limit is the session end, but the peer stops
  5 seconds after its own `close`.
- **The peer's end of stream can arrive before you answer.** It finishes writing
  right after its `close`. Still send yours. That run is clean.
- **An end of stream before the peer's `close` is abnormal**, whatever you have sent.

Four clean runs. The number is the sender's own count.

| | Host closes first | Guest closes first | Both close at once | No text |
| --- | --- | --- | --- | --- |
| Opening | guest `ready` 0 | guest `ready` 0 | guest `ready` 0 | guest `ready` 0 |
| Text | host `again` 0, host `again` 1, guest `again` 1 | guest `bye` 1 | host `last` 0, guest `last` 1 | |
| Close | host `close` 2, guest `close` 2 | guest `close` 2, host `close` 0 | host `close` 1, guest `close` 2, in flight together | host `close` 0, guest `close` 1 |

In the third run each side receives the other's text after sending its own
`close`, and must deliver it. The [examples](fixtures/local-stream-v1/README.md)
give the bytes and times of all four, and of runs that must be refused.

### MLS choices

The laboratory uses pinned `mls-rs` 0.56.0. The host constructs the sole Add
without PSKs and checks the result. The guest can check the Welcome recipient,
GroupInfo signer, extensions and resulting tree. It cannot inspect the unsent
Commit or independently check the private GroupSecrets PSK list and path
secret through this provider. A successful import does not prove those
properties of an arbitrary host.

| Topic | Choice | Pinned library |
| --- | --- | --- |
| Suite and identity | MLS 1.0, ciphersuite 1, Basic, fresh random 32-byte identity | Enforced today |
| Capabilities | Exactly those values. No extensions, proposals or unknown values. | Enforced today |
| Group | Fresh random nonzero 32-byte ID, no group extensions, one [exact roster](#the-group-both-sides-check) | Checked on both sides in the lab |
| Add commit | One Add, no path, no PSK. Never sent. The host's leaf keeps its KeyPackage lifetime. | Default for a single Add |
| Welcome | One recipient. The ratchet tree is the only GroupInfo extension. | Guest checks the public recipient list before import |
| After joining | One epoch. No commit, proposal, update, removal, external join or resumption. | Lab checks the header before the library sees the message |
| Messages | MLS PrivateMessage with empty authenticated data | Enforced today |
| Padding | Send with the library default. Accept any valid padding that fits the frame. | Default |
| Order and sender | Next sequence number, from the other member's leaf | Lab checks sender and sequence after decryption |

#### The group both sides check

The guest checks after import and before `ready`. The host checks right after
the Add, before a durable commit and before sending the Welcome.

- The epoch is 1 and the group has exactly two members, at leaves 0 and 1.
- Leaf 0 is the host. It created the group and signed the Welcome's group
  information. Leaf 1 is the guest.
- The client's own leaf holds its own identity and signing key. On the host,
  leaf 1 holds exactly the approved package's identity and signing key.
- The two identities differ. Both leaves have the closed capabilities and
  the [exact lifetime](#limits-and-boundaries).
- The group has no extensions.

On any mismatch, discard the group, send nothing more and end the run. The
guest cannot compare leaf 0 with anything independent, so passing does not say
who the host is.

**Check the first 47 bytes of every message** before passing it to MLS. They
are the same for the whole session, so anything else is refused, including a
commit or a message from another epoch:

```text
00 01 00 02 | 20 | group ID (32 bytes) | 00 00 00 00 00 00 00 01 | 01 | 00
version+type  len                        epoch 1                  app  no data
```

**Cost of one epoch.** If someone copies a client's session state, they can
read every later message in that session. No key update ends their access.
The [limits](#limits-and-boundaries) bound that to one short session and
1,024 messages per sender. They do not repair it. A longer session needs a
different profile with encrypted updates.

## Time

Every limit is an end time in whole Unix seconds, fixed once. Something is
live only while `now < end`. At equality it has ended. Waiting, prompting,
locking and slow input never move an end. Read the clock again just before
each effect: contact, prompt, Add, commit, send, import and display.

### One clock rule

At startup, read the Unix clock and an elapsed clock together. Keep them as
the anchor `A` (Unix) and `B` (elapsed). For each decision read both again as
`U` and `M`:

```text
least = A + ceil(M − B)
unknown if U is unavailable, M is below its previous reading, or U + 2 < least
now   = max(U, least)
if U > least, move the anchor: A = U and B = M
```

Unknown time refuses the step and ends the run. Of the two seconds, one covers
whole-second rounding and one a small clock correction. Set-backs count from
the furthest point the clock reached. One second in total is always accepted
and three seconds always refused.

**The anchor must move.** After a sleep or a forward correction, the Unix clock
is ahead of the old anchor. Keeping that anchor would hide the time that
passes next, and a later set-back could then extend a limit.

**A wait ends at its starting `U` plus its length.** Approval, the ready end and
`close` are waits. Fix that end once, then compare `now` with it like any other
end. Do not start from `now`. It can already be ahead of `U`, and a short sleep
could hide in that lead and lengthen the wait.

This one end sets both bounds. A wait has ended once the Unix clock or the
elapsed clock has moved on by its full length, whichever comes first. That
covers a clock correction without sleep, and a sleep without a set-back. The
invitation, request and session ends still apply and can end a wait sooner. The
cost is time: with a steady clock a wait can end up to two seconds early, and up
to three after an accepted set-back.

Use `U` for the two "not from the future" checks, for `I` and for the request's
issue time. Compare `now` with every end. A clock that jumps ahead can end a run
early, and undoing a jump of three seconds or more ends it.

If the computer sleeps, the elapsed clock may pause but the Unix clock moves
on. `now` is never below `U`, so ends still apply. This rule cannot detect a
wrong clock at startup, or a sleep that a set-back cancels out. That can hide
any length if no reading falls between the two, and up to two seconds if the
set-back was accepted first. Someone who controls both clocks controls every
limit here.

### Every end in one place

Fix each end once, at the moment in the second column. Compare `now` with it.
If two apply, the earlier one wins.

| End | Fixed | Value | Also stops it |
| --- | --- | --- | --- |
| Invitation | By the host, when it signs | `E`, at most `I + 600` | |
| Request | By the guest, when it builds the request | `max(U, I) + 120`, or `E` if earlier | |
| Approval | By the host, just before the prompt | `U + 60` | Request end |
| Ready | By the host, just before the Add | `U + 30` | Request end, for sending the Welcome only |
| Close | By each side, just before protecting its own `close` | `U + 5` | Session end |
| Session | By both, from the invitation | `I + 1800` | |

The host accepts `ready` after the request end if its ready end is still ahead.
A client's own watchdog may end a run sooner. It never moves an end.

### Limits and boundaries

`I` and `E` are the invitation's issue and expiry times. The host sets `I` to
its `U` when it signs. "Prompt" and "own close" mean `U` read just before that
step. The [ready end](#ready-end) is defined above. All arithmetic must be
checked. An overflow or underflow refuses the step and ends the run.

This page proposes a skew allowance of 5 seconds for the issue times of the
invitation and the request. For requests, today's in-memory check allows the
same. A [durable host](#in-memory-test-and-durable-client) allows none, and would
need a change to durable reservation. The KeyPackage is checked separately,
against its own leaf lifetime.

| Rule | Checked by | Last pass | First refusal |
| --- | --- | --- | --- |
| Invitation not from the future | Guest | `U = I − 5` | `I − 6` |
| Invitation live | Both | `now = E − 1` | `E` |
| Invitation length, `E − I` | Both | 600 | 601 |
| Request issued at or after `I` | Host | `I` | `I − 1` |
| Request not from the future | Host | issued at `U + 5` | `U + 6` |
| Request length | Host | 120 | 121 |
| Request live: check, approval, commit, send, import | Both | `end − 1` | `end` |
| Approval | Host | prompt + 59 | prompt + 60 |
| Welcome sent, `ready` accepted | Host | ready end − 1 | Ready end |
| Peer's `close` and end of stream | Both | own close + 4 | own close + 5 |
| Leaf `not_before` and `not_after` | Both | `I − 5` and `I + 3595` | Any other value |
| Session | Both | `now = I + 1799` | `I + 1800` |
| Sequence number, per sender | Both | 1023, only for `close` | 1024 |

- **Request.** The guest issues it at `max(U, I)`. It ends 120 s later or
  at `E`, whichever is first. The response endpoint ends at the same time.
  Without the `max`, a guest running slightly slow would be refused.
- **Session.** `I + 1800` is a hard end that both sides compute from the
  signed invitation. Joining late gives a shorter session. The side whose
  clock gets there first ends it for both.

**Why the leaf lifetime is exact.** A guest whose clock is 5 s slow must accept
it, it must outlast the session, and it may last no more than 3,600 s.
Starting it at `I − 5` for both leaves meets all three. A lifetime starting
at the current time would fail. The pinned library's source also checks the
*host's* leaf when the guest imports, so a guest one second slow would refuse
a group the host had already committed. A [test](../../crates/session-crypto-mls/tests/leaf_lifetime.rs)
shows this for the current clients.

The pinned generator sets `not_before` to the time it is given and always
adds 3,600 s. Pass it `I − 5` when creating the KeyPackage and the group. Pass
real `now` everywhere else. This applies only to (2,2). Do not backdate
packages for (1,1).

### Traces

Times are whole seconds after `I`, with `E = 600` and no rounding. "Slow"
means behind the host.

| Case | Host clock | Guest clock | Request | Result |
| --- | ---: | ---: | --- | --- |
| Clocks agree | 100 | 100 | 100 to 220 | Joins |
| Guest 5 s slow, opens at once | 0 | −5 | 0 to 120 | Joins |
| Guest 6 s slow, opens at once | 0 | −6 | None | Guest refuses before contact |
| Guest 60 s slow, opens later | 100 | 40 | 40 to 160 | Joins. The host has 60 s left, not 120. |
| Guest 120 s slow | 300 | 180 | 180 to 300 | Host refuses. The request has already ended. |
| Guest 5 s fast | 100 | 105 | 105 to 225 | Joins |
| Guest 6 s fast | 100 | 106 | 106 to 226 | Host refuses. The guest sees the stream end. |
| Guest 5 s fast, joins at 550, commit at 597 | 597 | 602 | 555 to 600 | **Host commits, guest refuses the Welcome** |

The last case cannot be repaired within the run. The host reports "committed,
guest not ready". The next run starts fresh.

Each clock history starts with both clocks at 0. Pairs are (elapsed, Unix).

| Clock history | Elapsed | Unix | Result |
| --- | ---: | ---: | --- |
| Normal | 100.4 | 100 | `now` = 101. Rounded up. |
| Set back 1 s | 200 | 199 | `now` = 200 |
| Set back 30 s | 200 | 170 | Unknown. Ends. |
| Slept for 300 s | 200 | 500 | `now` = 500 |
| Same sleep, then set back 62 s a minute later | 260 | 498 | Unknown. `least` is 560. |
| Jumped to 1200, then corrected | 201 | 201 | Unknown. Ends. |
| 1 s ahead at a prompt (100, 101), then corrected | 160 | 160 | `now` = 161. That prompt ended at 161. |
| Prompt at (100.4, 100), then 0.6 s of sleep | 159.9 | 160 | `now` = 160. That prompt ended at 160. |

## Laboratory controls are not the profile

Our example and [launcher](../../spikes/stream-interop/README.md#control-boundary)
put private controls beside the frames, because one parent owns all pipes. A
client with another parent needs none of them. **A peer must never receive one.**

| Seen in the laboratory | What it is | In the profile |
| --- | --- | --- |
| `local-stream-2-2` | 16-byte local permission | Each client checks its own policy. Any means will do. |
| `f1` and a 2-byte length | Host gives the parent its invitation | The invitation alone, over a confidential channel |
| `f3` and 32 bytes | Host opens its prompt, with a challenge for the parent | One answer, given after the prompt |
| `f2` | Parent asks for the comparison, guest marks it | 64 lowercase hex digits, over an authenticated channel |
| `f4` | Child asks the parent to close the peer's input | Closing the writing end |
| `--child-host`, `--child-guest` | Start options | Nothing |
| Standard error as an input | Private control pipe | Nothing |
| Exit codes 10 to 14 | One program's local result | The [local results](#when-something-fails), in any form |
| 15-second watchdog, 4-second approval | Shorter limits for a test | Allowed, never required |
| Fixed greeting and reply, three frames each way | One script | Any texts that follow [Messages](#messages) |

A tag cannot be taken for a frame, because every valid length starts with `00`.
That protects the launcher. It does not make the tags part of the stream.

## When something fails

**Every failure is final for that run.** Stop, send nothing more, close both
streams and discard the session keys. A host serves one request per
invitation, even if that request was invalid.

There is no retry, second Welcome, reconnect or resume. After any end or a
process exit, start again with a new invitation, signing and encryption keys,
session identities, KeyPackage, group, request values and stream. A run must
never reuse an invitation, even if a durable store lists it as available.

The peer sees only that the stream ended. It gets no reason. Timing can still
hint at one. Each client reports one of these results locally, with no
values, secrets or library errors:

| Local result | Host | Guest |
| --- | --- | --- |
| Not started | Refused before contact | Refused before contact |
| Refused | No membership | — |
| Commit unknown | Durable host only | — |
| Committed, guest not ready | Member added, no valid `ready` | — |
| Join failed | — | The guest cannot know whether the host committed |
| Closed | Both `close` messages, then end of stream | Same |
| Ended | Open, then any other end | Same |

### In-memory test and durable client

| | In-memory laboratory client | Durable host |
| --- | --- | --- |
| Before sharing an invitation | Hold the opening key in memory | Save the invitation and opening key first |
| Commit | Applied in one process, so it is never unknown while running | [One transaction](INVITER_JOIN_TRANSACTION_V1.md) for membership, approval, invitation use, replay record and Welcome |
| After a crash | Everything is lost. Nobody can say whether a member was added. **Claim nothing.** | Recover the exact transaction and report it. The Welcome is never sent later, because its stream is gone. |
| Replay memory | One request, then the run ends | Keep until the invitation ends |
| Request from a guest with a fast clock | Accept it up to 5 s ahead | The same. Durable reservation now [refuses any issue time it has not reached](OPEN_PROTOCOL_PROFILE_V1.md#request-issue-time), an allowance of 0 s. Meeting this page needs a change there too. |
| Commit time | Recheck `now` just before the Add | Apply the [clock rule](#one-clock-rule) under the write lock: round elapsed time up and read the Unix clock again. The store at `94b882e` does neither. Its rounding is [decided separately](../plans/POLICY_BEFORE_CONTACT.md#rounding-elapsed-time). Rounding up alone is not enough. The [second Unix reading](../plans/POLICY_BEFORE_CONTACT.md#time-at-durable-commit) is needed as well. |

A durable guest is outside this profile. See the [guest proposal](GUEST_WELCOME_RECOVERY_V1.md).
Neither column claims power-loss safety, rollback detection or secure erasure.

## Byte examples

Synthetic values with `I` = 2,000,000,000. Worked by hand from this page.
**They are not captured from a client.** The [example set](fixtures/local-stream-v1/README.md)
has more, in a form a program can read.

```text
Invitation (2,2) begins   92 02 02 01 01 01 02 02 50 ...
Invitation (1,1) begins   92 02 02 01 01 01 01 01 50 ...     refused at the seventh byte
HPKE info, then the IDs   00 02 00 01 00 01 00 02 00 02      after the domain string and its 00 byte:
                                                             schema, suite, request schema, pair
ready, number 0           87 01 06 02 02 00 01 40
text "hi", number 1       87 01 06 02 02 01 02 42 68 69
close, number 2           87 01 06 02 02 02 03 40
Session end I + 1800      1a 77 35 9b 08                     in every message envelope
Message envelope          85 01 01 50 <16-byte ID> 1a 77 35 9b 08 58 be <190 bytes>
                                                             217 bytes for each short body, with the pinned padding
Same, as a frame          00 00 00 d9 85 01 01 50 ...
Welcome envelope          85 01 01 50 <16-byte ID> 1a 77 35 94 78 59 <2-byte length> 00 01 00 03 ...
                                                             request end I + 120
300-byte frame            00 00 01 2c, then 300 bytes
```

The largest text body is 1,036 bytes. Calculated from the pinned padding rule,
its envelope is 1,402 bytes. The three short bodies above all give 217.

## Related decision: lifetime ceiling

RFC 9420 [section 7.2](https://www.rfc-editor.org/rfc/rfc9420.html#section-7.2)
requires a maximum total LeafNode lifetime.
[ADR 0041](../adr/0041-cap-total-leafnode-lifetime.md) sets it to 3,600 seconds
for every profile, including (1,1). It counts the whole lifetime including any
backdating, and applies when a host validates a KeyPackage and when a guest
checks the joined tree before use. Loading committed groups does not change.
The exact lifetime above fits within it. That decision is in force separately
and adopts nothing else on this page.
[ADR 0045](../adr/0045-allow-longer-key-packages-for-public-cards.md), proposed and not
in force, would give public cards a longer limit. This profile keeps 3,600 seconds.

## Evidence before any claim

The single-implementation process checks do not satisfy this list.
Each item needs a passing control first.

1. **Fixed bytes.** Independent encoders and decoders agree on the examples
   above and on every one-field change. (1,1) fixtures stay identical.
   [Partly done](fixtures/local-stream-v1/README.md#evidence), for unencrypted
   structures only.
2. **Real session values.** A reader that shares no code with the writer opens
   a request, checks the KeyPackage reference and wrapper, imports the
   Welcome and reads host messages. Create the keys for each run in a private
   temporary directory and delete them. **Do not commit private keys.**
3. **Both roles.** Two independent clients complete
   [history H1](OPEN_PROTOCOL_PROFILE_V1.md#histories-to-reproduce) with each as host.
   A recorded session cannot show that the second client sends correctly.
4. **Refusals.** For each rule, change one input and count contacts, prompts,
   Adds, commits and frames. Repeat the valid run afterward with fresh values.
   Cover every foreign pair, each boundary above on both sides, a Welcome for
   another recipient, two recipients, a second Welcome, each roster mismatch,
   a skipped, repeated and reordered message, a missing `close`, a commit and
   proposal after joining, and each clock history. Also cover a message
   envelope with a zero ID and with an expiry one second either side, and a
   clock correction and a short sleep during each wait. A new message under a repeated
   envelope ID must still be accepted.
5. **A broken client per rule** that the tests must catch.
6. **Unknown commit** on a durable host: one Add, no early Welcome, no Welcome
   after restart, and store answers one second before and exactly at the ready
   end while the request is still live.

Passing 1 and 2 proves parsing and decryption only. All six on one computer
would still say nothing about networks, real people comparing values, crash
safety, hidden metadata or the security of either library. The choice of a
second implementation, and what counts as independent, stays open in
[#514](https://github.com/dills122/session-chat/issues/514).

## Open choices

Reading both clients against this page left these points. None stops the two
from working together, and this page does not settle them.

| Question | Today | Needs |
| --- | --- | --- |
| Until when may a guest send `ready`? | The two guests differ. Both work with the host. | A user decision between [two rules](#choice-the-guests-last-moment-for-ready) |
| Must a guest refuse peer input that arrives before it gave its comparison? | A correct host cannot send any. The second guest refuses what it can see. The example guest does not look until later. | Review of the [proposed check](#proposed-check-peer-input-before-the-comparison) |
| How can encrypted exchanges be shown to others? | [Item 2](#evidence-before-any-claim) forbids committed private keys. Nobody can replay a sealed request, Welcome or message without them. | Review of the [proposed evidence](#proposed-evidence-for-g5) |

Nothing below is in force. Accepting any of it would not adopt this profile, and
adopting the profile would not accept it. None of it changes a byte or a host
rule. Both guests keep their current behavior until someone decides.

### Choice: the guest's last moment for `ready`

**Undecided. This needs a user decision.** The author of this page and one
independent design assessment recommend different rules.

This page already says that an import must start before the request end. It does
not say whether that end still applies until `ready` leaves. The guests differ:

| Check in the source | Second guest | Example guest |
| --- | --- | --- |
| Before the import | Request end | Request end |
| Right after the import | Request end, checked again | No check against the request end |
| Before sending `ready` | Request end and session end | Session end |

| | Rule A: request end | Rule B: session end |
| --- | --- | --- |
| The guest sends `ready` only while | `now` is before its request end **and** the session end, read once more just before the first byte | The import started in time, and `now` is before the session end. Send at once. |
| Recommended by | The independent assessment | This page's author |
| Reason | The guest acts only within ends it knows. It cannot work out the host's ready end, which depends on when the host started the Add. | The request end limits admission, and admission is over: the host has committed and the guest imported in time. Stopping removes no member and leaves the host with a guest that never answers. |
| Cost | Loses a join that could have worked, when the import or the final check crosses the request end | The guest may act after its request ended, and may send a `ready` that the host already refuses |
| Closest today | Second guest | Example guest |

**The same under both rules.** The host alone decides whether `ready` came in time.
It uses its own 30-second [ready end](#ready-end) and not the request end. A guest
that stops early is always safe. Neither rule is needed for the two clients to
work together.

#### Expected results near the end

Seconds after `I`, with equal clocks. The request ends at 120. The Add starts at
`U` = 110, so the host's ready end is 140, except in case 3. "Check" is the
guest's last clock reading, just before the first byte of `ready`.

| # | Import starts | Import done | Check | Host has the whole frame | Rule A | Rule B |
| ---: | ---: | ---: | ---: | ---: | --- | --- |
| 1 | 119 | 119 | 119 | 119 | Sent, accepted | Sent, accepted |
| 2 | 119 | 119 | 119 | 121 | Sent, accepted | Sent, accepted |
| 3 | 119 | 119 | 119 | 121, but the Add started at 91 and the ready end is 121 | Sent, **refused by the host** | Sent, **refused by the host** |
| 4 | 119 | 119 | 120 | 120 | **Not sent** | Sent, accepted |
| 5 | 119 | 120 | 120 | 120 | **Not sent** | Sent, accepted |
| 6 | 119 | 139 | 139 | 140 | Not sent | Sent, refused by the host |
| 7 | 120 | | | | No import | No import |

- **Start, finish and sending are separate moments.** Starting the import at 120
  fails under both rules. Finishing it, or sending, at 120 fails only under A.
- **The check covers the first byte only.** In case 2 the frame leaves at 119 and
  arrives at 121. The guest's request end cannot recall it, and the host does
  not apply that end to `ready`.
- **Whenever the host gets no valid `ready` in time**, it reports "committed, guest
  not ready". The member stays added.

**Evidence.** The guards were read in both guests' source at `110cdb5`. The host's
and example guest's message rules were run for a check at 119, 120 and 139 and
for arrival at 119, 120, 139 and 140, with a ready end of 140. The other
results follow from this page. No live run has crossed the request end during
an import. After a decision, test every row with controlled clocks.

**What `ready` shows, and to whom.** Sending it does not tell the guest that the
host accepted it. The host knows only after it has decrypted `ready` and
checked it in time. A launcher knows neither. It cannot read messages, so a
forwarded frame, a frame count or its timing is not evidence of readiness.

### Proposed check: peer input before the comparison

A correct host sends nothing before approval, and approval needs the guest's
comparison. So a guest should look at its peer stream once, just before it gives
the comparison, and end the run if it can see any of these:

| Seen on the peer stream | Result |
| --- | --- |
| Any byte, even part of a length | End the run. Give no comparison. |
| End of the stream | The same |
| A read error, or a reader that has stopped | The same |
| Nothing | Go on. **This proves nothing about the host.** |

**Seen early is not the same as sent early.** A pipe carries no send time. An
empty queue shows only that this client has not seen a byte yet. The
operating system or the client's own reader thread may already hold one. The same
Welcome sent a moment too early can pass or fail, depending on scheduling. So
the check catches some faults and gives no guarantee of order. What protects
approval is the host's own rule, and the checks on the Welcome still apply.

Test it without sleeping. Hold the guest just before the check until the test
knows that its reader has queued the byte, the partial length, the end or the
error. Then release the guest and expect no comparison. As a control, release the same
Welcome only after the comparison and expect a join.

This is about the peer stream only. Early bytes on a launcher's control pipe are
that [laboratory's own concern](#laboratory-controls-are-not-the-profile). Each
launcher and client must keep them apart, and no peer needs to know they exist.

### Proposed evidence for G5

**G5 stays open.** Two kinds of evidence would work together. Neither needs a
committed secret:

| | Fixed public examples | Scenarios with fresh keys |
| --- | --- | --- |
| Committed | Bytes, and the expected decision for each | A description: the steps, the one input changed, the clock readings and the expected result |
| Made for each run | Nothing | Every key, invitation, identity, group and random value |
| Repeating it gives | The same bytes | The same decisions, never the same bytes |
| Shows | Two programs read and write the same structures | Two programs can seal, open, join and exchange messages with each other |
| Cannot show | That anyone can decrypt. A fixed ciphertext without its key is only a byte string. | Anything about another version, computer or library |
| Today | [Started](fixtures/local-stream-v1/README.md) | Not started as a published set |

**Never commit a private key, a live capability or a seed that produces one.** A
fixed key-generation seed is the private key in another form. Marking it
"test only" does not change that. A published test key that every client must
refuse would need [item 2](#evidence-before-any-claim) to change first, and is not
proposed here.

One fresh-key run would work like this:

1. Read the scenario. Record both programs' versions and file hashes.
2. Create all keys and values from the system's random generator. Keep them in
   memory, or in a private temporary directory for that run only.
3. Run a normal control first, then the scenario with its one change.
4. Have a separate reader open the actual request, Welcome and messages. It gets
   that run's keys privately and shares no code with the writer.
5. Remove the temporary directory. This is not secure erasure.
6. Keep only the normalized result, and compare it with the scenario.

The normalized result holds the scenario name, each side's local result, the counts
of prompts, Adds, commits and frames each way, the kind and number of each message,
and whether each synthetic text matched. It holds no key, capability,
identifier, reference, ciphertext or library error.

Before G5 can close, someone must reconcile this with the
[evidence list](#evidence-before-any-claim), item 2 in particular, and say what
counts as a separate reader. Both current clients use the same MLS library, so
their agreement cannot settle the MLS part.

## Where each gap is answered

| Gap | Answer | Still open |
| --- | --- | --- |
| G1 Clock | [Time](#time) | [Commit time and request skew](#in-memory-test-and-durable-client) on a durable host. Mailbox time, because there is no mailbox. |
| G2 Link | [The stream](#the-stream) | Every network link |
| G3 Transport binding | [The pair](#the-pair) | A value for Fast and a way to name an operator |
| G4 Message body | [Messages](#messages) | Any other content |
| G5 Vectors | [Plain structures, order and times](fixtures/local-stream-v1/README.md) | Every encrypted value. See [what is missing](fixtures/local-stream-v1/README.md#still-missing-for-g5). |
| G6 MLS choices | [MLS choices](#mls-choices) | Encrypted updates, and reordering on other links |

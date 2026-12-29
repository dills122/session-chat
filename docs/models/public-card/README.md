# Public card model

**Status: proposed, not in force. Nobody outside the project has reviewed this
model.**

This folder holds a [ProVerif](https://proverif.inria.fr/) model of the
handshake in the [public card spec](../../specs/PUBLIC_CARD_V1.md). A guest
fetches a card, locks a first message, the host accepts, and the guest checks
the signed answer and joins. It is task 3 of the
[format work plan](../../plans/PUBLIC_CARD_FORMATS.md). The promises come from
the [approved design](../../plans/PUBLIC_CARD_CHAT.md) and
[ADR 0043](../../adr/0043-admit-a-guest-through-a-public-card.md).

A result here is about this model and nothing else. "Holds" means that ProVerif
proved the query for the model, with the simplifications listed below. It says
nothing about a program. No program exists yet.

## Results

ProVerif 2.05, run on 2026-12-28. Each run took 26 to 189 seconds on a busy Apple
silicon laptop, with seven runs at once. Every result matches
[expected.txt](expected.txt). The numbers in brackets are the queries in
[protocol.pvl](protocol.pvl).

| Query | Website honest | Website hostile, short address | Website hostile, full address |
| --- | --- | --- | --- |
| First message stays secret (1) | holds | **attack found** | holds |
| Chat key stays secret, guest's view (2) and host's view (3) | holds | **attack found** | holds |
| Guest finishes only with the card's owner (4) | holds | **attack found** | holds |
| One request gives at most one chat: the host (5, 6) | assumed (H9) | assumed (H9) | assumed (H9) |
| One request gives at most one chat: the guest (7) | by construction | by construction | by construction |
| A guest's KeyPackage is added only in that guest's own request (13) | holds | attack found | holds |
| The host shows exactly what the guest locked, from the mailbox it chose (8) | holds | attack found | holds |
| The "ready" that the host opens comes from that request's guest, with all 15 values the same (9) | holds | attack found | holds |
| Anyone can write a first message (10), expected | trace found | trace found | trace found |
| Sanity: a guest and the host finish (11) and the host opens "ready" (12) | reachable | reachable | reachable |
| Run time, seconds | 34 | 189 | 37 |

The first five rows are the work plan's table, with its last row split in two.
"Card's owner" means the owner of the address that the guest typed. The first
three rows have the results that the plan expects. The plan's last row, "one
request gives at most one chat", is not a result about the protocol here:

- ProVerif reports queries 5 and 6 as true, but they only say the accept-once
  assumption again (see [how the model works](#how-the-model-works)). Without
  that assumption both are false in all three scenarios. In ProVerif's trace,
  the attacker sends two first messages with one request ID, to two of the
  host's cards, and the host accepts both. H9 in the spec is what stops that,
  and the model assumes H9.
- Query 7 is true by construction. Each guest run makes a new request ID and
  reads one answer.

Query 13 is the part of "one request, one chat" that the model does check. An
attacker who cannot read a first message cannot put the guest's KeyPackage into
another request. With H9 assumed, the host adds a guest's KeyPackage at most
once, and query 13 says that this one time is in the guest's own request.

Query 10 shows that the attacker can really post first messages: nothing proves
who wrote one. Queries 11 and 12 show that an honest guest and the honest host
really can finish and chat, so the other results are not empty.

### The website attack

ProVerif finds it with a short address and a hostile website. Steps 1 to 6
come from the traces of queries 1 to 4, 8 and 9. Step 7 joins the two halves.
No single query covers it.

1. The host makes its card and the website receives it.
2. The attacker makes its own card for the same site and name, with its own
   main key, card key, opening key and mailboxes.
3. The guest types the short address. The website gives the guest the
   attacker's card. C4 passes, because site and name match. C5 passes, because
   both signatures match the keys inside the card. Nothing else ties the card
   to the host.
4. The guest locks its first message to the attacker's opening key. The
   attacker opens it and reads the text, the request ID, the KeyPackage and the
   reply key (query 1).
5. The attacker answers as if it were the host: a new group with the guest's
   KeyPackage, and a statement signed by its own card key. R2 to R8 pass, because
   the guest checks the statement against the card that it used. The guest
   joins a chat whose key the attacker made (queries 2 and 4).
6. The attacker writes to the real host through the real card, with the
   guest's request ID and text but its own KeyPackage, reply key and mailbox.
   The host accepts. The attacker opens the answer and the Welcome and joins the
   host's chat (queries 3, 8 and 9).
7. The attacker passes messages between the two chats. Both people see a
   normal chat, and the attacker reads all of it.

Query 13 fails in a similar way. After step 4, the attacker puts the guest's
KeyPackage into a request of its own, and the host adds it there.

The full address stops this at C6. The attacker's card has another main key,
so its fingerprint differs from the one that the guest typed. The model treats
the fingerprint as ideal: no other key has the same one. **It also assumes that the
typed fingerprint is the honest host's,** so that the guest did not get the full address
from the hostile website. Such a website could show one that fits its own card, and C6
would pass.

### Deliberate breaks

Each break replaces [bindings.pvl](bindings.pvl) with a file in which one field
is a constant, which is the same as removing it. The rest of the model is
unchanged. The hostile short address column is left out, because it already
has every attack.

| Break | Website honest | Website hostile, full address |
| --- | --- | --- |
| [No Welcome digest](break-welcome-digest.pvl) in the statement | no attack found | no attack found |
| [No first message digest](break-first-message-digest.pvl) in the statement | no attack found | no attack found |
| [No mailbox digest](break-mailbox-digest.pvl) in the first message `info` | attack found on 4, 8, 9 and 13 | attack found on 4, 8, 9 and 13 |

**Why the two statement digests find nothing here.** The reply key, the init
key and the request ID travel only inside the locked first message. Only the
guest and the card's owner know them. So nobody else can lock an answer that the
guest opens, or make a Welcome that it can open, with or without the digests in
the statement. The first message digest matters only when someone else knows
what is in the first message. The stolen opening key runs below show that case.
Removing the Welcome digest changes no result there either.

**What the mailbox digest stops.** The mailbox operator moves the guest's first
message into the card's other mailbox, and drops the original. Without the
digest, it opens there. The host believes that the guest wrote through the other
mailbox. The guest still joins, but its view of the request differs from the
host's (queries 4, 8, 9 and 13). The host chooses the kind of its own chat
mailbox from that belief (A3). The model leaves out mailbox kinds, so it cannot
show what the wrong belief leads to.

### A stolen opening key: the evidence for R4

The signed statement decides a result in these runs, so they are evidence that
R4 is needed. It also decides one with a hostile website and a full address when
the card signature check of C5 is removed, as [what each result rests on](#what-each-result-rests-on) shows.
[opening-key-stolen.pv](opening-key-stolen.pv) gives the attacker every card's
opening key as soon as it is made. The card keys and the main key are safe. The
website is honest and the address is short.

| Run | 1 | 2 | 3 | 4 | 8 | 9 | 13 | Seconds |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Every check, as in the spec | attack | holds | attack | **holds** | attack | attack | attack | 116 |
| No Welcome digest | attack | holds | attack | holds | attack | attack | attack | 78 |
| No first message digest | attack | holds | attack | **attack** | attack | attack | attack | 141 |
| No statement signature (a removal from a copy, not kept) | attack | **attack** | attack | **attack** | attack | attack | attack | 108 |

Queries 5 to 7 are as in every run, and 10 to 12 find their traces. The thief
reads first messages, and can write to the host with a guest's request ID or
KeyPackage. That is what the spec says. With every check in place, the guest
still finishes only with the card's owner (query 4), and its chat key stays
secret (query 2). This agrees with the spec's claim that such a thief "cannot
sign, and fails R4".

Without the first message digest, query 4 fails like this:

1. The guest writes a request. The thief opens it with the stolen key.
2. The mailbox operator drops it. The thief writes its own request to the host,
   with the guest's KeyPackage, its own request ID, text, reply key and mailbox.
3. The host accepts. Its Welcome is locked to the guest's init key, and its
   statement names the guest's member key.
4. The thief opens the answer with its own reply key. It locks the same Welcome
   and statement again, to the guest's reply key, with the `info` of the
   guest's request.
5. The guest's checks pass, and it joins the host's chat. The host has seen
   the thief's text, not the guest's.

The thief cannot read this chat. But the two people disagree about which
request was accepted. With the digest, step 5 fails at R4.

Without the statement signature, the thief makes its own group and Welcome for
the guest's init key, and an unsigned statement. The guest joins the thief's
chat (queries 2 and 4).

Without the Welcome digest, still nothing is found. The statement and the
Welcome travel inside one answer, locked as one object to the guest's reply
key. To pair a statement for this request with another Welcome, someone has to
open that answer first, and only the guest can. So with the other checks in
place, the Welcome digest adds no binding in this model that is not already
there. The model does not look at theft of the guest's own keys.

### Stolen keys and cancelling

Five more scenarios give the attacker other keys, each from the moment it is made.
The host's **main key** signs a certificate for each card key. A **cancel notice** is the main
key's signature that older card keys no longer count.

| Stolen, and what the guest sees | 1 | 2 | 3 | 4 | 8 | 9 | 13 | Seconds |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [Card keys](card-key-stolen.pv). Honest website, short address. | holds | holds | holds | holds | holds | holds | holds | 37 |
| [Card keys and opening keys](host-data-stolen.pv). Honest website, short address, no notice. | attack | **attack** | attack | **attack** | attack | attack | attack | 154 |
| [The same for OLD cards](cancelled-before-writing.pv). Hostile website, full address. Notice seen **before writing**. | holds | holds | holds | holds | holds | holds | holds | 92 |
| [The same for OLD cards](cancelled-before-joining.pv). Hostile website, full address. Notice seen **only before joining**. | attack | **holds** | attack | **holds** | attack | attack | attack | 182 |
| [Main key](main-key-stolen.pv). Hostile website, full address. Notice seen both times. | attack | attack | attack | attack | attack | attack | attack | 163 |

Queries 5 to 7 are as in every run, and 10 to 12 find their traces.

- **A card key alone** changes nothing with an honest website. The thief can sign a statement, but
  does not know the reply key or the request ID, so no guest opens its answer. With a website that
  gives out false cards the thief can put its own opening key in a card. Then every result is as
  with a short address. That was not run by itself.
- **Everything that the app saves** lets the thief open the first message, answer as the host, and
  write to the host in the guest's place. That is what the spec says.
- **A notice seen before writing** stops all of it, with a hostile website and the thief together.
  The guest writes only to a card that was made after the cancel.
- **A notice seen only before joining** comes too late for the first message. The thief has read it,
  and can use what it says to write to the host. But the guest joins no false chat (query 4), and
  nobody else can read the chat that it joins (query 2).
- **The main key** gives the thief everything, although this guest looks for a notice both times. The
  thief signs a certificate with a number that no notice cancels. A guest who does not look checks less,
  and was not run. The give-up notice ends this. It is not in the model: a guest who sees one stops, so
  there is nothing more to check.

**How a notice is modelled.** Numbers are two constants: OLD for every number that the notice
cancels, and NEW for the rest. "Sees the notice" means that this guest goes on only with a valid notice
that allows its card's number. A guest who saw none and went on is a guest who does not look, as in the
other runs. So these runs show what a notice does once it is seen. **They do not show that a guest will
see it.** A hostile website can hold it back, and then only a list helps.

In the two cancel scenarios the host still answers requests to OLD cards, although the spec has it
finish them. That gives the attacker more, not less.

## What each result rests on

To find out which checks the results depend on, I removed checks from a copy of
the model, one at a time or together as the table says, and ran it again, on
2026-12-28. Each edit deletes the line or items named below. These edits are
not kept in this folder. The breaks and the stolen opening key runs are kept,
and [run.sh](run.sh) repeats them.
"No run" means that removing the check changed no result in any run listed. It
says nothing about what the model leaves out.

| Check removed | Runs | What changed |
| --- | --- | --- |
| C5, card signature: the `checksign(csig, ...)` line in `GuestShort` and `GuestFull` | honest, hostile full, stolen card key | Hostile full: 1, 3, 8, 9 and 13 become attacks. 2 and 4 still hold. The other two: nothing. |
| C5, certificate signature: the `checksign(certSig, ...)` line in both | honest, hostile full | Hostile full: 1 to 4, 8, 9 and 13 become attacks. Honest: nothing. |
| C5, both signatures together | hostile full | The same as with the certificate signature alone removed |
| C5, card signature, and R4's statement signature together | hostile full | 1 to 4, 8, 9 and 13 become attacks |
| C5, card signature, and R4's first message digest together | hostile full | The same as with the card signature alone removed: 2 and 4 still hold |
| C5, certificate signature, and R4's statement signature together | hostile full | The same as with the certificate signature alone removed |
| C6, fingerprint: the `fp(mpk) = typedFp` line | hostile full | Every result becomes the same as with a short address |
| C9 and L, looking for a notice: the `look` rule in [`primitives.pvl`](primitives.pvl) accepts any file | both scenarios with a cancelled key | Seen before writing: 1 to 4, 8, 9 and 13 become attacks. Seen only before joining: 2 and 4 become attacks, and the rest were attacks already. |
| R4, statement signature: the `checksign(ssig, ...)` line | honest, hostile short, hostile full, stolen opening key | Stolen opening key: 2 and 4 become attacks. The other three: nothing. |
| R4, first message digest: [break 2](break-first-message-digest.pvl) | honest, hostile full, stolen opening key | Stolen opening key: 4 becomes an attack. The other two: nothing. |
| R4, Welcome digest: [break 1](break-welcome-digest.pvl) | honest, hostile full, stolen opening key | No run |
| R4, first message digest and Welcome digest together | stolen opening key | 4 becomes an attack, as with the first message digest alone. 2 still holds. |
| R4, first message digest, and R8, GroupInfo signature, together | stolen opening key | The same |
| R4, both digests, and R8, GroupInfo signature, together | stolen opening key | 2 and 4 become attacks |
| All of R4 together: the statement signature and the card, first message and Welcome digests | honest, hostile full | No run |
| H2, mailbox digest in the first message `info`: [break 3](break-mailbox-digest.pvl) | honest, hostile full | 4, 8, 9 and 13 become attacks |
| R8, GroupInfo signature: the `checksign(gisig, ...)` line | honest, hostile short, hostile full, stolen opening key | No run |
| H8, KeyPackage signature: the `checksign(kpSig, ...)` line | honest, hostile short, hostile full, stolen opening key | No run |
| R2, answer `info` without the first message digest, request ID and reply key, on both sides | honest, hostile full, stolen opening key | No run |
| H9, both restrictions | honest, hostile short, hostile full | 5 and 6 become false. Nothing else changes. |
| H9, only the init key restriction | honest, hostile short, hostile full | 6 becomes false. A version of 6 limited to init keys that a guest made stays true with an honest website or a full address, and is false with a short address. |

**What carries the main table.** With an honest website or a full address,
the results rest on two things. One is that the contents of the first message stay
with the guest and the card's owner. The other is the mailbox digest in the first
message's `info`, which queries 4, 8, 9 and 13 need. The attacker cannot lock an
answer to a reply key that it does not know, and cannot make a Welcome for an
init key that it does not know. That is why removing the statement signature, the GroupInfo check, the
KeyPackage signature or the answer `info` items changes nothing there. In the
hostile full address column, the first message stays private because of C5 and
C6. Without the card's signature, the attacker serves a card with the host's certificate but its
own opening key, and reads the first message: queries 1, 3, 8, 9 and 13 fail.
Without the certificate's signature, it writes a certificate itself, for the host's main key and
its own card key. Then it can also sign the statement, so queries 2 and 4 fail too.
Without C6, it serves its own card, and every result is the same as with a
short address.

**What looking for a notice adds.** Nothing else in the model stops a thief who has everything
that the app saved. With the look removed, both cancel scenarios give the same results as
the theft without a notice.

**What the signed statement adds.** R4 checks the statement with the card key
in the guest's card. With an honest website or a full address, that key is the
host's, and R4 is a second layer for queries 2 and 4. Either layer alone keeps
them true in these runs: a private first message without R4, or R4 when someone
else can read the first message. With a hostile website and a short address, the
key can be the attacker's, and R4 does not help.

R4 decides a result only when someone else knows what is in the first message.
With a stolen opening key, query 4 needs both the statement signature and the
first message digest, and query 2 needs the signature. In the hostile full
address column without the card's signature, the statement signature keeps queries 2 and 4
true, and the first message digest is not needed there. Removing only the
GroupInfo check, only the KeyPackage signature or only the Welcome digest
changes no result in any run above.

**The Welcome digest and the GroupInfo check back each other up.** With a stolen
opening key and no first message digest, chat secrecy for the guest (query 2)
holds while either one is left, and fails when both are removed. So "no run" for
each one alone is no reason to drop either. "GroupInfo check" means only its
signature check here: the comparisons of group ID, epoch and member keys stayed
in place, and so did the statement signature. This holds for this model with
ideal cryptography, and does not show how real MLS behaves.

## How to run

### The tool

The runs use ProVerif 2.05, built in a container without network access. The
source is not part of this repository.

1. Download `https://proverif.inria.fr/proverif2.05.tar.gz` (980,879 bytes).
   Its SHA-256 must be
   `4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`.
2. Put it in an empty folder with this `Dockerfile`:

   ```Dockerfile
   FROM alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
   RUN apk add --no-cache ocaml ocaml-findlib musl-dev
   COPY proverif2.05.tar.gz /src/
   RUN --network=none cd /src \
    && echo "4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4  proverif2.05.tar.gz" | sha256sum -c - \
    && tar -xzf proverif2.05.tar.gz && cd proverif2.05 && ./build -nointeract \
    && install -m 755 proverif /usr/local/bin/proverif
   RUN adduser -D model
   USER model
   WORKDIR /model
   ENTRYPOINT ["proverif"]
   ```

3. Run `docker build -t session-chat-proverif:2.05 .` in that folder. The
   `--network=none` step needs BuildKit, which recent Docker uses by default.

The Alpine packages are not pinned to versions. The image used here had Alpine
3.25.1 on arm64, `ocaml` 4.14.5-r0, `ocaml-findlib` 1.9.8-r0 and `musl-dev`
1.2.6-r7.

### The runs

From the repository root, run every scenario and break, and compare with
[expected.txt](expected.txt):

```sh
sh docs/models/public-card/run.sh
```

It runs four at a time, each in its own container without network, with a
time limit of 1,800 seconds. It fails if any result differs, if a run gives no
result or the wrong number of results, or if a run stops early or runs out of
time. "Cannot be proved" is never expected, so it fails too. It prints where it
kept the full ProVerif output. `PROVERIF_IMAGE`, `PROVERIF_TIME_LIMIT` and
`PROVERIF_JOBS` change its settings.

One run by hand, for example the hostile website with a short address:

```sh
docker run --rm --init --network none \
  -v "$PWD/docs/models/public-card:/model:ro" session-chat-proverif:2.05 \
  -lib primitives -lib bindings -lib protocol website-hostile-short.pv
```

For a break, replace `bindings` with the name of a break file, without `.pvl`.

## Files

| File | What it holds |
| --- | --- |
| [primitives.pvl](primitives.pvl) | Types, ideal signatures, HPKE, digests and MLS parts, labels and fixed values |
| [bindings.pvl](bindings.pvl) | The three bindings that the breaks remove, as the spec has them |
| `break-*.pvl` | The same file with one binding removed |
| [protocol.pvl](protocol.pvl) | Events, the accept-once assumption, host, guest and the 13 queries |
| [website-honest.pv](website-honest.pv) | The guest gets one of the host's real cards |
| [website-hostile-short.pv](website-hostile-short.pv) | The attacker gives the guest any card. The guest typed the short address. |
| [website-hostile-full.pv](website-hostile-full.pv) | The same, but the guest typed the full address |
| [opening-key-stolen.pv](opening-key-stolen.pv) | Honest website, but the attacker has every opening key: the runs that show what R4 does |
| [card-key-stolen.pv](card-key-stolen.pv), [host-data-stolen.pv](host-data-stolen.pv) | Honest website, but the attacker has every card key, or every card key and opening key |
| [cancelled-before-writing.pv](cancelled-before-writing.pv), [cancelled-before-joining.pv](cancelled-before-joining.pv) | The attacker has all keys of older cards and runs the website. The guest sees the cancel notice, early or late. |
| [main-key-stolen.pv](main-key-stolen.pv) | The attacker has the main key and runs the website |
| [expected.txt](expected.txt) | The expected result of every query in every run |
| [run.sh](run.sh) | Runs everything and compares |

The brief named one file, `public-card.pv`. One file could not hold three
website situations and three breaks without copies, so the model is split as
above.

## How the model works

**Parties.** There is one honest host. It has one address and one main
key, and makes any number of cards. Each card has a new card key, a new opening key and two new
mailboxes, as after a renewal. One honest host is enough for these queries:
each one is about the host at the address that the guest typed. Any other host
is played by the attacker, with keys and cards of its own. Two honest hosts,
whose objects the attacker could mix, are not modelled.

Any number of honest guests each type the honest host's address and make one
request. Guests hold no lasting key, so a guest that writes to another host
shares nothing with these guests. The attacker plays every other guest itself.

**Attacker.** It runs the network and every mailbox. It can drop, delay, repeat
and move objects, and write its own first messages and answers from public
values. In the hostile scenarios it also chooses the card that each guest
fetches: any card it can make, or any real card, old or new. In the honest
scenario the guest gets one of the host's real cards.

**Steps.** The host and the guest make the checks that the field tables below
list. The host accepts every message that passes them, which gives the attacker
the most to work with. The guest picks the card mailbox that the attacker
names. After joining, the guest sends one "ready" to the host's chat mailbox,
and the host opens it.

The guest's checks differ from the spec in two ways. First, each guest run
reads one answer. If that answer fails, the run stops. The spec lets a guest
ignore an answer that fails R1 to R4 and keep waiting. This does not matter for
these queries: such an answer leaves nothing behind, and ProVerif also looks at
every run in which the attacker never sends it. Second, the guest compares the
R4 digests and some R5 items (epoch, its own member key, end time) before it
checks the statement signature. Each comparison only stops the run and changes
nothing, so the order does not change what a run can reach. It changes only
which failures end the request in the spec and what the guest is shown, and the
queries look at neither.

**Ideal cryptography.** A signature is valid only from the private key. An
HPKE seal opens only with the private key and exactly the same `info`, and
anyone with the public key can make one. A digest has no collisions. The
fingerprint is ideal, although the real one has 120 bits. MLS is one chat key
that the host makes and locks in the Welcome to the KeyPackage's init key. The
Welcome also carries the GroupInfo signature by the host's member key, over the
group ID, epoch, both member keys and a value derived from the chat key.

**Accept once.** H9 refuses a request ID or init key that is already in a
record, and the record is saved in the same step. ProVerif cannot check "not
in a record" itself. In its analysis, the else branch of a table lookup can
always run. So the model states H9 as an assumption, with two restrictions: no
trace records one request ID twice, or one init key twice. A trace in which the
host would record a repeat is left out. In a real app that repeat is refused,
and nothing follows from it.

Queries 5 and 6 only say this again for acceptances, because each record leads
to at most one acceptance. With the restrictions they are true, and without
them they are false in every scenario. They are not checks of the protocol. A
version of query 6 limited to init keys that a guest made would follow from the
restrictions in the same way, so it is not in the model. Query 13 takes its
place: the restrictions do not imply it. That limited version does check
something once the init key restriction is removed, as the table in
[what each result rests on](#what-each-result-rests-on) shows.

The assumption needs a store that checks and writes in one step and never rolls
back. It also needs records to stay as long as a message could arrive. The
model has no time, so its records never expire. **The specification is weaker here:** a record
goes when its card's opening key is destroyed, and the host can then record the same init
key again. [ADR 0045](../../adr/0045-allow-longer-key-packages-for-public-cards.md#consequences-and-limits)
says when that can happen.

**One input, one message.** The model sets ProVerif's `preciseActions`, so that
each input in one run of a process receives one message. Without it, the
analysis lets one guest receive two answers, and query 7 cannot be proved in
the hostile short address scenario.

## Field by field

"In the model" says how a field is modelled. "A result depends on it" says
whether removing it, or its check, changed a result in a run listed under
[what each result rests on](#what-each-result-rests-on). "Not tested" means
that no such run was made. "Fixed" means one constant stands for the fixed
leading positions of an object. Where the spec refuses a value that the model
has no way to express, such as a wrong length, that check is left out.

### Card

| Position | Field | In the model | A result depends on it |
| ---: | --- | --- | --- |
| 0–6 | Version, type, suites, mode, application, transport | Simplified: one constant | Not tested |
| 7, 8 | Site, name | Modelled: the honest host's constants. C4 compares them. | Not tested |
| 9 | Certificate: site, name, main key, card key, number, signature | Modelled, except its dates and fixed positions. C5 checks its signature. C6 compares the main key's fingerprint. The number is one of two constants. | Yes: its signature and C6 carry the hostile full address column. The number: yes, in the two cancel scenarios. |
| 10 | Opening key | Modelled, new for every card | Not tested |
| 11 | Mailboxes | Simplified: exactly two, each an opaque public value | Yes, through the mailbox digest: break 3 |
| 12, 13 | Start, end | Modelled as public values in the signed card. Time checks left out. | Not tested |
| 14 | Notices | Left out of the card. The guest gets the notice from the network, which is the same for the check. | Yes, in the two cancel scenarios |
| 15 | Signature | Modelled, by the card key with the card label | Yes: C5 carries the hostile full address column |
| — | Card digest | Modelled: digest of the whole card | Not tested |

### First message

| Position | Field | In the model | A result depends on it |
| ---: | --- | --- | --- |
| 0–4 | Version, type, mode, application, transport | Simplified: one constant | Not tested |
| 5 | Card digest | Modelled. H4 compares it. | Not tested |
| 6 | Request ID | Modelled, new for every request. Its H9 repeat check is the assumption above. | Queries 5 and 6 restate the assumption. Otherwise not tested. |
| 7 | KeyPackage | Simplified, see MLS below | Its signature: no run |
| 8 | Text | Modelled as a new secret value. Text rules left out. | Not tested. Query 1 is about it. |
| 9 | Guest's chat mailbox | Modelled as an opaque public value. Address and kind rules left out. | Not tested |
| 10 | Reply key | Modelled. The X25519 rule is left out. | Not tested |
| 11, 12 | Issue and end time | Modelled as public values. H8 checks that they equal the KeyPackage's. Time checks left out. | Not tested |
| — | Locked object | Modelled as one HPKE seal. Size and padding left out. | Not tested |
| — | First message digest | Modelled: digest of the locked object | In the statement: yes, with a stolen opening key. In the answer `info`: no run. |

### Answer and statement

| Position | Field | In the model | A result depends on it |
| ---: | --- | --- | --- |
| Answer 0–3 | Version, type, application, transport | Simplified: one constant | Not tested |
| Answer 4 | Welcome | Modelled, see MLS below | Not tested |
| Answer 5 | Statement | Modelled | See position 16 |
| Statement 0–5 | Version, type, suite, mode, application, transport | Simplified: one constant | Not tested |
| 6 | Card digest | Modelled. R4 compares it. | Removed only together with the rest of R4: no run |
| 7 | First message digest | Modelled. R4 compares it. Break 2 removes it. | Yes, only with a stolen opening key |
| 8 | Welcome digest | Modelled. R4 compares it. Break 1 removes it. | No run |
| 9 | Group ID | Modelled. R8 compares it. The all-zeros rule is left out. | Not tested |
| 10 | Epoch | Modelled as the constant 1, compared in R5 and R8 | Not tested |
| 11 | Host's member signature key | Modelled. R5 refuses the guest's own key, the card key and the main key. R8 compares it. The decoding rules are left out. | Not tested |
| 12 | Guest's member signature key | Modelled. R5 and R8 compare it with the guest's own key. | Not tested |
| 13 | Host's chat mailbox | Modelled as an opaque public value. R5 refuses the guest's own mailbox. Kind rules left out. | Not tested |
| 14 | Reader key | Modelled. R5 refuses the guest's own reply key. The X25519 rule is left out. | Not tested |
| 15 | End time | Modelled. R5 compares it with the request's end time. Time checks left out. | Not tested |
| 16 | Signature | Modelled, by the card key with the statement label | Yes, only with a stolen opening key, or with C5 removed |

### HPKE `info`

| Object | Items | In the model | A result depends on it |
| --- | --- | --- | --- |
| First message | Label, common part, card digest, opening key, mailbox digest | All modelled. The common part is one constant. Break 3 removes the mailbox digest. | Mailbox digest: yes, break 3. The rest: not tested. |
| Answer | Label, common part, card digest, first message digest, request ID, reply key | All modelled | First message digest, request ID and reply key, removed together: no run. The rest: not tested. |
| Chat object | Label, common part, group ID, reader key of the receiving mailbox | All modelled | Not tested |
| All | Empty `aad`, base mode, suite | Left out: the ideal seal has no `aad`, mode or suite | — |

### MLS

| Part | In the model | A result depends on it |
| --- | --- | --- |
| KeyPackage | Simplified: init key, member signature key, start and end, signed by the member key. H8 checks the signature and the times. Encryption key, credential, capabilities, extensions and the other H8 rules are left out. | Its signature: no run. The rest: not tested. |
| Welcome | Simplified: group ID, epoch 1, chat key, both member keys and the GroupInfo signature, locked to the init key | Not tested |
| Group check (R8) | Modelled for group ID, epoch, both member keys and the GroupInfo signature. Two members by construction. Lifetimes, capabilities and extensions left out. | GroupInfo signature: no run. The rest: not tested. |
| Chat object | Simplified: the guest's "ready" only, with an envelope ID, the group ID and the guest's member signature, under the chat key and the reader key. Expiry, sequence numbers, repeats, other kinds and the host's messages are left out. | Not tested. Queries 9 and 12 use it. |

### Checks left out entirely

C0 (reading the address), C1 and C2 (two fetches), C7 (dates of the card and its certificate), C8
(X25519 rule), C9 for lists, C10 and every rule about mailbox kinds, S4 and S5 (the wait),
H1 (size), H5 (dates), H6 (text), A0, A2, the host's own fetch of its card (W1
to W6), a guest who cannot look and joins anyway, private cards, retries, restarts and the limits of
200, 20 and 100,000.

## What the model leaves out

- Timing: when objects are sent, how long a step waits, and what timing shows
  to someone watching.
- Sizes: the 15,512-byte message, the 512 bytes beside the object, padding, and every length limit.
- Real MLS. MLS here is one chat key and a few signatures.
- Real HPKE, Ed25519, SHA-256 and the 120-bit fingerprint. All are ideal.
- Clocks: every start, end and expiry check, and clocks that differ.
- Storage: atomic saves, restarts and records that expire. Accept once is an
  assumption, described above.
- Key theft, except in the [stolen opening key](#a-stolen-opening-key-the-evidence-for-r4) and
  [other stolen key](#stolen-keys-and-cancelling) runs. Theft of the guest's own keys was not run,
  and neither was theft of the rights to the mailboxes. The attacker runs every mailbox anyway.
- When a key is stolen. The thief has it from the start, and "after the cancel" means another card.
- A second honest host. There is only one.
- Denial of service: floods, full mailboxes and dropped objects. The attacker
  can always stop a chat from starting.
- Vouch lists, the warning shown with a short address, mailbox kinds, Tor and
  anything about who can see whom.
- Whether a program matches the spec. No program exists yet.
- Review. Nobody outside the project has reviewed this model.

# Mailbox lessons

A running list of what other people's networks teach us. Add to it whenever one
surprises us. It feeds the decision about our own mailbox protocol, which has
not been made.

Each entry says how we know. **Read** means we read it in the project's own
documents or source. **Tested** means we ran it and kept the result. Our
tests used one version of one server program for each network, so other servers may differ.

## How to add one

Copy a row. Give it the next number. Say what happened, how we know, what the
app must do about it now, and what our own mailbox should do instead. Do not
delete an entry that turns out wrong. Mark it wrong and say why.

## Warnings the app must show or act on

| No. | Network | What we learned | How we know | What the app does now |
| --- | --- | --- | --- | --- |
| W1 | Nostr | A relay may keep an expired message forever. The rule itself warns against treating expiry as security. Our relay stopped serving it at once and removed it from its database within about 10 minutes. | Read, [NIP-40](https://github.com/nostr-protocol/nips/blob/master/40.md). Tested, [our relay](evidence/private-mailbox-test.md) | Say "this mailbox may keep a locked copy". Never say "deleted". |
| W2 | Nostr | Relays should show a private message only to its recipient, but this is not required. On other relays, anyone who knows the mailbox key can copy the locked messages. | Read, [NIP-59](https://github.com/nostr-protocol/nips/blob/master/59.md) | Use a new mailbox key for every chat. Use only relays that refuse to show a mailbox to strangers, and test that. None of the eight public relays we asked said that it requires a login. Our own relay hid everything from strangers (tested). |
| W3 | Nostr | A recipient can ask a relay to erase everything sent to a key. Support is optional. **Our relay answered "OK" to this and to a request to delete one message, and deleted nothing.** Any stranger can list both requests, which show the mailbox key. | Read, [NIP-62](https://github.com/nostr-protocol/nips/blob/master/62.md). Tested, [our relay](evidence/private-mailbox-test.md) | Send no such request by default. Rely on expiry, and never say "deleted". |
| W4 | SimpleX | The project's own public servers allow other apps, with conditions. Ours must be open source, follow a protocol version less than a year old, keep the same limits, show that it is an app for using the SimpleX network, and have users accept the same terms. | Read, [conditions of use](https://github.com/simplex-chat/simplex-chat/blob/stable/PRIVACY.md) | Do not contact those servers until the owner accepts the conditions. Test against a server we run. |
| W5 | SimpleX | A new SimpleX app stores messages with one company by default. The second preset company only forwards. | Read, [preset operators](https://github.com/simplex-chat/simplex-chat/blob/stable/src/Simplex/Chat/Operators/Presets.hs) | Let people pick the server. Show who runs it. |
| W6 | Both | A public card lets anyone write to the mailbox. A flood can fill a SimpleX queue and block real people, or bury them on Nostr. On SimpleX, 128 messages fill it until the owner has collected all of them. On Nostr, reading in pages finds a real message only if the junk has other dates: 100 junk messages with the same date hid it. | Read, [SMP](https://github.com/simplex-chat/simplexmq/blob/stable/protocol/simplex-messaging.md) and NIP-59. [Tested on both](evidence/private-mailbox-test.md) | Limit how much is fetched and shown. Allow a card to list more than one mailbox and to be replaced. This does not solve it. |
| W7 | SimpleX | A card's queue must be the "contact" kind. On the other kind, the first visitor can set the key and lock everyone else out. | Tested, and read in [SMP](https://github.com/simplex-chat/simplexmq/blob/stable/protocol/simplex-messaging.md) | Create card queues as "contact" and test it. |
| W8 | Both | Using one connection for two mailboxes tells the operator that they belong together. Nostr advises one connection for everything. | Read, [NIP-01](https://github.com/nostr-protocol/nips/blob/master/01.md) | One connection and one Tor circuit for each mailbox. |
| W9 | Both | An MLS message shows its group ID, so two operators could match both halves of a chat. | Read, RFC 9420 and our [threat model](THREAT_MODEL.md) | Lock every message again to the reader's key. |
| W10 | Tor | Hosting a hidden address with the Rust library is described as suitable only for testing. | Read, [unofficial copy of the guide](https://github.com/zydou/arti/blob/main/doc/OnionService.md) | Only connect out. Never host from the app. |
| W11 | Nostr | Without the right login, a full mailbox looks exactly like an empty one. | Tested, [our relay](evidence/private-mailbox-test.md) | Say "empty" only after a login. Treat a failed login as an error. |
| W12 | Nostr | With several connections asking at once, some questions never get an answer: 36 of 13,205. With one connection, none. | Tested, [our relay](evidence/private-mailbox-test.md) | Set a time limit and ask again. Never read silence as "empty". |
| W13 | Nostr | A login must name the address that the relay believes it has, which can differ from its onion address. A relay can also claim another relay's name. | Tested, [our relay](evidence/private-mailbox-test.md). The second part is reasoned. | Keep the login address with the owner's mailbox, never on the public card. Use a mailbox key on one relay only. |
| W14 | Nostr | We round dates to the full hour so that they say less. That also tells a stranger which date to give junk (W6). | Reasoned from the paging test | Decide before building. A random moment in the past may be better. |
| W15 | SimpleX | The server takes any content, and one junk message stops a simple client for good. | Tested, [our server](evidence/private-mailbox-test.md) | Let the app skip what it cannot open. |
| W16 | Nostr | A puzzle for each sender (NIP-13) does not protect a public card. (1) Our relay ignores it: 0.10.0 took a message without the puzzle although `min_pow_difficulty` was set, and the newer source only announces that setting. (2) The standard puzzle favours the attacker. Each try hashes the whole message, so ours, at 27 kB, is slow. Junk can be made about 330 times faster, by changing only its last bytes. (3) Graphics cards are made for this kind of puzzle. Other software, such as nostream, does refuse a message without it. | (1) Tested, and read in the source. (2) Measured on one computer: at level 20 a visitor needs about 14 seconds on average on one processor core, and junk 0.04. (3) Read, published speeds. nostream: read, not run. | Do not rely on it. A useful puzzle must cost both sides the same and be hard for graphics cards, and the server must check it before it keeps the message. |
| W17 | SimpleX | A small program that empties a public mailbox all the time can keep it open in a flood, with an unchanged server and no change for visitors. It passes good messages on to a private mailbox that no stranger knows. It needs no key that opens them. | Tested on one busy computer without Tor, against about 450 junk tries a second for 13 seconds: 19 of 20 visitors got in, after about 9 tries each, and all 19 messages reached the private mailbox. Without the program, 0 of 20 got in. It knew junk by a mark, not by a puzzle. | Not built. A [later part](plans/PUBLIC_CARD_CHAT.md#a-front-desk-later) of the design. |

## Where our mailbox interface does not fit

[The interface](specs/TRANSPORT_ABSTRACTION_V1.md) was designed before we
looked closely at real networks.

| No. | Our interface expects | SimpleX | Nostr | Lesson |
| --- | --- | --- | --- | --- |
| F1 | Separate rights to drop off, read and delete | Drop-off is separate. One key both reads and deletes. | Drop-off needs only the public mailbox key. Reading may need nothing. | Say which rights a network really separates. Do not pretend. |
| F2 | Deleting one message by its receiver | Yes, after pickup (tested) | The receiver can ask. Relays should agree but need not. Ours did not (tested). | Make deletion a stated fact about a mailbox: done, requested or unavailable. |
| F3 | Many messages in one fetch | One at a time. The next comes after pickup is confirmed. | Many | Already allowed by our interface. Expect it to be slow after a flood. |
| F4 | A message of up to 64 KiB | 15,992 bytes of content (tested) | Set by each relay. 128 KB to 1 MB on the eight we asked. Our 15,000 bytes become 27,851 there. Over the limit there may be no refusal, only a cut connection (tested). | Use one fixed size that fits the smallest network. |
| F5 | Same ID with different content is refused | Not checked by the server | The ID is made from the content, so the same message sent twice is kept once (tested) | The receiving app must check this. Our shared tests require it from the mailbox, so they need changing. |
| F6 | One adapter carries a whole chat | Each direction may use a different network | Same | Treat each direction separately. |
| F7 | A mailbox can be created and replaced | It can also be closed | A close can be requested | Add closing to the interface. |

## Libraries

| No. | Part | State on 2026-12-28 | Decision |
| --- | --- | --- | --- |
| L1 | [Tor, arti-client](https://crates.io/crates/arti-client) 0.49.0 | From the Tor Project. Its interface still changes. | Use, pinned, to connect only |
| L2 | [Nostr, nostr](https://crates.io/crates/nostr) 0.45.12 | Active and widely used. The matching client library, nostr-sdk, calls itself alpha and opens its own connections. | Use `nostr` for messages, pinned. Open connections ourselves so that nothing bypasses Tor. |
| L3 | [SimpleX, smp-rs](https://crates.io/crates/smp-rs) 0.99.3 | About a month old, 39 downloads, includes its own encryption code | Do not depend on it. Write the few commands we need from the public specification and compare results with theirs. |
| L4 | SimpleX server certificates | A server can use Ed25519 or Ed448. Ed448 servers do not work with our TLS library, rustls (tested). We do not know how many servers use it. | Say so clearly when a server cannot be used, or choose another TLS library |
| L6 | SimpleX connection check | A client should compare the server's session ID with a TLS value called tls-unique. Read: rustls 0.23.49 computes this value and has no function that gives it. Tested on our server: the session ID equals the last value ("Finished") that our side sends in the TLS greeting. OpenSSL gives it. A small wrapper around the key functions that we hand to rustls sees it too. | Our test client does not make this check. It still checks the server's certificates and signature. Choose before building the adapter: (1) that wrapper, which needs no change to rustls but depends on the order of its steps; (2) another TLS library, such as OpenSSL; (3) a change to rustls; (4) accept it, use each mailbox key with one server only, and say so. |
| L5 | One SQLite for Tor and our storage | Tor's library accepts rusqlite 0.36 up to, but not including, 0.43. We use 0.42.0. A program can hold only one copy. | Works on paper today. Upgrade both together. |
| L7 | SimpleX specification | It is not enough to write a client. We found 10 differences between it and server 7.2.2, and several break a client or give a false "empty" (tested). | Test every adapter against a real server. |
| L8 | Keys in memory | `crypto_box` 0.9.1 clears only one of its two copies of a secret key. The key types of `nostr` clear themselves, but copies stay on the stack (measured). | Keep secret keys in our own cleared memory. Do not claim that nothing is left. |

SimpleX's own code is AGPL and ours is MIT. Read its specification and run its
server. Do not copy its code.

## Ideas for our own mailbox

These are notes, not plans.

- Check a sender's small proof of work or one-time token **at the server**, so
  a flood never reaches the queue (W6). Neither network does this for a public
  card in the way we need.
- Give drop-off, reading and deleting their own keys (F1).
- Answer every question, and make "empty", "not allowed" and "too many" different answers
  (W11, W12).
- Let the owner delete junk, and read past it (W6).
- Delete on pickup and at a fixed time, and state both clearly (W1, W5).
- Keep one message size from the start (F4).
- Make it small enough that a newsroom or a hobbyist can run it.
- Decide how many people must share a mailbox before its traffic says little
  about any one of them.

# Public card groundwork and SimpleX connection: work plan

Status: proposed on 2026-12-28. Nothing here is built.

> **For agentic workers:** use superpowers:subagent-driven-development or
> superpowers:executing-plans to carry out this plan task by task. Steps use
> checkbox syntax for tracking.

**Goal:** A library that leaves, collects and deletes one locked message in a SimpleX mailbox,
behind an interface that a Nostr mailbox can use later without changes.

**Approach:** Three new crates beside the current transport code, which stays as it is.
`card-mailbox` holds the interface and the address format. `card-mailbox-testkit` holds a
mailbox in memory and one set of checks for every network. `card-mailbox-simplex` is our own
small client. None of them can open a connection. They ask for one.

**Tools:** Rust 1.97.1. Already in the lockfile: `rustls` 0.23.49, `tokio-rustls` 0.26.5,
`rustls-webpki` 0.103.17, `aws-lc-rs` 1.18.1, `ed25519-dalek` 3.0.0, `minicbor` 2.3.0,
`zeroize` 1.9.0. New: `crypto_box` 0.9.1, and `rcgen` 0.14.12 for tests only.

**Spec:** Parts 3 and 4 of the [design](PUBLIC_CARD_CHAT.md#work), the
[public card specification](../specs/PUBLIC_CARD_V1.md#mailboxes),
[ADR 0044](../adr/0044-require-tor-and-separate-mailboxes-per-direction.md) and the
[mailbox lessons](../MAILBOX_LESSONS.md).

**Not in this plan:** Tor itself and the setting that names its profile (part 6), saving on disk
(part 7), Nostr (part 5), and anything that reads a card, checks who vouched, or joins a chat. That
last group waits for the outside review. No program uses this library yet when the plan is done.

## Three choices to approve

1. **New crates, not a change to the current interface.** The
   [current one](../specs/TRANSPORT_ABSTRACTION_V1.md) expects a readable envelope with an ID and an
   end date. A public card message shows neither, on purpose. RC10 depends on the current one.
2. **No check of SimpleX's session ID against TLS** ([lesson L6](../MAILBOX_LESSONS.md#libraries)).
   The check stops a hostile server from passing our signed commands on to another server. Our TLS
   library has no function for the value. We could catch it with a wrapper, but that depends on the
   order of steps inside the library. Instead, every mailbox gets its own new keys and uses one
   server only, so a passed-on command fits no other mailbox of ours. Lost: a second line of defence
   if that rule is ever broken.
3. **Crates for Tor, Nostr and storage are made when their parts start.** The design asked for empty
   ones now. Each needs only a few lines in shared files, and an empty crate cannot be tested.

## Limits that apply to every task

- A message in a mailbox is exactly 15,512 bytes: 15,000 locked bytes, then 512 zeros. Both numbers
  stand in one place, because the owner may still choose 360.
- Only an `Open` value opens connections. No crate here uses `std::net` or tokio's `net` feature.
- One mailbox, one connection. No reuse, no resumed TLS session, no retry inside an adapter.
- An error holds no text from a server, no address and no key. `Debug` hides keys and message bytes.
- Say "accepted", "full" and "refused" only when the server said so for this very message.
- Secret keys lie in `Zeroizing` memory of our own. Do not claim that no copy is left (L8).
- Copy nothing from SimpleX's AGPL code. No crate may depend on `spikes/`. Its client may be read,
  but every line here comes with a test of its own.
- Invented data only. Contact no public SimpleX server.
- `unsafe` stays forbidden, every version is pinned with `=`, and each new crate has at least 90%
  line coverage without Docker.
- Linux, macOS and Windows run the same tests.

## Review focus

What is most likely to hurt a person. Each has a test in the task named.

1. The connection drops after the message left. The result must be "unclear", never "accepted" or
   "not sent". (Tasks 2 and 5)
2. Someone fills the mailbox with junk. The owner must still reach the real message behind it.
   (Tasks 2 and 5)
3. The server cannot be the expected one, or the clock is wrong. Nothing is sent, and the two cases
   have different errors. (Task 4)
4. The app restarts between collecting a message and confirming it. The message must come again.
   (Tasks 2 and 5)
5. A mailbox was closed, or the server no longer has it. The owner must see "gone", not "empty".
   (Tasks 2 and 5)

## Files

| File | Job |
| --- | --- |
| `crates/card-mailbox/src/message.rs`, `address.rs`, `server.rs` | Sizes, address type 11, server names |
| `crates/card-mailbox/src/lib.rs` | The interface: `Open`, `Mailbox`, `Visit`, results, facts |
| `crates/card-mailbox-testkit/src/memory.rs`, `checks.rs`, `broken.rs` | Mailbox in memory, the shared checks, doubles that must fail them |
| `crates/card-mailbox-simplex/src/wire.rs` | Bytes only, no connection |
| `crates/card-mailbox-simplex/src/tls.rs`, `connection.rs` | Who the server is, then one command at a time |
| `crates/card-mailbox-simplex/src/lib.rs` | The `Mailbox` for SimpleX, and its keys |
| `crates/card-mailbox-simplex/tests/support/server.rs` | A small SimpleX server for tests |
| `crates/card-mailbox-simplex/tests/server/` | Starts the real server in Docker |

Each new crate also goes into `Cargo.toml`, `COVERAGE_POLICY` in `scripts/check-rust-coverage.mjs`,
and the table in `docs/CODE_COVERAGE.md`.

---

### Task 1: Decision record, sizes and addresses

**Produces**, in `card-mailbox`:

```rust
pub const OBJECT_BYTES: usize = 15_000;
pub const MESSAGE_BYTES: usize = 15_512;

pub struct MailboxMessage(Box<[u8; MESSAGE_BYTES]>);
impl MailboxMessage {
    pub fn around(object: &[u8; OBJECT_BYTES]) -> Self;
    pub fn from_bytes(bytes: &[u8]) -> Option<Self>; // the exact length, and nothing else
    pub fn as_bytes(&self) -> &[u8; MESSAGE_BYTES];
    pub fn object(&self) -> &[u8; OBJECT_BYTES];
}

pub struct ServerName(Box<str>); // new(&str) -> Option<Self>, as_str()
pub struct Server { pub name: ServerName, pub port: NonZeroU16 }

pub struct SimplexAddress {
    pub server: Server, pub identity: [u8; 32], pub sender_id: Box<[u8]>, pub queue_key: [u8; 32],
}
pub struct MailboxAddress { /* the exact bytes, and what they mean */ }
pub enum Kind<'a> { Simplex(&'a SimplexAddress), Unknown(u16) }
pub enum AddressError { Malformed, KindNotBuilt }
impl MailboxAddress {
    pub fn decode(bytes: &[u8]) -> Result<Self, AddressError>;
    pub fn simplex(parts: SimplexAddress) -> Result<Self, AddressError>;
    pub fn as_bytes(&self) -> &[u8];
    pub fn digest(&self) -> [u8; 32];
    pub fn kind(&self) -> Kind<'_>;
}
```

- [ ] **Step 1: Write ADR 0046,** "Give public card mailboxes their own interface", one page, proposed.
  It records the three choices above, what each costs, and why `crypto_box` is needed: SimpleX
  encrypts every delivery to the owner with it. Update lesson L6 and the threat model to match.
- [ ] **Step 2: Write failing tests** in `tests/address.rs`. The two known addresses in the
  specification's [byte examples](../specs/PUBLIC_CARD_V1.md#byte-examples), "SimpleX address, 121
  bytes" with its digest and "Unknown kind 3", decode and give the same bytes. Kind 1 that asks for 7
  is `Unknown(1)`. The Nostr example is `KindNotBuilt`. Refused as `Malformed`: every entry in the
  "Refuse" columns of [type 11](../specs/PUBLIC_CARD_V1.md#mailbox-address-type-11) for kind 1, 513
  bytes, and the [encoding cases](../specs/PUBLIC_CARD_V1.md#refusal-cases) for every object.
- [ ] **Step 3: Write failing tests** for the parts. `ServerName`: 253 bytes pass and 254 fail; 63 and
  64 in one part; `localhost`, `192.0.2.1`, `a..b`, `-a.example`, `A.example`, `a.example.` and
  `a.1x` fail. Queue key, as a number: 2^255 − 21 passes. 2^255 − 19 and a normal key with its top bit
  set fail, and so does each small-order key, such as 0, 1 and 2^255 − 20. `MailboxMessage`: 15,511 and 15,513 bytes fail, and
  `around` ends in 512 zeros.
- [ ] **Step 4: Run** `cargo test -p card-mailbox`. Expect the tests to fail to compile.
- [ ] **Step 5: Implement.** Decode, encode again and compare, as `session-protocol` does. Use the
  X25519 agreement in `aws-lc-rs` for the all-zero check.
- [ ] **Step 6: Add the fuzz target** `mailbox_address` with a limit of 513 bytes, following
  `join_wire` in `fuzz/targets.mjs`, with its seeds, replay test and workflow paths.
- [ ] **Step 7: Run** `cargo test -p card-mailbox` and `node --test fuzz/targets.test.mjs`. Expect both
  to pass. Commit as `feat: add public card mailbox addresses`.

### Task 2: The interface and one set of checks

**Produces**, in `card-mailbox`:

```rust
pub trait Open: Send + Sync {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send;
    /// Every call gives a new connection that shares no route with another.
    fn open(&self, to: &Server) -> impl Future<Output = Result<Self::Stream, OpenError>> + Send;
}
pub enum OpenError { TorUnavailable, Unreachable }

pub trait Mailbox: Send + Sync {
    const KIND: u16;
    type Server: Sync;
    type Keys: MailboxKeys;
    type Visit: Visit;
    fn facts(&self) -> Facts;
    fn create(&self, on: &Self::Server)
        -> impl Future<Output = Result<(Self::Keys, MailboxAddress), MailboxError>> + Send;
    fn drop_off(&self, to: &MailboxAddress, message: &MailboxMessage)
        -> impl Future<Output = DropOff> + Send;
    fn visit(&self, keys: &Self::Keys)
        -> impl Future<Output = Result<Self::Visit, MailboxError>> + Send;
    fn close(&self, right: &CloseRight)
        -> impl Future<Output = Result<(), MailboxError>> + Send;
}
pub trait Visit: Send {
    /// The first message that is not confirmed, or `None` if the mailbox says that it is empty.
    fn next(&mut self) -> impl Future<Output = Result<Option<Found>, MailboxError>> + Send;
    fn confirm(&mut self, id: &MessageId) -> impl Future<Output = Result<(), MailboxError>> + Send;
}
pub trait MailboxKeys: Sized + Send + Sync {
    fn to_saved(&self) -> Zeroizing<Vec<u8>>;
    fn from_saved(bytes: &[u8]) -> Option<Self>;
    fn close_right(&self) -> CloseRight; // holds nothing that opens a message
}

pub struct Found { pub id: MessageId, pub content: Content }
pub enum Content { Message(MailboxMessage), Junk }
pub enum DropOff { Accepted, Full, Refused, Unclear(MailboxError) }
pub enum MailboxError {
    TorUnavailable, Unreachable, Lost, WrongServer, ClockOrCertificate, Unsupported, Gone, Fault,
}
pub struct Facts {
    pub deletes_one: Promise, pub erases_all: Promise, pub holds_unread: Holding,
    pub who_can_copy: Copier, pub terms: Terms,
}
pub enum Promise { Yes, OnRequest, IfSupported, No }
pub enum Holding { DaysByDefault(u16), NotPromised } // the operator can change it
pub enum Copier { ServerOnly, PerhapsAnyone }
pub enum Terms { None, DependsOnServer }
```

`Facts` holds the five facts of
[ADR 0044](../adr/0044-require-tor-and-separate-mailboxes-per-direction.md#proposed-decision), which
are the operator's promises and not proof. `MessageId` and `CloseRight` are opaque bytes. `CloseRight` clears itself. After an error a `Visit`
gives only `Lost`. A caller that drops a running `drop_off` must treat it as `Unclear`. The adapter
remembers no earlier try: that "full" after an unclear try is still unclear is
[the caller's rule](../specs/PUBLIC_CARD_V1.md#what-a-drop-off-can-result-in).

**Produces**, in `card-mailbox-testkit`:

```rust
pub trait Bench: Sync {
    type Mailbox: Mailbox;
    fn mailbox(&self) -> &Self::Mailbox;
    fn server(&self) -> <Self::Mailbox as Mailbox>::Server;
    fn put_junk(&self, to: &MailboxAddress) -> impl Future<Output = ()> + Send;
    fn lose_next_answer(&self); // the server acts, and its answer never arrives
    fn connections(&self) -> usize; // opened so far
    fn room(&self) -> Option<usize>; // messages until full, if there is a limit
}
pub enum Verdict { Passed, Lacks(&'static str), Failed(String) }
pub async fn check_all<B: Bench>(bench: &B) -> Vec<(&'static str, Verdict)>;
pub async fn check_two_networks<A: Bench, B: Bench>(a: &A, b: &B) -> Verdict;
pub struct MemoryBench; // new(server name, room), a `Mailbox` of kind 1 in memory
```

| Check | Passes when |
| --- | --- |
| `same_bytes` | One message comes out as it went in, and then the mailbox is empty |
| `comes_again` | A message that was found and not confirmed comes again in a new visit |
| `after_restart` | Keys that went through `to_saved` and `from_saved` still open the mailbox |
| `junk_is_skipped` | Junk, then a real message: `Junk` is found, confirmed, and the message follows |
| `full_then_free` | Message `room + 1` is `Full`. After all are confirmed, the next is `Accepted`. |
| `lost_answer` | `lose_next_answer` gives `Unclear(Lost)`. The same message sent again arrives once or twice, unchanged. |
| `closed_is_gone` | After `close`, a visit is `Gone` and a drop-off is `Refused`. Closing again is `Ok` or `Gone`. |
| `close_right_only_closes` | A saved `CloseRight` closes the mailbox, and `from_saved` refuses its bytes as keys |
| `own_connection` | Two mailboxes never share a connection |

- [ ] **Step 1: Write the memory mailbox and the checks,** with a test that `check_all` passes on a
  `MemoryBench` with room for 3, and `check_two_networks` on two of them: A leaves a message in B's
  mailbox and B in A's.
- [ ] **Step 2: Write the broken doubles** in `broken.rs`, one for each check, such as one that
  answers `Accepted` after a lost answer. Test that each fails its own check. This shows that the
  checks can fail.
- [ ] **Step 3: Add compile-fail doc tests:** an address cannot be used to `visit` or `close`, and
  `CloseRight` cannot be used to `visit`.
- [ ] **Step 4: Keep connections out.** Add a rule to `scripts/check-repository.mjs`, with a test: no
  file in `crates/card-mailbox*/src` names `std::net`, `tokio::net`, `TcpStream` or `UdpSocket`, and
  none of the three `Cargo.toml` files turns on tokio's `net` outside `[dev-dependencies]`.
- [ ] **Step 5: Run** `cargo test -p card-mailbox -p card-mailbox-testkit` and
  `node --test scripts/check-repository.test.mjs`. Expect both to pass. Commit as
  `feat: add the public card mailbox interface and its checks`.

### Task 3: SimpleX bytes

**Consumes:** `MailboxMessage`. **Produces:** `wire.rs`, public only with the feature `internals`,
which tests and fuzzing turn on.

The specification is not enough to write this (L7). These values are what server 7.2.2 took in the
network test. `short(x)` is one length byte and `x`. A key is `short` of 12 fixed bytes and the 32
key bytes: `302a300506032b6570032100` for Ed25519, `302a300506032b656e032100` for X25519.

| What | Bytes |
| --- | --- |
| Padding to a size | Length in 2 bytes, content, then `#` |
| Block, both ways | 16,384 bytes, padded |
| Server's hello | Oldest and newest version, 2 bytes each, `short(session ID)` of 32 bytes, then more that we ignore. Version 19 must be in the range. |
| Our hello | `0013`, `short(server identity)`, `F`, `0` |
| Command | `01`, length in 2 bytes, authorization, `short(correlation ID)` of 24 random bytes, `short(queue ID)`, command |
| Authorization | Signed: `short(signature)`, `0`. Otherwise `00`. The signature covers `short(session ID)` and everything after the authorization. |
| Answers | Count, then for each: length in 2 bytes, `00`, `short(correlation ID)`, `short(queue ID)`, body |
| Make a "contact" mailbox | `NEW `, Ed25519 key, X25519 key, `0C1C00` |
| Its answer | `IDS `, `short(owner's ID)`, `short(sender ID)`, both 16 to 24 bytes, X25519 key, `1C000` |
| Drop off, read, confirm, close | `SEND F ` and the body. `GET`. `ACK ` and `short(message ID)`. `DEL`. |
| Drop-off body, 15,992 bytes | `0001`, `1`, new X25519 key, 24-byte nonce, `crypto_box` of `_` and the message, padded to 15,904 |
| Delivery | `MSG `, `short(message ID)` of 24 bytes, `crypto_box` of 16,066 bytes with the message ID as nonce |
| Inside it | 8 bytes of time, `F `, body. Or `QUOTA ` and 8 bytes: the server's note that the mailbox was full. |

- [ ] **Step 1: Write failing tests** in `tests/wire.rs`. Fixed keys give exactly the bytes above for
  each command. A block one byte short or long, a wrong padding byte, a length past the end, a count
  of 0, a session ID of 31 bytes, and a server that offers only versions 6 to 18 or 20 to 21 are refused. A drop-off that is one
  byte short, has another version or holds 15,511 bytes is `Junk`, not an error. A changed byte in the
  server's part of a delivery is an error, not `Junk`.
- [ ] **Step 2: Implement `wire.rs`.** Convert `crypto_box` keys from our own cleared bytes for each use.
- [ ] **Step 3: Add the fuzz target** `simplex_wire`, limit 16,385: the first byte picks the hello, the
  answers or the drop-off reader.
- [ ] **Step 4: Run** `cargo test -p card-mailbox-simplex --all-features`. Expect it to pass. Commit as
  `feat: add the SimpleX mailbox bytes`.

### Task 4: The right server, and one command at a time

**Consumes:** `Open`, `wire`. **Produces:**

```rust
pub struct SimplexServer { pub server: Server, pub identity: [u8; 32] }
pub struct Connection<S> { /* .. */ } // public only with `internals`
impl<S> Connection<S> {
    async fn greet(stream: S, identity: &[u8; 32], clock: Arc<dyn TimeProvider>)
        -> Result<Self, MailboxError>;
    async fn ask(&mut self, queue: &[u8], key: Option<&SigningKey>, command: &[u8])
        -> Result<Vec<u8>, AskError>; // AskError::NotSent or AskError::Lost
}
```

- TLS 1.3 only, ChaCha20-Poly1305, X25519, Ed25519 certificates, protocol name `smp/1`, no server name
  in the greeting, no resumption.
- The chain has 2 to 4 certificates. The identity is the SHA-256 of the offline certificate: the last
  one, or the third of four. Each one is signed by the next, and none may be left out.
- 120 seconds to open, 60 for the greeting and 60 for each answer. A late answer never counts for another command:
  after an error the connection is gone.

- [ ] **Step 1: Write the test server** in `tests/support/server.rs`, over `tokio::io::duplex`. It
  handles `NEW`, `SEND`, `GET`, `ACK` and `DEL` in memory, with room for 3 messages and the note after
  the last. It may use `wire.rs`, because the fixed bytes in task 3 and the real server in task 6 check
  that file. It can lose an answer, answer with another correlation ID, stay silent, offer other
  versions and show any certificate chain.
- [ ] **Step 2: Write failing tests** in `tests/server_identity.rs`. Accepted: a right chain of 2, 3
  and 4. `WrongServer`: another identity, a chain of 1 and of 5, a certificate that does not belong,
  a copied chain without its key. `ClockOrCertificate`: the clock before and after the certificate's
  dates. `Unsupported`: version 18, another protocol name, a TLS refusal as an Ed448 server gives it.
  In each refusal the server has received no command.
- [ ] **Step 3: Write failing tests** in `tests/commands.rs`, with tokio's paused time: a silent server
  ends in `Lost` after 60 seconds, a wrong correlation ID is `Lost`, and the next `ask` sends nothing.
- [ ] **Step 4: Implement** `tls.rs` and `connection.rs`. `rustls-webpki` does all certificate checks.
- [ ] **Step 5: Run** `cargo test -p card-mailbox-simplex --all-features`. Expect it to pass. Commit as
  `feat: connect to an expected SimpleX server`.

### Task 5: The SimpleX mailbox

**Consumes:** everything above. **Produces:** `pub struct Simplex<O: Open>` with
`Simplex::new(opener: O)`, `impl Mailbox for Simplex<O>` with `KIND = 1`, and `SimplexKeys`.

| Server's answer | To a drop-off | To the owner |
| --- | --- | --- |
| `OK` | `Accepted` | Done, or empty after `GET` |
| `ERR QUOTA` | `Full` | `Fault` |
| `ERR AUTH` | `Refused` | `Gone` |
| Anything else, or none | `Unclear` | `Fault`, or `Lost` if none came |

Facts: `deletes_one: Yes`, `erases_all: OnRequest`, `holds_unread: DaysByDefault(21)`,
`who_can_copy: ServerOnly`, `terms: DependsOnServer`.

- [ ] **Step 1: Write failing tests** in `tests/mailbox.rs`: `check_all` passes on the test server, and
  `check_two_networks` passes with a `MemoryBench`. Both report no `Lacks`.
- [ ] **Step 2: Write failing tests** for what only SimpleX has. `ERR INTERNAL` and an unknown word are
  `Unclear`. The server's own note is confirmed and never shown. Two mailboxes on one server share no
  key, no ID and no connection. `SimplexKeys` and `CloseRight` print no key in `Debug`. An address
  that asks for 7 is refused before a connection is opened. An `Open` that fails gives
  `Unclear(TorUnavailable)`, and nothing else is tried.
- [ ] **Step 3: Implement.** Read with `GET`, not `SUB`, which answers the same with and without a
  message. Saved keys start with a version byte. `CloseRight` holds the server, the owner's ID and the
  signing key, and neither X25519 secret.
- [ ] **Step 4: Run** `cargo test -p card-mailbox-simplex --all-features` and
  `node scripts/check-rust-coverage.mjs`. Expect both to pass, with 90% or more for each new crate. Commit as
  `feat: add the SimpleX mailbox for public cards`.

### Task 6: A real server, and what we may claim

- [ ] **Step 1: Write `tests/server/run.sh`** and its Compose file: only `simplexchat/smp-server`
  v7.2.2, pinned as `sha256:e6b8254fcc5d463d6ee910222a773ab95566c926195c6a50129a3059f74b323a`, on
  127.0.0.1 with a random port, with `ADDR=mailbox.example`, `WEB_MANUAL=1` and `ACCEPT_REPORTS=off`.
  It starts the server, reads the identity from `/etc/opt/simplex/fingerprint`, passes it and the port
  to the ignored tests in `tests/real_server.rs`, and always removes the server and its data.
- [ ] **Step 2: Write `tests/real_server.rs`:** `check_all` with room for 128, and
  `check_two_networks` with a `MemoryBench`. Only this file has an `Open` for 127.0.0.1.
- [ ] **Step 3: Run it.** Expect every check to pass. If the server differs from the table in task 3,
  fix the table, the test server and the code, and add a lesson.
- [ ] **Step 4: Add a CI job,** "SimpleX server (Linux, advisory)", outside Gate. It downloads the
  pinned image from Docker Hub.
- [ ] **Step 5: Write `docs/evidence/card-mailbox-simplex.md`:** what ran, on what, and what was not
  shown: Tor, public servers, server storage and restarts, Ed448 servers, anonymity. Update the
  roadmap, the mailbox lessons and `docs/README.md`.
- [ ] **Step 6: Run the [applicable gates](../SECURE_DEVELOPMENT.md)** and the existing RC10 tests.
  Expect no RC10 file in `git diff --stat master`. Commit as
  `test: run the SimpleX mailbox against a real server`.

## Done when

1. `check_all` passes on the memory mailbox, on the small test server and on the real server.
2. A message goes out through SimpleX and comes back through another network, both ways.
3. Each broken double fails its check.
4. No crate here can open a connection by itself, and a repository check says so.
5. All existing tests pass unchanged, on Linux, macOS and Windows.

The Tor path (part 6) can start after task 2, because it only has to provide `Open`. Host storage
(part 7) can too. It stores what `to_saved` gives.

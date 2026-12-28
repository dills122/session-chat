# Public card network test: work plan

Status: stopped by the owner on 2026-12-28. Tasks 1 to 4 are done. Task 5 is not finished,
and task 6 was replaced by a short page: [results](../evidence/private-mailbox-test.md).

> **For agentic workers:** use superpowers:subagent-driven-development or
> superpowers:executing-plans to carry out this plan task by task. Steps use
> checkbox syntax for tracking.

**Goal:** Leave one locked message for someone who is offline, over Tor, through
a SimpleX server and a Nostr relay, and measure what decides the real build.

**Approach:** One throwaway program in `spikes/private-mailbox-test/`. It talks
to two servers and a Tor program that run in containers on the test computer.
Tests of each network's rules use the loopback address. The final runs go
through the real Tor network.

**Tools:** Rust 1.97.1, `arti-client` 0.49.0, `nostr` 0.45.12,
`tokio-tungstenite` 0.30.0, `tokio-rustls` 0.26.5 with `rustls` 0.23.49,
`crypto_box` 0.9.1, `hpke` 0.14.1, Docker Compose.

**Spec:** [Public card chat](PUBLIC_CARD_CHAT.md), part 2. It can run at the same
time as the [formats plan](PUBLIC_CARD_FORMATS.md). They share no files.

## Limits that apply to every task

- Throwaway. No Session Chat crate may depend on it and it may not depend on one.
- Invented text only. Send nothing to a public SimpleX server or Nostr relay.
- No source copied from SimpleX, whose code is AGPL. Use its
  [published specification](https://github.com/simplex-chat/simplexmq/blob/stable/protocol/simplex-messaging.md).
- Every connection is opened by `Path::open`. No library opens its own.
- Pin every dependency with `=`. Forbid unsafe code.
- Server images, pinned by digest:

| Image | Version | Digest |
| --- | --- | --- |
| `simplexchat/smp-server` | v7.2.2 | `sha256:e6b8254fcc5d463d6ee910222a773ab95566c926195c6a50129a3059f74b323a` |
| `scsibug/nostr-rs-relay` | 0.10.0, Intel only, runs translated on Apple silicon | `sha256:48d54c2d2781577cf3ed2951112f0953dc2c5e7c9d2ea20c64e8c0fa37d16e4d` |
| `alpine`, plus its `tor` package | 3.25.1 | `sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e` |

## Review focus

Situations the design implies that are most likely to hurt a person. Each has a
test below.

1. Tor cannot start. The program stops within 60 seconds, says so and connects
   nowhere else. (Task 2)
2. A server vanishes during a send. The program says the message may not have
   arrived. It never says "sent". (Tasks 3 and 4)
3. A mailbox is full. The program says "mailbox full", not a general error.
   (Task 3)
4. A relay answers "no" to a message. The program reports a refusal. (Task 4)
5. A relay returns a message meant for another mailbox, or a changed one. The
   program ignores it. (Task 4)

## Files

| File in `spikes/private-mailbox-test/` | Job |
| --- | --- |
| `servers/compose.yaml`, `tor.Dockerfile`, `torrc`, `relay.toml` | The three containers |
| `servers/up.sh`, `servers/down.sh` | Start and print addresses. Stop and erase. |
| `src/path.rs` | The only place that opens a connection |
| `src/object.rs` | The fixed-size locked message |
| `src/smp/wire.rs`, `src/smp/client.rs` | SimpleX bytes, then the conversation |
| `src/relay.rs` | Nostr conversation |
| `src/main.rs` | Commands: `tor-time`, `new-mailbox`, `drop`, `collect`, `limits` |
| `tests/*.rs` | One file for each task |

---

### Task 1: Test servers

**Produces:** `servers/up.sh` writes `target/servers.json` with
`smp_onion`, `smp_identity` (base64url SHA-256), `relay_onion`,
`smp_loopback` = `127.0.0.1:15223` and `relay_loopback` = `127.0.0.1:18080`.

- [ ] **Step 1: Write the Compose project** named `session-chat-mailbox-test`,
  with named volumes and no restart policy. Publish the two loopback ports only
  on 127.0.0.1. Set `ADDR=mailbox.example` and `WEB_MANUAL=1` for SimpleX. Mount
  `relay.toml` with `nip42_auth = true` and `nip42_dms = true`.
- [ ] **Step 2: Write `torrc`:** `SocksPort 0`, one hidden service on port 5223 to
  `smp-server:5223` and one on port 80 to `relay:8080`.
- [ ] **Step 3: Write `up.sh`.** It fails if any image digest differs. It reads the
  identity from `/etc/opt/simplex/fingerprint` in the container. `down.sh` runs
  `docker compose down --volumes` for this project only.
- [ ] **Step 4: Check.** Run `servers/up.sh`. Expect both `.onion` names in
  `target/servers.json`. Run `servers/down.sh`, then
  `docker volume ls -q --filter name=session-chat-mailbox-test`. Expect nothing.
- [ ] **Step 5: Commit** as `test: add private mailbox test servers`.

### Task 2: Tor connections and the locked message

**Produces:**

```rust
pub struct Address { pub host: String, pub port: u16 }
pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
pub enum Path { Loopback, Tor(TorPath) }
impl Path {
    pub async fn tor(state: &std::path::Path, limit: Duration) -> Result<Self, TestError>;
    pub async fn open(&self, to: &Address) -> Result<Box<dyn Duplex>, TestError>;
}
pub const OBJECT_BYTES: usize = 15_000;
pub struct LockedObject([u8; OBJECT_BYTES]); // boxed if clippy asks
pub fn lock(reader: &ReaderPublicKey, text: &[u8]) -> Result<LockedObject, TestError>;
pub fn unlock(reader: &ReaderSecretKey, object: &LockedObject) -> Result<Vec<u8>, TestError>;
pub enum TestError { TorUnavailable, Closed, Uncertain, Refused(String), Full, Identity, Protocol(&'static str) }
```

`Loopback` accepts only 127.0.0.1. `Tor` accepts only names ending in `.onion`.
Every `open` on `Tor` uses a new isolation group.

- [ ] **Step 1: Write failing tests** in `tests/object.rs`: `lock` always gives
  15,000 bytes for 0, 1 and 14,950 bytes of text; 14,951 is refused; one changed
  byte at positions 0, 31, 32 and 14,999 fails to unlock; another key fails.
  The HPKE info label is `session-chat/private-mailbox-test/v1`.
- [ ] **Step 2: Write failing tests** in `tests/path.rs`:
  `loopback_refuses_other_hosts`, `tor_refuses_non_onion_names`, and
  `tor_failure_is_final`, which gives Arti a directory authority list that cannot
  answer and expects `TorUnavailable` within 60 seconds.
- [ ] **Step 3: Implement `object.rs` and `path.rs`.** Plaintext is a 2-byte
  length, the text, then zeros, 14,952 bytes in all.
- [ ] **Step 4: Run** `cargo test --locked --test object --test path`. Expect all
  to pass.
- [ ] **Step 5: Check the shared database library.** In a temporary copy of the
  repository, add `arti-client` with this feature set to `apps/sessionctl` and run
  `cargo tree -i libsqlite3-sys`. Expect exactly one version, 0.40.0. Then enable
  the repository's own `rusqlite` features here and confirm that Arti starts.
- [ ] **Step 6: Implement `tor-time`.** Print seconds to a working Tor connection
  for 3 first starts with empty state and 5 later starts.
- [ ] **Step 7: Commit** as `test: add tor path and fixed-size object`.

### Task 3: SimpleX

**Consumes:** `Path`, `Address`, `LockedObject`, `TestError`.

**Produces:**

```rust
pub const SMP_VERSION: u16 = 19;
pub struct SmpServer { pub address: Address, pub identity: [u8; 32] }
pub struct SmpMailbox { /* recipient ID and keys; to_bytes, from_bytes */ }
pub struct SmpDropOff { pub server: SmpServer, pub sender_id: Vec<u8>, pub queue_key: [u8; 32] }
pub struct Received { pub id: Vec<u8>, pub object: LockedObject }
impl SmpConnection {
    pub async fn connect(path: &Path, server: &SmpServer) -> Result<Self, TestError>;
    pub async fn create(&mut self) -> Result<(SmpMailbox, SmpDropOff), TestError>;
    pub async fn drop_off(&mut self, to: &SmpDropOff, object: &LockedObject) -> Result<(), TestError>;
    pub async fn collect(&mut self, from: &SmpMailbox) -> Result<Option<Received>, TestError>;
    pub async fn confirm(&mut self, from: &SmpMailbox, id: &[u8]) -> Result<Option<Received>, TestError>;
    pub async fn close_mailbox(&mut self, from: &SmpMailbox) -> Result<(), TestError>;
}
```

Fixed choices: TLS 1.3 only, ChaCha20-Poly1305, X25519, ALPN `smp/1`, no
resumption, a chain of 2 to 4 certificates. Blocks are 16,384 bytes padded with
`#`. Commands are signed with Ed25519 over the session ID, a random 24-byte
correlation ID, the queue ID and the command. The queue is the "contact" kind.
Each drop-off uses the confirmation form with a new sender key, no
authorization and the `_` header.

- [ ] **Step 1: Write failing byte tests** in `tests/smp_wire.rs`.
  `new_command_bytes`: `NEW `, `2c` and the 44-byte Ed25519 key, `2c` and the
  44-byte X25519 key, then `0C1C00`. Key prefixes are
  `302a300506032b6570032100` and `302a300506032b656e032100`.
  `block_is_padded`: 16,384 bytes, a 2-byte length, then `#`.
  `drop_off_body_fits`: 15,992 bytes, under the limit of 16,048.
- [ ] **Step 2: Write failing server tests** in `tests/smp_server.rs`, on loopback:
  - `round_trip`: create, drop off, reconnect, collect the same bytes, confirm,
    then collect returns `None`.
  - `wrong_identity_is_refused`: one changed identity byte gives `Identity`.
  - `stranger_cannot_collect`: a mailbox with a different key is refused.
  - `visitor_cannot_lock_the_card_mailbox`: a sender's `SKEY` is refused, and
    another sender can still drop off.
  - `full_mailbox_says_full`: keep dropping off until refused, at most 200 times.
    Expect `Full`. Record the count.
  - `closed_mailbox_is_gone`: after closing, a drop-off is refused.
  - `lost_connection_is_uncertain`: a local proxy cuts the connection after the
    send. Expect `Uncertain`.
- [ ] **Step 3: Implement `wire.rs` and `client.rs`.** The specification calls the
  identity a hash of the certificate in one place and of its public key block in
  another. Compute both, use the one that equals the server's `fingerprint`
  file, and record which.
- [ ] **Step 4: Run** `cargo test --locked --test smp_wire --test smp_server`.
  Expect all to pass.
- [ ] **Step 5: Test the other certificate type.** Create a second server with
  `smp-server init --sign-algorithm ED448` and try to connect. Record the result.
  rustls 0.23.49 names Ed448 but we found no code in it that checks one.
- [ ] **Step 6: Record the missing check.** SimpleX clients should compare the
  session ID with TLS "tls-unique". rustls does not expose that value. Add this to
  [mailbox lessons](../MAILBOX_LESSONS.md) with the options: another TLS library,
  a change to rustls, or accepting it and saying so.
- [ ] **Step 7: Commit** as `test: exchange a locked message through simplex`.

### Task 4: Nostr

**Consumes:** `Path`, `Address`, `LockedObject`, `TestError`.

**Produces:**

```rust
pub struct RelayMailbox { pub relay: Address, pub keys: nostr::Keys }
pub enum Asked { Accepted, Refused(String), NoAnswer }
impl RelayConnection {
    pub async fn connect(path: &Path, relay: &Address) -> Result<Self, TestError>;
    pub async fn drop_off(&mut self, to: &nostr::PublicKey, object: &LockedObject, expires: u64) -> Result<nostr::EventId, TestError>;
    pub async fn collect(&mut self, as_key: Option<&nostr::Keys>, mailbox: &nostr::PublicKey) -> Result<Vec<(nostr::EventId, LockedObject)>, TestError>;
    pub async fn ask_to_delete(&mut self, as_key: &nostr::Keys, ids: &[nostr::EventId]) -> Result<Asked, TestError>;
    pub async fn ask_to_erase_mailbox(&mut self, as_key: &nostr::Keys) -> Result<Asked, TestError>;
}
```

Fixed choices: kind 1059, a new signing key for every message, a `p` tag for the
mailbox and an `expiration` tag. Content is NIP-44 version 2 encryption of the
base64 object, so it looks like an ordinary wrapped message. Round `created_at`
down to the hour. Log in only with the mailbox's own key.

- [ ] **Step 1: Write failing tests** in `tests/nostr_relay.rs`, on loopback:
  - `round_trip`: the same 15,000 bytes come back after reconnecting.
  - `strangers_see_nothing`: reading with no login, and with another key, returns
    no messages. Ask by mailbox, by kind and by event ID.
  - `refusal_is_reported`: a message over the relay's limit gives `Refused`.
  - `foreign_or_changed_messages_are_ignored`: a fake relay returns one message
    for another mailbox, one with a changed byte and one valid message. Only the
    valid one comes back.
  - `lost_connection_is_uncertain`: as in task 3.
  - `delete_requests_are_reported_honestly`: ask to delete one message and to
    erase the mailbox. Then check whether each is still served. The test records
    what happened and fails only if `Asked` disagrees with the relay's answer.
- [ ] **Step 2: Implement `relay.rs`** using `nostr` for messages and
  `tokio_tungstenite::client_async` over the stream from `Path::open`.
- [ ] **Step 3: Run** `cargo test --locked --test nostr_relay`. Expect all to pass.
- [ ] **Step 4: Commit** as `test: exchange a locked message through nostr`.

### Task 5: Someone who is offline, over Tor

**Consumes:** everything above. Mailbox files under `target/` hold test keys only.

- [ ] **Step 1: Write `tests/offline.rs`,** ignored by default. For each network,
  run three separate processes: `new-mailbox` and exit, `drop` and exit, wait 60
  seconds, then `collect`. Expect the same text and 15,000 identical bytes. Use
  the same locked object for both networks.
- [ ] **Step 2: Watch the connections.** While each process runs, sample its open
  sockets twice a second with `lsof -nP -a -p <pid> -i`. Fail if it connects to
  either loopback server port. Save the addresses it did use. This is a check for
  mistakes, not a packet capture.
- [ ] **Step 3: Stop Tor during a run.** Stop the test Tor container after the
  connection opens. Expect `Uncertain` or `Closed`, and no other connection.
- [ ] **Step 4: Run** `cargo test --locked --test offline -- --ignored`. Record the
  time for each step in 5 runs for each network. Report the middle and slowest.
- [ ] **Step 5: Commit** as `test: leave a message for an offline reader over tor`.

### Task 6: Decide

**Files:** create `docs/evidence/private-mailbox-test.md`. Modify
`docs/MAILBOX_LESSONS.md`, `docs/plans/PUBLIC_CARD_CHAT.md`, `docs/README.md`.

- [ ] **Step 1: Write the evidence page:** revision, computer, image digests,
  commands, every result, and what was not tested.
- [ ] **Step 2: Answer each question:**

| Question | If yes | If no |
| --- | --- | --- |
| Does the message reach an offline reader through both? | Go on to part 3 | Fix or replace that network first |
| Do 15,000 bytes fit both? | Keep the size | Use the largest that fits both |
| Is a later Tor start under 30 seconds, and a first start under 90? | Keep Tor inside the app | Show progress, and look at a background helper |
| Does the relay hide a mailbox from strangers? | Keep Nostr's rule | Nostr cannot hold a card's mailbox |
| Can Tor and our storage share one database library? | One program | Two programs, or change versions |
| Which networks must an app support? | Both pass: the owner decides whether every app must support both | One fails: only the other can be required |
| Can we connect to an Ed448 server? | Nothing | Refuse those servers with a clear message, or use another TLS library |

- [ ] **Step 3: See which public relays limit reading.** Read only the public
  information page (NIP-11) of 30 well-known relays. Send no message and open no
  mailbox. Record how many say that they require a login to read. A page is a
  claim, not a test.
- [ ] **Step 4: Update mailbox lessons.** Change "Read" to "Tested" where we ran
  it. Add every surprise.
- [ ] **Step 5: Check.** Run `node scripts/check-repository.mjs`. Run
  `servers/down.sh` and confirm that no test container or volume remains.
- [ ] **Step 6: Commit** as `docs: record private mailbox test results`.

## What this does not show

- That public servers or relays behave like ours
- That anyone is anonymous, or that a server really deletes
- Anything about cards, joining or MLS. Those are in the formats plan.
- Windows or Linux clients. The real parts must cover them.

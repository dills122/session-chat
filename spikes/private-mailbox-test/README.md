# Private mailbox test

A throwaway test of leaving a locked message for someone who is offline. It is
never shipped, and no Session Chat crate uses it. Use invented data only. Send
nothing to a public SimpleX server or Nostr relay.

## Test servers

You need Docker, `curl` and `jq`.

    servers/up.sh
    servers/down.sh

`up.sh` starts a SimpleX server, a Nostr relay and Tor, then writes their
addresses to `target/servers.json`. Starting them publishes two temporary onion
addresses on the public Tor network, which can take a few minutes.

`down.sh` stops them and erases their data, including the onion keys. The next
start makes new addresses.

A NIP-42 client must name the relay `ws://relay.example/`, however it connects.

## Tests

    cargo test --locked

Start the servers first: the SimpleX and Nostr tests use our own servers. These tests
stay on this computer.

To see what our relay does when it is asked to delete a message or a mailbox:

    cargo test --locked --test nostr_relay delete_requests -- --nocapture

Three more tests use the public Tor network, so they run only when asked. They try
to reach our own relay, and one random address that nobody runs. They can take a
few minutes.

    cargo test --locked --test path -- --ignored

Two tests leave a message for somebody who is offline, over the public Tor network and
through both of our servers. Every step is a program of its own, and none runs at the
same time as the other person's.

    cargo test --locked --test offline -- --ignored --nocapture

- The first makes 5 visits and prints how long each step took. It takes 10 to 15 minutes.
- The second stops our Tor container for some minutes while a message is on its way, then
  starts it again. If you end it by force, start the container yourself:
  `docker compose --project-name session-chat-mailbox-test start tor`.
- Both watch the connections of our program with `lsof`, twice a second. They fail if one
  goes to our servers without Tor, or to an address that is no Tor relay. A connection
  that lasts less than half a second can be missed.
- The addresses go to `target/tmp/offline/addresses.txt`. They show which Tor relays this
  computer uses, so do not publish them.

One test shows that our relay ignores its own puzzle setting, and one measures what the
puzzle would cost. They use a relay of their own. From `servers`:

    docker compose --file puzzle.yaml up --detach
    cargo test --locked --release --test nostr_puzzle -- --ignored --nocapture
    docker compose --file puzzle.yaml down --volumes

One test floods our SimpleX server for about half a minute, with and without a small
program that empties the public mailbox:

    cargo test --locked --release --test smp_flood -- --ignored --nocapture

Add `--release` after `cargo test` for times that are closer to a real app.

## Commands

    cargo run --locked --release -- new-mailbox simplex target/owner
    cargo run --locked --release -- drop simplex <card> <locked message> <empty folder for Tor>
    cargo run --locked --release -- collect simplex target/owner
    cargo run --locked --release -- limits

- `new-mailbox` makes a mailbox on our server, or `nostr` in place of `simplex`. The folder
  must be in `target/`, because it holds the secret keys. A Nostr mailbox is only a key, so
  making one contacts nobody and does not start Tor.
- `drop` is the visitor. It gets the public file `simplex.card` and a locked message of
  15,000 bytes, and nothing secret. No command locks a message: the test does that with
  `reader.public`.
- `collect` saves each message in the owner's folder, and only then confirms it to the
  SimpleX server, which deletes it. If it stops between the two, the message comes twice.
  A Nostr relay keeps its messages until they expire, in one to two hours.
- `limits` finds the largest message that each server takes. It uses this computer only.

Two flags exist only in the program that `cargo test` builds: `--loopback-for-test` and
`--wait-before-send-for-test`.

To see how long Tor takes to start and to reach our relay:

    cargo run --locked --release -- tor-time

It makes 3 starts with an empty folder and 5 with a used one, and can take
several minutes. Everything that Tor saves goes in `target/`. The connection time
is the real measure. On a later start, "ready" only means that the saved directory
was loaded, without contacting anyone. Later starts run in the same process.

To see how often a connection to that relay is slow or fails, in 40 tries:

    cargo run --locked --release -- tor-open

The first build is slow because it compiles SQLCipher and OpenSSL, which need
Perl. Never run `cargo clean` while the servers are up. It deletes
`target/servers.json`.

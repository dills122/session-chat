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

To see how long Tor takes to start and to reach that relay:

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

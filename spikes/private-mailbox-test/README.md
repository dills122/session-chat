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

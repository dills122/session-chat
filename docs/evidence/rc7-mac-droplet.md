# RC7 chat and Fast adapter results

**All six live runs passed on 2026-12-24 UTC.** An Apple silicon Mac
and Ubuntu 24.04 x64 Droplets in NYC3 used public Iroh N0. All four
[RC7 downloads](https://github.com/dills122/session-chat/releases/tag/v0.1.0-rc.7)
matched the ZIP and executable hashes for
[`1d84798c9dcd98a98d9279019a7cac610fef4ffd`](https://github.com/dills122/session-chat/actions/runs/51644558749).
The [runner](../../infra/do-smoke/README.md) used one temporary Droplet
per tool. Each row below represents two separate runs.

| Scenario | Mac hosts, Linux joins | Linux hosts, Mac joins |
| --- | --- | --- |
| Chat, guest quits | Pass | Pass |
| Fast `auto`, joiner path | Pass · relay → direct | Pass · relay → direct |
| Fast `relay-only`, joiner path | Pass · relay → relay | Pass · relay → relay |

## Chat

`--live-chat` drove both terminals through the menu. The guest supplied
only the path to a fresh signed invitation. The driver compared codes
before typing `/approve`, checked two members with `/status` and verified
messages in both directions. After the guest typed `/quit`, both clients
returned to the menu, exited cleanly on **Q** and removed session files.
The driver launched new processes for the reverse direction.

## Fast adapter

`--live` checked both loopbacks, then imported a fresh mailbox authority
per run. Both peers completed and the joiner reported
`contract=connected-delivery-v1` and `byte_identity=pass` each time.
Every host initially reported relay. The table shows the joiner's initial
and final observations. All relay-only observations reported
`direct_available=false`. These snapshots cannot establish the route of
each message or the route used by interactive chat.

Both runners exited successfully after teardown. A separate DigitalOcean
API check found zero matching Droplets and zero matching firewalls.

## Limits and follow-up

- The [master gate](https://github.com/dills122/session-chat/actions/runs/51644558848)
  remained red at publication. GitHub could not allocate the required macOS
  Rust and L2 jobs in three attempts. Local Mac suites passed, as did
  Windows and Linux CI, CodeQL and all six builds. Hosted Mac recovery
  attestation remains outstanding.
- Windows, Explorer and human trust decisions were outside these runs.
  When available, [try chat](../../apps/sessionctl/TERMINAL_BUILD.md) with
  Windows and Mac, compare codes independently, then swap roles from the
  same menus with a fresh invitation. Check that Explorer stays open after
  Windows removes its invitation. Record these observations separately.
- Chat closure does not exercise MLS removal. Offline delivery and client
  recovery are still [open work](transport-iroh-fast.md#open-task-10-evidence).
  See the [subsequent RC8 results](rc8-mac-droplet.md).

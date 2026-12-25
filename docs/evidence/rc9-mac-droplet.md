# RC9 Chat and Fast adapter results

**All six standard runs and two extra conversations passed on 2026-12-25
UTC.** An Apple silicon Mac and Ubuntu 24.04 x64 Droplets in NYC3 took
turns hosting over public Iroh N0.

| Scenario | Mac hosts, Linux joins | Linux hosts, Mac joins |
| --- | --- | --- |
| Chat via menu | Pass | Pass |
| Fast `auto`, joiner path | Pass · relay → direct | Pass · relay → direct |
| Fast `relay-only`, joiner path | Pass · relay → relay | Pass · relay → relay |
| Extra Chat via `open` with replacement and comparison | Pass | Pass |

## Chat

The [standard runner](../../infra/do-smoke/README.md) transferred a fresh
signed invitation over pinned SSH in each direction. The guest chose **J**.
The driver compared codes before host `/approve`, checked two members with
`/status` on both terminals and exchanged messages both ways. After guest
`/quit`, both clients returned to the menu, exited and removed session files.

### Extra RC9 conversations

A temporary driver extension ran two more conversations on the Chat
Droplet. The committed runner does not include these steps.

1. Each menu host used `/new`. The host ID and file path changed. The Mac
   removed the old file and the Linux host had only one session directory
   left. `/invite` showed the replacement path and 1–300 seconds remaining.
2. Each guest opened the replacement with `open <file>` and confirmed with
   `/join`. Both codes matched. A host `/new` during approval left the same
   request pending.
3. The driver sent `/verify` twice on each terminal. Both showed the original
   code and the warning that guest identity was unverified. The host
   countdown decreased. Neither client reported a connection before
   the host sent `/approve`.
4. Both clients reported two members. Linux, once in each role, warned and
   discarded a 1,025-byte line ending in `/quit`. The next message and reply
   arrived. Guest `/quit` closed both sessions and cleanup passed.

## Fast adapter

Both loopbacks passed. All four live runs used fresh mailbox authorities.
Both peers completed each run. Each joiner reported
`contract=connected-delivery-v1` and `byte_identity=pass`. Hosts initially
reported relay. Every relay-only observation showed `direct_available=false`.
These snapshots do not identify the path of each message or the Chat route.

## Builds, cleanup and limits

The four [RC9 downloads](https://github.com/dills122/session-chat/releases/tag/v0.1.0-rc.9)
matched the ZIP and executable SHA-256 records for
[`2620094fffb72640aa4334c729ea6ae4e9b2c47b`](https://github.com/dills122/session-chat/commit/2620094fffb72640aa4334c729ea6ae4e9b2c47b).
[Packaging](https://github.com/dills122/session-chat/actions/runs/51714590523)
and [CodeQL](https://github.com/dills122/session-chat/actions/runs/51714589856)
passed there. A [site-only change](https://github.com/dills122/session-chat/compare/2620094...bbfb245)
superseded the pending CI retry. [Master CI](https://github.com/dills122/session-chat/actions/runs/51718069992)
passed at `bbfb245` with the same application, dependencies and build scripts.

Both runners exited successfully. DigitalOcean reported zero matching
Droplets and firewalls after teardown. Each tool used one Droplet.

The driver controlled both terminals. These runs did not try joining with
a retired copy, force a cleanup failure, exercise Windows or Explorer,
test long Mac pastes or measure human trust decisions. Local close does
not prove MLS removal or erase scrollback. The [GitHub example](../adr/0039-preview-github-targeting-offline.md)
stayed offline. See [open transport work](transport-iroh-fast.md#open-task-10-evidence)
and the [product queue](../ROADMAP_V2.md#build-queue).

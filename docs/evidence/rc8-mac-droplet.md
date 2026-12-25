# RC8 chat and Fast adapter results

**All six standard runs and two extra Chat conversations passed on
2026-12-25 UTC.** An Apple silicon Mac and Ubuntu 24.04 x64 Droplets in
NYC3 used public Iroh N0. Both tools used the [published RC8 builds](https://github.com/dills122/session-chat/releases/tag/v0.1.0-rc.8)
at `835e4d4a113386d1044862d2369d0811b5ea54c9`. The four ZIP and executable
hashes matched the [build records](https://github.com/dills122/session-chat/actions/runs/51673925344).
[Master CI](https://github.com/dills122/session-chat/actions/runs/51673925293)
and [CodeQL](https://github.com/dills122/session-chat/actions/runs/51673924527) passed.

| Scenario | Mac hosts, Linux joins | Linux hosts, Mac joins |
| --- | --- | --- |
| Chat via menu | Pass | Pass |
| Fast `auto`, joiner path | Pass · relay → direct | Pass · relay → direct |
| Fast `relay-only`, joiner path | Pass · relay → relay | Pass · relay → relay |
| Extra Chat via `open` | Pass | Pass |

## Chat

The [standard runner](../../infra/do-smoke/README.md) transferred a fresh
signed invitation in each direction. The guest joined from the menu. The
driver compared codes before `/approve`, checked two members with `/status`
and exchanged messages both ways. After guest `/quit`, both clients
returned to the menu, exited cleanly and removed session files.

### Extra RC8 conversations

A temporary extension ran two more conversations on the same Chat Droplet.
These checks are outside the committed runner.

- Both hosts used `/invite` and saw the original path and 1–300 seconds left.
- Both guests used `open <file>` and confirmed with `/join`. The driver
  compared codes before host approval.
- Linux, once as guest and once as host, rejected a 1,025-byte line ending
  in `/quit` with a length warning. The next message reached the Mac,
  the reply reached Linux and both clients closed normally.

## Fast adapter

Both loopbacks passed. Each live run imported a fresh mailbox authority.
Both peers completed and the joiner reported `contract=connected-delivery-v1`
and `byte_identity=pass`. Every host initially reported relay. The table
shows the joiner's initial and final observations. Every relay-only snapshot
reported `direct_available=false`. These observations cannot establish the
route of each message or the path used by Chat.

## Cleanup and limits

Each tool used one disposable Droplet. Both runners exited successfully.
DigitalOcean API checks found zero matching Droplets or firewalls after
teardown. Windows and Explorer, human trust decisions and oversized input
on macOS remain untested in these runs. Chat closure does not exercise MLS
removal. See [remaining transport work](transport-iroh-fast.md#open-task-10-evidence),
[subsequent RC9 results](rc9-mac-droplet.md) and the [product queue](../ROADMAP_V2.md#build-queue).

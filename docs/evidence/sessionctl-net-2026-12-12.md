# Two-computer internet check on macOS and Windows

**Passed on 2026-12-12.** Two physical computers completed the scripted
`sessionctl-net` exchange over the internet using Iroh FastV1 with public N0
services. Each computer hosted one successful run. Both peers reported
`status=complete` in each run.

| Host | Joiner | Mac terminal | Windows operator confirmation |
| --- | --- | --- | --- |
| Windows | macOS | Joiner passed and exited 0 | Host passed |
| macOS | Windows | Host passed and exited 0 | Joiner passed |

The Mac ran macOS arm64 with Rust 1.97.1. Its checkout was at
[`0091d8c`](https://github.com/dills122/session-chat/commit/0091d8c3e63db9bc9d2b8c38c523b4bb98ef516b)
with a local change to `AGENTS.md`. The Windows operator confirmed both
results. The Windows build revision and terminal logs were not captured.

## What passed

Each run used a fresh invitation transferred separately from the Iroh link.
The [scripted exchange](../../apps/sessionctl/README.md) covered a protected
join, MLS Welcome, one fixed application message in each direction, a path
update to epoch 2, removal, and rejection after removal.

The following excerpts preserve the Mac terminal results. They omit endpoint
IDs, local paths, and invitation material.

### Windows host, macOS joiner

```text
mode=network-join
profile=fast-v1
metadata=peer-or-relay-addresses-timing-volume
status=connected
role=bob
result=pass
joined_epoch=1
messages=1
updated_epoch=2
removal=enforced
post_removal=rejected
mode=network-join
status=complete
```

### macOS host, Windows joiner

```text
role=alice-init
result=pass
role=alice-resume
result=pass
messages=1
updated_epoch=2
removal=enforced
mode=network-host
status=complete
```

## Scope

This manual check establishes that the two machines completed the scripted
flow in both roles. An earlier Mac join attempt could not read the downloaded
invitation, and the operator stopped an earlier Mac host before a join.
The table records the completed runs only.

The network topology and selected data path were not measured. The results
leave direct versus relay routing, NAT traversal, route changes, and outage
recovery unverified. The separate [Fast adapter evidence](transport-iroh-fast.md)
still requires its own two-computer `sessionctl-fast-adapter` runs. This check
does not establish interactive chat, offline delivery, or production readiness.

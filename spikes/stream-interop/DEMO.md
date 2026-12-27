# Combined local demonstration

One command runs the original and independent local stream programs together
from this repository. It is laboratory work on one computer with synthetic data.
Nothing here is adopted, and
[ADR 0040](../../docs/adr/0040-require-a-complete-profile-for-interoperability.md)
stays proposed.

## Run it

From the repository root, with Node, the pinned Rust toolchain and the locked
dependencies already available:

```sh
node spikes/stream-interop/demo.mjs
```

It builds the real programs from this checkout, then runs them through the
[launcher](README.md) and stops at the first failure. For each
[combination](#combinations) it does:

1. `--test all`: two normal runs around eight refusal cases
2. `--test guest-trailing-byte`
3. One [dialogue](README.md#dialogue-script) with each side closing first

It also gives the launcher four wrong file pairs, which must be refused. Every
run starts fresh processes and a fresh session.

| Option | Effect |
| --- | --- |
| `--rounds N` | Rounds in each dialogue, one digit from 1 to 8. The default is 3. |
| `--help` | Shows the usage and does nothing else |

| Exit | Meaning |
| ---: | --- |
| 0 | Every listed step gave its expected result |
| 1 | A build or step failed, or a time limit passed |
| 2 | Wrong options. Nothing was started. |

The command writes only normal Cargo build output. It never fetches: every build
uses `--locked --offline -j 2`. If a dependency is missing, fetch it yourself.
Only these commands use the network:

```sh
cargo fetch --locked
cargo fetch --locked --manifest-path spikes/stream-guest/Cargo.toml
cargo fetch --locked --manifest-path spikes/stream-host/Cargo.toml
```

Builds may take up to 30 minutes in total and all runs up to five. The command
takes no message text and shows only Cargo's output, the launcher's status lines
and the SHA-256 of each program. A normal step needs exit 0. Each wrong file
pair needs both exit 1 and the exact `FAILED before launch` line for that mode
and reason. A failure after launch also gives exit 1 and fails the demo.

Check the command itself. This builds nothing and starts none of the programs:

```sh
node --test spikes/stream-interop/demo.test.mjs
```

To run single cases, build with the commands in the [launcher's](README.md#running-it),
[host's](../stream-host/README.md#build-and-run) and
[guest's](../stream-guest/README.md#build-and-run) pages, then call the launcher.

The [public examples](../../docs/specs/fixtures/local-stream-v1/README.md) have
their own offline check. It starts none of these programs:

```sh
node docs/specs/fixtures/local-stream-v1/check.mjs
```

## Combinations

| Host | Guest | Launcher mode |
| --- | --- | --- |
| Original | Original | `self-control`, one program in both roles. **Control only.** |
| Original | Independent | `pair` |
| Independent | Original | `reverse` |
| Independent | Independent | `pair` |

| Part | Exact source |
| --- | --- |
| Base: the independent guest and launcher from pull request #527 | `76d1398`, in `master` as the squashed commit `488eed7` with the same files |
| Original client's [dialogue](../../apps/sessionctl/README.md#dialogue-script) | `2de11f6`, with status 1 for a broken child or late result from `d22e375` and `061fbbc` |
| Independent guest's [dialogue](../stream-guest/README.md#dialogue-extension) | `63ae369`, source `114d784`. Status 20 comes with the base. |
| Launcher program | `8ffa6d4`, with the fault delivery and refusal limit from the base, later records up to `64af4bb` and the missing finish fix in `6b2dfaf` |
| Public examples, net files only | `75f5ae6` |
| [Independent host](../stream-host/README.md) with its [dialogue](../stream-host/README.md#dialogue-script) | `4c2b751`, source `dc41004`, with [status 1](../stream-host/README.md#exit-status) from `1b62fdc` and `b98e865` and the close deadline fix in `6b2dfaf` |

These IDs, and those in the records below, name the authors' commits. The history
of `488eed7` contains none of the others. The branch that adds this page keeps them,
except `75f5ae6`: only its final files were taken. If that branch is squashed too,
`master` will not have them either.

## Evidence

All records are from 2026-12-27 on macOS arm64 with Rust 1.97.1 and Node 22.23.4.
Builds reused this checkout's own Cargo output. The first record is the current one.
Each later one belongs to its own commit and builds.

### Current record, at `6b2dfaf`

The host starts its five seconds before protecting its own close. If the host
omits its finish marker, the launcher releases the waiting guest relay before
joining it. The demo now checks the reason for each wrong file pair and stops
on a Cargo error without starting a second Cargo process.

All eight lengths passed all 20 steps with the same four files.

| Program | SHA-256 starts with |
| --- | --- |
| Launcher | `0f89589e3fefbb52` |
| Original | `a58a9e0f5b9dab24` |
| Independent host | `ced41897d0cf38d0` |
| Independent guest | `dcc215aed438889a` |

All 64 dialogues completed, including 16 one-program controls. All 288 refusal
cases ended as expected, including 32 without permission. All 32 wrong file
pairs gave their expected pre-launch result. Earlier demo runs checked only
exit 1 for those pairs, which by itself cannot show when the failure happened.
The broken programs from the earlier records were not rerun for this build.

### Exit cutoff, at `2bf9eaa`

This adds `2d7cfb5`, in which the launcher reads the clock after it sees each exit. An
exit seen at or after a limit now always fails, in every role check, case and dialogue.
Before, one seen just after the limit could still count. Only the launcher changed.
All eight runs used the same four files:

| Program | SHA-256 starts with |
| --- | --- |
| Launcher | `bc58a2629e1dd1b2` |
| Original | `afda0c08e27e7c87` |
| Independent host | `e85850c9f5a9cb97` |
| Independent guest | `de259ed5a1ad074c` |

**Successful conversations.** From one clean checkout, one run of the command for each
length from 1 to 8 passed all 20 steps: **64 of 64 dialogues**, 16 of them in the
one-program control.

**Expected refusals.** In those same runs, all 288 refusal cases ended as expected
within the 3-second limit, 32 of them without permission. All 32 wrong file pairs
gave exit 1.

The launcher's own tests cover the new cutoff with a child that has already ended and a
limit that has passed. The broken programs below were not run with this launcher.

**Later test change.** `76d1398` changes only the launcher's process tests, so the
four programs and these results stay as they are. The tests now write every stub file
before they start any child, because a CI run on Linux could not start some of them.
They also start both late stubs directly, to show the system's error if that fails.
The cause is likely but not confirmed. The changed tests pass on macOS, where the
failure was never seen, and were not run on Linux for this record. They passed in
that pull request's Linux and Windows CI jobs.

### Reader fix and broken programs, at `449ed28`

This adds `799084e`, in which the independent guest reports a lost reader thread as
status 20. All runs below used these four files, or scratch copies of the same sources
with one failure built in. The host has the same source as at `2bf9eaa`, but a later
build linked it again and changed its hash:

| Program | SHA-256 starts with |
| --- | --- |
| Launcher | `bd71d8c7f28aaa53` |
| Original | `afda0c08e27e7c87` |
| Independent host | `b9d23af8e81a6c08` |
| Independent guest | `de259ed5a1ad074c` |

**Successful conversations.** From one clean checkout, one run of the command for each
length from 1 to 8 passed all 20 steps. Every combination completed every length with
each closer: **64 of 64 dialogues**, 16 of them in the one-program control.

**Expected refusals.** In those same eight runs, all 288 refusal cases ended as
expected within the 3-second limit, 32 of them without permission. All 32 wrong
file pairs gave exit 1.

**Broken programs.** The [54 runs described below](#broken-runs-and-undelivered-faults-at-061fbbc)
were repeated with new builds. **None was accepted**, and all normal controls passed.
That closes the reader fault. The same failure in the guest from `5f7d724` still passes
`damaged-welcome` with either host, so the failure really happens. Nine of the 54, the
stalls and the late refusal, now end at the launcher's 3-second limit. This repeat
therefore says nothing about the status that those programs would have given.

### Late refusals, at `af4e3b5`

From `5f7d724`, the launcher fails a refusal case unless both children end within
[3 seconds](README.md#limits). Scratch copies of the three programs did everything
correctly but exited 4 seconds late. One child was late in each run, or both in the
one-program control:

| Run, over all seven placements of the late program | Previous launcher | This launcher |
| --- | ---: | ---: |
| The nine refusal cases | 63 of 63 accepted | 0 of 63 accepted |
| A normal run and an eight-round dialogue with each closer | Not run | 21 of 21 completed |

With the unbroken programs, all 36 refusal runs passed, each in half a second or
less. The command passed all 20 steps with 3 rounds. The broken runs below were not
repeated at this commit.

| Program | SHA-256 starts with |
| --- | --- |
| Launcher | `bd71d8c7f28aaa53` |
| Original | `afda0c08e27e7c87` |
| Independent host | `b9d23af8e81a6c08` |
| Independent guest | `960af33f3d631443` |

### Broken runs and undelivered faults, at `061fbbc`

This adds the review fixes from `b4edf34` and counts a late refusal by the host or
the original as broken. Failures were again built into scratch copies, one per
program file. The same 54 runs used complete builds of `3abc98e` and `061fbbc`,
each with its own launcher:

| Broken program | Runs | Accepted at `3abc98e` | Accepted at `061fbbc` |
| --- | ---: | ---: | ---: |
| Independent host, with either guest | 26 | 4 | 0 |
| Independent guest, with either host | 18 | 14 | **2** |
| Original, in both roles or either one | 10 | 2 | 0 |

They cover a panic in each phase, a dead reader or approval thread, an abort by
signal, a stall, a host refusal after its 14-second limit, a committed host that
sends no Welcome and a guest that ignores a damaged invitation. All four normal
combinations passed every case at both commits.

Both accepted runs were one fault, fixed since in `db771f1`. If the independent
guest's reader thread died while it waited for the Welcome, the guest exited with 11,
so `damaged-welcome` passed without a real refusal.

The unbroken programs then passed all 20 steps with 3 and with 8 rounds:

| Program | SHA-256 starts with |
| --- | --- |
| Launcher | `7bf730e399abf5f1` |
| Original | `afda0c08e27e7c87` |
| Independent host | `b9d23af8e81a6c08` |
| Independent guest | `9033ddebc151939a` |

### A broken child is not a refusal, at `d22e375`

Before this, a child that crashed could pass a refusal case, because its exit
status named only the phase. Failures were built into scratch copies of the
original and the independent host, one per copy, and run with the launcher below:

| Broken program | Cases | Accepted before | Accepted after |
| --- | ---: | ---: | ---: |
| Independent host, original or independent guest: a panic in each phase, a dead reader, a stall to its 14-second limit or beyond | 22 | 18 | 0 |
| Original in both roles: a panic, a dead reader or approval thread | 4 | 2 | 0 |
| Original as the guest: a reader that dies on a good frame | 3 | 1 | 0 |

One more guest case, a reader that dies on a truncated Welcome, was run only after
the change and fails as it should. The copies are not kept. The [host's](../stream-host/tests/process.rs)
and [original's](../../apps/sessionctl/examples/local_stream/client.rs) own tests keep the rule.

The unbroken programs then passed all 20 steps with 3 and with 8 rounds. The
launcher and guest files are the ones listed below. The other two are new:
original `96a10550a3757b2e`, independent host `ac9c2ca5c9e0f775`.

This record does not cover the independent guest or the launcher's own checks.

### Earlier builds

The two records below used the same four files:

| Program | SHA-256 starts with |
| --- | --- |
| Launcher | `b6fe02f314e76746` |
| Original | `9d4a1b4a1dd53152` |
| Independent host | `b042d4b7e5fb608b` |
| Independent guest | `67021c44c402c958` |

### All eight lengths, at `1134cd5`

From a clean checkout, one run each, in this order:

```sh
for n in 1 2 3 4 5 6 7 8; do node spikes/stream-interop/demo.mjs --rounds "$n" || break; done
```

Each run passed all 20 steps, in 19 to 28 seconds with dependencies already built.
Every combination completed all eight lengths with each closer: **64 of 64
dialogues**, 16 of them in the one-program control. Beside them, all 32 sets of
ten cases passed and all 32 wrong file pairs gave exit 1.

### First integrated runs, at `635184e`

The command passed all 20 steps with 3, 1 and 8 rounds, one run each, which is
24 dialogues.

### What these do not show

The launcher's [own record](README.md#dialogue) of 64 dialogues is separate and used
earlier builds. No fault was made during a dialogue, no texts
crossed, and Linux and Windows were not run. Built-in failures cover chosen points,
not every way to fail. ADR 0040 stays proposed and
[#514](https://github.com/dills122/session-chat/issues/514) stays open.

## Limits

- The [launcher's](README.md#what-a-pass-means), [host's](../stream-host/README.md#not-covered)
  and [guest's](../stream-guest/README.md#known-limits) limits apply. Peer identity
  is unverified on both sides.
- The programs come from one project and share an MLS library, its provider and an
  Ed25519 library. Agreement says little about those.
- CI does not run this command or its self-tests, the independent host, the public
  examples or a dialogue between two programs. Its Rust checks run the original's own
  dialogues, with one program in both roles, and `pair --test all` with the original
  host and the independent guest.
- Nothing here covers a network, storage or recovery.

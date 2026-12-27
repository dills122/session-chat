# Combined local demonstration

One local checkout for running the original and independent local stream programs
together. Laboratory work with synthetic data. Nothing here is adopted or
published, and [ADR 0040](../../docs/adr/0040-require-a-complete-profile-for-interoperability.md)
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
and the SHA-256 of each program. It decides by exit status alone.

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
| Base: the original guest PR candidate, not merged or public, with its role check and CI steps | `30aee02` |
| Original client's [dialogue](../../apps/sessionctl/README.md#dialogue-script) | `2de11f6`, with status 1 for a broken child from `d22e375` |
| Independent guest's [dialogue](../stream-guest/README.md#dialogue-extension) | `63ae369`, source `114d784` |
| Launcher program | `8ffa6d4`, with later records up to `64af4bb` |
| Public examples, net files only | `75f5ae6` |
| [Independent host](../stream-host/README.md) with its [dialogue](../stream-host/README.md#dialogue-script) | `4c2b751`, source `dc41004`, with [status 1](../stream-host/README.md#exit-status) from `1b62fdc` |

These commit IDs exist only in local branches.

## Evidence

All records are from 2026-12-27 on macOS arm64 with Rust 1.97.1 and Node 22.23.4.
Builds reused this checkout's own Cargo output.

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

This does not cover the independent guest or the launcher's own checks. A guest
that breaks can still pass as one that did not join.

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
ten cases passed and all 32 wrong file pairs were refused.

### First integrated runs, at `635184e`

The command passed all 20 steps with 3, 1 and 8 rounds, one run each, which is
24 dialogues.

### What these do not show

The launcher's [own record](README.md#dialogue) of 64 dialogues is separate. It used
other builds of the same program sources. No fault was made during a dialogue, no texts
crossed, and Linux and Windows were not run.

## Limits

- The [launcher's](README.md#what-a-pass-means), [host's](../stream-host/README.md#not-covered)
  and [guest's](../stream-guest/README.md#known-limits) limits apply. Peer identity
  is unverified on both sides.
- The programs come from one project and share an MLS library, its provider and an
  Ed25519 library. Agreement says little about those.
- The Rust checks in CI do not run this command, the independent host or a dialogue.
- Nothing here covers a network, storage or recovery.

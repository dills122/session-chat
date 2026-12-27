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
| Original client's [dialogue](../../apps/sessionctl/README.md#dialogue-script) | `2de11f6` |
| Independent guest's [dialogue](../stream-guest/README.md#dialogue-extension) | `63ae369`, source `114d784` |
| Launcher program | `8ffa6d4`, with later records up to `64af4bb` |
| Public examples, net files only | `75f5ae6` |
| [Independent host](../stream-host/README.md) with its [dialogue](../stream-host/README.md#dialogue-script) | `4c2b751`, source `dc41004` |

These commit IDs exist only in local branches.

## Evidence

Run on 2026-12-27 on macOS arm64 with Rust 1.97.1 and Node 22.23.4, from a clean
checkout of `635184e`. Builds reused this checkout's own Cargo output.

| Program | SHA-256 starts with |
| --- | --- |
| Launcher | `b6fe02f314e76746` |
| Original | `9d4a1b4a1dd53152` |
| Independent host | `b042d4b7e5fb608b` |
| Independent guest | `67021c44c402c958` |

The command passed all 20 steps with 3, 1 and 8 rounds, one run each. All four
combinations therefore ran six dialogues here, **24 in total**, beside the original
script's cases. The three runs used the same four files.

The full set of 64 dialogues is a **separate** record in the [launcher's
evidence](README.md#dialogue). It used other builds of the same program sources and
was not repeated here.

## Limits

- The [launcher's](README.md#what-a-pass-means), [host's](../stream-host/README.md#not-covered)
  and [guest's](../stream-guest/README.md#known-limits) limits apply. Peer identity
  is unverified on both sides.
- The programs come from one project and share an MLS library, its provider and an
  Ed25519 library. Agreement says little about those.
- The Rust checks in CI do not run this command, the independent host or a dialogue.
- Nothing here covers a network, storage or recovery.

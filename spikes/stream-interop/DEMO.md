# Combined local demonstration

One local checkout for running the original and independent local stream programs
together. Laboratory work with synthetic data. Nothing here is adopted or
published, and [ADR 0040](../../docs/adr/0040-require-a-complete-profile-for-interoperability.md)
stays proposed.

## Run it

From any folder, with Node, the pinned Rust toolchain and the locked
dependencies already available:

```sh
node spikes/stream-interop/demo.mjs
```

It builds the real programs from this checkout, then runs them through the
[launcher](README.md) and stops at the first failure. For each
[combination](#status) it does:

1. `--test all`: two normal runs around eight refusal cases
2. `--test guest-trailing-byte`
3. One [dialogue](README.md#dialogue-script) with each side closing first, if both
   programs have it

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

## Status

All four host and guest combinations run the original script. **Only the two with
the original host run a dialogue.** The independent host does not have it yet.

| Host | Guest | Launcher mode | Original script | Dialogue |
| --- | --- | --- | --- | --- |
| Original | Original | `self-control`, one program in both roles | Yes | Yes |
| Original | Independent | `pair` | Yes | Yes |
| Independent | Original | `reverse` | Yes | Not yet |
| Independent | Independent | `pair` | Yes | Not yet |

| Part | Exact source |
| --- | --- |
| Base, with the published guest, role check and its CI steps | `86bea03` |
| Original client's [dialogue](../../apps/sessionctl/README.md#dialogue-script) | `2de11f6` |
| Independent guest's [dialogue](../stream-guest/README.md#dialogue-extension) | `63ae369` |
| Launcher with every mode and the dialogue | `1c792e4` |
| Public examples, net files only | `75f5ae6` |
| [Independent host](../stream-host/README.md), baseline | `ca2693f` |
| Independent host's dialogue, final guest | Not included |

These commit IDs exist only in local branches. The full 64-dialogue record belongs
to the [launcher's evidence](README.md#evidence), not to this command.

## Limits

- The [launcher's](README.md#what-a-pass-means), [host's](../stream-host/README.md#not-covered)
  and [guest's](../stream-guest/README.md#known-limits) limits apply. Peer identity
  is unverified on both sides.
- The programs come from one project and share an MLS library, its provider and an
  Ed25519 library. Agreement says little about those.
- The Rust checks in CI do not run this command, the independent host or a dialogue.
- Nothing here covers a network, storage or recovery.

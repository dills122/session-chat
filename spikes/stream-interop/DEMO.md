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
[launcher](README.md) and stops at the first failure. For each combination it does:

1. `--test all`: two normal runs around eight refusal cases
2. `--test guest-trailing-byte`
3. One [dialogue](README.md#dialogue-script) with each side closing first

It also gives the launcher two wrong file pairs, which must be refused. Every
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
uses `--locked --offline -j 2`. If a dependency is missing, run the two fetches in the
[guest's build steps](../stream-guest/README.md#build-and-run) yourself. They use
the network. Builds may take up to 30 minutes in total and all runs up to five.
It takes no message text and shows only Cargo's output, the launcher's status
lines and the SHA-256 of each program. It decides by exit status alone.

Check the command itself. This builds nothing and starts none of the programs:

```sh
node --test spikes/stream-interop/demo.test.mjs
```

To run single cases, build with the commands in the [launcher's
page](README.md#running-it) and the guest's page, then call the launcher.

The [public examples](../../docs/specs/fixtures/local-stream-v1/README.md) have
their own offline check. It starts none of these programs:

```sh
node docs/specs/fixtures/local-stream-v1/check.mjs
```

## Status

The goal is four host and guest combinations. **Two run today. The other
two wait for the independent host, so exit 0 does not yet cover all four.**

| Host | Guest | Launcher mode | In the command |
| --- | --- | --- | --- |
| Original | Original | `self-control`, one program in both roles | Yes |
| Original | Independent | `pair` | Yes |
| Independent | Original | `reverse` | Not yet |
| Independent | Independent | `pair` | Not yet |

| Part | Exact source |
| --- | --- |
| Base | `a79cd52` |
| Original client's [dialogue](../../apps/sessionctl/README.md#dialogue-script) | `2de11f6` |
| Independent guest's [dialogue](../stream-guest/README.md#dialogue-extension) | `63ae369` |
| Launcher with every mode and the dialogue | `1c792e4` |
| Public examples, net files only | `75f5ae6` |
| Independent host, final guest | Not included |

These commit IDs exist only in local branches. The full 64-dialogue record belongs
to the [launcher's evidence](README.md#evidence), not to this command.

## Limits

- The [launcher's](README.md#what-a-pass-means) and
  [guest's](../stream-guest/README.md#known-limits) limits apply. Peer identity
  is unverified on both sides.
- The programs come from one project and share an MLS library.
- Nothing here covers a network, storage or recovery.

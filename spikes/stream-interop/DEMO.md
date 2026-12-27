# Combined local demonstration

One local checkout for running the original and independent local stream programs
together. Laboratory work with synthetic data. Nothing here is adopted or
published, and [ADR 0040](../../docs/adr/0040-require-a-complete-profile-for-interoperability.md)
stays proposed.

## Status

The goal is four host and guest combinations, each with the original script and
with several rounds. **Stage 1 has two of the three clients and an earlier launcher.**

| Host | Guest | Original script | Dialogue |
| --- | --- | --- | --- |
| Original | Original | Original supervisor, launcher `self-control` | Original supervisor only |
| Original | Independent | Launcher `pair` | Not yet. The launcher cannot start it. |
| Independent | Original | Not yet. No independent host here. | Not yet |
| Independent | Independent | Not yet. No independent host here. | Not yet |

| Part | Exact source |
| --- | --- |
| Base, with the baseline guest and launcher | `a79cd52` |
| Original client's [dialogue](../../apps/sessionctl/README.md#dialogue-script) | `2de11f6` |
| Independent guest's [dialogue](../stream-guest/README.md#dialogue-extension) | `63ae369` |
| Independent host, dialogue launcher, public fixtures, final guest | Not included |

Each dialogue contract was committed before its source, and the merges keep
that history. These commit IDs exist only in local branches.

## Build

Run from the workspace root with the pinned dependencies already available. Each
program has its own lockfile and output folder. The root workspace does not
depend on either spike.

```sh
cargo build -j 2 --locked --offline -p sessionctl --example local_stream
cargo build -j 2 --locked --offline --manifest-path spikes/stream-guest/Cargo.toml
cargo build -j 2 --locked --offline --manifest-path spikes/stream-interop/Cargo.toml --target-dir target/stream-interop
```

## Run

```sh
HOST="$PWD/target/debug/examples/local_stream"
GUEST="$PWD/spikes/stream-guest/target/debug/stream-guest"
LAUNCHER="$PWD/target/stream-interop/debug/stream-interop"

"$HOST" --dialogue 3 host
"$HOST" --dialogue 3 guest
"$LAUNCHER" self-control "$HOST" --test all
"$LAUNCHER" pair "$HOST" "$GUEST" --test all
```

On Windows the three files end in `.exe`. Each command exits with 0 only if
every run in it passed. The first two use the original program in both roles, so
**they are not a two-program dialogue**. `--test all` includes the
[refusal cases](README.md#test-cases).

## Limits

- The [launcher's](README.md#what-a-pass-means) and
  [guest's](../stream-guest/README.md#known-limits) limits apply. Peer identity
  is unverified on both sides.
- The programs come from one project and share an MLS library.
- Nothing here covers a network, storage or recovery.

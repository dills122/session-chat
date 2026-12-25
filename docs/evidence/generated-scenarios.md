# Envelope encoding and sealed inbox discovery

Local macOS arm64 measurements on the changes based on `afc47f6`. The
[driver and replay instructions](../../fuzz/README.md#generated-scenarios)
use cargo-fuzz 0.13.2, nightly Rust `12c36e253`, stable Rust 1.97.1 and
Node 22.23.4. Each pair used a single instrumented binary, seed 20261225
and 30 seconds per start. A separate stable replay checked each retained
unit. These are samples with warm builds. Some runs overlapped locally.
They do not measure GitHub runner minutes.

## What the control added

The first envelope seed set contained five examples. The seeded corpus
and empty control each retained nine timestamp and payload-length width
pairs, with **only eight in common**. All 146 instrumented replay points
were shared. The control alone retained a two-byte expiry and a three-byte
byte-string header. The seeded run alone retained a nine-byte expiry and
a two-byte header. The existing deterministic envelope matrix already
covered both combinations. The gap was in the discovery seeds.

A test requiring every width pair failed with the original seeds. The
[expanded fixtures](../../fuzz/seeds/envelope_encoding.hex) now include
all 15, including expiry 24 and length 256 for the control-only case.
The fresh comparison below retained all 15 on the seeded side. No new
production defect was observed.

| Target and start | Executions | Retained | Outcomes | Run (s) | Replay (s) | Peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Envelope seeded | 151,039 | 73 | 15 | 31.50 | 0.18 | 455 |
| Envelope empty | 139,026 | 29 | 9 | 31.55 | 0.15 | 471 |
| Inbox seeded | 1,004,534 | 157 | 8 | 31.66 | 1.48 | 533 |
| Inbox empty | 954,848 | 174 | 8 | 32.46 | 0.18 | 538 |

The final envelope comparison shared 146 coverage points and nine pairs.
Both inbox runs shared 283 points and all eight observation categories.
Neither control added a unique point or outcome in these final comparisons.
Whole-binary coverage includes the harness and dependencies. The inbox
categories describe individual steps, so matching sets do not imply
identical histories. Control replay includes rereading the seeded corpus.
Coverage comparisons took 1.30 seconds and 1.35 seconds respectively.

## Retained value and limits

- A wrong-endian timestamp and a simulated double charge on retry both
  trip their intended assertions. Fixed tests also force exact capacity,
  an exact retry while full, an ID conflict, expiry and slot reuse.
- The envelope target varies typed fields and repeated payload patterns.
  The inbox target exercises a deterministic sealed model with virtual time.
  Neither exercises a live transport, durable storage or concurrent clients.
- An established storage-only PR budgets one 30-second run. Changes to the
  common envelope implementation budget two. Scheduled comparisons budget
  six runs across three targets. Setup, compilation, replay and comparison
  are additional. Measure hosted cost before increasing budgets.

## Local checks

With the matching nightly installed as `nightly` and cargo-fuzz on PATH,
run from the repository root.

```sh
cargo test -p session-protocol -p session-storage --all-features --locked --offline
cargo fmt --all --check
cargo fmt --manifest-path fuzz/Cargo.toml --check
cargo clippy --locked --offline --all-features --all-targets -p session-protocol -p session-storage -- -D warnings
cargo clippy --manifest-path fuzz/Cargo.toml --locked --offline --bins -- -D warnings
cargo deny --manifest-path fuzz/Cargo.toml --config deny.toml --all-features --frozen check
node --test fuzz/*.test.mjs
node scripts/check-repository.mjs
actionlint .github/workflows/invitation-fuzz.yml
FUZZ_TOOLCHAIN=nightly node fuzz/run.mjs --target envelope_encoding --seed 20261225 --seconds 30 --compare
FUZZ_TOOLCHAIN=nightly node fuzz/run.mjs --target inbox_history --seed 20261225 --seconds 30 --compare
```

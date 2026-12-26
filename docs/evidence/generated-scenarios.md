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

## Protected join values

Paired runs at 30 seconds per start, on macOS arm64 with the same tools.
The author reported the first on `284b919`. The other two ran offline after
integration, on the same patch and a busy machine, so do not compare speed.

| Seed | Start | Executions | Outcomes | Coverage points | Peak MiB |
| --- | --- | ---: | ---: | ---: | ---: |
| 20261225 | Seeded | 112,908 | 53 | 934 | 578 |
| 20261225 | Empty | 93,286 | 41 | 934 | 534 |
| 20261226 | Seeded | 117,014 | 53 | 934 | 565 |
| 20261226 | Empty | 79,060 | 37 | 925 | 508 |
| 20261227 | Seeded | 108,354 | 53 | 934 | 556 |
| 20261227 | Empty | 41,374 | 39 | 925 | 529 |

The seeds reached all 53 required outcomes each time. No empty start added
an outcome or a coverage point. The last two empty starts did reach 15 and 13
neighbouring pairs that their seeded runs missed. Five appeared in both:

- One-byte endpoint expiry before a two or three-byte request expiry, next to
  a matching issue time. The fixed time-width matrix already covers these.
- An earlier one-byte endpoint expiry followed by a two or three-byte package
  length, and an empty package beside a short ciphertext. All behaved as the
  contract says and add no new rule.

None was added as a seed. Earlier development pairs on a smaller corpus found
two recurring combinations, which the suite keeps as seeds with a
[named test](../../crates/session-protocol/tests/join_wire.rs). These are samples,
not an exhaustive search of combinations. The target checks serialization.
Its ciphertext is filler, so it says nothing about encryption or admission.

```sh
RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true FUZZ_TOOLCHAIN=nightly node fuzz/run.mjs --target join_wire --seed 20261226 --seconds 30 --compare
```

## Retained value and limits

- A wrong-endian timestamp and a simulated double charge on retry both
  trip their intended assertions. Fixed tests also force exact capacity,
  an exact retry while full, an ID conflict, expiry and slot reuse.
- The envelope target varies typed fields and repeated payload patterns.
  The inbox target exercises a deterministic sealed model with virtual time.
  Neither exercises a live transport, durable storage or concurrent clients.
- An established storage-only PR budgets one 30-second run. Changes to the
  common envelope implementation budget two. At that revision scheduled
  comparisons budgeted six runs across three targets. Setup, compilation,
  replay and comparison are additional. Measure hosted cost before increasing budgets.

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

## Intermittent store creation refusal

Observed on 2026-12-25 while running the workspace suite for this branch. It is
open, and separate from the results above and from any release verdict.
`SqlCipherStorage::create` sometimes returned `Rejected` in the
[opening context tests](../../crates/storage-sqlcipher/tests/invitation_opening_context.rs),
in several tests of one process at once. All data was synthetic.

Revisions `ae41398` and `78a5a26` differ only in documentation. Storage, its test
directory helper and vendored code match `70d6ebc`. Builds used Rust 1.97.1 on
macOS 26.6.2 arm64, the unoptimized test profile, all features and the locked
bundled SQLCipher. Other local work kept the machine busy to varying degrees.

| Ordinary build | Processes with a refusal |
| --- | --- |
| First workspace run, `ae41398` | 1 of 1, six tests failed |
| Focused reruns, `ae41398` | 0 of 373 |
| Later workspace runs, `78a5a26` | 0 of 3 |
| Focused loop beside other test commands, `78a5a26` | 1 of 300, four tests failed |

The error type hides the underlying code, so a disposable copy of `78a5a26` added
one print of the source line and SQLite code. That changes timing slightly. The copy
and its output were deleted, and no diagnostic remains in the repository.

| Disposable diagnostic | Processes with a refusal |
| --- | --- |
| One process at a time | 0 of 1,500 |
| Twelve loops in parallel | 3 of 4,800, eleven creates refused |
| Ten threads creating stores together, no print | 0 of 600 |
| The same after one store was already created | 0 of 600 |

All eleven refusals came from the first statement after the connection opened,
which sets the key, with generic SQLite code 1. Test directory setup, path checks,
file creation and connection open had already succeeded. As a contrast, three runs
limited to 16 open files never reported that stage or code. The only SQLite code
they gave was 14, at connection open. Other refusals there carried no SQLite code.

The two ordinary failures recorded no stage or code, so they may not be the same
failure. The cause is unknown. These runs did not test whether a second attempt
succeeds, what a refused create leaves on disk, whether a client can reach this,
or Linux and Windows. The [follow-up](#follow-up-and-mitigation) covers part of that. They support no conclusion about security impact or recovery.

Rerun the ordinary case with the command below. Refusals were rare and all
seen on a busy machine, so a passing run does not show the problem is gone. Keep any
failure visible. Do not add an automatic retry to hide it.

```sh
RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true cargo test --locked --offline -p storage-sqlcipher --all-features --test invitation_opening_context
```

### Follow-up and mitigation

Also on 2026-12-25, disposable builds of `94b882e` tried to repeat it with safe
code and the public API. None did. The cause is still not confirmed.

| Attempt | Unchanged build | Compared with |
| --- | --- | --- |
| Overlapping creates in a fresh process | 0 of 1,148 processes | 0 of 1,148 with a store already created |
| The ordinary test at background priority | 0 of 64 | 0 of 64 with a trial ordering step |
| Overlapping opens of existing stores | 0 of 350 | 0 of 350 with the same step |

At the parallel loop's rate, about one refusal was expected, so these
runs cannot support or rule out any explanation. One explanation fits the stage
and code. In the pinned source, the library reports itself ready shortly before
SQLCipher's own setup ends. A caller in between could connect and then fail to
set its key. That comes from reading the source, not from an observed run.

`storage-sqlcipher` now opens and keys one empty in-memory database before any
`create` or `open` touches a path. The [injected schedules](../../crates/storage-sqlcipher/tests/unit/first_use.rs)
hold the first caller inside setup and check that a second one waits. A double
that reports ready too soon must fail. They prove that order, **not that the refusal is
gone**. A caller can also look too early and get its turn after setup has finished.
Without its second look, a disposable build repeated setup. The thread schedule
caught that in 165 of 200 runs, so a fixed test now enters at that point. It failed
200 of 200 runs without the second look and none with it. The [crate guide](../../crates/storage-sqlcipher/README.md#first-open-in-a-process)
lists what the order cannot cover.

Review of the first version found a gap. It only opened the database. In the
pinned source the library stays marked ready even if SQLCipher's setup fails, so
an open still works and only keying fails. A test now gives a child process an
OpenSSL configuration without a usable random generator. The first version
recorded itself as ready there. The current one refuses each call and leaves no
file. The library does not repeat a failed setup, so the process must restart.
This was found by reading and injection. It does not explain the rare refusal.

A separate, repeatable case shows what one refusal leaves. With the journal path
blocked, create is refused after its file is reserved but before the key is used.
The [test](../../crates/storage-sqlcipher/tests/refused_open_residue.rs) finds an
empty file that blocks only that path. The same block refuses to open an existing
store, keeps its bytes and lets it open later. The intermittent refusal comes at
the next stage, so this is a close match, not a recording of it. Failures after
the key is used are not covered. An open can commit a migration before it fails.
Nothing removes a leftover file. That needs its own decision.

```sh
cargo test --locked --offline -p storage-sqlcipher --lib first_use
cargo test --locked --offline -p storage-sqlcipher --test refused_open_residue
```

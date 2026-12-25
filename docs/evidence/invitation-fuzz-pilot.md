# Signed invitation v2 decoder pilot

**Keep the six portable checks. Use seeded discovery locally when changing
the decoder.** A 30-second trial found two gaps in the existing assertions
and no production defect. The portable tests now cover both gaps. The
[hosted comparison](../../fuzz/README.md#hosted-comparison) measures CI
separately from the original local experiment below.

## What the experiment added

The original signed v1 fixture has a different field count, so v2 rejects
it before inspecting the version. Changing only the version or only the
object type of the v2 fixture exercises two different refusals. The
[retained test](../../crates/session-protocol/tests/invitation_decoder.rs)
now requires the exact category for each. All four runs reached those two
returns. Either starting corpus would have found this gap.

| Protocol tests on stable Rust | Executed lines in the v2 decoder |
| --- | ---: |
| Existing unit and integration targets | 78 / 86 |
| Plus initial portable checks, including all 256 proper prefixes | 84 / 86 |
| Plus replay of any one generated corpus | 86 / 86 |
| Final portable tests with the two named header cases, no generated corpus | 86 / 86 |

These counts use LLVM LCOV line records for
[`SignedCapabilityInvitationV2::decode_and_verify`](../../crates/session-protocol/src/invitation.rs#L626-L722)
in the protocol crate alone. They do not measure branch coverage, other
workspace callers, the strength of signature verification or completeness.
The three negative controls failed with the assertions disabled and passed
with them enabled. They simulate rejecting everything, accepting normalized
trailing input and reporting an ordinary parse error above the size limit.

## Local comparison

The first two runs use the same seed and time limit. Each run used a fresh
directory. For seeded runs the driver supplied two published synthetic
vectors and five boundary cases. Counts of distinct refusals use Rust enum
variants during stable replay of retained units, ignoring associated values.

| Start | Seed | Executions | libFuzzer coverage, initial → final | Retained files | Refusal variants | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Empty | 20261225 | 12,420,787 | 47 → 277 | 133 | 13 | 579 MiB |
| Seeded | 20261225 | 1,107,694 | 610 → 946 | 228 | 23 | 463 MiB |
| Seeded | 1 | 1,549,556 | 610 → 1,030 | 267 | 23 | 475 MiB |
| Seeded | 42 | 1,488,773 | 610 → 974 | 250 | 23 | 476 MiB |

The empty run never retained a valid invitation. Each seeded corpus had
one accepted input, the supplied v2 vector. Seeding reached more distinct
refusals, despite fewer executions. libFuzzer coverage includes the harness
and dependencies and varies with the build. No run triggered an assertion,
sanitizer finding or resource limit. The four corpora replayed successfully
on stable Rust. The next useful experiment would vary valid claims through
the existing synthetic signing path, since random bytes rarely produce new
valid invitations.

## What the empty control added

The original hosted run retained totals only. The four saved local corpora
above allowed a direct comparison. For the matched pair at seed 20261225,
the empty corpus contained 133 files and the seeded corpus 228. Replaying
each alone avoids counting any paths reached by the fixed tests.

| Observation | Shared | Seeded only | Empty only |
| --- | ---: | ---: | ---: |
| Stable decoder refusal variants | 13 | 10 | 0 |
| Executed LLVM source regions in the v2 decoder | 92 | 72 | 0 |
| Instrumented coverage points across the complete fuzz binary | 303 | 673 | 3 |

The three control-only points resolved to `minicbor::Decoder::bytes` in
the local instrumented binary. Compared with the seed 1 corpus, one of
the three remained unique to the control. Seed 42 covered all three.
Only seeded corpora retained the known valid vector. These observations
support routine seeded discovery and periodic independent controls.
They do not prove that either strategy always reaches every behavior.

For the source comparison, export LLVM JSON once per corpus with only
`replay_local_fuzz_corpus` selected. Compare executed code regions by
start and end coordinates within lines 626–722 of `src/invitation.rs`.
For whole-binary comparison, use the [paired runner](../../fuzz/README.md#hosted-comparison).
It compares libFuzzer's replay coverage IDs, excluding feature frequencies.
The totals differ from the discovery counters above.

```sh
INVITATION_CORPUS=/path/to/run/control INVITATION_SEEDED_CORPUS=/path/to/run/corpus cargo test -p session-protocol --test invitation_decoder --locked --offline -- --ignored --exact replay_local_fuzz_corpus --nocapture
INVITATION_CORPUS=/path/to/one/corpus cargo llvm-cov --offline --locked -p session-protocol --test invitation_decoder --json --output-path target/one.json -- --ignored --exact replay_local_fuzz_corpus
```

## Cost for planning

Measured on macOS arm64 from base `4ee0684` with local pilot edits,
Rust 1.97.1, cargo-llvm-cov 0.9.0, Node 22.23.4, cargo-fuzz 0.13.2 and
nightly-2026-08-11 (rustc `12c36e253`). AddressSanitizer was enabled.

| Local operation | Observed wall time |
| --- | ---: |
| Six fixed checks including process launch, 15 warm samples | 5.33 ms median, 4.93–5.53 ms |
| Same target via a separate warm Cargo command, 15 samples | 132.30 ms median, 127.15–171.30 ms |
| CLI compilation reported by Cargo | 13.06 s |
| First isolated instrumented target build with dependencies cached | 15.61 s |
| Warm target build | 0.11–0.19 s |
| 30-second discovery including launch and shutdown | 31.50–31.67 s |

For planning, allow roughly 32 s warm or 60 s with both compilation
steps on this Mac. Toolchain and dependency downloads, queueing, CI cache
behavior and runner rates are unmeasured. Ordinary workspace tests use
neither the C++ build nor nightly. These local trials preceded the hosted job.

The isolated lockfile shares the main graph's versions and checksums and
adds only `arbitrary 1.5.0` and `libfuzzer-sys 0.4.13` from the registry.
The initial offline audit flagged the NCSA term in libfuzzer-sys. After
review, a [fuzz-only exception](../../fuzz/deny.exceptions.toml) covered
that exact release. Both workspaces passed the frozen advisory, ban,
license and source checks. The root lockfile and policy are unchanged.
See the [local runner](../../fuzz/README.md) for
setup, limits, private artifact handling and the exact audit command.

## Reproduce

From the root after setup, run the following commands. Use the replay
command in the runner guide for each printed directory. For the coverage
comparison, select the three pre-existing targets, then all tests, then
include local replay using one generated directory at a time. The initial
84-line measurement preceded retention of the header regression.

```sh
cargo test -p session-protocol --all-features --locked --offline
node fuzz/run.mjs --empty --seed 20261225
node fuzz/run.mjs --seed 20261225
node fuzz/run.mjs --seed 1
node fuzz/run.mjs --seed 42
cargo llvm-cov -p session-protocol --locked --offline --all-features --lib --test signed_invitation --test protected_capability_join --test opaque_envelope --lcov --output-path target/baseline.lcov
cargo llvm-cov -p session-protocol --locked --offline --all-features --tests --lcov --output-path target/portable.lcov
INVITATION_CORPUS=/path/to/run/corpus cargo llvm-cov -p session-protocol --locked --offline --all-features --tests --lcov --output-path target/replay.lcov -- --include-ignored
```

The final protocol suite passed 42 tests with one opt-in replay, which
passed separately for each corpus. The following checks passed locally.
The full application workspace and other platforms were outside this run.

```sh
cargo fmt --all --check
cargo fmt --manifest-path fuzz/Cargo.toml --check
cargo clippy -p session-protocol --all-features --all-targets --locked --offline -- -D warnings
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets --locked --offline -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p session-protocol --all-features --no-deps --locked --offline
node --check fuzz/run.mjs
fnm exec --using=22.23.4 -- node --test scripts/check-repository.test.mjs scripts/setup-codex-links.test.mjs
fnm exec --using=22.23.4 -- node scripts/check-repository.mjs
git diff --check
```

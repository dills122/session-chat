# Interleaved join recovery and Welcome delivery

The [inviter model](../../crates/session-inviter-transaction/README.md) already
has examples for individual faults and bounded single-join delivery schedules.
The [new histories](../../crates/session-inviter-transaction/tests/support/join_history.rs)
combine those operations for two independent joins in one store. They exercise
[ADR 0008](../adr/0008-use-an-inviter-owned-transactional-invitation-lifecycle.md)
with fixed synthetic records and a virtual clock.

A precommit fault must leave the original model reservation and no committed
record. A lost commit response must leave exactly one advanced epoch and a
pending Welcome. Retrying that commit must preserve delivery progress. The
test checks both transactions after each action, including the exact set of
pending IDs, each worker's live delivery material and attempt counts. Simulated
extra pending work and a swapped Welcome both fail their intended checks.

This is in-memory evidence only. It does not exercise a database, real MLS
operations, simultaneous threads or a live connection.

## What the empty control added

Measured locally on macOS arm64 from base `83da74d`, with nightly
`12c36e253`, stable Rust 1.97.1, cargo-fuzz 0.13.2 and Node 22.23.4.
Each start used seed 20261225 for 30 seconds with up to 32 actions.
The stable replay compares consecutive event labels within each history.
Two adjacent observations may come from different transactions or have
clock advances between them. Counts describe the retained inputs only.

| Seeds | Seeded executions | Empty executions | Retained seeded / empty | Shared pairs | Seeded only | Empty only |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Four original | 381,358 | 429,587 | 326 / 382 | 135 | 34 | 23 |
| Four original, repeated | 429,943 | 462,178 | 317 / 398 | 134 | 39 | 20 |
| Seven expanded | 399,795 | 432,592 | 329 / 370 | 137 | 35 | 25 |

All three comparisons shared all 18 individual outcome categories
and all 1,178 instrumented replay points. Seven ordered pairs were exclusive
to the empty start in both original comparisons. Three small [fixture histories](../../fuzz/seeds/join_history.hex)
now retain those seven pairs.

- A loses its commit response. B rolls back at four successive staging
  points. A reaches its delivery deadline.
- A's lease expires. B commits. A's late success is refused before a
  replacement worker completes delivery.
- A's worker reports failure. B has no work yet. A tries again, B commits,
  then A uses its last attempt.

The [fixture test](../../crates/session-inviter-transaction/tests/join_history.rs)
failed on the original seeds and passed after those additions. A separate
replay confirmed all seven recurring pairs in the final seeded corpus. The
final control still added 25 other pairs. No production fault surfaced. Keep new
control-only pairs as investigation signals. A different pair count alone
does not imply a defect or justify a CI threshold.

## Cost and replay

The first local instrumented build took 29.62 s. In the final warm run,
stable replay took 0.18 s and 0.31 s respectively. The second replay also
read the seeded corpus. Comparing coverage took 1.45 s. Some measurements
overlapped local checks. These times are illustrative.

Native transport dependencies are behind the optional `join-history` feature in the isolated fuzz workspace.
The default fuzz dependency tree excludes that branch. CI prepares stable
replay only for selected targets. Hosted time remains unmeasured.

Run from the repository root after [tool setup](../../fuzz/README.md#coverage-guided-runs).
The commands below use the installed nightly alias matching the pinned build.

```sh
cargo test --all-features --locked --offline -p session-inviter-transaction -p session-protocol -p session-storage
cargo fmt --all --check
cargo fmt --manifest-path fuzz/Cargo.toml --check
cargo clippy -p session-inviter-transaction -p session-protocol -p session-storage --all-targets --all-features --locked --offline -- -D warnings
cargo clippy --manifest-path fuzz/Cargo.toml --all-features --locked --offline --bins -- -D warnings
cargo tree --manifest-path fuzz/Cargo.toml --locked --offline
cargo deny --manifest-path fuzz/Cargo.toml --config deny.toml --all-features --frozen check
node --test fuzz/*.test.mjs
CARGO_NET_OFFLINE=true node fuzz/ci.mjs --prepare
node scripts/check-repository.mjs
actionlint .github/workflows/invitation-fuzz.yml
FUZZ_TOOLCHAIN=nightly node fuzz/run.mjs --target join_history --seconds 30 --seed 20261225 --compare
```

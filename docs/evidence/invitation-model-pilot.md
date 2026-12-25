# Invitation state-machine pilot

2026-12-25 · Local macOS arm64 evidence · Rust 1.97.1

**Keep the fixed histories and the named regressions together.** In this
experiment the existing 13 registry tests detected two of six deliberately
introduced faults. The fixed generator detected three different faults.
One more required a named history or the longer run. All unmodified registry
runs passed. The experiment found a reporting problem in the test harness
and no production defect.

The [pilot](../../crates/session-core/tests/invitation_model.rs) implements
the first part of the [testing proposal](../research/STATE_MACHINE_TESTING_AND_FUZZING.md).
It tests the in-memory ownership rules in [ADR 0008](../adr/0008-use-an-inviter-owned-transactional-invitation-lifecycle.md).
The driver assumes the caller has met admission and membership preconditions.
It cannot establish that callers do so, or establish crash recovery,
concurrency, cryptographic correctness or decoder fuzz coverage.

## What a failure looks like

With room for one live invitation, A starts available. Proptest reduced
one failure to three actions.

```text
seed=24301 cases=64 steps=24 capacity=1 history=[Reserve(A, 2), Consume(0), Issue(B)]
step 3 Issue(B)  expected Err(CapacityExceeded { maximum: 1 }), got Ok(())
```

The injected change stopped counting consumed entries. A is still retained
until expiry, so B must wait. The new named regression also advances time
to expiry and checks that B then succeeds. A second example checks that a
failed duplicate issue leaves an expired sibling in place. A third uses
the same ID and request for a replacement, then tries both stale release
and stale consumption before completing with the current handle.

## Fault comparison

Each row represents a separate temporary copy of the registry source with
one behavioral change. A check counts only when an assertion failed in a
compiled test. The last two columns use the same driver and model as the
fixed generator. The examples include cases added after observing the first
run. This is a small, deliberately chosen comparison with overlapping tests,
not an estimate of the fraction of future defects that will be found.

| Injected behavior | Existing 13 | Fixed generator | Three final examples | Extended generator |
| --- | --- | --- | --- | --- |
| Prune expired siblings on a duplicate issue | Miss | Miss | Caught | Caught |
| Treat exact expiry as valid during reservation preflight | Miss | Caught | Caught | Caught |
| Exclude consumed entries from the live capacity count | Miss | Caught | Caught | Caught |
| Clear the current owner before returning a stale release error | Caught | Miss | Caught | Caught |
| Consume the replacement before returning a stale consumption error | Caught | Miss | Caught | Caught |
| Clear the v2 owner while returning an already-reserved error | Miss | Caught | Miss | Caught |

The last row illustrates why a test must check state after an expected
error. The returned error was correct. The now-available invitation was
wrong. Two consecutive `Reserve(A, 1)` actions exposed the difference.

**Replay check.** In an early version one failure message named a consume
operation while the framework's final candidate ended in a reserve. The
driver now records the executed prefix at the point of disagreement.
I extracted the capacity and symbolic actions for all nine generator
failures (three fixed, six extended), compiled each as a standalone replay
in the scratch copy and reproduced all nine. The traces contained aliases,
small numbers, lifecycle states and error categories. No descriptor or
handle bytes entered the model. Shrinking is capped at 128 attempts and
can leave redundant steps.

## Cost and pipeline fit

| Local observation | Regular target | Extended target |
| --- | ---: | ---: |
| Seed | 24301 | 20261225 |
| Histories × maximum steps | 64 × 24 | 512 × 48 |
| Generated actions | 796 | 12,607 |
| Rejected for capacity / expiry / stale owner | 33 / 75 / 2 | 322 / 1,260 / 53 |
| Successful releases / consumptions | 13 / 14 | 201 / 220 |
| Already reserved / already consumed | 20 / 8 | 397 / 176 |
| Test execution on the final local run | 1.22 s | 8.11 s |

These are samples with other jobs running, excluding compilation.
The regular time includes the named examples. Counts cover generated
operations only, excluding the initial issue and read-only checks. Changing
ambient `PROPTEST_CASES` and `PROPTEST_RNG_SEED` did not change the fixed
run's 796 actions or outcome counts. A run with the same seed reproduces
the logical schedule on this build. Key generation still uses fresh randomness.

- Proptest 1.12.0 and proptest-state-machine 0.9.0 are dev dependencies.
  The lockfile grew by 12 packages. A first build of the updated tests over
  an existing baseline build took 64 s under load, including native rebuilds.
  Do not use that as an estimate of the incremental CI cost.
- Ordinary workspace tests and integration coverage discover the fixed
  target. The [CI workflow](../../.github/workflows/ci.yml) retains Linux
  and Windows PR checks and advisory macOS. Scheduled and manually dispatched
  Linux runs additionally use the run ID as the exploration seed and a
  five-minute step timeout. The extended test is ignored in ordinary runs.
- Before expanding to another crate, compare build and test time on the
  hosted runners, check that the scheduled job prints its seed and counts,
  and replay a failure across platforms. No hosted run is claimed here.
  A Windows or macOS difference in generated histories needs investigation
  even if the ordinary examples pass.

## Reproduction

Base `d91d57f57aec143a43a13de0bc2034065c07642e` plus the uncommitted pilot.
Local documentation changes were also present. The working registry source
was unchanged. The lockfile SHA-256 was
`b1b92e993bce1685bcb339770e5fbc54289d6dff49621d91c8000025175385fc`.
The test source SHA-256 was
`f32285fc6468c0a3dbd97f08ccf070e35210bfcddba13dc569c9680dd99fa3c3`.

Use the [crate instructions](../../crates/session-core/README.md#invitation-model-pilot)
to run or replay a case. For the comparison I exported the baseline with
`git archive`, copied in both edited manifests, lockfile and integration
target, and applied each row independently to the scratch copy. For every
row I ran the following commands and checked which named tests failed.

```sh
cargo test --locked --offline -p session-core --tests --no-fail-fast
INVITATION_MODEL_SEED=20261225 cargo test --locked --offline -p session-core --test invitation_model -- --ignored --exact extended_histories --nocapture
```

For each printed counterexample the replay test called
`replay(Model::new(capacity), &history, None, &mut Coverage::default())`
in the same integration target. The faulted code and the temporary replay
tests were confined to the scratch directory.

## Local verification

The full Rust suite and coverage gate passed in an isolated local Git
snapshot of the pilot with loopback access. The original sandbox blocked
loopback, then the L1 evidence checks refused the shared checkout's
uncommitted changes. The temporary snapshot kept those checks intact.
The test source and lockfile matched the hashes above. This verification
section was added afterward.

The coverage runner discovered the model target automatically. Its regular
tests took 0.22 s in that run. The gate measured 94.95% lines in
`session-core` and 92.83% lines, 88.09% regions and 89.54% functions across
the workspace. These are final levels. No coverage increase is inferred.

The following checks passed locally. Cargo deny reported warnings for
duplicate versions and an unused license allowance.

```sh
cargo test -p session-core --all-features --locked --offline -- --nocapture
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
cargo test --workspace --all-features --locked --offline
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked --offline
cargo deny --all-features --locked check
node scripts/check-rust-coverage.mjs
node --test scripts/check-repository.test.mjs scripts/setup-codex-links.test.mjs
node scripts/check-repository.mjs
actionlint .github/workflows/ci.yml
git diff --check
```

# State-machine testing and fuzzing for Session Chat

Research proposal · 2026-12-25 · Baseline `d91d57f57aec` · Decision owner is
the Session Chat maintainer. [Pilot 1 results](../evidence/invitation-model-pilot.md)
record the implemented invitation model and supersede its trial budgets
below. The [LocalV1 history tests](../../crates/transport-conformance/README.md#generated-localv1-histories)
and [envelope boundary corpus](../../crates/session-protocol/tests/opaque_envelope.rs)
now run in ordinary workspace tests. [Pilot 2 results](../evidence/invitation-fuzz-pilot.md)
cover the local decoder experiment. The [hosted pilot](../../fuzz/README.md#hosted-comparison)
uses seeded runs on relevant PRs and a matched empty control for new
baselines, weekly benchmarks and manual comparisons.

**Start with an invitation lifecycle model in ordinary Rust tests.** Let an
agent generate sequences of actions, then make a small, independently reviewed
model decide what should happen after each action. Next, fuzz the signed
invitation decoder and replay a small set of reviewed cases on every PR.
Both efforts can use the same invitation fixtures.

The decision is how to get fast, trustworthy feedback on agent-written
changes while keeping the pinned, offline workflow on Linux, macOS and
Windows. The most useful output is a short example that another developer
can run without an agent or a fuzzing toolchain.

## What the two tests catch

| Question | Technique | Example |
| --- | --- | --- |
| Can two individually reasonable operations interact incorrectly? | Stateful property testing generates action sequences, compares the implementation with a reference model and tries to shrink failures. | An old reservation is released after the same invitation ID has been reissued. Who owns the new reservation? |
| Does the decoder uphold its contract across many inputs? | Coverage-guided fuzzing mutates inputs and keeps examples that reach new code. Assertions define which outcomes are wrong. | Does an accepted invitation still have exactly one canonical encoding? |
| Can we reproduce the failure? | Replay the concrete actions or a synthetic input recipe in a normal test. | Recreate the old and new reservations with symbolic names, then check both the error and the surviving owner. |

An ordinary regression test protects a known example. Generation explores
variations around it. Neither proves the absence of bugs.

## What other teams actually run

| Documented practice | What to borrow |
| --- | --- |
| [AWS s2n-quic](https://github.com/aws/s2n-quic/blob/main/docs/dev-guide/ci.md) uses Bolero for component properties and replays corpus inputs through `cargo test`. Its [CI workflow](https://github.com/aws/s2n-quic/blob/main/.github/workflows/ci.yml) restores fuzz corpora. | Make valuable cases runnable by anyone who can run the workspace tests. |
| [Wasmtime CI](https://docs.wasmtime.dev/contributing-ci.html) samples its corpus for a quick regression and build check. [Continuous exploration](https://docs.wasmtime.dev/contributing-fuzzing.html) runs on OSS-Fuzz. | Separate fast replay from discovery. Use a fixed PR corpus here and keep discovery local to our CI initially. |
| [etcd robustness tests](https://github.com/etcd-io/etcd/blob/main/tests/robustness/README.md) check histories against a simplified model and support re-evaluating reports after correcting a faulty model. | Keep the operation history and model revision. A mismatch can mean the model is wrong. Retain only sanitized histories here. |
| [TigerBeetle's VOPR](https://tigerbeetle.com/newsletters/2026-10-12-september-in-tigerland/) controls time, networking and disk through seeded simulation. The team also builds [smaller subsystem fuzzers](https://tigerbeetle.com/blog/2025-11-28-tale-of-four-fuzzers/). | Use the existing virtual transport controls. Test the registry in isolation before attempting whole-client simulation. |
| [Anthropic's compiler experiment](https://www.anthropic.com/research/building-c-compiler) gave coding agents a fast, repeatable test subset, sparse logs and GCC as an independent reference. | Give an agent one focused command and an expected result derived from the contract. Keep the full gate independent of the agent. |

There is also direct research on agent-written properties. In [Agentic
Property-Based Testing](https://arxiv.org/abs/2510.09907), manual review
classified 56% of generated reports as valid bugs. [PBT-Bench](https://arxiv.org/abs/2605.15229)
found that explicit property-testing guidance helped some models and hurt
others. Both studies used Python. They support reviewing generated claims
and testing the quality of generators. They give no expected detection rate
for this Rust workspace.

## Local evidence

I compared the upstream documentation and workflows above with the local
contracts, test sources, Cargo configuration and CI. The code index was
behind some docs and configuration, so I checked those files directly.

- [Secure development](../SECURE_DEVELOPMENT.md#deliberately-deferred-gates)
  and the [end-to-end strategy](../plans/REAL_WORLD_E2E_TESTING.md#ci-and-execution-policy)
  already call for affected model and fuzz smoke checks on PRs, with longer
  runs on a schedule. I found no dedicated invocation in the
  [CI workflow](../../.github/workflows/ci.yml) or [Rust action](../../.github/actions/rust/action.yml).
- The action checks Rust 1.97.1 and runs the locked workspace offline after
  fetching dependencies. Linux and Windows feed the PR gate. The separate
  macOS PR job is advisory. The regular matrix includes macOS outside PRs.
  [Coverage](../CODE_COVERAGE.md) also runs integration targets, so measure
  the cost there as well.
- The [registry tests](../../crates/session-core/tests/invitation_registry_v2.rs)
  already exercise stale handles, shared capacity and read-only validation.
  The [protocol tests](../../crates/session-protocol/tests/protected_capability_join.rs)
  have a synthetic v2 fixture and cross-version rejection cases.
  The [memory tests](../../crates/transport-conformance/tests/memory.rs)
  include deliberately defective adapters that check the test harness itself.

I ran this existing baseline on macOS arm64 with Rust 1.97.1, using the
working tree at `d91d57f57aec143a43a13de0bc2034065c07642e` with local
documentation edits.

```sh
cargo test --locked --offline -p session-core --test invitation_registry_v2 -p session-protocol --test protected_capability_join -p transport-conformance --test memory
```

All 32 tests passed. Cargo reported 4 registry tests in 0.04 s, 13 protocol
tests in 0.01 s and 15 memory tests in 0.07 s, with 11.85 s for the build
phase. This single run establishes a working starting point. The proposed
tools and budgets below remain unmeasured.

## Tool choices

These are candidates observed in upstream documentation. Confirm exact
pins, feature graphs, licenses and clean builds before adoption.

| Candidate | Best fit | Decision and trade-off |
| --- | --- | --- |
| [Proptest](https://docs.rs/proptest/latest/proptest/test_runner/struct.Config.html) and [proptest-state-machine](https://docs.rs/crate/proptest-state-machine/latest) | Generate actions from current model state and [shrink sequences with preconditions](https://docs.rs/proptest-state-machine/latest/proptest_state_machine/strategy/trait.ReferenceStateMachine.html). | **Pilot first.** The documented 0.9.0 crate depends on Proptest ^1.12.0. The [runner](https://docs.rs/proptest-state-machine/latest/proptest_state_machine/) is sequential. Keep dependencies test-only. If the extra [features](https://github.com/proptest-rs/proptest/blob/main/proptest-state-machine/Cargo.toml) are costly, compare a bounded Proptest action vector with the same model. |
| [cargo-fuzz](https://docs.rs/crate/cargo-fuzz/latest) with [libfuzzer-sys](https://docs.rs/libfuzzer-sys/latest/libfuzzer_sys/) | Coverage-guided byte inputs, sanitizer runs and input minimization. | **Pilot second.** The documented versions are 0.13.2 and 0.4.13. Isolate the nightly toolchain and C++ build in a Linux discovery job. The [Rust Fuzz Book](https://rust-fuzz.github.io/book/cargo-fuzz/windows.html) and crate README disagree on Windows support. Keep portable replay independent of that question. |
| [Bolero](https://docs.rs/bolero/latest/bolero/) | Use the same target in ordinary tests and multiple fuzz engines. | Strongest alternative if maintaining two test entry points gets expensive. Verify control over generated inputs, replay order and diagnostics before choosing it. |
| [Readyset's proptest-stateful](https://github.com/readysettech/proptest-stateful) | Model commands, preconditions and per-step postconditions. | Comparable alternative if the first runner makes state setup awkward. No reason to maintain both. |
| [Loom](https://docs.rs/loom/latest/loom/) and [Stateright](https://docs.rs/stateright/latest/stateright/) | Explore thread interleavings or a bounded protocol model, respectively. | Revisit for a specific synchronization or distributed ordering question. Sequential commands cannot establish concurrency correctness. |
| [cargo-mutants](https://github.com/sourcefrog/cargo-mutants) | Check whether tests detect small code changes. | Try selectively after the model is fast and stable. Review surviving changes individually. Start with defective test doubles already familiar to this project. |

## Pilot 1 · Generate invitation histories

Add a test-only integration target in `session-core`. A small reference
model tracks two invitation aliases, two request aliases, a logical clock,
capacity, the current issuance of each alias and its lifecycle. A separate
driver maps aliases to actual descriptors and opaque handles from the
[public registry API](../../crates/session-core/src/lib.rs). Leave production
randomness intact. Compare normalized outcomes, never generated keys or IDs.

Use this existing regression as a starting history, then vary the order,
timing, competing request and capacity.

| Action | Expected observation |
| --- | --- |
| Issue v2 A, validate it, reserve it for R | A is reserved. Keep the old handle. |
| Advance to the exact expiry time | A is unusable. The record can still be counted until a successful issue prunes it. |
| Issue v1 with the same ID, validate and reserve for R | The replacement owns a different reservation despite the reused IDs. |
| Release the old handle | Return `ReservationMismatch`. The replacement remains reserved. |
| After simulated membership success, consume the current handle | The new record becomes consumed. Another reservation for that issuance fails. |

Generate legal **attempts** that should return errors, too. A precondition
can require an existing handle to release because Rust moves it. Requiring
that handle to be current would remove the stale case we want to test.
During shrinking, preserve the steps needed to create each referenced handle.

After every action compare the result category, retained count and lifecycle
of each alias. Use read-only reservation validation to check who still owns
a live reservation. Include remote-only validation, a second reservation,
failed issuance at capacity, release after rejection and expiry just before,
at and after the boundary. Check that rejected operations leave registry
state unchanged. The test driver supplies the admission and membership
preconditions. Only a composition test can establish that callers enforce them.

## Pilot 2 · Exercise the signed invitation decoder

Use one shared, test-only assertion function from a normal integration test
and a thin fuzz target. Start with [`SignedCapabilityInvitationV2::decode_and_verify`](../../crates/session-protocol/src/invitation.rs).

- Replay the published synthetic v2 vector, a v1 vector, empty and truncated
  inputs, a trailing byte and lengths 511, 512 and 513. The limit is 512.
  Include the first over-limit value in the generator.
- Arbitrary input can be rejected normally. Fail on panic, sanitizer error,
  exceeded resource limits or a contract violation. Accepted input must
  round-trip byte-for-byte and be rejected by the v1 decoder. Require the
  known-good vector to succeed so an always-rejecting decoder cannot pass.
- The decoder already checks canonical encoding internally. Keep independent
  expected outcomes for known vectors. Random mutations rarely produce valid
  signatures. For deeper valid cases, generate bounded claims and use the
  existing test signing path. [Structured generation](https://rust-fuzz.github.io/book/cargo-fuzz/structure-aware-fuzzing.html)
  with `arbitrary` is optional. Preserve the real verifier throughout.

Keep fuzz tooling in a publish-disabled package with a reviewed lockfile.
If it lives in a separate workspace, check dependency and patch resolution
against the [workspace manifest](../../Cargo.toml) and run dependency policy
on that graph too. Pin a dated nightly locally to the job. Use the
[libFuzzer limits](https://llvm.org/docs/LibFuzzer.html) for input length,
per-input time, overall time and memory, plus an outer job timeout.

## How an agent would work

1. **Before editing**, cite the contract, name one invariant and write down
   a passing history and a refusal history. Keep the expected outcomes
   independent of production helpers. Ask for review if the contract is silent.
2. **During the change**, run the smallest affected target with a fixed
   seed and the retained examples. Report the property name, first differing
   step, expected and observed category, seed and exact replay command.
3. **On failure**, shrink the history or minimize the single input with
   `cargo fuzz tmin`. Check whether the implementation, model or driver is
   wrong. Reproduce on the original revision and keep the smallest safe
   example as an ordinary regression test. `cargo fuzz cmin` reduces the
   corpus as a whole. Preserve named regressions separately.
4. **Before review**, demonstrate the failing case before the fix and its
   success after, then run the normal gate. Explain any change to an
   invariant, generator, expected error or test budget separately. Never
   discard a case or change seeds merely to obtain a passing result.

An example task for a coding agent once the model exists follows.

> Check that releasing a stale reservation leaves the replacement usable.
> Vary expiry and request reuse. Run the registry model and retain the
> shortest failing history using aliases only. Show which contract determines
> the expected result. Leave the model unchanged while fixing the implementation.
> If the contract and model disagree, report the discrepancy for review.

## Proposed operating budgets

These are trial settings. Measure before setting thresholds.

| When | Work | Response |
| --- | --- | --- |
| Local edit | One affected target, retained examples and 16 histories of up to 12 steps. | Aim for under five seconds warm. Print a short replay summary. |
| Every PR | Run all named regressions, the small synthetic corpus and 64 fixed-seed histories of up to 24 steps in ordinary workspace tests. Bound shrinking, too. | Use the existing CI gate and platform split. A failing required test blocks merge. Measure added time in both Rust and coverage jobs. |
| Scheduled or manual | Rotate recorded seeds, try 1,000 histories of up to 64 steps and give each Linux fuzz target five minutes of exploration. | Report failure to the owning maintainer, preserve replay information and triage before release. Keep these jobs separate from PR credentials and L2 attestations. |
| After the pilots | Generate bounded [LocalV1 adverse traces](TRANSPORT_ADVERSE_TRACE_AND_CONFORMANCE_2026-08-25.md) for duplicate delivery, lost acknowledgements and saturation. | Derive expected events from a small model and use the [existing double replay](../../crates/transport-conformance/src/trace/runner.rs). Two identical runs can still agree on the wrong result. |

Set the PR seed and case limit explicitly through Proptest configuration.
Keep local persistence out of the required case set. Save a concrete
minimized history because a seed can produce different actions after a
generator change. Record the commit, dirty flag, lock digest, toolchain,
platform, generator revision and limits with the replay command.

**Keep artifacts safe by construction.** Use synthetic fixtures only.
Make action debug output alias-only. Avoid byte-printing assertions and
capture raw fuzzer output privately, including crash files and sanitizer
diagnostics. Test redaction on a forced failure. Publish only reviewed,
sanitized examples and summaries. Never upload live invitations, credentials,
message content, sensitive hashes or raw failure bundles to public CI or a
third-party service. Follow the [evidence rules](../plans/REAL_WORLD_E2E_TESTING.md#evidence-bundle).

## Decision after the pilot

Adopt the model if it reliably detects a test double that releases the
wrong issuance and one that treats equality at expiry as valid. Require
the decoder checks to detect a double that rejects everything. For each,
show a minimized, redacted regression that replays on all three platforms.
Track which transitions and rejection categories actually occur, compare
warm and cold CI times, and investigate any non-reproducible failure.
If expensive fixture generation dominates, reduce the generated PR count
while keeping every named regression.

Confidence is highest in the choice of boundaries and the fit with existing
CI. Dependency compatibility, shrink quality, redaction, discovery yield
and runner cost still need a pilot. The first implementation decision is
whether to add the registry model as a dev-only dependency and integration
test. The nightly toolchain, external hosting and any change to required
checks can be evaluated separately.

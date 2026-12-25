# State machines, property tests and fuzzing

For security boundaries, cite the relevant [invariant](SECURITY_INVARIANTS.md)
and identify which component owns the decision.

Start with one claim from a contract, ADR or [scenario](plans/REAL_WORLD_E2E_TESTING.md#canonical-scenario-catalog).
Write down the observable result and a forbidden side effect before changing
the code. Keep a named example that a reviewer can understand without running
a generator. Extend an existing suite when it already owns that boundary.

## Choose the smallest useful test

| What could go wrong? | How to test it | Local example |
| --- | --- | --- |
| An outcome depends on earlier actions | Generate histories against a small independent state machine. Check the result and observable state after every action. | [Invitation ownership and expiry](../crates/session-core/tests/invitation_model.rs) |
| A refusal arrives after a forbidden effect | Enumerate every short history and report the shortest failure. Count attempts at each boundary before they can fail, and compare running totals after every action. | [Route policy histories](../apps/sessionctl/tests/route_history_model.rs) |
| A retry hides the effect of a failed operation | Inject the fault and inspect both sides before retrying. Check the scope of each right and final cleanup. | [LocalV1 delivery histories](../crates/transport-conformance/tests/memory/model.rs) |
| Many values should obey the same rule | State the property, then enumerate a small boundary matrix or generate bounded values. Include independent known-good and invalid cases. | [Envelope CBOR widths and truncation](../crates/session-protocol/tests/opaque_envelope.rs) |
| Unexpected byte combinations reach a parser | Replay a small synthetic corpus on every platform. For discovery, bound input size, time and memory and minimize findings before retaining them. | [Signed invitation decoder pilot](../fuzz/README.md) |

For a single straightforward outcome, a focused example can be sufficient.
These offline checks complement the [integration and recovery gates](plans/REAL_WORLD_E2E_TESTING.md#ci-and-execution-policy).
They cannot establish concurrency safety, durable recovery, human intent or
live provider behavior. The [decoder measurements](evidence/invitation-fuzz-pilot.md)
cover local discovery. The envelope matrix checks fixed wire examples.
The [generated scenarios](../fuzz/README.md#generated-scenarios) vary typed
envelope fields, sealed inbox histories and [interleaved join recovery](evidence/join-history.md).
Track domain outcomes alongside coverage points. Equal counter sets can hide
different combinations of fields and different sequences of events.

## When to run discovery

- **Every PR** runs deterministic examples and regressions in ordinary tests.
- **Changes to an established decoder or harness** run bounded discovery
  from reviewed synthetic seeds and replay the retained inputs on stable Rust.
- **New targets** start with a matched seeded and empty baseline. Register
  each target's own paths, fixtures, replay test and introduction check.
  Record the overlap and cost before switching to seeded-only PR runs.
- **Weekly benchmarks and manual comparisons** run both starts with the same
  budget and seed. Compare actual coverage sets and public outcomes. Investigate
  repeatable control-only behavior and retain useful small synthetic examples.

The [Linux workflow](../fuzz/README.md#hosted-comparison) implements this
policy for signed v2 invitations, envelope encoding, sealed inbox histories
and inviter join recovery.
Register new targets in [the selector](../fuzz/targets.mjs) and workflow paths.
The shared Linux job installs tooling once and runs selected targets in sequence.
When a target adds a native build, isolate it behind an optional fuzz feature
and verify that unrelated discovery runs still use the smaller graph.

## Build a check that can fail for the right reason

1. **Derive expectations separately.** Track only the aliases, ownership,
   capacity and logical time the claim needs. Exercise the public interface.
   Avoid calling production decision logic to compute the expected result.
   A round trip alone can hide matching encoder and decoder mistakes.
2. **Generate attempts, including refusals.** Keep stale handles, wrong
   scopes, retries and exact expiry reachable. Use plain Proptest sequences
   if every action can always be attempted. Use state-aware generation and
   shrinking when a handle must first be issued. Keep dependencies test-only.
3. **Check intermediate effects.** In LocalV1 both lost acknowledgements
   report unavailable. Loss before commit leaves the item visible. Loss
   after commit removes it. An immediate successful retry hides that
   difference. Poll both mailboxes first and require the other one to stay
   unchanged.
4. **Challenge the test.** Show that a conforming case passes and a plausible
   test double fails at the intended observation. For a decoder, require a
   valid vector to succeed so rejecting everything fails. Record meaningful
   transitions reached. Add a directed case for rare limits a short run misses.

## Run and replay

After `cargo fetch --locked`, run the affected targets offline. This command
runs these examples with the same feature selection as the workspace.

```sh
cargo test --workspace --all-features --locked --offline --test invitation_model --test route_history_model --test memory --test opaque_envelope -- --nocapture
```

The [CI workflow](../.github/workflows/ci.yml) includes the fixed tests in
ordinary Linux, Windows and macOS runs. The invitation and LocalV1 models each
use 64 histories of up to 24 generated actions, a fixed seed and at most 128
shrink iterations. The route model has no seed. It tries every useful history
of up to five actions and reports the shortest failing one.
The macOS PR job is advisory. Longer exploration runs on scheduled and manual
Linux jobs only, with 512 histories of up to 48 actions per model. These are
starting budgets for these two suites. Measure test time, compilation and
coverage overhead separately before increasing them.

Replay an extended failure at the same commit with the locked dependencies
and pinned toolchain. Replace the sample decimal seed with the workflow run ID.
In PowerShell, set the corresponding variable with
`$env:TRANSPORT_MODEL_SEED = '20261225'` or
`$env:INVITATION_MODEL_SEED = '20261225'` and run the Cargo portion separately.

```sh
INVITATION_MODEL_SEED=20261225 cargo test --workspace --all-features --locked --offline --test invitation_model -- --ignored --exact extended_histories --nocapture
TRANSPORT_MODEL_SEED=20261225 cargo test --workspace --all-features --locked --offline --test memory -- --ignored --exact model::extended_histories --nocapture
```

Check that the requested test actually ran. A filter matching zero tests
can exit successfully. The seed variables affect extended runs only.

### Replay admission sequences

The [admission sequence model](../apps/sessionctl/tests/admission_sequence_model.rs)
alternates real capability sessions with the test-only account laboratory.
The ordinary run uses 64 histories of up to 24 parts. A part is one action
or an ordered piece of a normal flow. It requires joins after a failed
account flow, targeted reviews, refusals and replays to be reached.

```sh
cargo test --locked --offline -p sessionctl --test admission_sequence_model -- --nocapture
ADMISSION_MODEL_SEED=20261225 cargo test --locked --offline -p sessionctl --test admission_sequence_model -- --ignored --exact extended_sequences --nocapture
```

The extended run uses 512 histories of up to 48 parts. It is manual and has
no scheduled job. An approval lost in a restart is rare in generated runs,
so a named test covers it.

## Turn a failure into a regression

- Record the revision, platform, toolchain, seed, limits, command and first
  mismatching observation. Reproduce before changing the generator. Determine
  whether the contract, model, adapter or implementation needs correction.
- Reduce to the shortest reproducible sequence or synthetic byte fixture.
  Replay the reduced case directly. Generator changes can alter a seed's
  history. Keep a named regression that fails before the fix and passes
  afterwards, then rerun the affected model and normal gates.
- Use symbolic actions and public result categories in diagnostics. Keep
  secrets, live inputs and raw crash files out of Git, logs and PR artifacts.
  Follow the [evidence rules](plans/REAL_WORLD_E2E_TESTING.md#evidence-bundle).
- In review, report the invariant, coverage gaps, the fault the test caught,
  exact commands and any unrun checks. Do not change a seed to clear a failure.
  See the [invitation pilot](evidence/invitation-model-pilot.md) for an example.

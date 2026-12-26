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
envelope fields, sealed inbox histories, [interleaved join recovery](evidence/join-history.md)
and [capability admission with approval](evidence/admission-history.md).
Track domain outcomes alongside coverage points. Equal counter sets can hide
different combinations of fields and different sequences of events.

## When a change touches a protocol foundation

Wire values, admission, membership, mailbox rights, routes, time and recovery
are foundations. Before changing one, write down:

1. **Rule and owner.** The contract line, its [SEC ID](SECURITY_INVARIANTS.md)
   and the component that decides. If the contract is silent, say so. Do not
   let a test choose the answer.
2. **One success and each refusal**, with the exact boundary.
3. **Properties computed separately** from production code.
4. **Histories.** After every step check the result, the effects that must not
   happen and the rights that remain.
5. **Bytes, where a parser or encoder is involved.** Bounded seeds, a stable
   replay test and a fuzz target registered in the selector.
6. **Controls.** A valid case that must pass, and a broken double that must
   fail at the intended observation.
7. **Regressions and limits.** Keep the shortest failing case by name. List
   what stays untested.

Skip an item that does not apply and say why. The [profile histories](specs/OPEN_PROTOCOL_PROFILE_V1.md#generated-checks)
show which cases already have generated checks.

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
policy for signed v2 invitations, envelope encoding, protected join values,
sealed inbox histories, inviter join recovery and admission with approval.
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

### Replay admission time, Welcome mailbox and join values

```sh
cargo test --locked --offline -p sessionctl --lib approval_history
cargo test --locked --offline -p admission-capability --test capability_approval review -- --nocapture
cargo test --locked --offline -p admission-capability --test admission_history
cargo test --locked --offline -p sessionctl --lib held_request
cargo test --locked --offline -p storage-sqlcipher --test approval_record -- --nocapture
cargo test --locked --offline -p admission-capability --test capability_admission timing::
cargo test --locked --offline -p session-crypto-mls --test leaf_lifetime
cargo test --locked --offline -p session-transport --test welcome_mailbox_model -- --nocapture
cargo test --locked --offline -p session-transport --lib right_secrets
cargo test --locked --offline -p session-protocol --test join_wire
APPROVAL_RECORD_MODEL_SEED=20261226 cargo test --locked --offline -p storage-sqlcipher --test approval_record -- --ignored --exact histories::extended_histories --nocapture
REVIEW_MODEL_SEED=20261226 cargo test --locked --offline -p admission-capability --test capability_approval -- --ignored --exact reviews::extended_histories --nocapture
WELCOME_MAILBOX_MODEL_SEED=20261226 cargo test --locked --offline -p session-transport --test welcome_mailbox_model -- --ignored --exact extended_histories --nocapture
```

| Suite | What it tries | What it leaves open |
| --- | --- | --- |
| [Admission time](../crates/admission-capability/tests/capability_admission/timing.rs) | 132 combinations of issue, expiry, endpoint and package time, plus 240 clock steps across the opening and closing edges. No seed. | Time is supplied by the test. It records how the in-memory verifier's request skew and package lifetime combine and sets no skew policy. [Durable reservation](specs/OPEN_PROTOCOL_PROFILE_V1.md#request-issue-time) allows no skew. |
| [Leaf lifetime](../crates/session-crypto-mls/tests/leaf_lifetime.rs) | Eight total lifetimes at five clocks on each side, 40 cases for the host and 40 for the guest. 9 are accepted and 31 refused on each. Named cases cover backdating, the guest's own leaf, a key update, stored effects and loading. [Two frozen packages](../crates/admission-capability/tests/fixtures/leaf-lifetime/README.md) check that a refusal reserves nothing. No seed. | Both sides and the package maker use the same library. Time is supplied by the test. No clock skew rule and no limit on session length. |
| [Approval prompt](../apps/sessionctl/tests/unit/approval_history.rs) | All 1,262 combinations of up to two retries, a last line and a possible queued approval. 253 approve and 1,009 refuse, including early input, input handled late and input left unread. Another test reviews at 20 seconds, stays silent and must end at the original 60. No seed. | The host prompt alone, on a paused clock. A 30-second real-time stop only prevents a hang if the prompt loses its timer. No system sleep, and no evidence of what a person understood. The fixed `approval_clock` case in [chat.rs](../apps/sessionctl/src/l1_process/chat.rs) checks membership. |
| [Approval reviews](../crates/admission-capability/tests/capability_approval/review_model.rs) | All 29,274 useful histories of up to five actions on a small fake host with two invitations and a rival. Eleven broken hosts must fail, each at its shortest history. The [real host](../crates/admission-capability/tests/capability_approval/reviews.rs) runs 256 generated histories of up to 24 actions with the provider, registry and MLS, then every guest tries a Welcome. [Fixed cases](../crates/admission-capability/tests/capability_approval/replay_owner.rs) give a second verifier the same request. | One caller at a time, in memory. Restart is simulated and time is supplied. No evidence of what a person saw. |
| [Admission histories](../crates/admission-capability/tests/admission_history.rs) | 35 named histories reach all 70 events with real HPKE, two verifiers, the registry, reviews and MLS. They cover foreign verifiers, reused IDs and nonces, exact deadlines, capacity, lost reviews, restart, abandoned and late Adds and nine altered requests, each with one fault. Then 128 fixed-seed variations. Eleven broken hosts must fail. A host that refuses late reservations must pass. The model agrees with the approval review model on all 29,274 of its histories. The same checks are a [fuzz target](../fuzz/README.md#admission-and-approval). | One caller at a time, in memory. Restart is simulated and time is supplied. No SQLCipher. |
| [Held requests](../apps/sessionctl/tests/unit/held_request.rs) | Fixed cases with two requests in one encrypted store: swapped rows, swapped answers, equal requests, reopening and the deadline. The right pair then commits. | Fixed cases only. It checks the approval record's exact bytes. The next suite checks what the store refuses. |
| [Approval record](../crates/storage-sqlcipher/tests/approval_record/histories.rs) | 108 named histories of an offered record, a later row change and a lost or failed reply. Then 64 generated histories of up to 16 parts with two invitations, real SQLCipher and a real MLS Add. Successful steps, and a lease with nothing ready, are checked against selected facts such as states, results and member count. Refused requests, replays, commits and opens, and recovery that must change nothing, must leave all ten tables unchanged. Recovery of a contradictory result is checked here only by its answer. The fixed cases compare all ten tables around it. Eight broken hosts must fail. [Fixed cases](../crates/storage-sqlcipher/tests/approval_record.rs) change every byte and change the row while the write lock is contended. | One process. Restart is the store being closed and opened. One membership per history, because a group holds two people. It does not show what a person approved. |
| [Welcome mailbox](../crates/session-transport/tests/welcome_mailbox_model.rs) | All 4,369 histories of up to three selected actions, then 64 generated histories of up to 24 parts. Nine broken doubles must fail. | One caller at a time, in memory, with time moving forward. |
| [Right secrets](../crates/session-transport/tests/unit/right_secrets.rs) | Receive and acknowledgement rights carrying another right's secret, another mailbox's secret or one changed bit | A unit test, because callers cannot build such rights |
| [Join values](../crates/session-protocol/tests/join_wire.rs) | 53 outcomes over time, package and ciphertext widths, compared with separately written bytes. Eight broken codecs must fail, including a matching encoder and decoder mistake that a round trip misses. | Serialization only. No encryption, expiry policy or package validity. |

The extended mailbox, approval review and approval record runs use 512 histories
of up to 48 parts. They are manual and have no scheduled job. The approval record
has no fuzz target, because the store compares a fixed length and parses nothing. For discovery on
[admission histories](../fuzz/README.md#admission-and-approval) and
[join values](../fuzz/README.md#protected-join-values) use the fuzz driver. A change to
`protected_join.rs` selects that target. A change to the shared definitions
in `session-protocol/src/lib.rs` runs only its stable tests.

**Observed, not promised.** The mailbox contract does not settle these:

- Unix time moving backward can make a right that was refused at its deadline
  work again. The caller supplies the time and the mailbox keeps no high mark.
- Acknowledging a letter that expired inside a live mailbox. The model accepts
  either answer but no new effect.
- Which refusal comes first when a request is both invalid and over capacity.

Admission leaves two such points open. The admission model accepts either:

- Which refusal comes first when a request is both a replay and over capacity.
- Whether a request verified in time may still open a review after its deadline.
  Today it does. That review can never be approved.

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
- If a failure cannot be explained yet, record it as open with its counts and
  unknowns, as for the [store creation refusal](evidence/generated-scenarios.md#intermittent-store-creation-refusal).
  Its mitigation is tested with an injected schedule, not by repeating the failure under load.

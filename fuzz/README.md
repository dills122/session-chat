# Coverage-guided tests

This isolated, publish-disabled Cargo workspace uses libFuzzer to exercise
the v2 invitation decoder, envelope encoding, protected join values, sealed
inbox histories and inviter join recovery.
The invitation target shares the [contract checks](../crates/session-protocol/tests/support/invitation_decoder.rs)
with ordinary tests. Production code and signature verification stay unchanged.
Use disposable generated data only. Never supply live invitations or credentials.
See the [local measurements](../docs/evidence/invitation-fuzz-pilot.md)
for the control comparison, portable regressions and adoption limits.

## Portable replay

From the repository root with the pinned Rust toolchain and dependencies
cached, run the fixed vectors and test doubles without installing fuzz tools.

```sh
cargo test -p session-protocol --locked --offline --test invitation_decoder
```

The known v2 vector must succeed, the v1 vector must fail v2 decoding,
and every accepted input must re-encode exactly and fail v1 decoding.
The tests cover every proper prefix, including empty input, and distinguish
trailing data within the limit from the first oversized byte. They also
check that a decoder returning only errors cannot pass.

## Generated scenarios

The four scenario targets interpret small synthetic inputs as typed values
or actions. No input bytes reach a decoder directly. All share
their Rust checks and [hex seed files](seeds/) with ordinary tests.

| Target | What the input selects | Stable replay requirement for a seeded run |
| --- | --- | --- |
| [envelope_encoding](../crates/session-protocol/tests/support/envelope_encoding.rs) | Up to 64 bytes. Big-endian two-byte payload length capped at 60 KiB, eight-byte expiry, 16-byte ID, then a repeating payload pattern. Missing fields default to zero and an absent pattern uses 0x5a. | All 15 combinations of five timestamp and three length widths. Check the expected header, byte order, payload and round trip. |
| [join_wire](../crates/session-protocol/tests/support/join_wire.rs) | Up to 64 bytes. One order selector, two-byte package and ciphertext lengths including zero and one past each limit, eight-byte request expiry, issue time and endpoint expiry, then a pattern for identifiers and contents. | All 53 outcomes. See [protected join values](#protected-join-values). |
| [inbox_history](../crates/session-storage/tests/support/inbox_history.rs) | Up to 32 actions. Each byte modulo eight chooses a short append (0–2), large append (3–5) for one of the same IDs, or a clock advance of one or three seconds (6–7). | All eight observations including retry, conflict, count and byte limits, expiry and ID reuse. Compare the append result, count, retained bytes and sealed state after every step. |
| [join_history](../crates/session-inviter-transaction/tests/support/join_history.rs) | Up to 32 actions interleaving two inviter transactions, injected commit faults, delivery workers and virtual time. | All 18 outcomes. Check both recovery views, membership epochs, invitation consumption, the pending set and live delivery material after each step. |

The inbox model uses a virtual clock, three logical IDs, two available slots
and 96 bytes. One large and one short entry fill the byte budget exactly.
It exercises the in-memory conformance model only. It cannot establish
durability, live delivery or concurrent behavior.

```sh
cargo test --locked --offline -p session-protocol -p session-storage --test envelope_encoding --test join_wire --test inbox_history
cargo test --locked --offline -p session-inviter-transaction --test join_history
node --test fuzz/*.test.mjs
node fuzz/run.mjs --target envelope_encoding --seconds 30 --seed 20261225 --compare
node fuzz/run.mjs --target inbox_history --seconds 30 --seed 20261225 --compare
node fuzz/run.mjs --target join_history --seconds 30 --seed 20261225 --compare
node fuzz/run.mjs --target join_wire --seconds 30 --seed 20261225 --compare
```

For a local replay use the corresponding test name and package, for example

```sh
SCENARIO_CORPUS=/path/to/run/corpus cargo test -p session-storage --locked --offline --test inbox_history -- --ignored --exact replay_local_fuzz_corpus --nocapture
```

See the [paired results](../docs/evidence/generated-scenarios.md) for the
first control-only width combination and how it became a fixed example.

### Protected join values

The [join tests](../crates/session-protocol/tests/join_wire.rs) write the
expected request, endpoint, protected object and associated data from the
[v1 tables](../docs/specs/PROTECTED_CAPABILITY_JOIN_V1.md) and first match
them to the [published vectors](../crates/session-protocol/tests/fixtures/join-v1/README.md).
Both sender and receiver must derive the same associated data.

| Outcomes | Count |
| --- | ---: |
| Issue time and request expiry widths | 15 |
| Endpoint expiry before the request, or equal to it, by width | 20 |
| Package and ciphertext length widths | 6 |
| One refusal reason, from the constructor and the decoder | 7 |
| A longer header than needed, refused in each variable field | 5 |

An invalid value with several faults may be refused for any one of them.
For this target `pairs` means neighbouring outcomes of one input, not
events in time. The ciphertext is filler. Nothing is encrypted or opened,
and package contents, reserved zero values and expiry policy are not covered.
Changes to the shared error and code-point definitions run the stable tests
only.

### Join recovery and delivery

The [join baseline](../docs/evidence/join-history.md) checks whether an
ambiguous commit can be retried while another Welcome is in flight. The
clock starts at 100. Transaction A expires at 106 and B at 109. Each has
two one-second leases available. Bit 4 of each byte selects B when set.
The low four bits select an action. Higher bits are ignored.

| Value | Action |
| --- | --- |
| 0, 15 | Commit or retry exactly |
| 1–5 | Inject a failure at each successive precommit stage |
| 6 | Lose the response after commit |
| 7, 14 | Request a lease |
| 8, 9 | Report failure or success for the latest worker |
| 10, 11 | Report success or failure for the previous worker |
| 12, 13 | Advance the shared clock by one or three seconds |

Reports without a matching worker are skipped. Each step still checks both
transactions. The harness uses synthetic records in the in-memory model.
It never performs a real membership change or sends a Welcome.

The driver enables the optional `join-history` Cargo feature only for this
target. Building it also requires the native build tools for the workspace's
transport dependency. For direct cargo-fuzz builds pass `--features join-history`.
Use `--all-features` when linting every bin in the fuzz workspace.

## Coverage-guided runs

The local pilot used Node from `.node-version`, cargo-fuzz 0.13.2, a C++
compiler, and nightly-2026-08-11. Prepare the toolchain and dependencies once
if missing. These setup commands may access the network.

```sh
rustup toolchain install nightly-2026-08-11 --profile minimal
cargo install cargo-fuzz --version 0.13.2 --locked
cargo fetch --manifest-path fuzz/Cargo.toml --locked
```

Run from the root. The driver disables Cargo networking and automatic
toolchain installation. Use `FUZZ_TOOLCHAIN=nightly` only if the installed
alias matches the pinned nightly. The first command uses the synthetic
vectors, one truncated prefix, a trailing byte and 511/512/513-byte cases.
The second starts empty as a control.

```sh
node fuzz/run.mjs --seed 20261225 --seconds 30
node fuzz/run.mjs --seed 20261225 --seconds 30 --empty
```

Each run creates a fresh private temporary directory. The driver prints its
location and numeric measurements. It uses AddressSanitizer, disables
conditional fuzz-only code paths, and caps invitation inputs at 513 bytes, each input
at two seconds, process RSS at 1024 MiB and exploration at 1–300 seconds.
The build has a five-minute timeout. Wall time includes startup and shutdown.
A time budget and a fixed seed do not guarantee identical corpora.

Use the printed directory to replay retained units with the stable decoder.
This checks the complete corpus again and counts distinct public refusal
variants without printing payloads.

```sh
INVITATION_CORPUS=/path/to/run/corpus cargo test -p session-protocol --locked --offline --test invitation_decoder -- --ignored --exact replay_local_fuzz_corpus --nocapture
```

If a run fails, keep the local log and artifacts private. Check the failure
against the same revision and toolchain. Reduce a confirmed mismatch to a
synthetic named test and rerun the ordinary suite. Keep raw units, logs,
dictionaries and crash dumps out of Git and shared output. Delete the
temporary run directory once the results have been reviewed.

## Hosted comparison

The portable tests run in ordinary Rust jobs on all three platforms. The
[Linux workflow](../.github/workflows/invitation-fuzz.yml) is independent of
Gate. [Target selection](targets.mjs) uses the PR merge diff against its base.
Storage changes run the inbox target. Envelope changes run encoding and
inbox histories. Protected join changes run join values. Inviter
transaction changes run join histories. The
`--prepare` step compiles only selected replay suites in the discovery job.
Shared driver changes run all targets. A target absent from the base gets
a paired baseline. Established targets run seeded discovery on matching PRs.
Manual dispatch and the Monday 04:23 UTC benchmark compare all five targets.
Omitting `--target` selects `signed_invitation_v2`.

```sh
# Routine decoder change
node fuzz/run.mjs --seed 20261225 --seconds 30 --replay
# Introduction, scheduled benchmark or manual comparison
node fuzz/run.mjs --seed 20261225 --seconds 30 --compare
```

The paired run uses separate `corpus` and `control` directories with the
same seed, budget and binary. For invitations, stable replay
requires a valid seeded input and compares refusal variants without payloads.
Generated scenarios compare sets of width pairs or model observations.
For multi-event histories, `pairs` compares consecutive observations inside
each input. These counts exclude input boundaries. They do not distinguish
which transaction caused an event or how much time passed between events.
The control's `replayMs` includes rereading the seeded reference.

To compare coverage, replay both retained corpora separately with libFuzzer
merge mode into fresh output directories. The driver compares the sets of
`COV` identifiers from that same build. These include dependencies and the
harness. Replay totals can differ from discovery counters. IDs are meaningful
only within one build. A control-only point warrants investigation and does
not establish a decoder defect. See the [observed overlap](../docs/evidence/invitation-fuzz-pilot.md#what-the-empty-control-added).

GitHub receives aggregate metrics only. The job uploads no generated files
or raw logs. Reproduce failures locally at the same commit and toolchain.
Measure whole-job cost separately from build, discovery, stable replay and
coverage comparison time.

## Dependency review

The separate lockfile and dependency policy
need review whenever the main graph changes. From the root, check the
isolated graph against the repository policy with a cached advisory database.

```sh
cargo deny --manifest-path fuzz/Cargo.toml --config deny.toml --all-features --frozen check
```

The [fuzz-only exception](deny.exceptions.toml) allows the NCSA term in
`(MIT OR Apache-2.0) AND NCSA` for `libfuzzer-sys 0.4.13` only. Review
upgrades separately. If redistributing the tool or its source, preserve
the [NCSA notices, conditions and disclaimers](https://opensource.org/license/ncsa),
including in materials accompanying binaries. Respect the non-endorsement
clause and the [bundled LLVM notices](https://github.com/llvm/llvm-project/blob/main/compiler-rt/LICENSE.TXT).
The application workspace does not depend on this package.

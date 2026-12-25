# Signed invitation fuzz pilot

This isolated, publish-disabled Cargo workspace uses libFuzzer to exercise
the v2 decoder with synthetic bytes. It shares the [contract checks](../crates/session-protocol/tests/support/invitation_decoder.rs)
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
conditional fuzz-only code paths, and caps inputs at 513 bytes, each input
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

All three platforms run the six fixed checks in ordinary Rust jobs. The
[Linux pilot](../.github/workflows/invitation-fuzz.yml) runs independently
of Gate. Its PR paths cover the invitation decoder, fixtures, harness and
pilot configuration. The first PR gets a paired baseline because the target
file is absent from the PR base. Later matching PRs run only seeded discovery.
Manual dispatch and the Monday 04:23 UTC benchmark run both starts.

```sh
# Routine decoder change
node fuzz/run.mjs --seed 20261225 --seconds 30 --replay
# Introduction, scheduled benchmark or manual comparison
node fuzz/run.mjs --seed 20261225 --seconds 30 --compare
```

The paired run uses separate `corpus` and `control` directories with the
same seed, budget and binary. Stable replay requires a valid seeded input.
It compares refusal variants without payloads. Acceptance is counted
separately. The control's `replayMs` includes rereading the seeded reference.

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

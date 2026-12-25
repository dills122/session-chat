# Rust code-coverage policy and baseline

Required merge evidence. See [release status](ROADMAP_V2.md#terminal-and-release-status)
for the current build and the [RC5 run](https://github.com/dills122/session-chat/actions/runs/49217334588)
for that revision. The table below records earlier measurements.

Code coverage is a regression detector and test-navigation aid. It does not by
itself prove a security invariant, protocol property, or production readiness.
The retained gate therefore combines hard measurement with behavior-focused
negative tests and the [platform, documentation and dependency gates](SECURE_DEVELOPMENT.md).

## Canonical command and toolchain

The repository uses Rust source-based coverage through `cargo-llvm-cov` 0.9.0
and the `llvm-tools-preview` component from the pinned Rust 1.97.1 toolchain.
CI installs the coverage driver through a full-commit-pinned action and does not
upload source, coverage profiles, or reports to a third party.

Run the exact local gate after fetching the locked dependency graph:

```sh
cargo fetch --locked
node scripts/check-rust-coverage.mjs
```

For a fresh development environment that does not already provide the driver:

```sh
cargo install cargo-llvm-cov --version 0.9.0 --locked
```

The checker verifies the installed driver version, discovers every Cargo
integration-test target, starts from clean coverage profiles, runs each target
with all features and the locked offline graph, exports LLVM JSON, validates
every production source assignment, applies the thresholds below, prints the
component table, and removes its temporary report.

## What is measured

The numerator and denominator cover Rust sources under `apps/*/src/**/*.rs` and
`crates/*/src/**/*.rs`. Integration targets are used for instrumentation so
inline `#[cfg(test)]` helpers in production files cannot inflate production
coverage by executing themselves. The normal Rust CI job still runs all unit,
integration, binary, and doctest targets on Linux, macOS, and Windows.

The policy makes these distinctions explicit:

- `apps/sessionctl/src/main.rs` is measured; binaries are not silently removed.
- Integration-test and compile-fail fixture sources are test evidence, not part
  of the production denominator.
- Stable Rust does not currently provide the branch and doctest coverage modes
  needed for reproducible enforcement here. The gate enforces lines plus stable
  LLVM region and function ratchets, while the ordinary Rust job separately
  enforces doctests.
- There is no generated Rust source in the workspace.
- Provider-invariant random failures, hard-to-reach production errors, and
  platform glue active on the Linux coverage host are not excluded. Isolated
  target-only native glue requires an exact documented allowance plus its
  platform test and scan gates. New production source that is absent from the
  report or not assigned to exactly one component fails the gate.

### Approved non-instrumented source allowances

<!-- coverage-policy:non-instrumented-sources:start -->
- `apps/sessionctl/src/l1_process.rs`
- `apps/sessionctl/src/l1_process/tests.rs`
- `apps/sessionctl/src/l2_process.rs`
- `apps/sessionctl/src/l2_process/controller.rs`
- `apps/sessionctl/src/l2_process/database.rs`
- `apps/sessionctl/src/l2_process/evidence.rs`
- `apps/sessionctl/src/l2_process/execution.rs`
- `apps/sessionctl/src/l2_process/fixtures.rs`
- `apps/sessionctl/src/l2_process/io_model.rs`
- `apps/sessionctl/src/l2_process/model.rs`
- `apps/sessionctl/src/l2_process/resources.rs`
- `apps/sessionctl/src/l2_process/tests.rs`
- `apps/sessionctl/src/l2_process/verifier.rs`
- `apps/sessionctl/src/l2_process/welcome.rs`
- `apps/sessionctl/src/l2_process/welcome_io.rs`
- `apps/sessionctl/src/l2_process/writer.rs`
- `crates/session-native-fs/src/lib.rs`
- `crates/session-native-fs/src/windows.rs`
- `crates/storage-sqlcipher-fault-vfs/src/lib.rs`
- `crates/storage-sqlcipher/src/fault_testing.rs`
- `crates/transport-conformance/src/lib.rs`
<!-- coverage-policy:non-instrumented-sources:end -->

The `l1_process` facade contains declarations, bounds, and re-exports but no
executable function bodies. Its `tests.rs` module exists only under `cfg(test)`;
integration-target instrumentation excludes it while the ordinary Rust CI job
runs its unit tests. The listed `l2_process` files and `storage-sqlcipher` fault
module exist only under registered checked fault-testing cfgs; their checked-cfg
commands remain separate retained evidence. The `session-native-fs` crate is
Windows-only: its crate root contains only a gated module and re-exports on the
Linux coverage host, while its native implementation is compiled, linted,
tested, and scanned by the Windows Rust and Rust CodeQL jobs. The fault-VFS and
transport-conformance crate roots contain declarations, re-exports, and
constants but no executable function bodies. The checker requires every
allowance to exist and fails if one becomes instrumented or stale.

## Clean-master baseline and enforced result

Both columns below use the same integration-target measurement method. The
baseline was produced on 2026-08-26 from a clean archive of
`origin/master` at `0bce3a38c62356feef2a806f4eb9e7fd2c55073e`; the September result includes
the durable authorization owner, exact client-identity/group reload, common
transport lifecycle and receive ownership, the bounded Iroh Fast link, the
complete hostile first-contact process matrix, the app-level durable owner
smoke, the checked L2 storage controller, and the publish-disabled named fault
VFS.

| Production component | Clean master | 2026-09-04 snapshot | Line gate |
| --- | ---: | ---: | ---: |
| `admission-capability` | 347/367 (94.55%) | 461/471 (97.88%) | 90% |
| `key-protector-passphrase` | 177/181 (97.79%) | 177/181 (97.79%) | 90% |
| `session-admission` | 43/46 (93.48%) | 43/46 (93.48%) | 90% |
| `session-core` | 334/376 (88.83%) | 343/376 (91.22%) | 90% |
| `session-crypto` | 50/63 (79.37%) | 63/63 (100.00%) | 90% |
| `session-crypto-hpke` | 229/232 (98.71%) | 286/297 (96.30%) | 90% |
| `session-crypto-mls` | 611/687 (88.94%) | 1105/1183 (93.41%) | 90% |
| `session-inviter-transaction` | 459/486 (94.44%) | 463/486 (95.27%) | 90% |
| `session-protocol` | 1176/1245 (94.46%) | 1176/1245 (94.46%) | 90% |
| `session-storage` | 501/521 (96.16%) | 501/521 (96.16%) | 90% |
| `session-transport` | 1032/1097 (94.07%) | 1726/1810 (95.36%) | 90% |
| `sessionctl` | 292/373 (78.28%) | 2750/3025 (90.91%) | 90% |
| `storage-sqlcipher` | 650/742 (87.60%) | 2744/2952 (92.95%) | 90% |
| `storage-sqlcipher-fault-vfs` | Not present | 1076/1184 (90.88%) | 90% |
| `transport-conformance` | 1325/1514 (87.52%) | 2112/2330 (90.64%) | 90% |
| `transport-iroh` | Not present | 257/272 (94.49%) | 90% |
| `transport-memory` | 808/920 (87.83%) | 845/937 (90.18%) | 90% |
| **Workspace** | **8034/8850 (90.78%)** | **16128/17379 (92.80%)** | **92.23% ratchet** |

The workspace also moved from 86.88% to 88.02% region coverage and from
83.47% to 90.06% function coverage. CI retains stable floors at 92.23%
workspace lines, 88.00% regions, 85.64% functions, and 90% lines for each vital
component. The region floor was recalibrated after the durable authorization
and Iroh graph added production
generic instantiations under multiple integration binaries; the retained
hostile-process and app-owner composition tests keep the expanded graph above
that new floor. The slight fractional margin avoids making display rounding
part of the contract.

The September column uses the canonical command on the author’s working tree. Separate clean-worktree runs have produced small
fractional differences in aggregate instrumented totals even with the pinned
toolchain; exact observed numerators are therefore informational snapshots, not
the gate contract. The checked component and workspace floors are authoritative,
and new comparisons should regenerate the entire snapshot.

## Vital initial scope

The first enforced scope maps directly to the current Phase 1 security and
correctness boundaries:

- canonical invitation, protected-join, and opaque-envelope parsing and
  serialization in `session-protocol`;
- invitation issuance, validation, reservation, release, expiry, reissue, and
  consumption in `session-core`;
- capability proof, replay reservation, explicit approval, and exact
  KeyPackage/credential/leaf-key ownership in `admission-capability`;
- bounded HPKE contexts and MLS Add, Welcome, update, removal, replay, expiry,
  storage, and inactive-state transitions;
- right-specific transport contracts, dispatch control, adverse scheduling,
  normalized conformance, and exact acknowledgement cleanup;
- inviter membership/Welcome-outbox atomicity and ambiguous-result recovery;
- sealed-vault lifecycle and exact-session unlock acceptance;
- SQLCipher inviter/joiner transaction, rollback, recovery, key-package
  deletion, read bounds, and single-owner staging boundaries; and
- the measurable `sessionctl` in-process and independent-process two-client
  orchestration paths.

The added tests target malformed and oversized attacker-controlled values,
zero and expired identifiers, illegal MLS prepare states, abandoned pending
epochs, storage read bounds, conflicting owner staging, bounded transport fault
queues, stale/held acknowledgement cleanup, and strict adverse-trace field and
reference validation. They do not introduce a new protocol or security claim.

## Ratchet and remaining work

The aggregate workspace already exceeds the 90% target, and every vital
library component now has a hard 90% line floor. Global line, region, and
function floors preserve the stronger observed result instead of permitting a
slide back to the minimum. A new production file, missing component, stale
allowance, tool-version drift, integration-test failure, or threshold regression
fails `CI / Rust production coverage` and therefore `CI / Gate`.

`sessionctl` now injects failures only at named cross-crate operation-result
boundaries. Its integration tests cover coarse redacted error mapping,
reservation and pending-Commit cleanup, proven SQL rollback, ambiguous
post-commit recovery, post-membership Welcome failure, a dropped application
delivery, and final orchestration quiescence. The normal binary uses the
no-fault plan and retains the successful durable two-client flow. The ADR 0021
binary additionally covers bounded canonical IPC, graceful Alice process exit,
exact durable reload, fixed coarse child summaries, and redacted evidence.

Stable branch coverage should replace or supplement the region proxy only when
the pinned Rust/LLVM toolchain provides reproducible cross-platform evidence.
Until then, reviews must continue to require explicit negative cases for
authorization, replay, expiry, rollback, malformed input, and state-transition
branches even when the numerical gate passes.

The checked-only `l2_process/execution.rs` snapshot helper shares the existing
L2 cfg exclusion; its checks run in the three-OS L2 job. The publish-disabled
`scripts/test-private-dir` crate contains fixture infrastructure only, outside
the production-source measurement (like integration-test helpers).

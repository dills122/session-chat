# L2 process and storage fault testing plan

Plan dated 2026-08-26. L2-0 through L2-6 and L2-8 retained. The
[Phase 1 matrix](../evidence/phase1-closeout.md) records all case counts
and Linux, macOS and Windows jobs for `5a220bd9376d51b9b3943e997fc5c93ddcfa91ca`.
Every subsequent behavior revision needs its own green Checkpoint C.

## Active execution index

- **L2-2 and L2-3** cover inviter and joiner process kills. L2-5 covers
  engine faults. All use the L2-1 controller and state oracle.
- **L2-8** promotes complete matrices to self-reported v4 candidates.
- **L2-6** covers Welcome recovery separately under P1-8. **L2-7** remains
  planned. See [ownership and acceptance](#wave-2-implementation-tasks).

## Objective

For `E2E-TXN-001`, a fresh verifier after supervised application termination,
SQLite-visible full/I/O faults or lost commit results must observe the exact
old or new complete owner state. Test both real SQLCipher transactions,
including reopen and exact retry. Never count graceful L1, Welcome lease
or migration cases toward this verdict.

[Scenario definitions](REAL_WORLD_E2E_TESTING.md), ADRs 0017 and 0021,
the [inviter contract](../specs/INVITER_JOIN_TRANSACTION_V1.md),
[SQLCipher](../../crates/storage-sqlcipher/src/lib.rs),
[inviter, joiner, capability and outbox tests](../../crates/storage-sqlcipher/tests),
[L1](../../apps/sessionctl/src/l1_process.rs) and the
[fault packet](../research/SQLCIPHER_DURABLE_OUTBOX_FAULTS_2026-08-25.md)
informed this pre-runtime contract. The requested
`SQLCIPHER_DURABILITY_FAULT_RECONCILIATION_2026-08-25.md` was absent and unreviewed.

## Retained baseline and exact scope

SQLCipher uses one mutex-protected keyed connection, rollback journal
`DELETE` and `synchronous=FULL`. Both transactions use `BEGIN IMMEDIATE`.

- Inviter starts with a committed `Reserved` reservation. Write group and
  epoch, insert `inviter_joins` (also the pending Welcome ledger in schema
  v4), mark `Consumed` and commit once.
- Joiner starts with a committed one-time KeyPackage. Write group, epoch
  and `joiner_commits`, holding the transaction through the MLS provider
  callback. `KeyPackageStorage::delete` performs exact deletion and commit.
- `PersistenceFault::BeforeCommit` and `AfterCommit` cover in-process
  rollback and ambiguous recovery only. L1 covers graceful Alice exit
  and exact close/reopen. Reuse its supervision principles.

## Fault taxonomy and claim boundary

| Event | Mechanism and evidence limit |
| --- | --- |
| Graceful exit | Normal handle closure and reopen only |
| Application kill | At a named barrier terminate the exact writer with Rust's portable child API, confirm exit, then verify afresh |
| `SQLITE_FULL` | Test quota VFS returns the actual primary code at observed writes on the bundled graph. No physical exhaustion or persistence claim |
| `SQLITE_IOERR_*` | Inject named extended codes below, verify fail-closed behavior and classify clean reopen |
| Transaction rollback | Before successful commit, application checkpoints require exact old state. Engine windows allow either complete state |
| Valid stale snapshot | A closed copy preserves its store ID and can reopen. Rollback detection fails without a trusted monotonic anchor |
| Finite filesystem or block I/O | Optional disposable Linux devices, evidence specific to that kernel and filesystem |
| OS crash or power loss | Deferred disposable VM reset or hardware/VM cut with reviewed oracle and explicit cache/flush assumptions |

## State oracle

Start each case with a fresh, gracefully closed baseline in a marked
controller root. Use deterministic or controller-generated fixtures without
weakening production randomness. Keep secret values inside disposable test
channels. The verifier compares private fixtures locally.

### Inviter old state `I0`

Exact valid group-bound client identity and exact invitation generation
`Reserved` by the expected request. No transaction row, new group snapshot,
epoch or Welcome work in any state. Reject duplicate or conflicting
transactions under either invitation or request ID.

### Inviter new state `I1`

Same identity and group binding. Exact generation `Consumed`, exact transaction
at epoch 1, reloadable two-member epoch-1 snapshot. Welcome `Pending` with
attempts and lease generation both zero, no lease ID or expiry. Compare
approval, request fingerprint, generation, canonical Welcome, endpoint and
expiry byte-for-byte. Exact recovery must preserve every durable digest
without another MLS Add or Welcome.

### Joiner old state `J0`

Exact one-time KeyPackage present. No target group, epoch or transaction
`joiner_commits` row.

### Joiner new state `J1`

Exact KeyPackage absent. Exact group and epoch present. `joiner_commits`
binds transaction, group and KeyPackage reference. Retry preserves the
complete-state digest without another join or deletion.

### Unacceptable mixed states

Require `cipher_integrity_check`, `quick_check`, `foreign_key_check`, exact
schema/user-version and semantic verification. Reject any missing or
substituted identity, orphaned relation, unknown enum, inconsistent membership,
reservation, outbox, commit or KeyPackage, repeated transition, changed
transaction digest, invented lease or secret-bearing diagnostic, even if
page HMACs and structural checks pass.

## Named application checkpoints

Closed frames carry only version, scenario, role, checkpoint code, bounded
occurrence and case ID. Flush and block before further work. Validate an
exact continue acknowledgement only for confirmed non-targets. At the target,
withhold acknowledgement, terminate and reap the blocked writer, then verify.
Fail on any later checkpoint before confirmed death. Sleeps serve only as
outer watchdogs.

### Inviter transaction checkpoints

The current write order in `commit_inviter` defines these checkpoints:

| Code | Exact location | Required result after kill |
| --- | --- | --- |
| `INVITER_BEFORE_BEGIN` | Reservation and identity baseline is closed; before `BEGIN IMMEDIATE` | `I0` |
| `INVITER_AFTER_GROUP_UPSERT` | After `mls_groups` insert/update inside the open transaction | `I0` |
| `INVITER_AFTER_EPOCH_INSERT(n)` | After each observed epoch insert, `0 <= n < 64` | `I0` |
| `INVITER_AFTER_EPOCH_UPDATE(n)` | After each observed epoch update, `0 <= n < 64` | `I0` |
| `INVITER_AFTER_JOIN_INSERT` | After the schema-v4 `inviter_joins` insert, which also stages pending Welcome state | `I0` |
| `INVITER_AFTER_RESERVATION_CONSUMED` | After the exact reservation update from reserved to consumed | `I0` |
| `INVITER_BEFORE_COMMIT` | After every application statement, before invoking commit | `I0` |
| `INVITER_AFTER_COMMIT_RETURN` | SQL commit returned, before the caller finalizes the in-memory admission shadow | `I1` |
| `INVITER_BEFORE_SHADOW_FINALIZE` | Process composition checkpoint immediately before `finalize_committed` | `I1`; fresh recovery drives only the committed branch |

An initial Add may not exercise every possible epoch occurrence. The evidence
records the observed occurrence count and fails if it exceeds the adapter's
bound; it does not invent unobserved checkpoint coverage.

### Joiner transaction checkpoints

The current `begin_joiner`/`KeyPackageStorage::delete` split defines:

| Code | Exact location | Required result after kill |
| --- | --- | --- |
| `JOINER_BEFORE_BEGIN` | Durable KeyPackage baseline is closed; before `BEGIN IMMEDIATE` | `J0` |
| `JOINER_AFTER_GROUP_UPSERT` | After `mls_groups` insert/update | `J0` |
| `JOINER_AFTER_EPOCH_INSERT(n)` | After each observed epoch insert, `0 <= n < 64` | `J0` |
| `JOINER_AFTER_EPOCH_UPDATE(n)` | After each observed epoch update, `0 <= n < 64` | `J0` |
| `JOINER_AFTER_COMMIT_INSERT` | After the `joiner_commits` insert | `J0` |
| `JOINER_BEFORE_KEY_PACKAGE_DELETE` | Transaction remains open across the provider callback, immediately before exact deletion | `J0` |
| `JOINER_AFTER_KEY_PACKAGE_DELETE` | Exact KeyPackage delete completed inside the transaction | `J0` |
| `JOINER_BEFORE_COMMIT` | Before invoking the explicit `COMMIT` batch | `J0` |
| `JOINER_AFTER_COMMIT_RETURN` | Commit returned before the caller observes success | `J1` |

Application kills before commit require old state. During SQLite commit
the durable point is uncertain, so accept either complete state.

### Bootstrap checkpoints

Before claiming product bootstrap, separately kill around each autocommit
identity insert, reservation seed and one-time KeyPackage insert. Require
absence or exact presence. Retain the disposable key and expected public
IDs before launching a killable child. L1's post-commit Alice pipe would
lose that key on early termination. ADR 0021's same-account limitation applies.

## SQLite-visible fault sweep

A test-only named VFS delegates one disposable connection to the selected
default VFS. Count, pause or inject actual SQLite codes. Recognize main DB
and rollback journal. Detect unexpected temporary files and fail on WAL or
shared memory under `journal_mode=DELETE`.

Run the following sweeps.

- quota exhaustion returning `SQLITE_FULL` from observed journal/main writes;
- `SQLITE_IOERR_READ`, `WRITE`, `FSYNC`, `TRUNCATE`, `DELETE`, and lock-family
  extended errors at the corresponding delegated operations;
- one-shot failure at every observed ordinal after the fault is armed;
- persistent failure beginning at every observed ordinal; and
- a commit-window child kill at observed journal write/sync, main-file
  write/sync, and journal delete checkpoints.

Disable faults, close or kill the writer, confirm exit and verify the same
database afresh. Persistent faults must fail closed while armed. On clean
reopen classify `I0`/`I1` or `J0`/`J1`, otherwise retain bounded failure
evidence. Forbid automatic repair, blind retry and hot-journal deletion.

The first retained sweep is bounded to 4,096 observed VFS operations per case,
192 application checkpoints, 4 KiB per control frame, 8 KiB per public
manifest, 64 KiB combined redacted child diagnostics, 90 seconds per child,
120 seconds per case, and 30 minutes per scenario command. Exceeding any bound
is a failure with `coverage=partial`; it is never reported as a pass. The final
manifest records the last fully explored operation and the total observed
operation count.

## Welcome owner follow-on matrix

After `E2E-TXN-001` is green, the same scheduler covers these owner-local
transactions without changing membership, reservation, approval, or MLS state:

| Boundary | Complete states allowed after reopen | Stable scenario |
| --- | --- | --- |
| Lease housekeeping updates before commit | Exact prior state | `E2E-MSG-002` |
| Lease row selected but not updated | Exact prior state | `E2E-MSG-002` |
| Lease update before commit | Exact prior state | `E2E-MSG-002` |
| Lease commit engine window | Prior eligible state or one new leased generation; attempts increment at most once | `E2E-MSG-002` |
| Lease commit returned, result lost | Exact new lease; no replacement until supplied-time expiry | `E2E-MSG-002` |
| Adapter failed before acceptance | Leased, pending, or exhausted according to one committed result transition | `E2E-MSG-002` |
| Adapter accepted, process killed before local report | Original lease remains; after expiry, retry uses byte-identical Welcome and endpoint | `E2E-MSG-002` |
| Accepted-result commit window | Same-generation leased or delivered, never pending through the success path | `E2E-MSG-002` |
| Failed-result commit window | Same-generation leased, pending, or exhausted according to one transition | `E2E-MSG-002` |
| Stale result after re-lease | New generation unchanged; stale result rejected | `E2E-AUTH-001` |
| Last attempt killed then expires | Next acquisition terminalizes exhausted and emits no work | `E2E-RETENTION-001` |

Adapter acceptance plus local delivered-state commit is not atomic. A
byte-identical idempotent retry after lease expiry is duplicate-tolerant
recovery, not exactly-once delivery, recipient receipt, or recipient processing.

## Schema migration, restore, and destructive-lab separation

- `E2E-UPGRADE-001` requires observable, numbered barriers around every
  DDL, copy and version step in distinct schema v1–v4 transactions.
  After a kill require exact source or target schema for that step.
- `E2E-RESTORE-001` copies a gracefully closed disposable directory,
  commits newer state and restores the old copy. Record acceptance as
  an expected gap pending a trusted monotonic anchor or trust-reset protocol.
- Optional Linux finite-filesystem/device-mapper work needs an isolated
  self-hosted runner and reviewed script refusing unmarked paths, host root,
  unresolved devices and existing mounts. Defer silent write loss, corruption,
  reset and power cuts pending separate oracle and destructive-lab review.

## Supervision, cleanup, and artifact safety

Use unique absolute temporary roots with exact markers. Reject symlink and
reparse escapes before copy, open and cleanup. Own every SQLite sidecar.
Use bounded, restrictively permissioned where possible, same-account channels
for keys and secret fixtures. Delete them after loading. Use one supplied
logical time and retained seed for recovery and leases.

Spawn only direct children. Bound output, terminate and reap every child
with `wait`. Never delete outside the marked case root. Fail cleanup errors,
including Windows open-handle deletion failures, without retries. Require
fresh verification and no child, open handle, live lease, mounted image or
marked directory before `result=pass`.

Allow two seconds for child exit, then ten seconds for bounded stdout/stderr
EOF after exit or reaping, accommodating Windows pipe delays. For negative
inviter/joiner retry-conflict probes only, run a fresh executable snapshot.
Allow two seconds to start each frame including startup, storage and
inter-acknowledgement work. Report `L2 retry writer startup timeout` on
initial silence. On later silence, identify the last checkpoint the
controller validated and acknowledged. That identifies a wait boundary.
It cannot show whether the writer received the acknowledgement or which
operation stalled. Keep the first chunk in
the bounded reader. Partial completion still has one second (`L2 frame timeout`).
Both waits share the case deadline. Add no bytes, retries or acknowledgements.
All eight joiner attempts must conflict without mutation. Evidence sweeps
retain their frame deadlines.

On a retry verifier timeout, terminate and reap first. Report a fixed stage
from the remaining one-use inputs and bounded stdout. Two remaining inputs
indicate startup. A remaining key alone indicates input handling. Once both are gone,
distinguish timeout before or after observed output. Inconsistent or unreadable
signals yield a generic verifier timeout. These are observations after reaping.
Even complete output on timeout cannot confirm a conflict.

For these negative probes only, compare the bounded encrypted database
before verifier launch and after reaping if both inputs are gone and the
verifier produced no bytes. Report only whether a rollback journal remains
or, without one, whether the database bytes changed. Missing or ambiguous
observations leave the failure unclassified. Never reopen SQLite to diagnose
a timeout or emit a digest, file path, identifier or child output. These
observations neither establish a commit nor enter the evidence bundle.

L2-5 keeps bounded in-memory `l2-io-observation-v1` diagnostics
(`publication=prohibited`, never `result=pass` or public integrity, schema,
retry, provenance, artifact-binding or redaction claims). L2-8 alone renders
`l2-evidence-candidate-v4` from complete recovery aggregates. Keep raw rendering,
validation and metadata constructors private. Reject dirty or mixed revisions,
missing, duplicate, reordered, contradictory or unknown claims before rendering.
Each case shares the matrix digest and carries only the following fields.

- scenario/case ID, canonical case index/count, seed, checkpoint or VFS
  operation code and ordinal;
- expected complete-state class or closed allowed class set and the exact
  observed class (`I0`, `I1`, `J0`, or `J1`);
- normalized SQLite primary/extended result code when injected;
- commit/dirty metadata, lock digest, pinned toolchain, actual `rustc -Vv`
  release/commit/host, platform/architecture, the closed runner-image tuple,
  GitHub run/attempt/workflow/repository/event metadata, and SQLCipher/SQLite
  versions;
- configured byte/time/operation bounds and last fully explored ordinal;
- hashes of the test binary, that case's closed baseline and post-recovery
  encrypted artifact set, the canonical key-framed matrix, and the sealed
  internal aggregate observation; and
- assertion summary, integrity/schema/semantic/redaction results, child/handle/
  lease/directory cleanup results, and `coverage=complete|partial`.

Treat `GITHUB_*`, `RUNNER_*`, compiler and Git output as self-reported.
Scan known stdout, stderr, SQLite diagnostics, frames, manifests and retained
artifacts for actual secrets and seeded synthetic canaries for every excluded
class. Omit raw paths, usernames, database keys, identities, invitation
generations, bearer capabilities, approvals, request fingerprints, MLS state,
KeyPackages, Welcome bytes, endpoints, plaintext, SQL parameters, crash dumps
and authority hashes that could confirm or correlate values.

## Supported-platform requirements

Require process kills and named VFS on `ubuntu-24.04` x64, `macos-15` arm64
and `windows-2025` x64. Retain image, OS and kernel details. Avoid Unix
signals, `/proc`, shell job control and platform path assumptions.
Extra platform tests cannot replace this matrix. Fail atomicity violations,
redaction failures, forbidden output, cleanup errors or overruns without
blind retries. Run full ordinal suites nightly and on other non-PR runs.
PR smoke must catch an intentionally defective adapter.

## Wave-2 implementation tasks

One owner per task. The lead integrates L2-2/L2-3, shared controller edits,
workspace, lockfile, check-cfg, canonical docs, ADR, threat model, roadmap,
audit brief, execution index, coverage, CI, checks, commits and PR.
All suites reuse L2-1 from `sessionctl` against real storage. Storage never
imports the application. Task estimates below count files.

### Task L2-0: Freeze the fault protocol and checked build boundary

M (3–5), no dependencies. Own `crates/storage-sqlcipher/src/fault_testing.rs`,
minimal hooks and private open path in `crates/storage-sqlcipher/src/lib.rs`,
protocol tests and compile-fail fixtures. Preserve `#![forbid(unsafe_code)]`.

Register `cfg(session_chat_storage_fault_testing)` under `unexpected_cfgs`
only for checked L2 builds. Require `debug_assertions` via `compile_error!`
and record `fault_build=true`. Ordinary `--all-features` builds must exclude
hooks. No runtime, CLI or fixture activation. Ordinary `create` and `open` use
`Connection::open_with_flags`. Only doc-hidden `fault_testing` entry points
select one constant via `Connection::open_with_flags_and_vfs`.

Test ordinary exclusion and exact secret-free statement barriers. Reject
occurrences ≥64, unknown versions/codes, oversized frames and duplicate or
misordered barriers, including deliberately faulty ordering. Run focused
storage tests, formatting and strict workspace Clippy.

### Task L2-1: Build the bounded process controller and verifier

M (3–5), after L2-0. Own `apps/sessionctl/src/l2_process.rs`, hidden cfg-only
export, fail-closed hidden binary role and `apps/sessionctl/tests/l2_process.rs`.
Leave L1 unchanged. Start with failing mixed-fixture and leaking-diagnostic
tests. Exercise graceful control, kills, timeout, excess output, missing
acknowledgement, lingering handles and cleanup deterministically. Run focused
L2 and L1 regression suites.

### Task L2-2: Retain inviter crash/restart atomicity

S (1–2), after L2-0/L2-1. `apps/sessionctl/tests/l2_crash_restart_inviter.rs`
and inviter fixtures cover every observed barrier against the table above.
Catch mixed states, repeated Adds and conflicting retry. Verify exact recovery
after lost results.

### Task L2-3: Retain joiner crash/restart atomicity

S (1–2), same dependencies. `apps/sessionctl/tests/l2_crash_restart_joiner.rs`
and joiner fixtures cover both provider callbacks. Reject conflicting retry,
retained KeyPackages after join and unpaired commit rows. Both suites reject
missing or duplicate coverage and leave storage files untouched.

### Task L2-4: Isolate the named VFS fault adapter

M (3–5), after L2-0. Confine documented unsafe/native boundaries to the
minimal publish-disabled `crates/storage-sqlcipher-fault-vfs/**` delegator.
Disable make-default. Compare defaults before/after registration and prove
ordinary bypass versus explicit named access. Detect wrong roles, skipped
ordinals, wrong codes and unexpected WAL/temp files. Run focused three-OS
tests, Clippy and rustdoc.

### Task L2-5: Sweep full and I/O errors

M (2–4), after L2-0/L2-1/L2-4. `apps/sessionctl/tests/l2_io_faults.rs`
and dedicated manifests discover exact clean counts for both roles.
Sweep every supported ordinal and kill window above on fresh closed cases,
record actual primary/extended codes and last explored ordinals internally.
Reject missing, partial or duplicate cases. No public `l2-evidence-v1` verdict.

### Task L2-6: Add durable Welcome owner crash cases

S (1–2 estimated), after L2-1/L2-2/L2-5.
`apps/sessionctl/tests/l2_outbox_crash_restart.rs`,
`apps/sessionctl/src/l2_process/welcome.rs` and `welcome_io.rs` reuse
supervision, private roots, named VFS, keyed verification and promotion.
Checked-only `WelcomeBarrier` hooks exercise real owner methods at 40
exact checkpoints across seven workloads. Trace every supported engine
ordinal separately per workload. Require full coverage, unchanged membership,
approval, reservation and MLS digests, byte-identical retry and rejection
of stale/foreign results or last-attempt resurrection. Verify alongside
`durable_outbox` and coordinator tests.
See [ADR 0025](../adr/0025-close-phase-one-recovery-and-conformance-evidence.md).

### Task L2-7: Retain migration and stale-snapshot evidence

M (3–5), after L2-2/L2-3/L2-5. Planned
`apps/sessionctl/tests/l2_migration_restore.rs` and migration fixtures plus
minimal storage checkpoint refactoring outside L2-0. Enforce migration and
restore rules above. Verify immutable fixture digests and existing migrations,
reject repaired schemas and invented identity/group scope. Record
`expected_gap=rollback-anchor-absent`.

### Task L2-8: Integrate the three-OS nightly gate

M (3–5 integration files per atomic commit), after L2-2/L2-3/L2-5.
The lead owns the [CI matrix](../../.github/workflows/ci.yml).
`apps/sessionctl/src/l2_process/evidence.rs` binds complete checkpoint,
SQLite-code and kill aggregates to exact in-process Git state, build compiler,
execution binaries, engine, GitHub workflow/run, runner and encrypted artifacts.
Require the scans and candidate fields below, all three OS jobs, independent
review and full workspace, Node, repository and dependency gates. Integrate
only bounded claims. L2-6 and L2-7 retain separate verdicts.

### CI regression rescue (2026-09-08)

PR #364 initially enabled all I/O ordinal sweeps on every PR, contrary to the
bounded PR cadence above. Run `34274938260` took 35m16s on Windows: initial
checked compilation took 10m43s, the external Cargo compile-fail fixture took
10m, and selecting the fault-VFS package alone rebuilt native dependencies in
8m49s. Windows then failed the joiner commit-return case after 15s with the
ambiguous `L2 child output` stage; that message conflated timeout, read failure,
output overflow, and reader disconnection, so it did not identify the cause.

API visibility is now checked with separate rustdoc compile-fail imports and a
positive public-bundle import against the built library. The VFS smoke command
selects both `sessionctl` and `storage-sqlcipher-fault-vfs` library roots to reuse
the same unified dependency graph. Full application-checkpoint sweeps remain
on PRs because they are cheap and cover the observed failure. Full I/O sweeps
remain on master, scheduled, and manual runs; PRs retain the defective-provider,
FULL, canary, and committed-inviter unlock regressions. Gate still requires all
three OS jobs. Pipe errors now report distinct bounded, secret-free causes;
raw child output and OS error messages are never added to those diagnostics.

Local success does not close the Windows failure or advance portable evidence;
retain passing hosted results from the repaired revision before doing either.

## Dispatch graph and checkpoints

```text
L2-0 fault protocol + exact adapter checkpoints
  |
  +--> L2-1 sessionctl controller/verifier
  |      +--> L2-2 sessionctl inviter crash suite --+
  |      +--> L2-3 sessionctl joiner crash suite ---+--> L2-8 E2E-TXN-001 integration
  |                                      |
  +--> L2-4 isolated named VFS ----------+--> L2-5 FULL/IOERR sweep --+
                                                                    |
                         L2-2 + L2-5 --> L2-6 outbox crash ----------+
                         L2-2 + L2-3 + L2-5 --> L2-7 migration/restore
```

Checkpoint A follows L2-0: human review freezes checkpoint ordering, the
test-only build boundary, and secret-free frame schema before parallel runtime
work. L2-1 and L2-4 then proceed in parallel with non-overlapping ownership.

Checkpoint B follows L2-1/L2-4: deliberately defective writer, verifier, VFS,
redaction, timeout, and cleanup cases must be RED before positive sweeps begin.
L2-2, L2-3, and L2-5 then proceed in parallel on separate test files.

Checkpoint C integrates `E2E-TXN-001` only after both process suites and the
portable I/O sweep are green on Linux, macOS, and Windows. Outbox, migration,
restore, and privileged Linux work retain separate scenario verdicts and may
not broaden that claim.

## Verification commands

Run commands for existing targets. The `l2_migration_restore` command
is reserved for L2-7 and has no target yet.

The L2 fault commands run in a CI/job environment with
`RUSTFLAGS=--cfg session_chat_storage_fault_testing`; the workflow supplies the
environment identically on all three operating systems. The ordinary full
workspace commands run without that cfg and prove that the retained product
graph does not expose the fault hooks.

```sh
cargo test -p sessionctl --test l2_process --all-features --locked --offline -- --test-threads=1
cargo test -p sessionctl --test l2_crash_restart_inviter --all-features --locked --offline -- --test-threads=1
cargo test -p sessionctl --test l2_crash_restart_joiner --all-features --locked --offline -- --test-threads=1
cargo test -p sessionctl --test l2_io_faults --all-features --locked --offline -- --test-threads=1
cargo test -p sessionctl --test l2_outbox_crash_restart --all-features --locked --offline -- --test-threads=1
cargo test -p sessionctl --test l2_migration_restore --all-features --locked --offline -- --test-threads=1
cargo test -p storage-sqlcipher --all-features --locked --offline
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
cargo test --workspace --all-features --locked --offline
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked --offline
node --test scripts/check-repository.test.mjs scripts/setup-codex-links.test.mjs
node --test spikes/sealed-invitation-provider/test/provider.test.mjs
node scripts/check-repository.mjs
cargo deny --all-features --locked check
```

Every unavailable command is reported exactly. A missing local `cargo-deny`
does not convert dependency policy into passing evidence; CI remains required.

## Claims that remain prohibited

Even after every task in this plan passes, do not claim:

- protection from OS crash, real power loss, lying flushes, filesystem,
  firmware, controller, or hardware faults;
- stale-snapshot detection, rollback resistance, or a trusted monotonic clock;
- exactly-once delivery, recipient receipt, recipient processing, or no remote
  duplicate after adapter-acceptance ambiguity;
- production durability, production storage, secure deletion, backup safety,
  restore safety, rekey safety, or old-secret erasure;
- platform-vault custody, hostile same-account process isolation, crash-dump or
  swap protection, or unlocked-endpoint protection;
- portability beyond the exact pinned dependency graph, hosted runner images,
  OS/architecture/filesystem combinations, and operations actually retained;
- WAL safety or authorization to change `journal_mode=DELETE` or
  `synchronous=FULL`;
- a durable human-approval/replay owner, deployable independent-process client,
  network transport, hosted realm, privacy, anonymity, or production readiness;
  or
- completion of L3-L6, real-network, container, platform-vault, rollback-anchor,
  release, or operated-service gates.

The strongest permitted conclusion is narrower: on the exact tested
SQLCipher/SQLite graph and platform matrix, after a bounded application-process
kill or injected SQLite-visible full/I/O error, fresh reopen exposed one
complete allowed transaction state, exact retry did not repeat the MLS
membership transition, known case surfaces passed secret scans, and supervised
cleanup completed. Complete capture and redaction remain unproved.

## Candidate v4 and independent verification

ADRs 0028, 0030 and 0034 retire unsigned v1 and candidates v2/v3.
`candidate_v2` is retired because its caller-selected channel inventory could
not prove complete capture. `candidate_v4` retains candidate v3 recovery,
provenance, and redaction-demotion fields, then adds mandatory build-bound
`rustc_sha256` alongside
`provenance=self-reported`, `publication=requires-external-attestation`, and
role-specific `verifier_binary_sha256`, `producer_binary_sha256`, and
`fault_driver_binary_sha256` (`none` unless a separate Welcome harness runs).
`test_binary_sha256` equals the verifier digest for ordinary sweeps and the
fault-driver digest for Welcome engine sweeps. Digests are captured before
execution, cases run private binary snapshots, and source changes or mixed
baseline/case identities reject the aggregate. Every v4 record also requires
`secret_scan=pass`, `capture_completeness=unproven`, and
`redaction=unverified`. The positive v4 fixture is
`scripts/fixtures/l2-candidate-v4.json`; v3 and v2 fixtures beside it are
retained as synthetic, unsigned negative test data and current parsers reject
them.

The CI collector writes JSON arrays of canonical case records under
`target/l2-candidates/` only after a successful complete suite. Non-PR CI attests
those exact arrays; the three-OS artifact upload retains them for 14 days.
PR artifacts remain unsigned. The consumer obtains the bundle independently,
reviews the expected source/workflow commit, and supplies the installed trusted
GitHub CLI's absolute path and SHA-256 digest:

```sh
node scripts/verify-l2-evidence.mjs CANDIDATE.json EXPECTED_COMMIT ABSOLUTE_GH_PATH APPROVED_GH_SHA256
```

The verifier never accepts downloaded verification-result JSON or a trust root
chosen by the candidate. It checks and boundedly reads opened file handles,
executes a private copy of the approved CLI bytes, then checks certificate
repository, workflow, commit, hosted-runner and run/attempt fields and the exact
subject digest. The returned receipt identifies those bytes; copying a receipt
alone is not independent verification. GitHub account authentication uses the
configured CLI/Keychain without inherited token overrides. The verified source
and workflow, trusted builder/tool bootstrap, GitHub/Sigstore and consumer OS
remain trust assumptions. A signed builder statement is not proof against a
compromised builder, nor independent proof of compiler or hardware identity.

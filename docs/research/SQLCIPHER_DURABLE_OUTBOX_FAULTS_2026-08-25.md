# SQLCipher durable Welcome-outbox fault decision packet

Status: historical implementation input. The proposed v2 schema and commands
below describe the review snapshot. See `crates/storage-sqlcipher/README.md`
for later schema revisions. This packet establishes no durability claim.

Date: 2026-08-25

## Decision summary

Migrate `storage-sqlcipher` before implementing `WelcomeOutboxPort`. Schema v1
cannot preserve lease semantics across reopen. Give each Welcome one
authoritative v2 outbox row. Use `BEGIN EXCLUSIVE` for migration and
`BEGIN IMMEDIATE` per lease or result. Retain ADR 0017's `journal_mode=DELETE` and
`synchronous=FULL` until sidecar, backup, performance and fault evidence
supports another decision.

Test deterministic Rust transitions, child kills at explicit boundaries and
SQLite-visible failures (`SQLITE_FULL`, `SQLITE_IOERR_*`). The target after reopen is complete old or new owner
state without repeating MLS membership mutation. Privileged Linux tests
supplement the portable suite. Never target user data or normal filesystems.

## Scope and evidence labels

Research only. Observations describe `origin/master` at
`ca330027703c175775d1300e8758a84db4adff47`. Primary-source findings support
the recommendations below. Unresolved risks limit any durability claim.

## Repository observations

- `storage-sqlcipher` pins `rusqlite` 0.40.1, bundled SQLCipher 4.14.0
  (SQLite 3.51.3) and vendored OpenSSL. `SqlCipherStorage` wraps one
  `Connection` in a mutex. It uses `SQLITE_OPEN_READ_WRITE | SQLITE_OPEN_NO_MUTEX`,
  adding `CREATE` only for new databases.
- Opens request `DELETE`, `synchronous=FULL`, `temp_store=MEMORY`,
  `secure_delete=ON`, `trusted_schema=OFF` and `foreign_keys=ON` without
  complete readback.
- v1 expects one integer (1) in `storage_metadata` but lacks a singleton
  key and reads an unspecified row. `inviter_joins` holds Welcome and
  endpoint bytes, expiry and `outbox_state` (only 1).
- One immediate transaction commits real inviter MLS, invitation consumption,
  approval/replay values and pending Welcome. Tests simulate pre-commit
  rollback and lost successful commit results. Migration, durable leasing
  and reporting, kill/I/O harnesses and stale-snapshot detection are absent.
- The in-memory owner implements all four states below. Leasing increments
  attempts, issues scoped monotonic identities and allows expired replacement.
  `WelcomeOutboxPort` consumes opaque leases, rejecting stale or foreign
  results without a coordinator ledger.
- CI tests the Rust workspace on `ubuntu-24.04` x64, `macos-15` arm64 and
  `windows-2025` x64 with Rust 1.97.1.

## Primary-source findings

### Transactions and ambiguous outcomes

SQLite permits one writer. Immediate acquisition may return `SQLITE_BUSY`.
Exclusive acquisition also blocks readers in rollback mode. Read transactions
retain historical snapshots until completion. [SQLite transaction documentation](https://www.sqlite.org/lang_transaction.html)

`SQLITE_FULL`, `SQLITE_IOERR`, interruption or allocation failure may undo
a statement or transaction. Inspect connection state for diagnostics and
explicitly roll back to normalize errors. See [SQLite transaction error behavior](https://www.sqlite.org/lang_transaction.html#response_to_errors_within_a_transaction),
[autocommit state](https://www.sqlite.org/c3ref/get_autocommit.html) and [transaction state](https://www.sqlite.org/c3ref/txn_state.html).
`TransactionBehavior::Immediate` and `Exclusive` select corresponding `BEGIN`
forms. Rust transactions default to rollback on drop, `commit()` consumes
ownership and extended SQLite codes are available. [`rusqlite` 0.40.1 transaction source](https://github.com/rusqlite/rusqlite/blob/v0.40.1/src/transaction.rs)

**Recommendation.** Treat every failure after invoking COMMIT as ambiguous.
Make no alternative transition. Close, reopen with the same key, run integrity
gates and recover by exact transaction or lease identity.

### Rollback journal, WAL, and filesystem assumptions

FULL flushes the rollback journal before writing and flushing database pages.
Journal presence determines apparent commit. Reopen replays hot journals.
Incomplete flush, partial delete or garbage writes can violate assumptions.
[SQLite atomic commit](https://www.sqlite.org/atomiccommit.html)

In DELETE mode, `synchronous=EXTRA` syncs the directory after journal unlink.
Some filesystems otherwise risk losing a recent commit after power loss,
though SQLite expects no corruption. [SQLite synchronous pragma](https://www.sqlite.org/pragma.html#pragma_synchronous)

WAL appends commit records before checkpointing to the main file. Long
reads can prevent checkpoint completion. Omitting the persistent WAL during
copy or move risks lost commits or corruption. [SQLite WAL documentation](https://www.sqlite.org/wal.html)

With required temporary-store settings, SQLCipher encrypts database, journal
and WAL pages with the database key. `cipher_integrity_check` reports one row
per invalid page HMAC or size error. [SQLCipher design](https://www.zetetic.net/sqlcipher/design/) and [SQLCipher API](https://www.zetetic.net/sqlcipher/sqlcipher-api/#pragma-cipher-integrity-check)

**Recommendation.** Require exact `delete` and `FULL` readback. Measure `EXTRA`
before revising ADR 0017. Test `-wal` and `-shm` preservation and missing
sidecar detection only in a separate WAL fixture.

### Application-schema migration

SQLite leaves `PRAGMA user_version` to applications. Rebuild tables inside
a transaction by creating, copying, dropping, renaming and checking foreign
keys. Direct `sqlite_schema` edits require specialized procedures.
[SQLite pragma documentation](https://www.sqlite.org/pragma.html#pragma_user_version) and [ALTER TABLE procedure](https://www.sqlite.org/lang_altertable.html#making_other_kinds_of_table_schema_changes)

Read back settings because SQLite silently ignores unknown pragmas.
`PRAGMA integrity_check` excludes `PRAGMA foreign_key_check`. [SQLite pragma documentation](https://www.sqlite.org/pragma.html)

**Recommendation.** Keep the pinned cipher format. Skip `cipher_migrate`,
which upgrades old SQLCipher major defaults. Custom settings require separate
export. [SQLCipher migration API](https://www.zetetic.net/sqlcipher/sqlcipher-api/#pragma-cipher-migrate)

### Fault injection and process termination

SQLite tests use VFS shims for quotas, journal/sync ordering and faults.
They sweep deterministic one-shot and persistent failures before disabling
faults and checking integrity. Crash tests use another VFS and process.
The VFS also controls locking, shared memory and device characteristics.
[SQLite VFS](https://www.sqlite.org/vfs.html), [VFS I/O methods](https://www.sqlite.org/c3ref/io_methods.html) and [SQLite testing](https://www.sqlite.org/testing.html#io_error_testing)

Disk full (`SQLITE_FULL`) can involve temporary storage. `SQLITE_IOERR`
has extended codes covering reads, writes, syncs (including directory),
truncations, deletions and locks. [SQLite result codes](https://www.sqlite.org/rescode.html)

[Rust `Child::kill`](https://doc.rust-lang.org/std/process/struct.Child.html#method.kill) forces exit (Unix `SIGKILL`).
[Windows `TerminateProcess`](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-terminateprocess) stops threads and requests I/O cancellation asynchronously.

**Recommendation.** The child reports a named boundary via inherited IPC.
The parent acknowledges, calls `Child::kill()`, waits for termination and starts a fresh
verifier on the same disposable database. Inject VFS faults at internal
`xWrite`, `xSync`, `xTruncate` and `xDelete` boundaries too.

Linux can fail reads/writes, silently drop writes or corrupt selected I/O
during configured intervals. [Linux kernel `dm-flakey` documentation](https://docs.kernel.org/admin-guide/device-mapper/dm-flakey.html)
Defer `drop_writes` and corruption pending reviewed expected outcomes.
Silent loss violates ordinary SQLite-visible failure assumptions.

### Three-OS evidence and reproducibility

Fixed OS labels avoid `-latest` major migrations but hosted GA images
change weekly. [GitHub runner-images](https://github.com/actions/runner-images)

**Recommendation.** Keep the matrix above. Record setup-log image and
software versions, OS/kernel, architecture, verbose Rust version, Cargo.lock
digest, SQLCipher/SQLite/provider versions, journal/synchronous readback,
binary hash, scenario ID, fault point, seed and database-artifact hashes
in a bounded manifest.

## Exact schema-v2 recommendation

Use stable numeric values in the database and closed Rust enums at the API:

| Value | Meaning |
| ---: | --- |
| 1 | pending |
| 2 | leased |
| 3 | delivered (adapter acceptance recorded) |
| 4 | attempts exhausted |

Rebuild `storage_metadata` as a singleton:

```sql
CREATE TABLE storage_metadata_v2 (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    schema_version INTEGER NOT NULL CHECK(schema_version = 2),
    store_instance_id BLOB NOT NULL UNIQUE
        CHECK(length(store_instance_id) = 16)
) STRICT;
```

Rebuild `inviter_joins` without Welcome-delivery columns, retaining all current
membership, invitation, replay, approval, and exact-retry constraints. Create
one authoritative one-to-one outbox table:

```sql
CREATE TABLE welcome_outbox_v2 (
    transaction_id BLOB NOT NULL PRIMARY KEY
        REFERENCES inviter_joins_v2(transaction_id) ON DELETE RESTRICT
        CHECK(length(transaction_id) = 16),
    welcome BLOB NOT NULL CHECK(length(welcome) BETWEEN 1 AND 65536),
    endpoint BLOB NOT NULL CHECK(length(endpoint) BETWEEN 1 AND 4096),
    outbox_expires_at INTEGER NOT NULL CHECK(outbox_expires_at > 0),
    state INTEGER NOT NULL CHECK(state IN (1, 2, 3, 4)),
    delivery_attempts INTEGER NOT NULL
        CHECK(delivery_attempts BETWEEN 0 AND 32),
    maximum_delivery_attempts INTEGER NOT NULL
        CHECK(maximum_delivery_attempts BETWEEN 1 AND 32),
    lease_generation INTEGER NOT NULL CHECK(lease_generation >= 0),
    lease_expires_at INTEGER,
    CHECK(lease_generation = delivery_attempts),
    CHECK(lease_expires_at IS NULL OR lease_expires_at > 0),
    CHECK(lease_expires_at IS NULL OR lease_expires_at <= outbox_expires_at),
    CHECK(
        (state = 1 AND lease_expires_at IS NULL
                   AND delivery_attempts < maximum_delivery_attempts)
        OR (state = 2 AND lease_expires_at IS NOT NULL
                      AND delivery_attempts BETWEEN 1 AND maximum_delivery_attempts)
        OR (state = 3 AND lease_expires_at IS NULL
                      AND delivery_attempts BETWEEN 1 AND maximum_delivery_attempts)
        OR (state = 4 AND lease_expires_at IS NULL
                      AND delivery_attempts = maximum_delivery_attempts)
    )
) STRICT;
```

Temporary names may vary. Preserve relationships. Commit state 1,
attempts/generation 0, NULL lease expiry and bounded `maximum_delivery_attempts`
atomically with MLS and invitation consumption. Storing the ceiling prevents
configuration changes from reinterpreting committed work.

Keep leases opaque, unserialized and absent from diagnostics. Bind each to
a process-local `Arc` shared only among clones of this open store (rejects
reopen), 16-byte store ID (rejects foreign stores), 16-byte transaction ID
and exact nonzero acquisition generation (reject ABA after re-lease).
A stale copy retains the store ID.

## Exact v1-to-v2 migration transaction

### Entry classification

Key the database and require nonempty `cipher_version`. Before mutation,
require exactly one metadata row, complete matching schema and one of these
`(user_version, metadata_version)` pairs.

- `(0,1)` permits v1 migration.
- `(2,2)` permits v2 with a valid nonzero 16-byte singleton store ID.

Reject all other cases including future versions. Never repair partial
migrations. Check `sqlite_schema`, `table_xinfo`, `foreign_key_list` and
`index_list` for every owned table. Verify closed table/index names, exact
column order, affinity, nullability, primary and foreign keys and critical
CHECK constraints. Raw SQL hashes alone suffice only as fixture evidence.

### Transaction body

Run the following logical sequence through
`TransactionBehavior::Exclusive`; do not use `execute_batch` in a way that
hides which assertion failed:

1. Recheck the exact v1 classification inside the transaction.
2. Generate one nonzero random 16-byte store identifier. It is an identifier,
   not a database encryption key or rollback anchor.
3. Create `storage_metadata_v2`, `inviter_joins_v2`, and
   `welcome_outbox_v2` with exact closed definitions.
4. Copy the one metadata record as version 2 plus the new store identifier.
5. Copy every inviter membership record to `inviter_joins_v2`.
6. Copy every v1 Welcome, endpoint, and expiry to `welcome_outbox_v2` as
   pending with attempts/generation 0, NULL lease expiry, and the selected
   bounded attempt ceiling.
7. Prove old/new inviter and outbox row counts match; prove every v1 inviter
   maps to exactly one v2 outbox row; and prove all copied byte values and
   scalar values compare exactly.
8. Drop the old `inviter_joins` and `storage_metadata` tables, then rename
   `inviter_joins_v2`, `welcome_outbox_v2`, and `storage_metadata_v2` to their
   final names. Recreate only the reviewed v2 indices.
9. Run `PRAGMA foreign_key_check` and reject any returned row.
10. Set `PRAGMA user_version=2`, read it back as 2, and re-run the complete
    v2 structural and relational assertions inside the transaction.
11. Commit exactly once.

After commit, close and reopen. Require exact v2 classification,
`cipher_integrity_check` with no rows, `quick_check` equal to `ok`, an empty
`foreign_key_check`, exact recovery of every membership/outbox fixture, and
successful idempotent open without another migration.

If any statement or assertion before COMMIT fails, explicitly roll back and
close. If COMMIT returns an error or the process dies after entering it, classify
the outcome only by reopening: exact v1 is a clean rollback, exact v2 is a clean
commit, and anything else is a hard failure retained for investigation. Do not
write a marker outside the database and do not “finish” a mixed schema.

## Compatibility-fixture strategy

Use obvious test keys and generated identities. Exclude real invitations,
MLS state, capabilities and user data.

1. Preserve an immutable closed encrypted v1 database independent of migration
   code. Include public test key in code, SHA-256, creator command, SQLCipher
   4.14.0/SQLite 3.51.3 settings and secret-free expected rows.
2. Build exact v1 DDL for empty, single-row, maximum-size and bounded
   multi-row cases.
3. Compare fresh canonical v2 structure and behavior against migrated fixtures.
4. Use known keyed DDL instead of editing ciphertext. Reject missing/duplicate
   metadata, future versions, swapped v1/v2 labels, incomplete v2 tables,
   illegal state tuples, orphans and invalid lengths before application mutation.
5. Copy the immutable fixture to a unique disposable directory per case.
   Kill or fault at each numbered step. Require exact v1 or v2 on reopen.
6. Version 3 must report unsupported version, never wrong key or new database.

## Durable lease and result semantics

Each operation uses one `BEGIN IMMEDIATE` transaction. Reports check process
scope then durable store ID. Mutate only the exact leased transaction and
generation with unexpired lease and outbox. Require one changed row per
transition. Preserve membership, reservation, replay, approval, payload,
endpoint and outbox expiry. Reports preserve attempts and generation too.

### Lease acquisition

Terminalize expired final-attempt leases as exhausted. Select at most one
pending or expired (`expiry <= now`) lease candidate in transaction-ID order.
Require attempts below stored ceiling and `outbox_expires_at > now + lease_seconds`.
Compare-and-set the exact row to leased, increment attempts and generation once,
set exact lease expiry and retrieve stored bytes. Commit before constructing
`LeasedWelcome`. Never release work on storage error.

### Accepted result

Mark delivered and clear lease expiry. Same-generation delivered is idempotent
success. Other mismatches conflict. Recover ambiguous COMMIT internally by
reopening immediately when possible. Matching delivery succeeds, unchanged
lease remains unknown until resolution or expiry, other generations conflict.
Coarse errors suffice without coordinator recovery state.

### Failed result

Clear lease expiry to NULL and set pending if attempts remain, otherwise
exhausted. Reject stale, foreign, delivered and re-leased results. After
ambiguous COMMIT, recover pending/exhausted or the old lease by reopening.
Only the store determines later eligibility.

### Adapter acceptance ambiguity

Remote acceptance and local commit cannot be atomic. A crash between them
leaves a lease. After expiry retry byte-identical envelope and endpoint.
LocalV1 must deduplicate exact envelopes. Acceptance implies neither
exactly-once delivery nor recipient receipt or processing.

## Write-boundary fault matrix

Each row runs against a unique disposable copy, disables the fault before
verification, closes every surviving handle, reopens in a fresh verifier
process, and runs SQLCipher HMAC, SQLite quick, foreign-key, schema, and semantic
checks.

| Boundary or fault | Injection | Required reopen result | Stable scenario |
| --- | --- | --- | --- |
| Before owner transaction begins | application hook + child kill | reservation only; no MLS, join, or outbox row | `E2E-TXN-001` |
| After MLS pages are staged | hook, VFS `xWrite`, kill | exact old state or complete committed state; never MLS without consumed invitation/outbox | `E2E-TXN-001` |
| After inviter row is staged | hook + kill | exact old or complete new state | `E2E-TXN-001` |
| After outbox row is staged | hook + kill | exact old or complete new state | `E2E-TXN-001` |
| After reservation consumption is staged | hook + kill | exact old or complete new state | `E2E-TXN-001` |
| Journal write/sync, main write/sync, journal delete | VFS fail point + kill sweep | old complete or new complete; hot journal recovers; no mixed visibility | `E2E-TXN-001` |
| COMMIT returned, caller result lost | hook + kill | complete new state; exact transaction retry does not repeat MLS | `E2E-TXN-001` |
| Lease selected but not updated | hook + kill | previous pending/expired-lease state | `E2E-MSG-002` |
| Lease update before commit | hook/VFS/kill | old eligibility or one committed new generation; attempts increment at most once | `E2E-MSG-002` |
| Lease COMMIT result lost | hook + kill | new lease recovered; no second lease until expiry | `E2E-MSG-002` |
| Stale result after re-lease | deterministic two-worker schedule | old generation cannot deliver or release new generation | `E2E-MSG-002` |
| Foreign-store result | lease from separately created database | no mutation | `E2E-AUTH-001` |
| Adapter failed before acceptance | coordinator fault + result transaction faults | exact lease becomes pending/exhausted or remains until expiry | `E2E-MSG-002` |
| Adapter accepted, process killed before report | adapter handshake + kill | lease expires; byte-identical retry; one membership commit | `E2E-MSG-002` |
| Accepted-result update before/during/after commit | hook/VFS/kill | leased or delivered at same generation; never pending through success path | `E2E-MSG-002` |
| Failed-result update before/during/after commit | hook/VFS/kill | leased, pending, or exhausted according to one committed transition | `E2E-MSG-002` |
| Last attempt crashes then lease expires | hook + explicit clock | next acquisition terminalizes exhausted and emits no work | `E2E-RETENTION-001` |
| `SQLITE_FULL` on journal/main write; unexpected file-backed temp | quota VFS, every operation index | coarse failure; old/new complete state; no leaked work; baseline proves no file-backed temp | `E2E-TXN-001`, `E2E-ABUSE-001` |
| Extended I/O failure on read/write/sync/truncate/delete/lock | VFS, one-shot and persistent modes | no mixed state; persistent error fails closed; clean reopen after disabling fault | `E2E-TXN-001` |
| Read transaction held across writer commit | two connections + barrier | old reader keeps old snapshot; new transaction/reopen sees new complete state | `E2E-TXN-001` |
| v1 migration at every numbered step | hook/VFS/kill | exact v1 or exact v2 only | `E2E-UPGRADE-001` |
| WAL commit before/after checkpoint | WAL-only lab with complete sidecar set | complete state when all sidecars retained | `E2E-UPGRADE-001` |
| WAL main file copied without sidecars | intentionally defective lab copy | harness detects loss/rejection; never accepted as valid backup method | `E2E-UPGRADE-001` |
| Restore a valid older closed snapshot | replace only disposable test directory | current design reopens old state; record missing rollback detection as expected gap | `E2E-RESTORE-001` |
| Fault while recovering a prior hot journal | stacked VFS fault | fail closed; next clean reopen remains recoverable or emits a retained hard failure | `E2E-TXN-001` |

For every atomicity case, assert the full cross-product, not just row counts:
reservation state, exact MLS snapshot/epoch, inviter transaction identity,
approval/replay values, outbox bytes, state, attempts, generation, and lease
expiry. “Integrity check passed” alone does not prove Session Chat atomicity.

## Safe harness design

### Portable required suite

- Isolate native faults in a test-only support crate or reviewed C shim.
  Preserve `storage-sqlcipher`'s unsafe Rust ban. Select a named non-default
  VFS through `rusqlite` `open_with_flags_and_vfs`.
- Tag main, journal, WAL, shared-memory and temporary roles by operation
  index. Sweep one-shot then persistent failures from every observed operation.
  Return actual SQLite codes so rollback and reopen run.
- Bound fail points, bytes, child lifetime, output and retention. Record the
  last explored point. Partial sweeps cannot pass.
- Use the kill handshake above, IPC barriers for concurrent connections,
  supplied lease time and sleeps only as watchdogs.
- Use fresh fixture directories. Refuse outside paths and symlink/reparse
  escapes. Print only redacted case IDs and hashes. Confirm teardown leaves
  no children, mounted images, handles or leases.

### Linux-only supplemental lab

On a dedicated self-hosted runner validate every device and mount path
before formatting. Use a fresh sparse backing file, loop device, disposable
filesystem and device-mapper target. Unmount and remove only this run's
resources. Never use ordinary PR runners or fill the root volume.

Start with finite-filesystem `ENOSPC`, then `dm-flakey` with `error_writes` and
`error_reads`. Arm only on boundary handshake. Avoid timing-dependent
assertions. Preserve device-mapper table and kernel/filesystem versions.
Future macOS sparse image and Windows VHDX labs need independent privilege,
cache and teardown evidence.

## Candidate commands and scenario mapping

These commands are candidate inputs for the implementation spine. They do not
exist or pass merely because this research names them.

| Stable scenario | Candidate command | Required platforms |
| --- | --- | --- |
| `E2E-UPGRADE-001` | `cargo test -p storage-sqlcipher --test schema_migration --all-features --locked --offline -- --test-threads=1` | Linux, macOS, Windows |
| `E2E-TXN-001` | `cargo test -p storage-sqlcipher --test crash_restart --all-features --locked --offline -- --test-threads=1` | Linux, macOS, Windows |
| `E2E-TXN-001` | `cargo test -p storage-sqlcipher --test io_faults --all-features --locked --offline -- --test-threads=1` | Linux, macOS, Windows |
| `E2E-MSG-002`, `E2E-AUTH-001`, `E2E-RETENTION-001` | `cargo test -p storage-sqlcipher --test durable_outbox --all-features --locked --offline -- --test-threads=1` | Linux, macOS, Windows |
| `E2E-RESTORE-001` | `cargo test -p storage-sqlcipher --test stale_snapshot --all-features --locked --offline -- --test-threads=1` | Linux, macOS, Windows |
| `E2E-TXN-001`, `E2E-ABUSE-001` | `sudo ./scripts/sqlcipher-storage-fault-lab-linux.sh --scenario all` | Dedicated Linux lab only |

The ordinary affected gate remains:

```sh
cargo test -p storage-sqlcipher --all-features --locked --offline
cargo test -p session-transport -p session-inviter-transaction -p storage-sqlcipher --all-features --locked --offline
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
cargo test --workspace --all-features --locked --offline
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked --offline
node scripts/check-repository.mjs
node --test scripts/check-repository.test.mjs scripts/setup-codex-links.test.mjs
```

Each fault command should emit the bounded evidence manifest required by
`docs/plans/REAL_WORLD_E2E_TESTING.md`, including an explicit assertion that
captured stdout, stderr, SQLite diagnostics, and crash output omit known fixture
keys, invitation generations, approval bytes, MLS state, Welcome bytes, and
endpoint capabilities.

## Portable evidence, Linux-only evidence, and prohibited claims

| Evidence | Honest scope |
| --- | --- |
| Exact schema migration and fixtures | Portable application/SQLCipher behavior when green on all three pinned CI labels |
| Deterministic state faults | Portable Session Chat transition evidence; not native storage-failure evidence |
| Named VFS FULL/IOERR sweep | Portable SQLite-visible fault evidence for the exact bundled graph and tested default VFS delegation |
| Child kill at explicit boundaries | Portable application-process crash/restart evidence; not OS crash or power loss |
| Rollback-journal hot-reopen tests | Exact tested SQLCipher/SQLite/filesystem combinations only |
| GitHub three-OS matrix | Hosted-runner compatibility and traceability; not reproducible binaries or consumer hardware coverage |
| Finite loop filesystem and `dm-flakey` | Linux-only lab evidence for the recorded kernel/filesystem/device-mapper setup |
| WAL sidecar laboratory | Harness/compatibility evidence only; not authorization to change the product journal mode |
| Valid stale snapshot restore | Evidence that rollback detection is absent until an external monotonic anchor exists |

Withhold claims about production durability or packaging, secure deletion,
filesystem independence, complete platform coverage, truthful firmware,
drives or hardware flushes.

## Decisions, confidence, and unresolved risks

### Decisions with high confidence

Migrate first and reject mismatches. Preserve single outbox authority,
transactional lease/report boundaries and portable VFS plus kill testing.
Encrypted storage alone cannot detect stale valid copies.

### Decisions with medium confidence

The proposed minimum schema may retain payloads in `inviter_joins` only
with one authoritative copy. DELETE/FULL minimizes contract changes.
Process scope, random store ID and generation should reject foreign/stale
leases except database rollback.

### Unresolved risks

- Restores can resurrect work and store IDs. Supplied wall time can roll
  back too. Restart-safe time policy remains undecided.
- Select and audit VFS language and packaging without weakening production
  `#![forbid(unsafe_code)]`. Neither three-OS kill nor VFS portability is
  demonstrated here.
- `WelcomeOutboxPort` consumes leases on report. Test persistent failures
  for unbounded retry loops despite coarse errors.

## Smallest concrete inputs for the implementation spine

1. Land immutable v1 and failing migration/outbox tests before adapter code.
2. Implement the exact migration, four-state schema and scoped transactions
   above. Add `maximum_delivery_attempts` to atomic inviter input. Bound lease
   duration and supplied `now` at acquisition.
3. Require green portable child/VFS tests on Linux, macOS and Windows for
   Task 9. Record stale restoration as an expected failed security gate
   pending a rollback anchor or explicit trust-reset protocol.

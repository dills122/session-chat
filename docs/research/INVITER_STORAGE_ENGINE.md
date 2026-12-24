# Inviter transaction storage and vault-key decision packet

Status: local macOS compatibility spike completed; no production storage
dependency selected

Reviewed: 2026-08-20

## Decision question

Can SQLCipher transact all ADR 0008 inviter state while keeping copied
files useless without an externally unsealed key?

## Executive conclusion

The authorized macOS compatibility probe passed. Continue evaluation only.
Production requires reproducible pinned three-OS CI, native crypto and
transitive license/advisory/source/duplicate review and the gates below.

## Observed compatibility result

`spikes/sqlcipher-inviter-store` retains its own manifest and lock outside
the workspace.

**Observed on 2026-08-20:**

- macOS Darwin 25.5.0, Apple silicon, Rust/Cargo 1.97.1;
- `rusqlite` 0.40.1, `libsqlite3-sys` 0.38.2, bundled SQLCipher 4.14.0
  Community Edition, and `mls-rs-core` 0.27.0;
- raw 32-byte key injection and immediate wrong-key rejection;
- one connection and SQL transaction for real `GroupStateStorage::write`,
  MLS epochs, invitation, replay, approval, result, endpoint and pending
  encrypted Welcome outbox;
- full pre-commit rollback and complete recovery with idempotent exact retry
  after injected result loss;
- no fixture plaintext or SQLite header in closed main file;
- one-byte page mutation rejected;
- separate process exit before commit restored complete old state.

The spike used rollback journaling, `synchronous=FULL`, memory-only temporary
storage, secure deletion, disabled trusted schemas, foreign keys, coarse
public errors and retained sensitive Rust buffers zeroized on drop.

Open gates at review included Linux/Windows packaging, vault integration,
unlock/lock, rekey, backup, migration, deletion, durable leases and separate
joiner KeyPackage deletion transaction. Require confidentiality checks on
copied main, journal, WAL and temporary files. Wrong key, tampering, truncation,
disk full, process kill and simulated power failure must fail closed with
only complete old or new states recoverable. Process exit cannot establish
power-loss or dishonest-device tolerance. Valid older copies require a trusted
monotonic anchor or explicit limitation.

## Method and scope

Compared primary documentation and pinned source for crash atomicity, sealed
file confidentiality/integrity, external raw keys, replaceable Rust adapters,
cross-platform dependency cost and retained fault evidence. Excluded hosted
databases, remote keys, server persistence, multi-device sync and final
keychain choice.

## Evidence

### SQLite and `rusqlite`

- [SQLite atomic commit](https://www.sqlite.org/atomiccommit.html) treats rollback-journal writes as atomic across OS crashes or power
  loss subject to VFS, filesystem and hardware assumptions.
- [SQLite WAL documentation](https://www.sqlite.org/wal.html) warns `synchronous=NORMAL` may omit commit barriers and lose
  durability. Specify and fault-test settings explicitly.
- [`rusqlite` README](https://github.com/rusqlite/rusqlite/blob/master/README.md) 0.40.1 recommends `bundled` for app-controlled databases.
  `bundled-sqlcipher` needs platform crypto.
  `bundled-sqlcipher-vendored-openssl` adds vendored OpenSSL.

The review recommends using SQLite as an atomicity oracle. Record encryption exposes
schema/access metadata and requires nonce, derivation, migration and deletion
protocols. Keep as fallback only.

### SQLCipher

- [SQLCipher design](https://www.zetetic.net/sqlcipher/design/) supports raw vaulted keys, encrypted pages with HMAC and encrypted
  journal/WAL page data under documented temporary-store builds.
- [SQLCipher license](https://www.zetetic.net/sqlcipher/license/) requires accessible BSD-style attribution for Community Edition.
  Packaged builds and private support belong to commercial editions.

The review favors whole-file protection because it avoids custom record crypto. Isolate native
packaging and provider costs behind a tested adapter on each platform.

**Subsequent workspace decision.** ADR 0017 uses rusqlite's documented
`bundled-sqlcipher-vendored-openssl` feature for the retained adapter because
the system-provider form fails closed on Windows when `OPENSSL_DIR` is absent.
The locked workspace graph now includes exact `openssl-sys` 0.9.117 and
`openssl-src` 300.6.1+3.6.3. This removes ambient provider discovery from the
three-OS build but enlarges the audited native dependency surface.

### redb

[redb repository](https://github.com/cberner/redb) describes stable pure-Rust ACID transactions, crash recovery and
savepoints. [redb write transactions](https://docs.rs/redb/latest/redb/struct.WriteTransaction.html) documents non-cryptographic XXH3 default checksums,
theoretical malicious workload/crash risk and two-phase extra `fsync`
with remaining hardware limits. This adds configuration burden without
solving record confidentiality.

### Exact `mls-rs` storage boundary

Commit `52a73dcaf0a3b122050922406dedf51eb7049c21` pinned `mls-rs` 0.56.0
and `mls-rs-core` 0.27.0. `Group::write_to_storage` serializes the snapshot
and calls `GroupStateStorage::write` with complete `GroupState` and epoch
inserts/updates. The spike exercised the hook directly. The Session Chat
adapter then lacked durable writes.

Require real snapshot and epochs inside the open inviter transaction.
Independent commits violate ADR 0008. Expose committed results only after
known success or recovery by transaction ID.

## Option comparison

| Option | Atomicity | Sealed copied files | Integration cost | Result |
| --- | --- | --- | --- | --- |
| Plain SQLite | Strong engine evidence | No | Low | Test oracle only |
| SQLite plus record AEAD | Strong engine evidence | Partial/design-dependent | High custom protocol cost | Fallback |
| SQLCipher through `rusqlite` | Strong engine evidence | Best documented fit | Native build/provider cost | Recommended spike |
| redb | ACID; documented crash modes | No | Low Rust cost, high crypto-design cost | Do not spike first |
| Custom encrypted snapshot files | Must be designed and proved | Design-dependent | Highest correctness cost | Reject |

## Proposed spike boundary

The spike should add no product API. It should implement a private adapter for
the `session-inviter-transaction` conformance contract and the exact `mls-rs`
storage hook, then run only deterministic fixtures and destructive temporary
database tests.

Required configuration and checks:

- exact dependency pins and committed lockfile;
- dynamic extension loading disabled;
- file-backed temporary stores disabled or proven encrypted;
- one connection and one writer for Phase 1;
- rollback journal plus full synchronization for the first evidence baseline;
- raw key injection only after vault unlock, immediate close on lock;
- key and plaintext buffers excluded from `Debug`, logs, panic messages, and
  generic serialization;
- schema versioning and fail-closed migrations;
- explicit size, row-count, retry, lease, and transaction-duration limits;
- process-kill fault points before, during, and after commit;
- byte inspection of every created file while closed; and
- recovery that never repeats MLS Add or releases a committed invitation.

## Evidence that would change the recommendation

- Build/license blocker — compare SQLite and redb with reviewed record encryption.
- Incompatible shared MLS transaction — stop and replace persistence boundary.
- Stronger platform-mounted encrypted store — consider replacement only after
  identical copy/crash tests.

## Next decision gate

The next investment decision was three-OS CI and platform-vault integration.
Resolve remaining gates or explicitly accept them by ADR before production.

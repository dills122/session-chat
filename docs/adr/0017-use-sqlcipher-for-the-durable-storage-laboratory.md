# ADR 0017: Use SQLCipher for the durable storage laboratory

Status: accepted for a bounded durable laboratory; inviter/joiner transactions,
durable Welcome-owner port, and client identity/group reload implemented; not
production storage

Date: 2026-08-20

## Context

ADRs 0016 and 0012 require encryption with external keys and separate inviter
and joiner transactions through real MLS calls. The macOS SQLCipher spike
established neither adapter integration nor production or vault readiness.

## Decision

The isolated `storage-sqlcipher` decision pinned `rusqlite` 0.40.1 with bundled
SQLCipher 4.14.0 and `bundled-sqlcipher-vendored-openssl`. Vendoring avoids
system discovery variance across three CI platforms. Cover native source, build
cost, licensing and advisories in locked dependency review. At RC5
[Cargo.toml](../../Cargo.toml) pins `rusqlite` 0.42.0 and [schema
migrations](../../crates/storage-sqlcipher/src/schema.rs) reach v6 (ADR 0023).

**Transactions**

- Accept only externally supplied nonzero 32-byte raw keys. Use one keyed
  connection, rollback journal, `synchronous=FULL`, memory-only temporary
  storage, secure deletion, trusted schemas disabled, foreign keys, strict
  tables, parameterized values and coarse public errors.
- Commit bounded inviter metadata only from `Group::write_to_storage`. Recover
  ambiguous commits by transaction ID. Retry exactly and idempotently. Reject
  conflicts. The one-shot admission value remains pending until proven outcome.
  Rollback releases reservations and requires discarding transient MLS state.
  Keep reservations under ambiguity. Require confirmed commit before exposing
  Welcome.
- One joiner SQL transaction spans group write and exact KeyPackage deletion.
  Block every cloned handle from other reads/writes. Only deletion may
  reacquire. Match the pending reference or roll back on foreign 32-byte
  references. Upstream cannot authenticate which clone calls `delete`, so trust
  same-scope callers to avoid direct invocation.
- Sole-owner `WelcomeOutboxPort` uses one immediate transaction per lease,
  acceptance or failure. Restart from this ledger. Reject prior-open-scope,
  stale and foreign results.

**Schema and migration**

- Require SQLite `user_version` agreement with singleton metadata. V2 retains
  nonzero store identity, canonical Welcome/LocalV1 endpoint, bounded delivery
  state, attempt count and ceiling, monotonic lease generation, opaque lease
  identity and expiry.
- V3 adds one exact opaque 141-byte identity. V4 binds one nonzero 32-byte
  group. Reject replacement, fallback generation or group substitution. Enforce
  scope on durable creation and join. Check derived public key and local member
  credential/key before loaded group use.
- Migrate v1–v3 in exclusive transactions. Valid v1 pending rows traverse every migration.
  Invalid delivery data rolls back. Frozen v2 retains store ID and leased,
  delivered and attempts-exhausted rows through v4. Forced table conflicts
  restore both version fields and original rows.
- Frozen v3 reloads a real identity/group with exactly one structurally valid
  nonzero group ID. Missing or ambiguous scope rolls back intact. Migration
  skips provider decoding. MLS reload rejects malformed state even after
  structural binding. Never invent missing legacy identity or pair existing
  groups with fresh signers.

**Secret handling**

- Omit `Clone`, `Debug` and `Display` on secret inputs and identity records.
  Zeroize Rust buffers where possible. SQLCipher defaults lock and sanitize
  internal crypto allocations without optional process-wide SQLite wiping.
- On Unix atomically precreate databases at `0600`. Tighten existing database
  and recognized sidecar handles before access. Reject foreign-owned or
  non-sticky group/world-writable ancestry and main/sidecar symlink collisions.
  Open canonical paths with no-follow. New rollback/WAL sidecars inherit
  main-file mode. Windows assumes protected-parent DACL inheritance without
  arbitrary ACL validation.

**Evidence**

Headless `sessionctl` reloads exact identity/group across in-process
close/reopen with disposable random keys outside platform protection. ADR 0021
also demonstrates graceful Alice replacement alongside separate Bob and
untrusted forwarding processes. Checked L2 covers baseline-derived
SQLite-visible failures, selected engine commit-window kills and local process
kills at every observed inviter/joiner application checkpoint.

Raw observations stay private. Historical L2-8 required sealed complete
aggregates, compiler/GitHub-run/runner and artifact binding and multi-surface
secret/canary scans for canonical case bundles. See [provenance
correction](#provenance-correction). Portability requires three-OS results for
that revision. No production, secure deletion, power-loss, filesystem, rollback
resistance, product recovery or broader platform guarantees.

**Closed client-identity layout**

| Offset | Length | Meaning |
| ---: | ---: | --- |
| 0 | 8 | ASCII magic `SCMLSID1` |
| 8 | 1 | record version `1` |
| 9 | 1 | MLS protocol identifier `1` (MLS 1.0) |
| 10 | 2 | big-endian ciphersuite identifier `1` (`CURVE25519_AES128`) |
| 12 | 1 | provider representation identifier `1` (pinned AWS-LC adapter) |
| 13 | 32 | nonzero session-scoped BasicCredential identity |
| 45 | 32 | Ed25519 signing public key |
| 77 | 64 | AWS-LC Ed25519 signing secret representation |

Storage only. Reject unknown IDs, incorrect length, zero fields, inconsistent
key halves or failed domain-separated sign/verify self-check before returning
client/group. A separate column binds the frozen v1 signer to one group. The
identity-v1 hex fixture uses RFC 8032 test-only material. Load-only must recover
exact credential/public key and produce an independently accepted KeyPackage.

## Platform protector direction

Follow `session-storage` factual capabilities. ADR 0018 replaces macOS-first
order with a proven common macOS/Windows/Linux baseline before native
enhancements.

## Required next gates

- pass the checked L2 process-kill and SQLite-visible fault suites on required
  Linux, macOS, and Windows CI, with exact provenance and canary scanning before
  promoting their internal observations to public evidence;
- select and test one portable key-protection baseline on all three families;
- only then investigate enhanced macOS Keychain, Windows Hello/CNG, and concrete
  Linux Secret Service implementations in parallel;
- extend process-kill testing to the remaining production adapter write
  boundaries, outbox delivery, and migration/restore, plus disk full,
  truncation, tampering, rekey, backup, and deletion;
- extend the graceful independent-process identity/group reload beyond the
  checked local L2 process-kill laboratory with portable/public abrupt-kill,
  disk-full, and power-loss recovery evidence;
- select or explicitly defer a trusted monotonic rollback anchor; and
- independently review the exact MLS, SQLCipher, and platform-protector boundary.

## Alternatives

Rejected plain SQLite, redb and custom encrypted snapshots for missing
copied-file protection or requiring local record encryption design. Production
work must use the workspace adapter and real MLS tests. The disposable spike
records compatibility only.

## Provenance correction

[ADR 0028](0028-authenticate-l2-evidence-and-own-test-artifacts.md) retired
unsigned `l2-evidence-v1` promotion. Local candidate v2 and successor v3 are
retired. [ADR 0030](0030-demote-l2-redaction-until-capture-is-owned.md) limits
secret scans to known surfaces. [ADR
0034](0034-bind-evidence-to-in-process-git-and-build-compiler.md) requires
candidate v4. Local reports remain self-reported. Hosted provenance requires
external attestation verification without retroactive signing of historical
results.

# storage-sqlcipher

`storage-sqlcipher` is the first file-backed encrypted persistence adapter for
the Session Chat protocol laboratory. It uses exact `rusqlite` 0.42.0 with
bundled SQLCipher 4.20.0, vendored OpenSSL, and an externally supplied nonzero
32-byte raw key. The vendored provider removes the Windows dependency on an
ambient `OPENSSL_DIR`; it does not make the resulting binaries reproducible.
The adapter retains SQLCipher's default memory policy: cryptographic allocations
are locked and sanitized, while the optional process-wide wiping of every SQLite
allocation remains disabled.

Retained tests exercise the real `session-crypto-mls` storage path on the
required Linux, macOS, and Windows CI runners and prove that:

- the inviter's MLS snapshot, invitation consumption, replay/approval result,
  and pending encrypted Welcome commit or roll back together;
- the joiner's joined MLS state and deletion of its exact one-time KeyPackage
  commit or roll back together across the two upstream storage calls;
- cloned handles reject every other read or write while that split upstream
  callback leaves the joiner SQL transaction open;
- ambiguous post-commit results recover idempotently without repeating MLS;
- committed inviter and joiner results survive close and reopen;
- a wrong key is rejected and the closed database omits fixture plaintext and
  the normal SQLite header; and
- SQLCipher's page-HMAC integrity check succeeds for retained fixtures.

The exact KeyPackage-deletion callback is the sole operation allowed through
that open transaction. Current upstream traits cannot distinguish which clone
invoked it, so same-open-scope callers remain trusted not to call `delete`
directly with the pending reference or an aborting foreign reference.

On Unix, creation atomically reserves the main database as an owner-only `0600`
regular file before SQLCipher opens it. Existing main files and recognized
rollback/WAL sidecars are tightened through already-open no-follow handles;
SQLite subsequently inherits the main-file mode for new sidecars. Writable
ancestry must be current-user or root owned and provide sticky-directory
protection where group or world writable; SQLite receives the canonical path
with no-follow enabled. Untrusted ancestry rejects the open.
Retained tests cover a permissive umask, a live rollback journal, existing-file
hardening, and main/sidecar symlink collisions. Windows continues to rely on inherited DACLs
from a protected parent; arbitrary caller-supplied ACL validation remains a
production blocker.

### First open in a process

SQLCipher sets itself up when a process first opens a database. `create` and
`open` make the first caller open and key one empty in-memory database before any
caller checks a path, reserves a file or uses the vault key. That database uses a
fixed public key and holds nothing. Other callers wait only for this step. Once
it has worked, later opens take no shared lock. If it fails, that call returns
`Rejected` without touching the path, and a later call checks again. Nothing is
retried.

Opening alone is not enough. The pinned library reports itself ready before
SQLCipher's own setup runs. If that setup fails, later opens still work and only
keying fails. The library does not repeat the setup, so **every call is then
refused until the process restarts**. No call reserves a file in that state.

This is a mitigation for a [rare refusal](../../docs/evidence/generated-scenarios.md#intermittent-store-creation-refusal)
whose cause is not confirmed. It has limits:

- It orders only this crate. Code that uses `rusqlite` or SQLite directly in the
  same process can still start the library first. In this repository that is the
  fault VFS and the L2 verifier, both in checked builds only, and test fixtures.
- It runs before the private-path checks, so waiting never comes between those
  checks and the file they protect. It uses the default VFS, in memory, and
  does not register, select or observe a named one.
- It does not wait for a direct user that is still setting the library up. By our
  reading of the source, keying fails at that point, so the call is refused before
  it touches a path. This case is not tested.

**A refused create can leave a file.** The main file is reserved before SQLCipher
opens it. In the tested case, a blocked journal path refuses the call before
anything is written. The empty file stays, and both `create` and `open` refuse
that path until its owner removes it. Other paths work. The same block refuses
an `open` without changing the existing database's bytes.

**Later failures have no such guarantee.** A create may already have written
data. An open can commit a schema migration and then report that the stored
bounds do not match. Do not assume that a failed open left the old schema in
place. This crate deletes nothing, because it cannot know that a file is safe to
remove.

```sh
cargo test -p storage-sqlcipher --locked --offline --lib first_use
cargo test -p storage-sqlcipher --locked --offline --test refused_open_residue
```

Schema version 3 retains the version-2 sole Welcome-outbox owner and adds one
opaque versioned MLS client-identity record. Version 4 binds that record to one
exact nonzero 32-byte group identifier. The MLS adapter creates it once through a secret
type with no `Clone`, `Debug`, or `Display`, reloads the same credential and
signing key after close/reopen only for the bound group, and verifies that the
loaded group's local member has the same credential and signing public key.
Missing, malformed, replacement, cross-group, or mismatched identity state
fails closed. Version 5 adds a bounded invitation-opening context that commits
the exact canonical signed invitation and matching invitation-scoped X25519
private key before publication. Reload re-authenticates the invitation, proves
the private/public-key binding, and terminalizes expired or invalid context
without returning it as available. The same schema retains bounded,
non-authorizing request shadows through `Pending`, `Approved`,
`OutcomeUnknown`, `Committed`, `Rejected`, and `Abandoned` states. Typed
one-shot handles bind transitions to the exact store, attempt, invitation
generation, and membership transaction. The authorized inviter write rechecks
that binding after acquiring the database write lock and consumes a
provider-created `CommittedAdditionStorageBinding` whose exact KeyPackage
reference, credential identity, leaf key, group, and epoch transition must
match the retained authorization and inviter transaction. Application staging
stores only Welcome envelope metadata; ciphertext becomes readable to
SQLCipher only inside the exact active provider write. The MLS adapter
exposes that binding only inside an inseparable stage-and-write operation tied
to the exact group instance and state revision. The actual callback must also
carry the one-shot authority activated by that provider operation on its
originating thread and match the MLS-owned digest of its exact serialized group
state and ordered epoch records, while commit-time expiry uses staging time
advanced by fresh monotonic elapsed time. It then
atomically commits MLS state, the Welcome outbox, `Committed`, and invitation consumption. A
concurrent recovery that first proves non-commit fences the staged writer;
durable MLS groups now reject ordinary writes while an Add persistence
obligation is pending, and Welcome/Commit outputs are released only after the
exact bound write succeeds. Explicit transient write APIs remain test-only and
cannot be called on a durable group.
known success, known pre-commit failure, and ambiguous post-commit results can
be finalized in the same open scope. Restart abandons pre-membership work, while
outcome-unknown recovery releases the invitation only after reconciling the
exact durable membership transaction. Replay identifiers remain retained
through the invitation expiry. The persisted 1-through-8 invitation bound and
independent 1-through-8 authorization bound cannot be reinterpreted on reopen.
The authorization bound limits simultaneous live work and retained replay
shadows per exact invitation generation; terminal history for one generation
cannot starve unrelated live work, and total rows remain bounded by the checked
product of both limits. The outbox portion
persists one nonzero store identity, exact canonical Welcome and LocalV1
endpoint bytes, delivery state, bounded attempts, monotonic lease generation,
opaque lease identity, lease expiry, and the per-row attempt ceiling so restart
cannot reinterpret committed work. Schema metadata is bound to SQLite's
application `user_version`; the v1-to-v2, v2-to-v3, v3-to-v4, v4-to-v5, and
v5-to-v6 migrations take
exclusive transactions, and v4-to-v5 persists the caller-selected bounded
authorization policy inside that transaction. The v5-to-v6 migration explicitly
splits its former retained-attempt field into live, per-generation replay, and
derived total-row ceilings instead of silently reinterpreting v5 metadata. A
frozen schema-v2 fixture preserves leased, delivered,
and attempts-exhausted outbox rows plus the store identity through v5, while a
forced migration conflict proves that versions and rows roll back intact. A
frozen schema-v3 transition proves that a real legacy identity/group pair stays
reloadable when exactly one structurally valid nonzero group identifier exists;
the migration does not decode provider-owned MLS state, which the MLS reload
boundary still rejects when malformed. Ambiguous binding rolls back at version
3. Each open reads back the retained rollback-journal and synchronization settings.
Migration from versions 1 and 2 intentionally leaves the new identity table
empty because those databases never retained enough material to reconstruct the
same client; callers must not generate a replacement and attach it to an old group.
`SqlCipherStorage` implements the
coordinator's `WelcomeOutboxPort` with one immediate SQL transaction per lease,
accepted result, or failed result. Explicit schema-v1, schema-v2, and schema-v3 fixtures
prove atomic migration of valid retained work and rollback of invalid or
conflicting migration state. Close/reopen tests cover old-open-scope, stale,
and foreign leases,
expiry, exhaustion,
and byte-identical retry after an unrecorded remote acceptance without repeating
the retained MLS epoch or reopening invitation state.

Schema validation also rejects terminal authorization rows that contradict the
opening-context, exact inviter-result, or compatibility-reservation state.
Legacy reservations and inviter writes cannot claim a generation present in the
durable opening-context ledger, even before an authorization attempt exists.

The retained capability-composition tests now drive a fresh HPKE-protected
request through exact capability admission, simulated explicit approval, the
durable authorization owner, and the real MLS Add. Invitation opening context
commits before publication; pending and approved requests survive only as
non-authorizing shadows. An ambiguous SQL commit is recovered by the exact
authorization-attempt and transaction IDs before the provider's in-memory
shadows are settled. After close/reopen, the sole-owner coordinator delivers
the canonical Welcome once and the original joiner enters the exact two-member
group; replaying the protected request remains rejected by durable state. A
separate restart test abandons lost approved provider authority, retains replay,
reloads the exact opening generation, and permits a different fresh request.
Both `sessionctl` paths use the same durable owner.

This adapter is durability-laboratory evidence, not production storage. It has
no platform keychain integration, rollback anchor, disk-full or power-loss
evidence, rekey/backup/deletion policy, independent-process client runner,
or secure-erasure guarantee. Its exact identity/group close-reopen test is not
process-kill, rollback, or platform-vault evidence. Hosted-runner evidence is not a production
packaging or broader hardware/OS compatibility claim.

```sh
cargo test -p storage-sqlcipher --all-features --locked --offline
cargo clippy -p storage-sqlcipher --all-targets --all-features --locked --offline -- -D warnings
```

### Approval record

An authorized commit must carry the exact 73-byte
[approval record](../../docs/specs/INVITER_JOIN_TRANSACTION_V1.md#approval-record).
The store derives the same bytes from its own authorization row and refuses any
difference, under the write lock and before the first write. A refused commit
stores nothing. The invitation stays reserved until exact recovery resolves it.

**Opening can now refuse a store that opened before.** If a committed row and
its stored record disagree, `open` returns `Rejected` and this check writes
nothing. Stores written by `sessionctl` are not affected. After the invitation
expires, compaction can remove the row. The result then opens without this check,
and the missing row authorizes no work.

`stage_inviter` and `stage_bound_inviter` still treat the record as opaque. They
cannot be used for an invitation this store issued.

```sh
cargo test -p storage-sqlcipher --locked --offline --test approval_record -- --nocapture
APPROVAL_RECORD_MODEL_SEED=20261226 cargo test -p storage-sqlcipher --locked --offline --test approval_record -- --ignored --exact histories::extended_histories --nocapture
RUSTFLAGS="--cfg session_chat_storage_fault_testing" cargo test -p storage-sqlcipher --locked --offline --test fault_protocol a_changed_approval_row
```

The ordinary run uses seed `20261226`. The variable changes only the extended
run. The last command needs the checked build, which CI does not run for this
target. It shows that a changed row stops the Add before its first write.

### Commit expiry histories

`tests/unit/commit_history.rs` stages a real MLS Add, moves a controlled clock, runs or
stops before the provider callback, then drops every handle and reopens the
SQLCipher file. It checks authorization, invitation, MLS membership and Welcome
rows before retry, after reopening, after recovery and after a fresh request.
Replay it from the repository root. Both commands must run tests and pass.

```sh
cargo test -p storage-sqlcipher --all-features --locked --offline --lib commit_history -- --nocapture
cargo test -p storage-sqlcipher --all-features --locked --offline --lib
```

The clock can be controlled only in this crate's unit tests. Reopening drops the
handles within one test process. It does not simulate a killed process, power
loss or a restored older snapshot. The monotonic source has no "unavailable"
result, so only regression and overflow are exercised. System suspension and
time before staging is requested remain unmeasured. The store counts a partial
second as a whole one, so it can refuse less than one second before a deadline. These are synthetic local
histories, not evidence about a deployed client.

Test databases and SQLite sidecars use the shared private-directory fixture
owner in `scripts/test-private-dir`; new tamper copies use exclusive creation.

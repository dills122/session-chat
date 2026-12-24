# ADR 0021: Use bounded filesystem IPC for the L1 process runner

Status: accepted

Date: 2026-08-26

## Context

Extend `sessionctl`'s in-process SQLCipher reopen to independent clients, fresh
Alice reload and untrusted forwarding without choosing product networks. Bound
waits, files, frames, outputs and cleanup across Linux, macOS and Windows.
Exclude bearer invitations, database keys, plaintext, raw MLS and
receive/acknowledgement authority from service and controller interfaces.

## Decision

Publish-disabled `sessionctl-l1` supervises four bounded children. Bob and an
untrusted forwarder remain separate. Alice initialization exits after
inviter/group commit. Fresh Alice reopens the same SQLCipher owner, reloads
exact group-bound signing identity and group and resumes Welcome before
messaging, update, removal and post-removal rejection.

Test IPC v1 requires fixed magic/version, closed kind, seven-step sequence, at
most two 64 KiB parts, canonical revalidation, 30-second frame deadline and
atomic publication. ADR 0027 adds atomically owner-only Unix directories and
bounded regular channel/marker reads rejecting links and special files before
blocking I/O. Windows inherits ACLs and rejects reparse points. Relay only
`ProtectedJoinRequest`, `LocalWelcomeDepositEndpoint` when exercising deposit
and `OpaqueEnvelope`.

Send bearer invitation directly between clients. Keep raw 32-byte SQLCipher key
and exact group ID off disk. Controller creates an anonymous pipe from
initialization's dedicated stderr, passing unread input to fresh Alice's stdin
only after successful exit. Controller never reads/logs it. Bob and service
inherit neither end. Summaries use stdout. Hostile Alice and fresh inspector use
identical handoff. Preserve `SCL1STAT` v1. Reject wrong magic, length, zero
key/group or trailing bytes without file fallback. Controller deadlines cover
stalled reads.

Two-terminal and network paths move non-debuggable zeroizing keys in memory
across reopen, replacing same-account-readable mode-0600 `alice/resume.state`.
Process memory/handle inspection, controller-created paths and filesystem
invitations preclude hostile local isolation. Require OS sandbox or separate
principal on every platform before running genuinely untrusted services
alongside client state.

Accept only fixed bounded secret-free summaries. Emit a v1 manifest under 2 KiB
with coarse outcomes, commit/dirty state, lockfile digest, platform, command,
timestamps and budgets. Resolve bounded metadata from compiled package location.
Omit authority-frame hashes to avoid correlation. Original bounded Git probes
marked unavailable status dirty. [ADR
0034](0034-bind-evidence-to-in-process-git-and-build-compiler.md) requires
in-process cleanliness and rejects passing evidence on dirty or unavailable
provenance.

Reap every child, killing first on controller failure. Require successful child
cleanup and marked-directory removal before passage. Report both separately.

## Consequences

Offline L1 merge evidence covers data flow and graceful replacement on each CI
family. It establishes no sandbox, transport profile, privacy, hosting, client
architecture or platform custody. Abrupt kill, full disk, power loss, rollback,
restore, secure deletion and independent durable approval/replay need L2 or
later evidence.

## Alternatives

### Add loopback sockets or a real relay provider

Rejected. Network selection and packet observations would confound process
testing.

### Pass every value through the controller

Rejected. Controller would learn invitation and database key.

### Keep Alice alive and simulate reload in one process

Rejected. `sessionctl` already tests this without process exit.

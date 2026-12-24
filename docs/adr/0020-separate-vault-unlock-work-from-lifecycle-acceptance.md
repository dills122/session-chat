# ADR 0020: Separate vault unlock work from lifecycle acceptance

Status: accepted; bounded deterministic orchestration implemented

Date: 2026-08-24

## Context

Holding ADR 0016's lifecycle owner inside `complete_unlock` could reject late
keys but blocked independent lock, sleep, logout and replacement events. ADR
0019 also needs one-shot credentials and process-wide Argon2 bounds. Providers
cannot authorize returned keys. Vaults must avoid ambient passphrases.

## Decision

```text
vault begin -> bounded credential/protector preparation -> vault acceptance
```

- `SessionVaultModel::begin_unlock` issues a non-cloneable request bound to
  private process-local vault ownership, exact `SessionId`, increasing
  generation and minimum factual policy. Completions share private identity.
  Matching session/generation across vaults cannot substitute.
- Share one nonzero `UnlockWorkLimiter` without queuing. Fail saturation before
  credential or provider secrets. Release linear permits on return or unwind.
- `SessionKeyProtector` reports factual capabilities before secret work. Enforce
  policy before `UnlockCredentialSource` supplies one session-specific provider
  credential. `OneShotUnlockCredential` forbids copying/display, rejects foreign
  sessions without consumption and releases once to the protector.
- Lock, expiry polling and replacement invalidate shared generation. Check
  before work reservation, credential acquisition and provider entry. Stop
  observed cancellations before calling.
- Running providers cannot be preempted. Return keys only via non-cloneable
  completions. Zeroize on lifecycle rejection of vault, session, generation,
  deadline or policy. Expose coarse errors only. Keep credentials, wrapped
  records, keys and provider details out of logs and metadata.

`key-protector-passphrase` owns one ADR 0019 expected-session record and
consumes fresh `PortablePassphrase` per attempt without retention, SQLCipher
opening or product capture.

## Retained evidence

Deterministic tests verify exact completion, foreign/stale rejection preserving
current generation, cancellation before credential/provider work, no reopen
after prepared cancellation or late completion, policy and saturation rejection
before work, one-time exact-session acquisition, successful portable unlock and
coarse wrong-passphrase failure.

## Limits and required next gates

Process-local evidence excludes async runtimes, pools, isolation, secure UI/IPC,
preemptive KDF cancellation, cross-process rate limits, durable encryption,
SQLCipher handoff, recovery, rollback resistance and secure deletion.

Complete ADR 0019 gates before durable/product use, including representative
three-OS latency and peak memory, desktop capture, production
scheduling/isolation, atomic wrapped-record and database-key
persistence/handoff, rekey, recovery, rollback policy, offline-guessing UX and
independent review.

## Alternatives

### Keep the protector inside the lifecycle model

Rejected. Expensive or interactive work would block independent lock handling
and obscure acceptance.

### Store a passphrase inside the protector

Rejected. Ambient reusable secrets obscure per-attempt ownership.

### Add an async runtime and cancellable worker pool now

Deferred. Argon2 lacks preemption. Keep deterministic race tests and linear
provider contracts independent of future desktop scheduling.

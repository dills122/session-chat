# ADR 0025: Close Phase 1 recovery and conformance evidence

Status: accepted; implementation and exact-revision completion gate passed

Date: 2026-09-05

## Context

Closeout requires independent-process Welcome recovery and reviewed evidence.
Deterministic checkpoint provenance, acknowledgement authority and cumulative
receive retention fell short of ADR 0015.

## Decision

Use secret-free checked-build barriers in the SQLCipher Welcome owner at
housekeeping, selection, lease update, commit, acceptance and failure. Kill
supervised children at every clean-baseline checkpoint. Separately derive
named-VFS pause ordinals from clean traces. Kill a direct child per workload at
every supported journal write/sync/delete and main-file write/sync ordinal.

Fresh processes reopen production storage and compare immutable membership,
reservation, approval, identity, MLS and delivery material against the encrypted
baseline. Permit only complete checkpoint-specific transitions of five
lease/result fields. Check attempts, generation, terminal status,
foreign/open-scope authority and unchanged membership. Deterministic
acceptance/failure compares exact envelope and endpoint bytes. Retry lost
acceptance only after lease expiry. Acceptance proves neither receipt nor
processing.

Keep fixtures and observations private. Historical `l2-evidence-v1` promotion
required bounded sealed complete sweeps binding compiler, Git revision, runner,
GitHub run, executable and encrypted artifacts. Use closed 24-byte `WLK1`
control without ordinary-build activation.

Apply ADR 0015 to the deterministic model.

- Expose read-only request checkpoint binding for comparison with authenticated
  receive authority before batch construction.
- Model-only cursor schema 2 spans 40 bytes covering continuity ID (16), generation (8),
  provider-state epoch (8), delivery sequence (8), integers big-endian. No
  receive authority. Reject eight-byte schema 1 and foreign generations. No
  network selection or product migration.
- Bind immediate commit evidence to owner instance and acknowledgement leases to
  unique opaque live identities. Restart invalidates handles. Recovery and
  terminal acceptance invalidate immediate commit authority.
- Reusable providers reject foreign, unknown or mixed acknowledgement sets
  before mutation while accepting exact repeats. LocalV1 keeps unknown-ID no-op.
- Retain at most 64 unique deliveries and 4 MiB canonical bytes. Allow exact
  duplicates at capacity. Rejection preserves checkpoint, acknowledgement intent
  and live deduplication history.

## Consequences and limits

[ADR 0029](0029-split-phase-one-crash-atomicity-from-rollback-resistance.md)
makes the [Phase 1 evidence matrix](../evidence/phase1-closeout.md) normative.
Three-platform non-PR passage covers `5a220bd9376d51b9b3943e997fc5c93ddcfa91ca`
only. The later metadata checkpoint cites application-kill and SQLite-visible
atomicity. No physical power-loss, stale-snapshot resistance, secure deletion,
platform custody, production receive owner or network guarantees. Iroh
feasibility remains separate from reusable Fast.

## Provenance correction

[ADR 0028](0028-authenticate-l2-evidence-and-own-test-artifacts.md) retired
unsigned promotion. [ADR
0030](0030-demote-l2-redaction-until-capture-is-owned.md) and [ADR
0034](0034-bind-evidence-to-in-process-git-and-build-compiler.md) retired
candidates v2 and v3. Local v4 remains self-reported. Hosted provenance requires
external attestation verification. Historical results remain unsigned.

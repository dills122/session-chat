# Hostile L1 and L2 execution index

Completed wave 1 on `codex/l1-hostile-l2-wave1` from `master` at
`21e1d74`, subsequently merged. See the [L2 plan](L2_PROCESS_FAULT_TESTING.md)
and [Phase 1 closeout](PHASE1_PROTOCOL_CLOSEOUT.md) for subsequent work.

## Objective

Roadmap step 4 followed positive `L1-PROCESS` with hostile process cases,
memory verdicts and the pre-runtime L2 contract. The
[testing strategy](REAL_WORLD_E2E_TESTING.md) owns scenarios and layers.

## Work items

Three internal subagents completed independent increments before lead integration.

| ID and prerequisite | Owned paths | Wave 1 result |
| --- | --- | --- |
| `W1-L1-HOSTILE` after `L1-PROCESS` | `apps/sessionctl/src/l1_process.rs`, `apps/sessionctl/tests/l1_process.rs`, L1 fixtures | Bob, untrusted forwarder and Alice in separate processes. Reject second protected request before approval, MLS Add or staging. Fresh inspector confirms no durable group. Other hostile classes deferred. |
| `W1-T6-COMPLETE` after adverse trace and memory runner | `crates/transport-conformance/**`, `crates/transport-memory/**` | Reject ninth deposit after eight, reach quiescence, double-replay identically and detect over-acceptance. Defer arbitrary delay and exhaustive authority/resource coverage. |
| `W1-L2-CONTRACT` after ADR 0021 and SQLCipher recovery | `docs/plans/L2_PROCESS_FAULT_TESTING.md` | Freeze kill/write boundaries, complete-state oracles, evidence, redaction, platforms, suite ownership and checked VFS seam. Exclude power loss and rollback resistance. |
| `W1-INTEGRATE` after all three | Lead, index and canonical status | Reconcile handoffs and behavior, pass focused and workspace gates, prepare atomic review commits. |

## Retained increments

- `ecf68be` retains the exact-replay `E2E-JOIN-002` process slice.
- `599105f` retains the bounded queue-saturation transport verdict.
- `3df36cb` freezes the L2 process and storage fault-testing contract.

## Independent-review disposition

Review 1 of 1 returned `Not ready`. Accept both P1 plan findings
(no executable findings). Before runtime work, keep reusable controller,
oracle and all process suites in `sessionctl` to preserve dependency
direction. Assign private cfg-only default/named open and ordinary exclusion
tests to L2-0, isolated unsafe VFS to L2-4. The user authorized one
additional fresh-context pass, revising the limit to 2 of 2.

## Verification

- `cargo test -p sessionctl --all-features --locked --offline`
- `cargo test -p transport-conformance --all-features --locked --offline`
- `cargo test -p transport-memory --all-features --locked --offline`
- `cargo fmt --all --check`
- `cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings`
- `cargo test --workspace --all-features --locked --offline`
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked --offline`
- retained Node and repository-policy commands from `AGENTS.md`

All listed commands passed on 2026-08-26. The production coverage gate passed
at 92.99% lines, 88.56% regions, and 89.56% functions after focused hostile-role
failure tests preserved the existing ratchet. `cargo deny --version` reported
that `cargo-deny` is not installed locally, so dependency policy remains a CI
requirement rather than local passing evidence.

## Coordination rules

Each writer could commit only its atomic increment, preserving concurrent
edits. The lead reconciled commits and owned shared plans, ADRs, coverage
and indexes until integration. Runtime work waited for wave 2.

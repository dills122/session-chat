# Implementation plan: profile-bound transport abstraction

Plan dated 2026-08-20. ADR 0015 accepted. [Phase 1 closed](../evidence/phase1-closeout.md).
**Task 10 remains in progress.** RC5 (`4a1934c`) packages the two-person
`sessionctl-chat` terminal and Fast adapter separately. RC5 operator direct and
relay runs and Windows Explorer verification remain open. See the [roadmap](../ROADMAP_V2.md)
for release work distinct from adapter conformance.

## Overview

Compare transports behind one envelope-delivery interface while preserving
MLS, admission and canonical wire bytes. ADRs 0004, 0008, 0009, 0012 and 0014
require capability, approval, MLS, owner-local transaction and outbox evidence
before reusable network adapters. No production selection follows from this plan.

[Testing strategy](REAL_WORLD_E2E_TESTING.md) owns cadence, IDs, bundles and
process, storage, network, capture and release gates.
[Phase 1](PHASE1_PROTOCOL_CLOSEOUT.md) required only the offline subset.
The checklists preserve the original task scopes, including broader open
checks. Task 1 was small, subsequent tasks medium per implementation or spike.

## Existing baseline on `master`

At planning time `session-protocol` owned bounded canonical `OpaqueEnvelope`
and LocalV1 Welcome deposit bytes. `session-transport` separated one-message
deposit, receive and acknowledgement rights with exact retry.
`session-inviter-transaction` modeled atomic membership/outbox visibility,
ambiguous recovery, bounded leases and retry in memory. The synchronous
`EnvelopeTransport` and deterministic memory adapter provided narrower
compatibility evidence than the later `EnvelopeDelivery` interface.

## Architecture decisions carried into the plan

Keep profile semantics separate from adapter identity. Use ADR 0010 rights
and scoped network authority. Assume unordered, duplicate-capable delivery,
omission, delay, expiry and outages, with no eventual-delivery guarantee.
The store owns outbox truth, idempotency, leases and recovery. The coordinator
executes leased work, applies retry and expiry policy and coordinates receive
deduplication, cursors and acknowledgement without another ledger. Private
profiles fail closed and require egress evidence. Retain memory as the control.

## Dependency graph

Local baseline → ADR 0015 and gap review → types, traits, authority and
errors → memory and adverse scheduler → shared harness → profile binding
and coordination → model then durable outbox → Phase 1 checkpoint.
Only then can independent network spikes use the stable contract and harness.
The original sequence follows SMP with the mixnet comparison.

<a id="active-execution-slice-durable-headless-composition"></a>

## Completed execution slice: durable headless composition

After the orchestration fault seams and memory/inviter models merged,
the lead reused them for the following sequence.

1. `T9-SQL-OWNER` after Task 8 made schema v2 the sole Welcome ledger.
2. `T9-REAL-COMPOSITION` held a one-shot MLS result through transaction-ID
   resolution. See [durable ownership](#completed-execution-slice-durable-welcome-owner-store).
3. `T9-SESSIONCTL` preserved coarse faults and output while moving Alice/Bob
   to real SQLCipher and a reconstructed coordinator. Schema v4 reloads
   Alice's exact signing identity and group, rejecting fresh, malformed,
   missing, replacement, cross-group or member-mismatched identities.
4. `L1-PROCESS` (ADR 0021) reloads Alice after graceful exit, separate from
   Bob and the untrusted forwarder. Bounded filesystem IPC v1 carries only
   canonical protected joins, LocalV1 deposits and opaque envelopes. Bearer
   invitation and raw disposable owner key stay on separate client-only test
   channels. The runner emits a redacted manifest.

[L2](L2_PROCESS_FAULT_TESTING.md) separately covers bounded inviter, joiner
and Welcome kills. Neither layer proves power-loss recovery, rollback
resistance, network delivery or platform custody.

<a id="active-execution-slice-generalized-dispatch-boundary"></a>

## Completed execution slice: generalized dispatch boundary

Independent research informed implementation without selecting providers,
dependencies or product profiles.

- `R3-RUNTIME` compared official Rust runtime-neutral dispatch, monotonic
  deadlines and cancellation against the pinned workspace.
- `R3-MAILBOX` compared protocol acknowledgement scope, invalidation, rotation
  and restart. `R4-MEMORY-MAP` mapped migration, test seams and file conflicts.
- `T3-DISPATCH` followed Tasks 1–2. `T4-MEMORY` followed dispatch and
  `R4-MEMORY-MAP`. The lead ran focused compile/runtime checks before
  `cargo test -p session-transport --all-features --locked --offline`,
  `transport-memory` integration, workspace format, lint, test, docs and
  repository-policy gates.

<a id="active-execution-slice-adverse-trace-and-shared-conformance"></a>

## Completed execution slice: adverse trace and shared conformance

Task 4 → `R5-TRACE` (contract and official runtime research) → `T5-TRACE`
→ `T5-MEMORY-FAULTS` → `T6-HARNESS`. Publish-disabled `transport-conformance`
owns trace and runner. `transport-memory` owns fault state. Keep test
controls out of the product API. Tasks 5–6 detail evidence. Model results
exclude production cursor persistence, concurrency, network timing and
profile privacy faults.

`R7-COORD` mapped recovery, ownership and five blockers from Tasks 5–6.
`R7-CURSOR` mapped generation, persistence, rotation, restart and stale
state against ADRs 0010/0015. The lead implemented `T8-OWNER-PREREQS`
after `R7-COORD`, then `T8-COORDINATOR` and `T9-INMEMORY-INTEGRATION`.

## Completed execution slice: durable Welcome owner store

After in-memory Task 9 the lead extended `storage-sqlcipher` directly.
Parallel `apps/sessionctl`, memory property/model tests and fault research
stayed separately owned until merged. Each step depends on its predecessor.

| Work | Retained result |
| --- | --- |
| `D9-SCHEMA-V2` | Atomic v1 migration with explicit fixture, nonzero store identity, exact canonical Welcome and endpoint, bounded attempts, monotonic lease generation, opaque identity, expiry and pending/leased/delivered/exhausted/expired states. Reject unknown schemas. |
| `D9-RECOVERY-TESTS` | Failing-first reopen, stale re-lease, foreign store, expiry, exhaustion, ambiguous acceptance with identical retry and rolled-back work invisibility. |
| `D9-OWNER-PORT` | `SqlCipherStorage` implements `WelcomeOutboxPort`. Each lease or accepted/failed result uses one immediate transaction checking live store, transaction, generation and lease ID. |
| `D9-DURABLE-COMPOSITION` | Real capability admission with simulated approval. Commit approval/replay, invitation consumption, MLS Add and Welcome once. Rebuild stateless coordinator after reopen. |
| `D9-FAULT-EVIDENCE` | Targeted restart/storage faults, production coverage ratchets and available repository gates passed. Dependency policy needed CI `cargo-deny`. Stronger fault and production claims require separate evidence. |
| `D9-RESEARCH-RECONCILE` | Companion packet added persisted row ceilings, rejection of pre-reopen process leases, `user_version` binding, exclusive migration and journal/synchronous readback. Child kills/VFS, full structural fingerprint, immutable encrypted v1 artifact and rollback anchor have separate gates. |

Storage codes are internal. Changed recovery semantics require compatibility
fixtures and negative tests. Reopen preserves store ID. Re-lease changes
generation and lease ID, rejecting stale and foreign results.

## Phase A: contract adoption

### Task 1: Review and accept the transport decision

Review against ADRs 0001, 0003, 0010, 0012 and 0014 and existing models.

- [x] Accept ADR 0015 with rationale.
- [x] Separate store, coordinator and adapter ownership.
- [x] Record initial Rust API and acknowledgement issuance.
- [x] Give each normative statement one home or cross-reference.
- [x] `rg -n "EnvelopeTransport|EnvelopeDelivery|TransportProfileId" docs`
  reveals no contradictory interface or fallback semantics.

Planned paths

- `docs/adr/0015-bind-transport-adapters-to-versioned-profiles.md`
- `docs/specs/TRANSPORT_ABSTRACTION_V1.md`
- `docs/ARCHITECTURE_V2.md`

## Phase B: compile-time foundation

### Task 2: Freeze and map the existing local transport evidence

After Task 1, map compatibility without runtime changes.

- [x] Map exact retry, conflicting deposit, expiry, capacity, right separation, deletion and redaction.
- [x] Identify polling, cursor, batch, profile, budget, error and adverse-delivery gaps.
- [x] Preserve sole inviter ownership of outbox and leases.
- [x] `cargo test -p session-transport --all-features --locked --offline`
- [x] `cargo test -p session-inviter-transaction --all-features --locked --offline`
- [x] A retained gap table cites exact tests and distinguishes missing evidence
  from failed evidence.

Planned paths

- `crates/session-transport/README.md`
- `crates/session-transport/src/lib.rs`
- `crates/session-transport/tests/local_welcome_mailbox.rs`
- `crates/session-inviter-transaction/README.md`
- `crates/session-inviter-transaction/tests/conformance.rs`
- `docs/evidence/transport-local-baseline.md`

### Task 3: Extract the generalized contract and harden authority boundaries

After Task 2, extend the local API without network dependencies. As of
2026-09-03 the [v1 contract](../specs/TRANSPORT_ABSTRACTION_V1.md) includes
the following increments.

- Closed profiles, validated adapter IDs, exact envelopes, operation budgets,
  bounded retry advice, context-free failures and compile-fail
  `CanonicalEnvelope: Debug`. Private local receive/acknowledgement fields
  use crate-only constructors. The canonical sender endpoint remains transferable.
- Opaque cursors, count/byte/wait limits, bounded ID lists and minimal
  receipts. Apply hard and caller byte ceilings before dispatch, then
  request-specific receive limits and local expiry. Remote incremental
  parsing needs separate evidence.
- Static `EnvelopeDelivery` returns standard `Send` futures. Associated
  material sits inside right-specific wrappers. Test generic dispatch,
  aliased types, pre-entry deadline/cancellation, wall-clock failure,
  post-provider cancellation and pending drop. Providers still prevent
  cross-derivation, check scope and review duplication. Default to
  non-cloneable receive and acknowledgement rights. `RetryAdvice::Never`
  ends this budget. Ambiguous completion permits fresh-budget exact
  reconciliation by the coordinator.
- P1-4 binds four rights to one generation. Cursor checks cover profile,
  configuration, continuity, generation, receive scope, schema, provider
  epoch and expiry. Declare persistence, generation policy, routine drain,
  acknowledgement scope and external ownership before use. Bind nonlocal
  profile, schema, drain and observed expiry to issuance and idempotent
  predecessor-CAS rotation. Reject LocalV1 reusable declarations, issuance
  and cursors. Declarations alone never enable profiles.
- Poll requests and batches carry binding, revision, position kind and
  cursor identity through commit. Reject duplicate delivery IDs. Only
  the receive owner atomically persists canonical envelopes, deduplication,
  exact acknowledgement intents and cursor advance. Reload latest exact
  checkpoint including cursorless successors. Persist resync by owner CAS
  before polling from none. Opaque owner commit handles prevent forged or
  rebound leases. Require explicit wall time for commit, load, lease and
  recovery. Recover committed intents only, retaining them through lease
  crash or ambiguous release until acceptance. Task 6 supplies P1-5 evidence.

- [x] Deposit rejects other rights. Rotation stays separate.
- [x] IDs and cursors never authorize acknowledgement.
- [x] Review secret ownership, cloning, serialization, zeroization and redaction.
- [x] Require bounded canonical `session-protocol` envelopes or validated views.
- [x] Preserve local coverage and review migration.
- [x] Compile-fail local wrong rights and delivery-ID substitution.
- [x] Compile-fail generalized substitutions across all four positions.
- [x] Exclude seeded authorities, full IDs and ciphertext from diagnostics.
- [x] Test cursor, poll, deposit-byte, acknowledgement-batch and receipt bounds.
- [x] Test batch count/bytes and post-receive expiry.
- [x] Seed generalized errors/logs for every right.
- [x] `cargo test -p session-transport`

Planned paths

- `crates/session-transport/src/lib.rs`
- `crates/session-transport/src/capability.rs`
- `crates/session-transport/src/error.rs`
- `crates/session-transport/src/profile.rs`
- `crates/session-transport/tests/types.rs`
- `crates/session-transport/tests/authority.rs`
- `crates/session-transport/tests/redaction.rs`

## Checkpoint: contract foundation

- [x] ADR 0015 is accepted for implementation.
- [x] The crate builds without a network dependency.
- [x] Local authority-separation and seeded-redaction tests pass.
- [x] Existing local and deterministic-memory delivery state has retained test
  and review evidence.
- [x] Generalized authority, lifecycle, and provider-wide redaction tests pass.
- [x] Human acceptance confirmed proceeding after post-review remediation.
  Independent review instance 3 of 3 returned `Not ready` on its frozen target;
  no fourth review started automatically.

## Phase C: deterministic memory control path

### Task 4: Generalize the existing memory adapter into the control path

2026-08-24. After Task 2 and `T3-DISPATCH`, without waiting for lifecycle
issuance, `transport-memory` implements both traits. Script delivery, loss,
duplicates and hold/release reordering. Bound caller policy, canonical
bytes, copies, lifetime, receipts, clock and cancellation. Reject all cursors.

- [x] Repeating identical destination/ID/bytes is idempotent.
- [x] Reusing an ID with different bytes conflicts without overwrite.
- [x] Queue count, byte, TTL, and poll-page limits are enforced before
  unbounded allocation.
- [x] Unit tests cover full queues, expiration, rejected cursors, duplicate
  deposit, conflicting deposit, wrong rights, and repeated acknowledgement.
- [x] The existing local Welcome mailbox tests remain unchanged or gain only
  explicitly reviewed compatibility updates.
- [x] `cargo test -p session-transport`
- [x] `cargo test -p transport-memory`

Planned paths

- `crates/transport-memory/src/lib.rs`
- `crates/transport-memory/tests/deterministic_delivery.rs`
- `crates/session-transport/tests/local_welcome_mailbox.rs`

### Task 5: Add the adverse-network schedule

2026-08-25, after Task 4. Strict canonical v1 uses LF-delimited lowercase
ASCII, 64 KiB total, 512 bytes/line, 256 steps, 64 aliases/kind and eight
checkpoint directives/operation. Reject unknown, noncanonical or oversized
input with redacted errors. Store only numeric aliases, relative time,
bounded sizes, normalized outcomes and control/fault enums. Exclude raw IDs,
routes, ciphertext and provider errors. Round-trip one golden fixture exactly.

Memory adds persistent outage, one-shot corrupt poll without dequeue,
digest-checked exact stale replay, pre/post-commit acknowledgement loss
and a bounded secret-free snapshot. Saturate by ordinary operations.
Cursor invalidation uses universal cursor rejection.

- [ ] Every fault is selected through deterministic test input rather than
  wall-clock races or nondeterministic randomness.
- [ ] Scheduled work is bounded and cancelable.
- [x] The trace format contains no secret capability bytes or plaintext.
- [x] The first executable golden trace replays identically across fresh runs.
- [x] Memory-runner tests prove quiescence after cancellation and deadline.
- [x] `cargo test -p transport-conformance --test trace_v1`
- [x] `cargo test -p transport-memory --test adverse_schedule`

Planned paths

- `crates/transport-conformance/src/trace.rs`
- `crates/transport-conformance/tests/trace_v1.rs`
- `crates/transport-conformance/tests/fixtures/adverse-trace-v1.txt`
- `crates/transport-memory/src/lib.rs`
- `crates/transport-memory/tests/adverse_schedule.rs`

### Task 6: Build the reusable adapter conformance harness

After Tasks 4–5. The 2026-08-25 LocalV1 runner rejects unbound profiles.
Versioned bridges retain rights. Adapters must supply fresh instances and
truthful snapshots. The runner owns deterministic fixtures, budgets, virtual controls,
checkpoints, alias normalization, expected events, canonical reports,
fresh double replay and quiescence. Allow delayed wakes within one second,
fail silent futures and check drop cleanup. Preserve retry delays in nanoseconds.

- Exercise hold/release, virtual arbitrary delay, checkpoint failures,
  duplicates, stale replay, corruption, both acknowledgement-loss points,
  outage recovery, cursor rejection and expiry. Fill eight slots, reject
  ninth, drain and acknowledge all eight.
- Reuse one receipt alias per mailbox/envelope. Reject swapped pairs.
  Foreign IDs under another mailbox's valid acknowledgement right do
  nothing. Catch over-acceptance, changed receipts, cross-mailbox batches,
  ignored deadlines, leaked work and seeded failures.
- P1-5's deterministic FastV1 provider and bounded owner model cover all
  38 lifecycle cases including Task 3 rights, canonical deposit, poll/resume,
  acknowledgement recovery, rotation, retry, declaration substitution,
  stale predecessors/checkpoints, overlap deduplication, resynchronization,
  foreign authority/bindings and expiry.

- [x] The harness covers every common test in the transport specification.
- [x] Adapter-specific tests can add evidence without weakening common tests.
- [x] Failure output identifies normalized codes without printing secret data.
- [x] The memory adapter passes the retained LocalV1 verdict fixtures.
- [x] A deliberately defective test adapter fails idempotency, redaction, and
  deadline tests for the expected reasons.
- [x] `cargo test -p transport-conformance`

Planned paths

- `crates/transport-conformance/Cargo.toml`
- `crates/transport-conformance/src/lib.rs`
- `crates/transport-conformance/tests/memory.rs`
- `crates/transport-conformance/tests/defective.rs`

## Phase D: policy binding and durable coordination

### Task 7: Implement manifests and profile binding

2026-08-25, after Tasks 3 and 6. Exact LocalV1 only. Reject nonlocal
profiles, unknown configuration versions, wider byte/count limits, cursor
support, background work, incomplete mailbox operations, mismatched
enforcement and invalid records. Brokers and authenticated negotiation
remain separate. Task 10 binds FastV1 independently.

- [x] Unknown profile/manifest versions and contradictory requirements fail
  closed.
- [x] Adapter IDs never substitute for profile IDs.
- [x] No API accepts a generic fallback list.
- [x] Tests reject ambient egress, excessive sizes, unsupported operations,
  broader retry behavior, and unknown versions.
- [x] Snapshot tests show binding records contain no routes or authority bytes.
- [x] `cargo test -p session-transport --test profile_binding`

Planned paths

- `crates/session-transport/src/profile.rs`
- `crates/session-transport/src/manifest.rs`
- `crates/session-transport/src/binding.rs`
- `crates/session-transport/tests/profile_binding.rs`

### Task 8: Implement coordinator policy and the owner-store port

2026-08-25, after Tasks 5–7. Deposit only. Resolver returns a typed
deposit right. The owner retains envelope, encoded destination, leases,
attempts, eligibility and terminal state. `max_attempts == 1` per lease.
`Delivered` means adapter acceptance only. Receiver scheduling, SQLCipher
and durable restart are outside this step.

- [x] Inviter lease-token ABA is removed by store-issued scoped lease identity.
- [x] Attempt-exhausted work is terminal and absent from eligible enumeration.
- [x] Committed envelope/endpoint bytes and their expiry relationship are
  canonically validated.
- [x] LocalV1 deposit material uses the reconstructible canonical
  `LocalWelcomeDepositEndpoint` schema.
- [x] The coordinator composition root supplies bounded wake/deadline/cancel
  supervision and drops unfinished adapter futures.
- [x] Duplicate delivery never emits two accepted core events.
- [x] Retry never exceeds attempts, bytes, deadline, or envelope expiration.
- [x] Adapter success/failure cannot reopen invitation or MLS membership state.
- [x] There is exactly one authoritative outbox/lease record for a Welcome.
- [x] Each retained coordinator dispatch uses one attempt, bounded bytes, and a
  deadline subordinate to the owner lease.
- [x] The cross-platform blocking composition baseline wakes and drops pending
  work at that deadline; UI runtimes may provide an equivalent driver.

- [x] Model tests exhaust the retained bounded duplicate/reorder/loss schedules.
- [x] Tests distinguish deposit acceptance, receipt, acknowledgement, and
  application processing.
- [x] A deliberately stale or foreign lease cannot report delivery state.
- [x] `cargo test -p session-transport --test coordinator --all-features --locked --offline`
- [x] `cargo test -p session-transport --test supervisor --all-features --locked --offline`

Planned paths

- `crates/session-transport/src/coordinator.rs`
- `crates/session-transport/src/outbox_port.rs`
- `crates/session-transport/src/state.rs`
- `crates/session-transport/tests/coordinator.rs`
- `crates/session-transport/tests/retry_budget.rs`

### Task 9: Integrate the coordinator with the transactional Welcome outbox

2026-08-25 through 2026-08-28. After Task 8, use the inviter model with
the real LocalV1 mailbox, then SQLCipher under ADRs 0008, 0014 and 0015.

- [x] Commit recoverable Welcome work atomically with membership.
- [x] Hide uncommitted jobs.
- [x] Restart delivery without repeating MLS Add/Commit or releasing invitations.
- [x] Reconstruct the coordinator without changing owner state.
- [x] Use the same sole-owner port for model and SQLCipher.
- [x] Acceptance delivers only the exact lease without changing consumption or epoch.
- [x] Failure returns only that lease to pending.
- [x] Retry unrecorded acceptance with identical bytes and endpoint for the same delivery.
- [x] Verify reopen and pre/post-commit faults. L2 separately covers Welcome kills.
- [x] Defer in-memory consumption until transaction-ID recovery resolves SQL ambiguity. Finalize once and redeliver identical Welcome after reopen.
- [x] Process-kill tests cover every baseline-observed inviter/joiner application
  checkpoint and SQLite commit-window pause; this is not power-loss evidence.
- [ ] Duplicate, lost, reordered, and delayed Welcome delivery remains safe.
- [x] The in-memory conformance model passes before a durable adapter is wired.
- [x] The exact targeted SQLCipher storage command is retained in test evidence.

Planned paths

- `crates/session-core/src/join.rs`
- `crates/session-inviter-transaction/src/lib.rs`
- `crates/session-inviter-transaction/tests/conformance.rs`
- `crates/storage-sqlcipher/src/lib.rs`
- `crates/session-transport/src/outbox.rs`
- `crates/session-core/tests/join_recovery.rs`
- `crates/session-transport/tests/outbox_recovery.rs`

## Checkpoint: Phase 1 transport control path

- [x] Memory transport remains deterministic and offline.
- [x] The complete Phase 1 headless flow passes through the common transport
  boundary.
- [x] Process-crash recovery cannot repeat membership transitions; bounded
  duplicate/reordered memory schedules are retained.
- [x] The owner-local transaction store is the sole durable outbox and lease
  authority; coordinator restart does not create a second ledger.
- [x] `cargo fmt --all --check`
- [x] `cargo clippy --workspace --all-targets -- -D warnings`
- [x] `cargo test --workspace`
- [x] Review retained evidence before any real network adapter.

The [full closeout gate](../evidence/phase1-closeout.md) on
`5a220bd9376d51b9b3943e997fc5c93ddcfa91ca` closes this checkpoint. The bounded
Iroh frame-link feasibility slice below was retained early as a pre-adapter
experiment. Task 10 now builds the reusable connected adapter on that evidence.

## Retained pre-checkpoint Iroh frame-link feasibility

The separately authorized feasibility exception used a pinned authenticated
link, direct-only loopback and explicit public N0 command for scripted
canonical Phase 1 frames. Create the bearer invitation before acceptance,
transfer over a separate authenticated confidential channel, then start
Iroh with the HPKE-protected join. Enforce 256 KiB frames, deadlines,
poisoning on partial I/O, canonical host identity, explicit Fast disclosures,
no Private fallback, a five-minute initial handoff and regular invitation
files before public work. No `EnvelopeDelivery` registration or Task 10 credit.

## Phase E: real-network experiments

### Task 10: Implement the Iroh Fast adapter

**In progress.** [Fast evidence](../evidence/transport-iroh-fast.md)
covers authenticated single-stream `EnvelopeDelivery`, split capabilities,
versioned canonical frames, bounded volatile mailbox, authenticated cursors,
caller budgets and exact FastV1 manifest/binder. Direct loopback passes
the shared memory contract for identical bytes, retry identity, conflicts,
poll, exact-set acknowledgement, acknowledgement retry and clean close.
Protocol/authority negatives and exact three-OS implementation evidence
are retained.

The two-computer harness binds path policy to canonical bounded v2 all-rights
handoff. Public `auto` and `relay-only` commands disclose direct peer, relay,
lookup, DNS, NAT, online-only and non-anonymous behavior before endpoint
creation. Path snapshots omit addresses. Public N0 construction/reachability
tests require explicit operator invocation.

On **one computer** at `3e752f4`, `auto` moved from relay to direct during
the byte-identical contract. `relay-only` stayed relayed with no direct path.
Deterministic offline and mid-operation outages fail within bounds. Outage
poisons the connection and returns retryable unavailability. Two-computer
adverse testing, captures, durable service state, reconnection and mailbox
lifecycle/rotation remain open. Document every discovery, relay, direct-peer
and DNS observer.

- [ ] Direct and relay paths carry byte-identical envelopes through the common
  contract.
- [x] Direct-peer and relay metadata exposure is represented accurately in the
  profile and UI fixture.
- [x] No adapter behavior is reused as an offline-mailbox claim.

**Verification:**

- [x] Shared conformance suite passes.
- [ ] NAT, relay-only, route change, peer offline, and service outage tests pass.
- [ ] Packet captures match the Fast observer matrix.

**Dependencies:** Phase 1 checkpoint

**Files likely touched:**

- `crates/transport-iroh/Cargo.toml`
- `crates/transport-iroh/src/lib.rs`
- `crates/transport-iroh/tests/conformance.rs`
- `docs/evidence/transport-iroh-fast.md`

**Estimated scope:** Medium

### Task 11: Run the Tor/Arti Private Interactive spike

**Description:** Test an onion-hosted mailbox through Arti under an isolated
private-interactive egress policy. This is a spike, not product adoption.

**Acceptance criteria:**

- [ ] The client and mailbox expose no direct peer or clearnet service path.
- [ ] Onion-service identity, key lifecycle, bootstrap, suspension, and outage
  behavior are measured.
- [ ] Documentation retains Tor's end-to-end timing-correlation limitation.

**Verification:**

- [ ] Shared conformance suite passes or every failure is retained.
- [ ] Egress-denial tests block DNS, Iroh, identity, telemetry, update, preview,
  and crash endpoints.
- [ ] Packet captures and resource/latency measurements are retained.

**Dependencies:** Phase 1 checkpoint and network-isolation test support

**Files likely touched:**

- `spikes/transport-arti/README.md`
- `spikes/transport-arti/Cargo.toml`
- `spikes/transport-arti/src/main.rs`
- `spikes/transport-arti/tests/isolation.rs`
- `docs/evidence/transport-arti-spike.md`

**Estimated scope:** Medium

### Task 12: Run the SimpleX SMP queue spike

**Description:** Compare carrying Session Chat envelopes over SMP with an
independent Session Chat mailbox implementation that borrows only the queue
semantics. Do not adopt SimpleX chat encryption or membership.

**Acceptance criteria:**

- [ ] The spike measures envelope overhead, fixed-block behavior, queue
  rotation, offline delivery, two-router routing, and capability mapping.
- [ ] Integration and AGPL options are documented before any implementation is
  copied or embedded.
- [ ] The result recommends direct protocol use, prior-art-only use, or rejection.

**Verification:**

- [ ] Shared conformance cases are mapped and executed where the spike permits.
- [ ] Observer and authority matrices show no identity or MLS coupling.
- [ ] Exact protocol revision and implementation commit are retained.

**Dependencies:** Phase 1 checkpoint

**Files likely touched:**

- `spikes/transport-simplex/README.md`
- `spikes/transport-simplex/` experiment files
- `docs/evidence/transport-simplex-spike.md`

**Estimated scope:** Medium

### Task 13: Compare Katzenpost and Nym

**Description:** Run the same padded envelope workload, failure trace, observer
matrix, and measurement format through Katzenpost and Nym integration spikes.

**Acceptance criteria:**

- [ ] Both candidates are evaluated against identical logical delivery cases.
- [ ] Latency, variance, loss, retry work, polling, provider linkability,
  operator model, cover traffic, cost, and dependency burden are recorded.
- [ ] A local test network is not presented as real-world anonymity evidence.

**Verification:**

- [ ] Shared conformance mapping and adverse traces are retained.
- [ ] Packet captures confirm no fast/direct fallback.
- [ ] The comparison identifies evidence required for the next decision rather
  than selecting by feature list.

**Dependencies:** Phase 1 checkpoint and private-profile isolation support

**Files likely touched:**

- `spikes/transport-katzenpost/`
- `spikes/transport-nym/`
- `docs/evidence/transport-mixnet-comparison.md`

**Estimated scope:** Medium per independent spike

## Phase F: adjacent security work

These tasks share the privacy model but do not belong inside
`EnvelopeDelivery`:

- OHTTP first-contact directory lookup and observer-matrix tests;
- Privacy Pass one-use anonymous deposit stamps and quota tests;
- receive-bundle monitoring hooks for future KEYTRANS integration;
- desktop update rollback/freeze protection and release transparency; and
- OpenID4VP credential presentation in the admission layer.

Keeping them separate prevents the transport abstraction from becoming a
generic security-service interface.

## Risks and mitigations

| Risk | Impact | Mitigation |
| --- | --- | --- |
| Trait is shaped around the first SDK | High | Stabilize memory semantics and conformance before real adapters |
| Adapter silently retries or opens background connections | High | Operation budgets, manifest declarations, scoped network broker or process isolation |
| Profile becomes a vague privacy score | High | Versioned closed constraints and observer matrices |
| Durable outbox and adapter state diverge | High | Transactional idempotency and crash-boundary tests |
| Capability appears in logs or errors | High | Non-debug secret types and seeded redaction tests |
| Strong adapter ordering leaks into core assumptions | Medium | Adverse memory schedule remains mandatory control path |
| Dynamic dispatch complicates Rust API prematurely | Medium | Resolve only after types and semantics compile generically |
| Too many candidate adapters delay Phase 1 | High | No reusable adapter work before the Phase 1 checkpoint; any earlier feasibility slice requires separate scope and cannot satisfy Task 10 |
| Public mixnet exists but Session Chat has a tiny distinguishable traffic set | High | Measure application anonymity set and retain conservative claims |

## Open questions requiring maintainer review

Task 3 resolved initial dispatch (static generics over `Send` futures,
leaving actors or boxed object-safe futures for later evidence). P1-4
requires declared acknowledgement scope and separate receive-state ownership.
Resolve remaining choices with the smallest relevant evidence.

- Per mailbox, poll batch or delivery acknowledgement in future protocols?
- Which durable component owns receive cursors and acknowledgement scheduling?
- Can an in-process broker constrain Iroh and Arti, or should Private use
  separate adapter processes?
- Where should authenticated profile negotiation bind while preserving
  the Phase 1 invitation format?

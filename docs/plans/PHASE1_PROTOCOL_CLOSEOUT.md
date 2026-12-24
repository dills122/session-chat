# Implementation plan: Phase 1 protocol laboratory closeout

Historical plan dated 2026-09-02. P1-0 through P1-10 closed 2026-09-05.
The [evidence matrix](../evidence/phase1-closeout.md) records the full
non-PR three-platform run on immutable code revision
`5a220bd9376d51b9b3943e997fc5c93ddcfa91ca`. The later documentation commit
updated evidence and status only.

## Objective

Two independent clients establish, use, recover and close a two-person
session with a single-use capability and simulated approval under bounded,
deterministic hostile conditions. This is protocol laboratory evidence.
Product, architecture, threat model, specs and ADRs govern changes. Update
shared contracts first and record consequential decisions in the ADR and
threat model together.

## Completion boundary

Require bounded canonical versioned contracts with positive and negative
fixtures, one restartable inviter owner from reservation through Welcome,
atomic joiner MLS persistence and exact one-time KeyPackage consumption,
complete Phase 1 transport conformance, headless common dispatch,
independent-process scenarios and exact-revision repository, platform,
dependency, coverage and L2 gates.

Later gates cover GitHub and credential admission, hosted rendezvous,
network adapters, desktop approval UI and deep links, production key
protection, packaging, updates, operated releases, physical power loss,
backup/restore, rollback, deletion, multi-use invitations, large groups,
attachments, recovery, multi-device sync, MLS interoperability and
production security.

## Application-bootstrap rule

Use `sessionctl`, `sessionctl-l1` and `sessionctl-l2`. Add entry points only
for otherwise unprovable OS/process boundaries. Defer desktop framework
and service selection. Independent fixture-driven UX studies supply
product evidence only.

## Retained baseline

At planning time, preserve the following evidence while closing the gaps below.

- Canonical invitation/envelope fixtures, strict Ed25519, fixed HPKE PSK
  contexts, exact KeyPackage binding and hostile parsing.
- Capability verification, in-memory replay/reservations, explicit approval,
  two-party Add/Welcome, messaging, update and removal.
- SQLCipher atomic commits, migrations, identity/group reload, ambiguous
  recovery, approved shadows and leases. Pre-commit authorization needed
  restartable ownership.
- Right-specific bounded dispatch, cursorless memory, adverse traces,
  deterministic lifecycle provider/owner, queue, delay, authority and
  resource verdicts with defective bridges. Headless integration remained.
- Positive process join, exact replay rejection, join-writer kills and SQLite
  faults. Other hostile joins and Welcome lease/result recovery remained.
- Canonical catalog, redacted manifests, CI matrix and coverage ratchets
  awaiting one matrix and exact-revision review.

## Dependency graph

After P1-0 the two tracks could run independently, sequentially within each.

```text
P1-1 durable recovery contract
  -> P1-2 durable authorization owner
     -> P1-3 durable admission composition
        -> P1-7 hostile first-contact process cases
        -> P1-8 Welcome delivery process-kill evidence

P1-4 transport lifecycle contract
  -> P1-5 conformance completion
     -> P1-6 common-boundary headless composition
        -> P1-7 hostile first-contact process cases

P1-7 + P1-8
  -> P1-9 closeout evidence matrix
     -> P1-10 exact-revision completion decision
```

## Phase 1 planning choices

P1-1 and P1-4 froze security consequences before implementation. Abandon
pre-membership requests on process loss, retain replay through expiry and
release only matching generations. Once membership may have begun, accept
only exact old or committed state by transaction ID. Prove cursor lifecycle
with a test-only owner. Inspect authoritative state afresh per hostile class,
even with shared setup.

## Task P1-0: Publish the closeout baseline

- [x] Index the plan from documentation and roadmap.
- [x] Distinguish laboratory, pre-network and production gates from remaining work in plans and backlog.
- [x] Reconcile unique ADR IDs and status summaries.
- [x] `node --test scripts/check-rust-coverage.test.mjs scripts/check-repository.test.mjs scripts/setup-codex-links.test.mjs spikes/sealed-invitation-provider/test/provider.test.mjs`
- [x] `node scripts/check-repository.mjs`
- [x] `git diff --check`

Planned paths

- `docs/README.md`
- `docs/ROADMAP_V2.md`
- `docs/RESEARCH_BACKLOG.md`
- `docs/plans/REAL_WORLD_E2E_TESTING.md`
- `docs/plans/TRANSPORT_ABSTRACTION_IMPLEMENTATION.md`
- `docs/adr/`

## Task P1-1: Freeze restartable authorization recovery

- [x] Bind verification, pending approval, rejection, abandonment and unknown outcome
  to generation, request ID/nonce, verifier context, KeyPackage reference,
  proof/request fingerprint, expiry and one-shot authority.
- [x] Before sharing, commit bounded canonical signed invitation and exact
  invitation HPKE private key internally. Exclude signing seed. Return
  to `Available` only with valid unexpired context. Missing or malformed
  context terminally disables the generation.
- [x] Preserve replay across restart, expiry, rejection, conflict and ambiguity.
  Never persist or reconstruct live membership authority or admitted
  KeyPackages from identifiers or display metadata.
- [x] Record retention, bounds, rollback assumptions and simulated approval
  limits in ADR and threat model.
- [x] Pass documentation checks.
- [x] Close transition/fixture matrix including DUR-AUTH-018 and DUR-AUTH-019.
  The combined implementation lacks independently replayable failing-first
  commits, as recorded in the evidence matrix.

Planned paths

- `docs/specs/INVITER_JOIN_TRANSACTION_V1.md`
- `docs/specs/PROTECTED_CAPABILITY_JOIN_V1.md`
- `docs/IDENTITY_AND_ADMISSION.md`
- `docs/THREAT_MODEL.md`
- the governing ADR under `docs/adr/`

## Task P1-2: Implement the durable authorization owner

Completed 2026-09-03. SQLCipher schema v5 introduced sole ownership of
opening context and authorization shadows with persisted limits and
compaction. [Schema v6](../specs/INVITER_JOIN_TRANSACTION_V1.md#restartable-pre-membership-authorization)
separates live, per-generation and total attempt ceilings.

- [x] Atomically migrate frozen fixtures. Reject unknown, malformed, stale,
  conflicting or over-capacity state.
- [x] Enforce one-shot store/attempt/generation handles across reopen for
  reservation, recovery, rejection, abandonment, approval, handoff,
  consumption and replay results.
- [x] Revalidate under write lock with fresh monotonic elapsed staging time.
  Concurrent non-commit recovery fences staged writers. Known and ambiguous
  commits finalize idempotently without restart.
- [x] Stage and write inseparably against exact provider-applied KeyPackage,
  member, group, epoch and Welcome. Bind group instance, revision, callback
  thread and MLS digest captured before caller wrappers. Reject unrelated
  Adds, intervening MLS operations, callback substitution and legacy claims
  on opening-owned generations before durable commit.
- [x] Live cancellation abandons only its generation. Reject contradictory
  terminal rows on open.
- [x] Atomically retain opening before publication, validate canonical
  invitation/key on authenticated reload and withhold secrets after
  consumption, expiry or unusable state.
- [x] Bound records, encrypt at rest in the laboratory adapter, redact and
  zeroize owned buffers where possible.
- [x] `cargo test -p storage-sqlcipher --all-features --locked --offline`
- [x] Targeted migration, close/reopen, conflict, capacity, expiry, and
      malformed-state tests pass, including corruption between load and
      reserve, delegating-wrapper substitution, non-default v4-to-v5 policy,
      and migration rollback fixtures.

Planned paths

- `crates/storage-sqlcipher/src/lib.rs`
- `crates/storage-sqlcipher/tests/durable_authorization.rs`
- `crates/storage-sqlcipher/tests/invitation_opening_context.rs`
- existing frozen-schema migration coverage under
  `crates/storage-sqlcipher/tests/durable_outbox.rs`
- `crates/storage-sqlcipher/README.md`

## Task P1-3: Connect capability admission to durable recovery

Publish through the durable owner. Preserve the live provider's exact
parsed KeyPackage and linear authority.

- [x] Restart before staging, on either side of approval, abandons the request,
  preserves replay and releases only its reservation without substitution.
- [x] Fresh requests can reuse the generation only after exact valid opening
  reload. Reject missing, malformed, expired or mismatched context.
- [x] Rollback releases only the matching live reservation. Committed or
  unresolved attempts stay consumed with idempotent exact retry.
- [x] `sessionctl` completes `E2E-JOIN-001` once with one commit and one Welcome,
  excluding proofs and bearer material from evidence.
- [x] `cargo test -p admission-capability --all-features --locked --offline`
- [x] `cargo test -p storage-sqlcipher --test capability_composition --locked --offline`
- [x] `cargo test -p sessionctl --test phase_one --locked --offline`

Planned paths

- `crates/admission-capability/src/lib.rs`
- `crates/admission-capability/tests/capability_approval.rs`
- `crates/storage-sqlcipher/tests/capability_composition.rs`
- `apps/sessionctl/src/lib.rs`
- `apps/sessionctl/tests/phase_one.rs`

## Checkpoint A: Durable authority

- [x] P1-1 through P1-3 are complete and independently reviewed.
- [x] A process restart cannot erase replay history, create a second live
      invitation reservation, or repeat MLS Add.
- [x] The SQLCipher laboratory remains explicitly separate from a product vault
      or rollback-resistance claim.

## Task P1-4: Complete the provider-neutral transport lifecycle contract

- [x] Bound deposit, receive, acknowledgement and rotation issuance and lifecycle
  by right and generation. IDs and cursors grant no authority.
- [x] Adopt reviewed cursor persistence/invalidation, acknowledgement order,
  rotation, restart and explicit resync without choosing a network provider.
- [x] Only the receive owner atomically commits canonical envelopes, deduplication,
  exact acknowledgement intents and cursor CAS before scheduling acknowledgements.
- [x] Bind reusable poll results to mailbox, revision, position and cursor bytes.
  Reload cursorless successors. Gate acknowledgement with owner-recorded
  resync, restart-safe leases, opaque commit proof and explicit wall time.
- [x] Compile-time misuse and redaction tests detect collapsed rights. Freeze
  positive and stale fixtures for P1-5, leaving implementation there.
- [x] `cargo test -p session-transport --all-features --locked --offline`
- [x] The transport specification, ADR, and contract tests agree on supported
      and deliberately unsupported Phase 1 operations.
- [x] Human acceptance confirmed proceeding after the maximum-review findings
      were remediated. Independent review instance 3 of 3 returned `Not ready`
      on its frozen pre-remediation target; no fourth review started automatically.

Planned paths

- `crates/session-transport/src/capability.rs`
- `crates/session-transport/src/contract.rs`
- `crates/session-transport/src/dispatch.rs`
- a focused receive-state owner port under `crates/session-transport/src/`
- `crates/session-transport/tests/dispatch_contract.rs`
- `docs/specs/TRANSPORT_ABSTRACTION_V1.md`
- `docs/adr/0015-bind-transport-adapters-to-versioned-profiles.md`
- `docs/THREAT_MODEL.md`

## Task P1-5: Finish the shared adverse-transport verdict suite

Complete transport Task 6. Delay and authority coverage could land separately.

- [x] Exercise bounded arbitrary delay without sleeps or unbounded queues.
- [x] Publish-disabled deterministic provider and bounded owner prove cursor,
  persist-before-acknowledge, rotation, restart and resync. Normalize every
  right/resource substitution and stale generation rejection.
- [x] Double replay on fresh adapters, quiescence, redaction and deliberately
  defective bridge detection stay byte-identical. Detect each named violation.
- [x] `cargo test -p transport-memory --all-features --locked --offline`
- [x] `cargo test -p transport-conformance --all-features --locked --offline`

Planned paths

- `crates/transport-conformance/src/trace.rs`
- `crates/transport-conformance/src/trace/runner.rs`
- a focused deterministic lifecycle provider under `crates/transport-conformance/`
- `crates/transport-conformance/tests/memory.rs`
- focused fixtures under `crates/transport-conformance/tests/fixtures/`

## Task P1-6: Route the headless flow through the common transport boundary

Use `EnvelopeDelivery` for messages. Retain the special LocalV1 Welcome
endpoint and deposit-only durable coordinator. No network or GUI.

- [x] `E2E-MSG-001`, `E2E-MSG-002`, `E2E-REMOVE-001` and Phase 1
  `E2E-AUTH-001` use explicit clocks, deadlines, cancellation, bounds and rights.
- [x] Keep LocalV1 and memory cursorless. Durable receipt and cursor persistence
  remain outside the model's claims.
- [x] Defective substitution fails the relevant scenario without MLS/admission edits.
- [x] Preserve versioned `sessionctl` output and redaction absent separate version review.
- [x] `cargo test -p sessionctl --test phase_one --locked --offline`
- [x] Targeted adverse-delivery and orchestration-fault tests pass.
- [x] `cargo test -p transport-conformance --all-features --locked --offline`

Planned paths

- `apps/sessionctl/src/lib.rs`
- `apps/sessionctl/tests/phase_one.rs`
- `apps/sessionctl/tests/faults.rs`
- `crates/transport-memory/src/lib.rs`
- `crates/transport-conformance/tests/memory.rs`

## Checkpoint B: Common transport boundary

- [x] P1-4 through P1-6 are complete and independently reviewed.
- [x] The memory adapter remains the deterministic control path.
- [x] No real adapter, runtime, or product profile is selected implicitly.

The [independent review record](../evidence/phase1-closeout-review.md) retains
Checkpoint A/B findings and their dispositions. This reconciliation does not
replace P1-10's exact merged-revision gate.

## Task P1-7: Complete hostile independent-process first contact

Use bounded filesystem IPC for each `E2E-JOIN-002` class, including replay,
malformed, expired, copied, wrong invitation, KeyPackage or verifier and
unsafe forwarder duplication/reordering.

- [x] Reject before approval, MLS Add or durable mutation. Fresh inspection
  proves unchanged authoritative state.
- [x] Verify a valid foreign request, reject at the production expected-invitation
  reservation boundary, release replay and preserve expected availability.
- [x] Expose only canonical public objects to the service. Exclude bearer
  invitation, raw vault key, proof and client rights.
- [x] Bound runtime, clean children/directories and emit fixed secret-free evidence per case.
- [x] `cargo test -p sessionctl --test l1_process --locked --offline`
- [x] The retained manifests pass forbidden-term and maximum-size checks.

Planned paths

- `apps/sessionctl/src/l1_process.rs`
- `apps/sessionctl/tests/l1_process.rs`
- focused fixtures under `apps/sessionctl/tests/` if needed
- `apps/sessionctl/README.md`

## Task P1-8: Retain Welcome-delivery process-kill recovery

[ADR 0025](../adr/0025-close-phase-one-recovery-and-conformance-evidence.md)
covers seven workloads, 40 application checkpoints and every supported
clean-observed named-VFS commit-window ordinal across lease, acceptance,
accepted/failed results, re-lease and terminalization. Local checks,
independent review and full portable gate passed.

- [x] Fresh verification compares complete owner transitions and immutable
  rows at each checkpoint. Require one commit and byte-identical coordinator retry.
- [x] Ambiguous acceptance, stale/foreign results, last-attempt expiry and
  re-lease cannot resurrect work, consume extra attempts or alter newer generations.
- [x] Keep raw cases private and public aggregates bounded and secret-free on all three OS families.
- [x] Checked-cfg Welcome delivery suites pass with
      `RUSTFLAGS="--cfg session_chat_storage_fault_testing"` and one test thread.
- [x] Existing `l2_public_evidence` and deliberately defective-evidence tests
      continue to pass.

Planned paths

- `apps/sessionctl/src/l2_process.rs`
- `apps/sessionctl/src/l2_process/evidence.rs`
- a focused Welcome-delivery L2 test under `apps/sessionctl/tests/`
- `crates/storage-sqlcipher/src/fault_testing.rs`
- `docs/plans/L2_PROCESS_FAULT_TESTING.md`

## Task P1-9: Publish the Phase 1 evidence matrix

Close uncovered cells with tests/code or explicit deferral before review.

- [x] The matrix covers `E2E-JOIN-001`, `E2E-JOIN-002`, `E2E-TXN-001`,
      `E2E-MSG-001`, `E2E-MSG-002`, `E2E-REMOVE-001`, `E2E-AUTH-001`, and the
      Phase 1 portions of retention, upgrade, and abuse scenarios.
- [x] Link passing claims to executable revision/platform evidence with limits.
  Defer absent physical, platform and product evidence.
- [x] Retain independent fresh-context matrix, roadmap, architecture, threat
  model, ADR and plan findings. Fix actionable contradictions. The final
  authorized reviewer did not reassess fixes.
- [x] Pass documentation and link checks.
- [x] `git diff --check`
- [x] Resolve findings or explicitly accept with rationale before claiming completion.

Planned paths

- a new Phase 1 record under `docs/evidence/`
- `docs/README.md`
- `docs/ROADMAP_V2.md`
- `docs/ARCHITECTURE_V2.md`
- `docs/THREAT_MODEL.md`

## Task P1-10: Make the completion decision on an exact revision

- [x] Pass full local gates or identify environment-only gaps and verify via required CI.
- [x] Require Rust, Node, coverage, dependency and full non-PR L2 jobs
  on each platform after merge, beyond required PR smoke.
- [x] Follow with a documentation-only historical checkpoint preserving
  product, network and platform gaps and passing documentation checks.
- [x] Distinguish the tested hash from the later status commit.
- [x] `node --test scripts/check-rust-coverage.test.mjs scripts/check-repository.test.mjs scripts/setup-codex-links.test.mjs spikes/sealed-invitation-provider/test/provider.test.mjs`
- [x] `node scripts/check-repository.mjs`
- [x] `cargo fmt --all --check`
- [x] `cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings`
- [x] `cargo test --workspace --all-features --locked --offline`
- [x] `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked --offline`
- [x] `cargo deny --all-features --locked check`, locally or through the required
      dependency-policy CI job
- [x] The complete checked-cfg L2 suites from `.github/workflows/ci.yml` pass on
      Linux, macOS, and Windows for the exact completion revision.

Planned paths

- `docs/evidence/`
- `docs/ROADMAP_V2.md`
- `docs/README.md`
- completed plans under `docs/plans/`

## Pull-request sequence

One reviewable green increment per task in numerical order, ending with
P1-9 then the small P1-10 metadata gate. P1-0 through P1-9 were medium,
P1-0 and P1-9 documentation only. P1-2 was to exercise P1-1 fixtures
failing first, with composition in a separate PR. Split P1-7 beyond five
files. Combine small adjacent tasks only for one owner and independent
reviewability. Keep durable and transport implementation PRs separate.

## Risks and mitigations

| Risk | Impact | Mitigation |
| --- | --- | --- |
| Durable display metadata accidentally becomes membership authority | Critical | Keep the concrete provider's exact KeyPackage and proof provenance linear; never reconstruct from `ApprovalContext` or identifiers |
| A second replay or outbox ledger creates split-brain recovery | High | Keep SQLCipher as the only durable owner and make every transition exact-generation and idempotency bound |
| Positive cursor/lifecycle work accidentally selects a network provider | Medium | Specify and test the common semantics with deterministic providers only |
| Process tests duplicate unit coverage without proving a new boundary | Medium | Add only cases that cross client/service/restart boundaries and require a fresh authoritative-state inspector |
| L2 evidence is mistaken for power-loss or rollback proof | High | Keep application-kill/SQLite-visible claims separate and retain physical-fault work outside Phase 1 |
| Phase 1 expands into a desktop or hosted product | High | Enforce the application-bootstrap rule and explicit non-goals above |

## Review gate

Review accepted 2026-09-03 after clarifying opening persistence, receive
ownership, green commits and revision reporting. Product UI, networking,
platform custody and production durability stay on the roadmap.

# Real-world end-to-end security test strategy

Accepted strategy dated 2026-08-20. The [Phase 1 matrix](../evidence/phase1-closeout.md)
records bounded offline coverage on one exact revision. [Fast adapter evidence](../evidence/transport-iroh-fast.md)
covers later online experiments. Layer targets below extend beyond both.

The [disposable Droplet runner](../../infra/do-smoke/README.md) exercises
interactive chat and the L4 Fast adapter workflow in both directions.
[RC9 passed the six standard Mac/Linux runs](../evidence/rc9-mac-droplet.md).
Two extra conversations checked `/new`, `/invite`, direct `open`, repeated
`/verify` and Linux paste recovery with each side hosting.
Windows, human approval, Explorer and Mac paste handling need separate
evidence. CI substitutes local peers for the Droplet. Keep
[release checks](../ROADMAP_V2.md#terminal-and-release-status) separate from
live results. Map platform work to the [first-contact cases](FIRST_CONTACT_VALIDATION.md#cases-and-evidence).

## Purpose

Prove each security invariant at its smallest boundary, then repeat
scenarios through processes, storage, real transports and supported platforms.
Use these layers, scenario IDs, evidence requirements and gates throughout.

The [first-contact review](FIRST_CONTACT_GAP_REVIEW.md) maps user scenarios
to the canonical IDs below. Keep the two sets distinct. A user scenario may
need several test layers or a human decision. Record the revision, topology
and limits of the evidence, including what each actor could observe.

## Principles

- Require fast deterministic unit or contract tests on PRs for every invariant.
- Exercise memory fakes before real adapters via shared conformance.
- Control time, schedules, faults and non-security IDs. Deterministic crypto
  requires test providers or vectors. Preserve production randomness.
- Bound time, bytes, attempts, queues and cleanup. Retain failure seeds,
  topology, toolchain, revisions and redacted traces without blind retries.
- Exclude plaintext, raw capabilities, group keys, provider tokens and
  stable external identities from logs and evidence.
- Functional conformance cannot prove anonymity or privacy. Private profiles
  also need egress denial, dependency traffic inventory, captures and an
  explicit observer model.

## Test layers

| Layer | Environment | Evidence target | Cadence |
| --- | --- | --- | --- |
| L0: type, unit, parser, and model | One process, offline | Canonical formats, bounds, state transitions, right separation, redaction, crypto vectors | Every PR through `CI / Gate` |
| L1: deterministic protocol E2E | Durable in-process `sessionctl` plus independent Alice, Bob, and untrusted-service processes over bounded local IPC | One complete invitation-to-message-to-removal flow under explicit time inputs, including graceful Alice exit/reload | Every PR |
| L2: faulted component E2E | Multiple local processes, deterministic adverse scheduler, disposable real storage | Crash/restart, lost responses, duplicate/reordered delivery, lease recovery, separately gated rollback detection | Nightly and on affected PRs |
| L3: containerized realm E2E | Digest-pinned disposable realm with real service boundaries and storage | Deployment wiring, TLS, quotas, migrations, restore, service isolation, operational redaction | Nightly after a deployable realm exists |
| L4: real transport labs | NAT/relay, onion test service, SMP test servers, and local/test mixnets | Adapter conformance, outage behavior, latency/resource bounds, no unintended fallback | Scheduled and before adapter decisions |
| L5: hostile privacy and platform | Deny-by-default egress, packet capture, supported OS vaults, process inspection | Forbidden network paths stay closed; lock/delete/update behavior matches platform claims | Release candidate and security review |
| L6: operated release evidence | Staging deployment, restore drill, signed artifacts, vulnerability and dependency gates | The exact releasable artifact and operational procedures satisfy the approved claim set | Every security-focused release |

L0 and L1 are merge gates because they are deterministic and offline. L2-L6
become mandatory only when the resources they exercise exist, but a component
cannot advance to the next roadmap phase without its required layer.

## Canonical scenario catalog

| Scenario | Priority | First executable layer | Required result |
| --- | --- | --- | --- |
| `E2E-JOIN-001` protected capability join | P0 | L1 | Signed invitation, exact HPKE request, admission binding, explicit approval, MLS Add, atomic commit, and encrypted Welcome delivery complete once |
| `E2E-JOIN-002` hostile first contact | P0 | L1 | Malformed, expired, replayed, copied, wrong-invitation, wrong-KeyPackage, and wrong-verifier inputs fail before membership mutation |
| `E2E-TXN-001` crash at every join write boundary | P0 | L2 | No partial membership/outbox visibility; recovery never repeats MLS Add or releases a consumed invitation |
| `E2E-MSG-001` bidirectional encrypted messaging | P0 | L1 | Both clients exchange application messages; infrastructure artifacts contain no plaintext or group keys |
| `E2E-MSG-002` adverse delivery | P0 | L1/L2 | Loss, delay, duplication, reordering, stale replay, corruption, and queue saturation preserve protocol safety within budgets |
| `E2E-REMOVE-001` removal and epoch advance | P0 | L1 | Removed member cannot decrypt later messages; remaining member recovers from allowed reorder/loss cases |
| `E2E-AUTH-001` mailbox right separation | P0 | L0/L1 | Issued deposit, receive, acknowledgement, and rotation rights cannot substitute; identifiers never authorize mutation |
| `E2E-RETENTION-001` expiry and deletion | P0 | L2/L3 | Invitations, replay state, ciphertext, keys, queues, backups, and logs follow documented retention without resurrection after restart |
| `E2E-RESTORE-001` backup and stale snapshot | P0 | L3/L5 | Valid restore succeeds; stale generations and rollback attempts fail closed or trigger the documented trust-reset path |
| `E2E-FAST-001` direct and relay delivery | P1 | L4 | NAT, relay-only, peer-offline, route-change, and outage cases match the Fast observer and reliability contract |
| `E2E-PRIVATE-001` no private-profile downgrade | P0 | L4/L5 | Failure opens no DNS, clearnet, direct, telemetry, update, preview, or crash-report path outside the approved profile |
| `E2E-MIXNET-001` delayed private delivery | P1 | L4/L5 | Identical padded workload survives expected mixnet delay/loss while packet captures show no fast fallback; anonymity claims remain separately gated |
| `E2E-UPGRADE-001` compatibility and migration | P0 | L2/L3 | Supported old fixtures migrate or fail with an explicit version error; active MLS or transport state never silently changes backend/profile |
| `E2E-ABUSE-001` unauthenticated exhaustion | P0 | L2/L3 | Parser work, HPKE/admission work, queues, storage, retries, decompression, and rate limits stay within configured bounds |

Preserve IDs across tests, records, roadmap and audits. Where applicable,
cover positive, boundary, malformed, expired, replayed, duplicated, reordered,
unauthorized and recovery cases.

## System traceability

| Component | Retained | Next evidence |
| --- | --- | --- |
| `session-protocol` | Canonical, malformed and boundary fixtures | Continuous fuzz and compatibility corpora, cross-version decoding |
| `session-core` | Invitation validation/lifecycle | Concurrent request races and restart across processes |
| `admission-capability` | Binding, replay, expiry, reservation, durability resolution, positive and hostile process joins | Approval UX, provider-specific admission |
| `session-crypto-hpke` | RFC and independent vectors, hostile contexts, cross-process join | Authority-free artifact inspection |
| `session-crypto-mls` | Two-party lifecycle, replay/reorder, update/removal, storage calls, Alice reload and bounded join-writer kills | Interoperability vectors, corrupted state |
| `session-inviter-transaction` | Atomic fault model, LocalV1 coordinator acceptance, failure and ambiguous retry | Real disk/power faults, restore and stale snapshots |
| `storage-sqlcipher` | Real admission, inviter/joiner MLS and KeyPackage consumption, migration, ambiguous commits, rollback, identity/group reload, owner leases, stale/foreign rejection, exhaustion/expiry, retry, transaction/Welcome kills and SQLite-visible faults | Same physical and restore gates |
| `session-transport`, `transport-memory`, `transport-conformance` | Canonical opaque envelopes, split rights, bounds, idempotency, adverse delay/lifecycle/authority/resource tests, defective bridges, LocalV1 binding, deposit coordinator, portable supervisor | Product receive ownership, production conformance, network captures |
| `transport-iroh` | Connected FastV1, direct loopback, Mac/Linux auto and relay-only runs | Windows/Mac, adverse network matrix and captures |
| `sessionctl` | Durable and independent clients, capability join, SQLCipher commit/reload, coordinator delivery, messaging, update/removal, hostile contact, IPC cleanup, redacted manifests, transaction/Welcome faults and experimental terminal | Product network/vault composition, separate power-loss lab |
| Client vault | Sealed lifecycle, locked opaque inbox, bounded unlock, portable passphrase lab | Product storage, OS credential input, isolation, dumps, rollback, recovery, deletion |
| Realm services | Design and disposable invitation-provider spike | Container isolation, quotas, migration/restore, operational redaction |

## Runner and topology contract

Retain both in-process L1 and ADR 0021 `sessionctl-l1`. Bob, untrusted
service, Alice initialization and fresh Alice reload use separate processes
without private state calls. Supply virtual time, deadlines, deterministic
fault/delivery schedules, retained seed, bounded ephemeral ports, directories,
queues and lifetimes, disposable credentials and non-production realm keys.
Assert client state and redacted service observations. Leave no child or lease.

MLS and SQLCipher reload the same signing identity, credential and group
after graceful exit. Reject fresh identities paired with old groups.
Among the hostile cases, a repeated byte-identical protected request must
fail before approval, Add, staging or durable group creation.

Versioned bounded IPC accepts only `ProtectedJoinRequest`,
`LocalWelcomeDepositEndpoint` when exercised and `OpaqueEnvelope`.
Bound coarse results. Separate client-only channels carry bearer invitation
and disposable raw DB key. Same-account control proves data flow only,
excluding hostile controller isolation and platform custody.

In [L2](L2_PROCESS_FAULT_TESTING.md), replace one fake at a time for diagnosis.
Require the same scenario to pass against both fake and real component.

## Evidence bundle

Require a bounded manifest from every medium, large or release test.
Complete evidence includes all of the following.

- Scenario ID, seed, commit, dirty flag, toolchain, lock digest, platform,
  topology, component image/revision digests.
- Exact command, timestamps, budgets, faults, normalized codes and assertions.
- Canonical public fixture and encrypted artifact hashes. Omit authority-bearing
  frame hashes and secret material.
- Machine-checked log, error, trace and crash redaction results. L2 candidates
  report limited scans, with complete capture and redaction unproved.
- Sanitized packet-flow/storage summaries. Retain raw captures revealing
  addresses or relationships only in restricted, retention-limited artifacts.
  Use links or digests for audits, only sanitized summaries and immutable
  digests in public Git.

## CI and execution policy

### Required pull-request gate

Run [secure development](../SECURE_DEVELOPMENT.md) locked workspace tests,
doctests, Clippy, rustdoc, repository and dependency policies. Both L1
scenarios stay deterministic, offline and under timeout in ordinary tests.
Run affected fuzz smoke corpora and models as parsers or state machines land.
Failures block merge. Require code, environment or recorded seed changes
before rerunning.

### Nightly and scheduled gates

- Nightly L2 process, crash, storage and adverse scenarios, supported
  sanitizers, longer property/model checks and bounded resource/soak tests.
- Weekly or explicit L3/L4 container and network labs with isolated topology
  and retained bundles.
- Release candidate L5/L6 platform, restore, deletion, egress denial, capture,
  dependency, provenance and independent review gates.

External availability/latency may be informational. Fail authority violations,
plaintext leaks, forbidden egress, silent downgrade and budget overruns.

## Entry and exit criteria for a new component

Before storage, transport, identity, vault or crypto adoption, record the
threat/observer model and exact versions. Require shared reference and real
conformance, adapter negatives, secret-free evidence and independent
plan/implementation review. Defective adapters must trigger authority,
idempotency, redaction, deadline and recovery failures.

## Implementation order

[Phase 1](PHASE1_PROTOCOL_CLOSEOUT.md) completed steps 1–4.

1. Connect SQLCipher through the sole-owner coordinator with bounded kill
   and SQLite fault evidence.
2. Compose capability admission/MLS in `sessionctl` without repeating membership.
3. Extend to independent L1 and redacted evidence.
4. Retain hostile joins, bounded lifecycle/cursor conformance and three-OS
   transaction/Welcome recovery.
5. Require a containerized realm before deployment claims.
6. Compare Fast, Tor/Arti, SMP and mixnets using common IDs, evidence and captures.
7. Add vault, update, restore and operated-release lanes as products emerge.

## Current gaps

The [transport plan](TRANSPORT_ABSTRACTION_IMPLEMENTATION.md) tracks memory
faults, normalized double replay and Fast experiments. Existing Rust CI
and terminal packages leave restricted product artifacts, production
provider conformance, disk/power and restore harnesses, stale snapshots,
full network labs, captures, container realm, desktop, signed and operated
release gates open. Missing evidence precludes corresponding security,
durability, privacy and production claims.

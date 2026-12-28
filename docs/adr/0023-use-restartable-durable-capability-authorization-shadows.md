# ADR 0023: Use restartable durable capability-authorization shadows

Status: accepted and implemented at the SQLCipher storage boundary and in the
headless capability-admission composition; exception for
public cards proposed in [ADR 0043](0043-admit-a-guest-through-a-public-card.md), not in force

Date: 2026-09-03

## Context

Before SQLCipher membership/outbox staging, process loss erased in-memory replay
and approval. ADR 0009 forbids reconstructing verified KeyPackages or live
authority from IDs. Releasing reservations alone cannot reopen invitation v2
without the signed descriptor and HPKE private key. Restart must recover history
while abandoning lost provider work.

## Decision

Give one durable inviter owner active generations and non-authorizing capability
shadows. SQLCipher implements the provider-neutral rules first.

### Durable invitation opening context

Before sharing, atomically store exact canonical signed invitation v2 (maximum
512 bytes) and exact invitation-scoped 32-byte HPKE private key in opaque
non-cloneable, non-formattable storage. Discard Ed25519 signing seed. Keep both
stored secrets out of logs, diagnostics, transport metadata and public evidence.

On every load verify canonical invitation, signature, invitation ID, generation
and HPKE public-key binding. Reject expired, unsupported, malformed, missing or
conflicting state. Repeat checks inside each restoration write transaction
including reservation after earlier load. For malformed private keys or
restoration failure, atomically mark exact `Available` generation `Unusable` and
zero retained opening key before coarse rejection.

After pre-membership restart, only successful unexpired exact reload permits
`Reserved` to return to `Available`. Otherwise terminalize as `Unusable`. Never
regenerate keys under that generation.

### Durable authorization shadow

After all automated checks pass and the exact local invitation is reserved,
store one bounded shadow for replay, conflict detection and recovery. Include
all of the following.

- Invitation ID and generation signature, request ID and nonce, intended
  verifier and complete non-secret ADR 0009 tuple.
- Exact SHA-256 fingerprint of canonical protected request, request/invitation
  expirations, provider-generated nonzero authorization-attempt ID, closed state
  and any exact membership transaction ID.

Exclude parsed or serialized KeyPackages, HPKE-open plaintext, capability,
provider proof, HPKE private key, MLS pending Commit, group secret and Add
authority. `ApprovalContext` remains display-only.

```text
PendingApproval
  | explicit approve
  v
ApprovedPendingMembership
  | exact transaction ID recorded before membership storage may begin
  v
MembershipOutcomeUnknown
  | authorized membership write commits atomically
  +--> Committed
  `--> exact recovery proves no commit --> Abandoned

PendingApproval ----------> Rejected | Abandoned
ApprovedPendingMembership -> Abandoned
```

The original laboratory recorded simulated approval in
`ApprovedPendingMembership`. The state grants no membership authority.
Both `PendingApproval` and `ApprovedPendingMembership` allow explicit
abandonment on cancellation or failure.
Restart atomically records `Abandoned`, keeps replay and releases only matching
valid generations.

Provider-applied Add binds inseparable staging and writing to one group instance
and revision. Intervening state changes invalidate authority. Require one-shot
callback authority on the originating thread. Before delegating, MLS records
domain-separated SHA-256 over exact serialized group and ordered epoch
insert/update records. Durable owner recomputes and compares to prevent
same-thread wrapper substitution.

After obtaining database write lock, recheck exact KeyPackage reference,
credential identity, leaf key, group, epoch, Welcome, attempt, transaction,
generation, request binding, reserved opening context and fresh monotonic
elapsed time, [rounded up](#amendment-round-elapsed-time-up). Commit MLS, retained Welcome, `Committed` and consumption
atomically. Earlier recovery under lock proving noncommit records `Abandoned`,
blocking staged writers. Read known and ambiguous post-commit results
idempotently within the same open scope. Conflicting, malformed or unavailable
results stay `MembershipOutcomeUnknown`. Never repeat Add or release invitation
under uncertainty.

Legacy reservation/inviter APIs reject generations owned by this ledger. Reject
stores whose terminal rows contradict exact opening, inviter result or
compatibility reservation.

Keep request ID, nonce and fingerprint through generation expiry even after
rejection or abandonment. Only bounded expiry may terminalize and compact. Never
evict live or unexpired replay state. Older database restores can reverse
history.

Persist and require matching policy on reopen. Allow 1–8 live generations. An
independent 1–8 attempt bound caps simultaneous live attempts and per-generation
unexpired replay shadows. Terminal shadows cannot consume unrelated live
capacity. Cap rows at the checked product. V6 records separate live-attempt,
per-generation replay and total ceilings. Exclusive v5 migration preserves
numeric policy. At capacity, reject issuance or reservation before mutation.
Never evict a live generation.

### Amendment: round elapsed time up

Date: 2026-12-25

Stored deadlines and the Unix time supplied at staging are whole seconds. The
owner measures the time since staging precisely, then adds it to the staging
time. Count any partial second as a whole one. Require the result to be
strictly before every request, invitation, reservation and outbox deadline.

Rounding down could accept a commit after its deadline, by less than one
second, because the staging time has already lost its own fraction. Rounding up
removes that window. The cost is a refusal less than one second before the
deadline. A caller with one second or less remaining cannot commit once any
time is measured. Such a refusal writes nothing, so exact recovery abandons the
attempt and a fresh request may use an invitation that is still live.

The bound covers the owner's check, which runs under the write lock before the
first write. It assumes the caller requests staging as soon as it reads Unix
time. It excludes time before that request, the disk commit after the check, an
incorrect Unix clock and system sleep that the monotonic clock omits.

### Amendment: derive the approval record at commit

Date: 2026-12-26

The commit stores an approval record beside the new membership. The store used
to check only its length. A fault in the host could admit the right member and
keep a record that named another request, method or expiry. Nothing would notice.

The store now derives the record from its own authorization row and requires the
caller's bytes to be identical. The [record layout and refusals](../specs/INVITER_JOIN_TRANSACTION_V1.md#approval-record)
are part of the contract.

- **When it decides.** Inside the write transaction, after the lock is held and
  before the first write. The same comparison at staging only refuses earlier.
  A row that changes between the two is still caught.
- **Method.** The stored proof version decides the method byte. This ledger
  holds only the capability proof. Any other version has no record.
- **Recovery and reopening.** Exact recovery refuses a result whose record
  contradicts its row and changes nothing. Opening refuses the store, as it
  already does for other contradictory rows. That makes the whole store
  unavailable, but it writes nothing.
- **Compatibility.** The bytes, schema and public functions do not change.
  `sessionctl` has written these 73 bytes since before the ledger existed, so
  its stores still open. An authorized caller that stored anything else is
  now refused, and so is a store it left behind. No such caller is known.
- **After expiry.** Compaction can remove the row and keep the result. There is
  then nothing to compare, and the store opens as before. The missing row
  authorizes no work.

The record stays history. A correct one shows that the commit agrees with the
row. It does not show what a person approved, and it cannot detect someone who
holds the database key and changes both.

## Consequences

- A restart cannot turn display metadata or identifiers into membership
  authority; pending provider-owned KeyPackages are deliberately abandoned.
- A different fresh request can use the same single-use invitation generation
  after safe abandonment only when the exact original opening context reloads.
- The durable store owns one invitation, replay, approval-result, membership,
  and Welcome-outbox history rather than splitting those ledgers.
- Active invitation secrets expand the SQLCipher laboratory's sensitive data
  surface and require bounds, migration, redaction, zeroization, expiry, and
  corruption tests.
- Phase 1 still makes no platform-vault, rollback-resistance, secure-deletion,
  human-approval UX, network, or production-durability claim.

## Alternatives considered

### Reconstruct a verified admission after restart

Rejected. KeyPackage references and approval metadata cannot recreate the exact
provider-parsed KeyPackage or its proof provenance without violating ADR 0009.

### Keep rounding elapsed time down

Rejected. It never refuses early, but it can admit a member after the request
or invitation has expired.

### Keep the fraction of elapsed time without rounding

Rejected. The staging time has already lost its fraction, so the comparison can
still be late by less than one second.

### Trust the caller's approval record

Rejected in the amendment. The caller builds it from a value held in memory. A
mix-up there is the fault the check has to find.

### Let the store write the record and drop the caller's copy

Deferred. It would change public functions and remove the second, separately
built copy that shows when the caller and the row disagree.

### Share one encoder between the caller and the store

Rejected in the amendment. One mistake would appear on both sides and still
match. Each side has its own encoder and is tested against the same fixed bytes.

### Open a store whose approval record contradicts its row

Rejected in the amendment. The store could then deliver a Welcome for a result
it knows is inconsistent.

### Release the reservation without retaining invitation opening material

Rejected. The resulting generation would be labelled `Available` but could not
open a new protected request. Silent regeneration under the same generation
would break the signed HPKE binding.

### Persist the full pending admission value

Rejected for Phase 1. Serializing provider internals and live MLS authority
would enlarge the compatibility and secret surface and would obscure the safer
abandon-on-restart boundary.

### Erase replay state when a request is abandoned

Rejected. A captured request could be replayed after restart while the
invitation remains live. The bounded generation-expiry retention rule is the
Phase 1 tradeoff.

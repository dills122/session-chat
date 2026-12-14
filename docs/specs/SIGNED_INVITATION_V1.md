# Spec: Signed capability invitation v1

Status: implemented in the Phase 1 protocol laboratory

## Objective

The headless Rust lab signs deterministic expiring single-use invitations,
verifies them read-only and enforces local issuance and exclusive ADR 0008
transitions. Method names alone cannot establish prior admission or MLS
membership.

## Assumptions

1. A fresh invitation-scoped key proves descriptor signing. Authenticate
   separately via channel, later admission evidence or out-of-band fingerprint.
2. Share the 32-byte bearer capability secretly. Public targeted invitations
   require another schema.
3. Callers supply cryptographically random keys, invitation IDs, challenges
   and capabilities. No RNG or key-storage policy here.
4. Supply current time, maximum lifetime and skew explicitly to the core
   for deterministic acceptance independent of transport.
5. Only issuance creates state. Validation reads it. Reserve, release and
   consume atomically within one `&mut` in-memory registry. Cross-layer
   durability requires a separate transaction.

## Tech stack

- Rust 1.97.1, edition 2024
- `minicbor` 2.3.0 for the restricted deterministic-CBOR profile in ADR 0005
- `ed25519-dalek` 3.0.0 with only `fast` and `zeroize` features
- `zeroize` 1.9.0 for capability and temporary signing-buffer cleanup
- `thiserror` 2.0.21 for non-secret library errors

## Wire contract

`SignedCapabilityInvitationV1` is a fixed 12-item CBOR array:

| Position | Field | Constraint |
| ---: | --- | --- |
| 0 | Protocol version | unsigned integer `1` |
| 1 | Object type | unsigned integer `2` |
| 2 | Signature suite | unsigned integer `1` (`Ed25519`) |
| 3 | Invitation ID | exactly 16 bytes, not all zero |
| 4 | Issued at | unsigned Unix time in seconds |
| 5 | Expires at | unsigned Unix time in seconds; greater than issued at |
| 6 | Admission mode | unsigned integer `1` (`SecretCapability`) |
| 7 | Use policy | unsigned integer `1` (`SingleUse`) |
| 8 | Join challenge | exactly 32 bytes, not all zero |
| 9 | Secret capability | exactly 32 bytes, not all zero |
| 10 | Inviter verifying key | exactly 32-byte Ed25519 public key |
| 11 | Signature | exactly 64-byte Ed25519 signature |

The complete object is limited to 512 bytes before CBOR parsing. Definite
lengths, shortest integers, exact field count and types, no trailing bytes, and
decode/re-encode equality are mandatory.

The signature input is the ASCII domain label
`session-chat/signed-invitation/v1` followed by a zero byte and then the
canonical 11-item array containing positions 0 through 10. Verification uses
`VerifyingKey::verify_strict`; no generic Ed25519 signature from another
Session Chat object is valid for this domain.

## Commands

```sh
cargo test -p session-protocol --test signed_invitation
cargo test -p session-core --test invitation_registry
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## Project structure

```text
crates/session-protocol/       # signed wire schema, canonical codec, signature verification
crates/session-core/           # inviter-owned availability/reservation/consumption lifecycle
docs/specs/                    # executable feature contract
docs/adr/                      # signature-suite and domain-separation rationale
```

## Code style

Public types keep fields private, expose typed accessors, and return explicit
errors without including secret bytes:

```rust
let validated = registry.validate_descriptor(&encoded_invitation, now)?;
let reservation = registry.reserve_after_admission(&validated, request_id, now)?;
registry.consume_after_membership(reservation, now)?;
```

Secret-bearing types do not implement `Debug` or `Clone`. The owned
`SecretCapability`, temporary decoded capability array, canonical verification
buffer, and temporary signature inputs are zeroized on drop. The returned
canonical `Vec<u8>` intentionally contains the bearer capability; callers own
its storage, copying, transmission, and cleanup. Rust zeroization cannot promise
removal of allocator, OS, backup, or hardware copies. No `unsafe`, panics on
attacker input, wall-clock reads, network calls, or ambient global state are allowed.

## Testing strategy

- Retain an exact deterministic-key fixture. Verify round-trip, strict
  signature, all accessors and rejection after tampering each signed field class.
- Reject wrong lengths/types, unknown versions/object types/suites/modes/use
  policies, non-deterministic integers, indefinite arrays or byte strings,
  trailing bytes, oversize, zero IDs/challenges/capabilities and distinct
  invalid or weak keys.
- Exercise all lifecycle criteria below. Only issuance consumes capacity.
  Rejected input must leave state unchanged.
- Run workspace formatting, Clippy and tests after each increment.

## Boundaries

- Always: authenticate without mutation; validate time before every transition;
  require local issuance before reservation; reserve only after admission and
  KeyPackage binding checks; consume only with membership; keep state bounded;
  keep errors and debug output secret-free; update the threat model and roadmap.
- Ask first: change the Phase 1 admission mode; add persistent replay state;
  expose a public network/deep-link API; select HPKE or MLS dependencies.
- Never: put this bearer invitation in an opaque transport envelope or log;
  treat its self-contained key as GitHub/person identity; derive keys from the
  capability; implement a custom signature primitive; silently accept unknown
  suites or policies.

## Success criteria

1. `ed25519-dalek` 3.0.0 authenticates the stable canonical fixture.
2. Any changed signed byte fails before mutation.
3. Validation requires valid signature and configured time policy without state changes.
4. Remote self-signing cannot occupy inviter state.
5. One request owns the reservation. Release permits retry. Matching membership consumes once.
6. Another valid signature with the same ID cannot operate on local state.
7. Enforce capacity and prune expired entries.
8. Preserve opaque-envelope behavior including invitation rejection.
9. Pass locked workspace gates.

## Follow-on decisions and deferred questions

[Protected join](PROTECTED_CAPABILITY_JOIN_V1.md) and ADR 0014 fix HPKE,
invitation encryption key, request schema and proof in separate local v2,
preserving v1. [Durable replay](INVITER_JOIN_TRANSACTION_V1.md) belongs to
the inviter transaction. Rollback protection, bounded multiple uses,
revocation, targeted GitHub/credential schemas, deep links and URL fragments
remain outside v1.

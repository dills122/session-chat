# ADR 0012: Select mls-rs for the Phase 1 laboratory

Status: accepted; isolated in-memory lifecycle implemented

Date: 2026-08-19

## Context

ADR 0011 retained no OpenMLS 0.8.1 runtime or dependency after Rust provider
advisory failures. Phase 1 still needed RFC 9420 KeyPackage validation,
Add/Commit/Welcome, messaging, removal and epoch advancement without custom MLS
or crypto providers.

The [released graph comparison](../research/MLS_IMPLEMENTATION_COMPARISON.md)
found no known RustSec advisory for selected `mls-rs` 0.56.0 and its AWS-LC
provider 0.25.0.
A disposable two-party ownership/storage experiment passed on the pinned
toolchain. Upstream's stable AWS-LC/OpenSSL and experimental RustCrypto labels
cover disabled X.509 support only. Upstream reported no full independent
third-party `mls-rs` audit.

Explicitly allow OSI-approved permissive ISC (`aws-lc-rs`, `aws-lc-sys`) and
MIT-0 (`aws-lc-sys`). This reviewed license expansion provides neither
advisory/source exceptions nor legal advice.

## Decision

Use these exact dependencies for the first isolated `session-crypto-mls`
laboratory increment:

```toml
mls-rs = { version = "=0.56.0", default-features = false, features = [
  "external_client",
  "out_of_order",
  "prior_epoch",
  "std",
  "tree_index",
] }
mls-rs-crypto-awslc = { version = "=0.25.0", default-features = false, features = ["non-fips"] }
```

Use `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`
(`CipherSuite::CURVE25519_AES128`). Review AWS-LC's unconditional X.509 helper
despite disabling X.509 credentials. No FIPS claim. Keep X.509, PSK, custom
proposals, SQLite, SQLCipher, post-quantum, FIPS, serde, benchmarks, fuzz/test
utilities and other optional features off pending retained need and review.

Add dependencies only inside the dedicated adapter implementation.
[ADR 0036](0036-update-aws-lc-for-patched-rustls.md) records the later
provider dependency patch.

1. Bound serialized KeyPackage, Welcome, Commit and application objects before
   parsing. Validate package identity, lifetime, version and suite before
   admission.
2. Privately own the exact `MlsMessage`, canonical reference, credential
   identity and leaf signature key in one linear non-`Clone` admission value.
   Consume directly into `CommitBuilder::add_member`. Verify Welcome targets
   that reference.
3. Limit groups to two distinct session credential identities. Keep provider
   errors private behind coarse failures. Retain offline headless tests for
   malformed, substituted, replayed, reordered and expired inputs, removal and
   epoch transitions.

Separate commit construction, pending application and `Group::write_to_storage`
still require two transactions. Inviter must atomically recover MLS,
consumption, replay, approval/result and encrypted Welcome outbox. After
Welcome, joiner must atomically persist joined state and consume/delete its
one-time KeyPackage. Remote acknowledgements may trigger status or retries,
never gate or reverse inviter membership. No durability, rollback resistance,
forward-secret deletion or atomic delivery guarantee.

## Consequences and limits

- The isolated `session-crypto-mls` adapter avoided OpenMLS advisory blockers.
  Memory tests cover exact package ownership, Add/Welcome targeting, messages,
  path updates, removal, replay, reordering, delayed Commit, hostile third
  members and storage timing.
- Native C/assembly requires exact-graph CI builds per claimed platform.
  Advisory results date to 2026-08-19. Repeat locked advisory, license, source
  and API review on updates. Recheck duplicate `syn` and build-target
  `getrandom` warnings then and before production claims.
- Version 0.56.0 lacks public leaf access. After provider validation, mirror its
  KeyPackage TLS layout only to enforce closed leaf extensions/capabilities.
  Re-review on upgrades. Require exactly `[CURVE25519_AES128]`. Reject broader
  former AWS-LC defaults, regenerate outstanding packages and recreate persisted
  groups on reload failure. No production migration evidence.
- AWS-LC testing and partial formal verification supply no protocol/adapter
  audit. Require full independent boundary review before release and disclose
  missing third-party audit to external reviewers. No network, durability,
  user-facing, production-security or interoperability claims.

## Alternatives considered

### Keep OpenMLS 0.8.1

Rejected for provider advisory failures documented in ADR 0011.

### Use the mls-rs OpenSSL provider

Fallback. The screened graph compiled locally and passed advisory, license and
source policy. System discovery complicates packaging. AWS-LC documented native
desktop/mobile targets better.

### Use the mls-rs RustCrypto provider

Rejected despite policy compliance. Screening used broader defaults and offered
weaker native packaging evidence. Only X.509 carried the experimental label.

### Implement a custom OpenMLS provider or MLS stack

Rejected for inadequate expertise, audit, interoperability and maintenance
capacity.

## Upgrade and removal conditions

- Pin exact versions and feature flags in the workspace and retain `Cargo.lock`.
- Stop on any advisory, unknown source, unreviewed license, unsupported target,
  KeyPackage substitution seam, parser-bound failure, or storage behavior that
  cannot meet the applicable owner-local transaction and recovery contract.
- Remove or supersede this selection if upstream maintenance stops, the required
  ciphersuite or RFC behavior regresses, or a better-audited implementation passes
  the same evidence packet.
- Do not upgrade across a storage format or MLS behavior change without fixtures,
  migration tests, rollback tests, and an ADR update.

## Primary sources and retained evidence

- [`mls-rs` 0.56.0 tagged source](https://github.com/awslabs/mls-rs/tree/0.56.0)
- [`session-crypto-mls` retained boundary](../../crates/session-crypto-mls/README.md)
- [`mls-rs` security notice and provider status](https://github.com/awslabs/mls-rs/tree/0.56.0#security-notice)
- [`mls-rs` 0.56.0 manifest](https://github.com/awslabs/mls-rs/blob/0.56.0/mls-rs/Cargo.toml)
- [`mls-rs` KeyPackage and reference implementation](https://github.com/awslabs/mls-rs/blob/0.56.0/mls-rs/src/key_package/mod.rs)
- [`mls-rs` external KeyPackage validation](https://github.com/awslabs/mls-rs/blob/0.56.0/mls-rs/src/external_client.rs)
- [`mls-rs` commit output and Add API](https://github.com/awslabs/mls-rs/blob/0.56.0/mls-rs/src/group/commit.rs)
- [`mls-rs` group-state storage trait](https://github.com/awslabs/mls-rs/blob/0.56.0/mls-rs-core/src/group/group_state.rs)
- [AWS-LC supported platforms and safety mechanisms](https://github.com/aws/aws-lc#platform-support)
- [SPDX license list](https://spdx.org/licenses/)
- [MLS implementation comparison](../research/MLS_IMPLEMENTATION_COMPARISON.md)

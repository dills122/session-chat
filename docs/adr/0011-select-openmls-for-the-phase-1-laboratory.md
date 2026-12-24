# ADR 0011: Select OpenMLS for the Phase 1 laboratory

Status: superseded by ADR 0012

Date: 2026-08-16

## Context

Phase 1 needed maintained RFC 9420 support for two-party KeyPackages,
Add/Commit/Welcome, messages, removal and epoch advancement. Local MLS
implementation was prohibited. Rust OpenMLS 0.8 supported target desktops,
mandatory X25519/AES-GCM/SHA-256/Ed25519 and separate crypto, randomness and
storage providers. Version 0.8.1 addressed `libcrux` and `hpke-rs` advisories.

Upstream reported seven of eight May 2026 SRLabs findings (including High) fixed
in 0.8.1/0.7.3. One Low remained unresolved at publication. Accept uncertain
applicability only in isolation. Before network, durability or product claims,
review the full report, map every finding to enabled features and document
residual risk or upgrade. Review excluded providers separately, including
`openmls_rust_crypto` and storage. Sensitive `StorageProvider` writes require
application transactions and irreversible deletion for forward secrecy.

## Decision

The original decision reserved these pins for `session-crypto-mls` integration.

```toml
openmls = "=0.8.1"
openmls_rust_crypto = "=0.5.1"
```

Use mandatory `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` with fresh session
BasicCredential bytes and ADR 0009 leaf binding. Enable only Rust crypto.
Exclude drafts, JavaScript, fork resolution, SQLite convenience, backtrace,
production test utilities, `content-debug` and `crypto-debug`.

Start deterministic tests with isolated memory providers. Before durability or
product claims, require adapter evidence covering all of the following.

- Atomic MLS, consumption, replay, approval/result and Welcome outbox with
  idempotency key. Require recoverable delivery exactly for committed
  membership.
- Crash recovery around every write, retries without repeated Add/Commit and no
  invitation release or reopening on delivery failure.
- Monotonic epoch restoration, stale-snapshot rejection, irreversible
  forward-secret deletion, pending-Commit cleanup, duplicate idempotency and
  upgrade migration/rollback.

Stop and reconsider if these tests require unsafe compromises. Memory cannot
establish durability.

## Applicability gate result

The [OpenMLS applicability map](../research/OPENMLS_0_8_1_APPLICABILITY.md)
covers all eight findings and separate provider review. A discarded prototype
confirmed two-party API and KeyPackage ownership feasibility.

`openmls_rust_crypto` locked RustSec-advised HPKE and libcrux packages. X25519
couldn't reach affected compiled SHA-3 and secret functions. Advised AES-GCM and
ChaCha belonged to an unused optional backend. Repository advisory and GitHub
dependency reviews still rejected locked packages. Require a reviewed
API-compatible resolution without weaker gates or broad exceptions.

Storage desynchronization still applies. Memory lacks fault injection, rollback
resistance, secure deletion and application transactions.

## Alternatives considered

### Implement MLS directly

Rejected for inadequate review, interoperability and maintenance.

### Select an unreleased OpenMLS revision

Rejected to preserve reproducibility and reviewable upgrades.

### Enable draft extensions immediately

Rejected. Only RFC 9420 behavior is needed. Drafts risk incompatibility and
migration.

## Upgrade and removal conditions

- Pin exact versions and review upstream changelogs and advisories before each upgrade.
- Keep committed interop, state-transition, and storage-rollback fixtures.
- Never enable secret-bearing debug features in shipped targets.
- Supersede this ADR if maintenance stops, required RFC behavior is missing, or
  persistence tests cannot meet Session Chat's atomicity contract.

## Sources reviewed

- [OpenMLS 0.8.1 signed release](https://github.com/openmls/openmls/releases/tag/openmls-v0.8.1)
- [OpenMLS 0.8.1 immutable changelog](https://github.com/openmls/openmls/blob/openmls-v0.8.1/CHANGELOG.md#081-2026-02-13)
- [OpenMLS 0.8.1 repository snapshot and supported ciphersuites](https://github.com/openmls/openmls/tree/openmls-v0.8.1)
- [`libcrux` advisory GHSA-435g-fcv3-8j26](https://github.com/cryspen/libcrux/security/advisories/GHSA-435g-fcv3-8j26)
- [`hpke-rs` advisory GHSA-g433-pq76-6cmf](https://github.com/cryspen/hpke-rs/security/advisories/GHSA-g433-pq76-6cmf)
- [OpenMLS KeyPackage documentation](https://book.openmls.tech/user_manual/create_key_package.html)
- [OpenMLS credential model](https://book.openmls.tech/user_manual/identity.html)
- [OpenMLS persistence requirements](https://book.openmls.tech/user_manual/persistence.html)
- [OpenMLS provider traits](https://book.openmls.tech/traits/traits.html)
- [May 2026 OpenMLS audit notice](https://blog.phnx.im/openmls-independent-security-audit/)
- [SRLabs OpenMLS security assurance report](https://blog.openmls.tech/SRL-OpenMLS_security_assurance_assessment.pdf)

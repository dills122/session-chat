# Implementation plan: portable vault-key baseline

Completed laboratory plan dated 2026-08-24. PV-04 records historical pins.
The [workspace](../../Cargo.toml) at RC5 pins `argon2` 0.6.0 and
`aws-lc-rs` 1.18.1. [ADR 0036](../adr/0036-update-aws-lc-for-patched-rustls.md)
explains the AWS-LC change.

## Objective and completion boundary

Select a portable passphrase protector only when decision evidence,
versioned format, provider-neutral contract, hostile tests and Linux,
macOS and Windows CI agree. Exclude desktop UI, native keychains,
production storage and SQLCipher integration.

## Decision question

Can reviewed Rust implementations wrap one random 32-byte session/database
key with equivalent intent and failure behavior across all three platforms,
bounded hostile work, unambiguous authentication, coarse fail-closed errors
and shared conformance?

## Dependency graph and ownership

PV-01–03 ran independently, read-only. The lead owned this index,
decision, integration, documentation and gates. Only selection at PV-04
permitted PV-05 → PV-06 → PV-07. All items completed.

## Work items

### PV-01: cryptographic construction and dependency evidence

Research compared Argon2id and AEAD options, exact features, APIs,
RFC 9106 compliance, parameters, resources, nonce/salt, memory and Rust
targets. Verify primary links and reproduce dependency graphs from
standards, upstream docs, audits and lockfile. Distinguish documented
facts, repository observations, inference and unknowns. Recommend pins
or reject, specifying measurements without inferring product assurance.

### PV-02: repository integration boundary

Repository analysis mapped files, API ownership, dependency direction,
compatibility, existing types and tests across `session-storage`,
`storage-sqlcipher` and workspace dependencies. Preserve session-scoped
authority and keep raw keys outside copied databases. Exclude platform
identifiers, native branches and product wiring from the core.

### PV-03: adversarial format and conformance model

Security testing ranked threats and cases for wrong passphrases, altered
headers, ciphertext/tag, nonce/salt or IDs, unknown versions/suites,
truncation, trailing bytes, oversize, excessive KDF work, replay/rollback,
cancellation, redaction and zeroization. Verify pre-work bounds and
authenticated context. Separate UI, OS, persistence and external review gates.

### PV-04: candidate decision gate

Require a decision packet and ADR fixing construction, format, parameter
policy, limitations and stop conditions. Rejection or experiment-only
status halts implementation.

[ADR 0019](../adr/0019-use-argon2id-and-aes-gcm-for-the-portable-key-wrapper-laboratory.md)
selected RustCrypto `argon2` 0.5.3 and AWS-LC 1.16.3 AES-256-GCM.
Version 1 fixes Argon2id v1.3 at `m=65,536 KiB`, `t=3`, `p=4`, random
16-byte salt, 32-byte derived KEK, random 12-byte nonce and random 32-byte
wrapped key. This RFC 9106 measurement baseline needs three-OS measurements
and decisions on desktop credentials, production scheduling, key handoff,
persistence and rollback before product use.

### PV-05: provider-neutral contract and failing tests

Test provisioning, unsealing, wrong context, malformed input, tampering,
resource bounds and redaction first. The `Rejected`-only skeleton failed
four of six integration tests as intended. Use exact owned bytes, fixed
102-byte versioned record and 1,024-byte passphrase cap without OS-specific
types, generic serialization/deserialization or ambient secrets.

### PV-06: smallest portable implementation

Implement only the reviewed construction. Keep coarse public errors.
Omit `Clone`, `Debug` and `Display` for key, passphrase and intermediate
buffers, zeroizing where ownership permits. Verify offline from the
lockfile with RFC 9106 Argon2id vector, deterministic byte-exact wrap/unwrap
fixture and hostile format/context/tamper tests. Focused tests and rustdoc
passed locally.

### PV-07: reconciliation and checkpoint

Reconcile threat model, backlog, architecture, roadmap, crate docs and
decision. Report CI-only checks. Independent security and maintainer
diff reviews found and verified the capability-lattice fix before merge.
Repository policy, Rust format, Clippy, tests, rustdoc, dependency policy,
retained Node tests, CodeQL and all three OS gates passed. ADR 0020 later
connects the exact-session protector only to the deterministic lifecycle model.

## Decision constraints carried forward

- The wrapped key is random provider output; a passphrase is never used as a
  database or session key directly.
- Argon2id raises offline-guessing cost but cannot create passphrase entropy.
- All KDF work factors and input sizes are validated before expensive work.
- Salt and AEAD nonce uniqueness are construction requirements, not parser
  hints.
- Every security-relevant public field is authenticated or fixed by the
  versioned contract.
- A copied wrapped-key object permits offline guessing and provides no device
  binding, user-presence, rollback, recovery, secure deletion, or endpoint
  compromise protection.
- The same canonical format and conformance fixtures must pass on Linux,
  macOS, and Windows before the baseline is called implemented.

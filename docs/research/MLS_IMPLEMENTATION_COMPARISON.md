# MLS implementation and provider comparison

Status: decision complete; isolated implementation retained

Reviewed: 2026-08-19

Decision owner: Session Chat maintainers through ADR 0012

## Decision question and scope

Which released MLS/provider pairing meets dependency policy, ADR 0009
KeyPackage ownership and future transaction requirements? Screen published
crates and temporary local probes for locked source, advisory and license
compliance without exceptions, mandatory RFC 9420 suite and native support,
exact ownership through Add/Welcome and deferrable persistence/publication.
The review authorizes no custom crypto, production dependency or security claim.

## Executive conclusion

ADR 0012 selected reduced `mls-rs` 0.56.0 and `mls-rs-crypto-awslc` 0.25.0
for isolated Phase 1. The 72-package probe passed cargo-deny 0.20.2
advisories, bans, licenses and sources after explicit ISC and MIT-0 review.
Separate group and KeyPackage writes still require crash-tested transactions.

## Candidate comparison

| Candidate | Exact screened boundary | Dependency result | API/platform result | Decision |
| --- | --- | --- | --- | --- |
| OpenMLS | `openmls` 0.8.1 + `openmls_rust_crypto` 0.5.1 | Failed with RustSec-advised libcrux packages and an unmaintained transitive crate; the retained applicability map records the broader lock result | Prior disposable lifecycle was feasible; persistence had an acknowledged desynchronization risk | Do not integrate this release |
| `mls-rs` + AWS-LC | `mls-rs` 0.56.0 + `mls-rs-crypto-awslc` 0.25.0; reduced Phase 1 features | Passes after explicit ISC/MIT-0 allowlist review; no advisory or source exception; 72 packages | Ownership/storage experiment passes; AWS-LC actively tests intended native desktop/mobile classes | Select for isolated laboratory |
| `mls-rs` + OpenSSL | `mls-rs` 0.56.0 + `mls-rs-crypto-openssl` 0.21.0 with default `mls-rs` screening features | Passed at review, 77 packages | Builds on review host; system/native OpenSSL packaging remains target-dependent | Retain as fallback |
| `mls-rs` + RustCrypto | `mls-rs` 0.56.0 + `mls-rs-crypto-rustcrypto` 0.22.1 with default `mls-rs` screening features | Passed at review, 118 packages | Builds on review host; retained screening used a broader default-feature graph and established no overall provider-maturity classification | Defer for first laboratory |
| Cisco `mlspp` | Not dependency-resolved | Not evaluated | C++/FFI adds memory-safety, packaging, and toolchain boundaries | Not competitive for this Rust slice |

Package counts include the disposable root. OpenSSL and RustCrypto counts are
screening observations, not selected minimal graphs. A clean advisory scan means
only that the consulted database had no matching advisory for the resolved
graph at that time.

## Documented facts

- The published `mls-rs` 0.56.0 crate records source commit
  `8f1b43f447a792ff9307f1c2c7f54da63914870e`, which matches upstream tag
  `0.56.0`, and declares Rust 1.82.0 or newer.
- Upstream's provider table describes X.509 support as stable for AWS-LC and
  OpenSSL and experimental for RustCrypto; those labels do not characterize
  overall provider maturity. Upstream also records RFC 9420 conformance and
  interoperability tests as present and a full third-party security audit as
  absent.
- `ExternalClient::validate_key_package` validates version, ciphersuite,
  signature, identity, lifetime, and KeyPackage properties and returns the
  parsed KeyPackage.
- `MlsMessage` exposes the KeyPackage and canonical reference; Add accepts an
  owned `MlsMessage`; Welcome exposes recipient KeyPackage references.
- Commit construction returns Welcome output before pending-commit application,
  and group state is not persisted until `Group::write_to_storage` is invoked.
- `GroupStateStorage::write` batches current group state and epoch inserts and
  updates and asks implementations to make that call atomic.
- Joining-client persistence writes group state and then deletes the consumed
  KeyPackage through a separate repository call. Those calls are not an
  application transaction by themselves.
- AWS-LC documents active native CI coverage for macOS aarch64/x86-64, Windows
  x86-64, Linux aarch64/x86-64 and other CPUs, Android aarch64, and iOS aarch64.
  Its WASM support is experimental and is not selected.
- ISC and MIT-0 are named SPDX licenses and OSI approved. Their inclusion in
  the allowlist is a policy fact, not legal advice about a future distribution.

## Reproduced observations

Environment:

- macOS aarch64;
- `rustc 1.97.1 (8bab26f4f 2026-07-14)`;
- `cargo 1.97.1 (c980f4866 2026-06-30)`; and
- temporary `cargo-deny 0.20.2` installed outside the repository.

Selected disposable manifest:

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

The lock resolved `aws-lc-rs` 1.16.3 and `aws-lc-sys` 0.40.0. The following
commands passed against the disposable graph:

```sh
cargo +1.97.1 test --locked --offline
cargo-deny --manifest-path <temporary>/Cargo.toml \
  --config <repository>/deny.toml --all-features --locked check
```

The probe verified validated-message equality, canonical references,
Add, Welcome targeting, encrypted application exchange and zero group writes
until explicit persistence. Temporary sources and lock were discarded.
Retained `session-crypto-mls` tests add bounded parsing, path updates,
removal, replay, reordering, delayed and abandoned pending Commit and hostile
third-member cases. Scope is isolated memory only.

AWS-LC unconditionally pulls `mls-rs-identity-x509` despite disabled X.509
and no exposed X.509 credentials. Duplicate `syn` and build-target
`getrandom` remain warnings. Minimality is unproved.

All three default-feature `mls-rs` screens compiled advisory-clean. Only ISC
and MIT-0 initially blocked AWS-LC. OpenMLS failed `RUSTSEC-2026-0207`,
`RUSTSEC-2026-0208`, `RUSTSEC-2026-0212` and unmaintained `proc-macro-error2`.
Earlier lock review also found advised optional packages visible to GitHub.

## Inferences

- Explicit output, application and persistence stages improve transaction
  prospects over OpenMLS.
- Validate a clone internally. Retain the equality-checked original in a
  private linear non-`Clone` wrapper. Consume only that original into Add.
- AWS-LC's clearer platform matrix avoids ambient OpenSSL discovery. Build
  and cryptographic risk remain.

## Unknowns and next gates

At review there was no independent composition audit, interop vector run
or project reproduction on Linux, Windows, iOS or Android. Hostile parsing
covers KeyPackage, Welcome, Commit/application wire and application plaintext.
Fuzzing, parser interoperability, production clock sourcing beyond explicit
KeyPackage/Commit times and exact RNG failure handling remain open.

Require admission orchestration, cross-implementation fixtures and transaction
tracing before network or durable joins. Prove atomic inviter group state,
consumption, replay, approval result and Welcome outbox. Separately prove
joiner persistence with one-time KeyPackage deletion and acknowledgement/retry.
Test crash recovery, stale snapshots, old-secret deletion, migration and backup.

## Primary source index

- [`mls-rs` 0.56.0 tagged source and security notice](https://github.com/awslabs/mls-rs/tree/0.56.0)
- [`mls-rs` 0.56.0 manifest](https://github.com/awslabs/mls-rs/blob/0.56.0/mls-rs/Cargo.toml)
- [`mls-rs` KeyPackage implementation](https://github.com/awslabs/mls-rs/blob/0.56.0/mls-rs/src/key_package/mod.rs)
- [`mls-rs` external validation](https://github.com/awslabs/mls-rs/blob/0.56.0/mls-rs/src/external_client.rs)
- [`mls-rs` commit and Welcome output](https://github.com/awslabs/mls-rs/blob/0.56.0/mls-rs/src/group/commit.rs)
- [`mls-rs` group-state repository](https://github.com/awslabs/mls-rs/blob/0.56.0/mls-rs/src/group/state_repo.rs)
- [`mls-rs-core` storage trait](https://github.com/awslabs/mls-rs/blob/0.56.0/mls-rs-core/src/group/group_state.rs)
- [AWS-LC platform and safety documentation](https://github.com/aws/aws-lc)
- [SPDX license list](https://spdx.org/licenses/)
- [OpenMLS issue 2126](https://github.com/openmls/openmls/issues/2126)
- [OpenMLS applicability map](OPENMLS_0_8_1_APPLICABILITY.md)

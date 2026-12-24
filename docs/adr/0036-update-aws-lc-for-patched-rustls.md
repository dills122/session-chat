# ADR 0036: Update AWS-LC to use patched rustls

Status: accepted for the Phase 1 laboratory; three-OS CI evidence required

Date: 2026-09-18

## Context

Master locked `rustls` 0.23.43.
[RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285.html)
(2026-09-14) covered TLS 1.3 handshake acceptance across encryption levels in
0.23.13–0.23.44. Scheduled dependency policy rejected unchanged master on
2026-09-15, failing aggregate Gate.

Fixed 0.23.45 required `aws-lc-rs` 1.18+ with AWS-LC TLS. MLS, HPKE, portable
wrapping and FastV1 pinned 1.16.3. Published `mls-rs-crypto-awslc` 0.25.0 pinned
that version and `aws-lc-sys` 0.40.0, blocking resolution.

## Decision

The original decision pinned `rustls` 0.23.45, `aws-lc-rs` 1.18.1 and
`aws-lc-sys` 0.45.0. At RC5 [Cargo.lock](../../Cargo.lock) carries rustls 0.23.49. Locally patch
published `mls-rs-crypto-awslc` 0.25.0 only at both AWS-LC pins. Preserve
source/tests byte-for-byte, licenses and source checksum.

Keep non-FIPS AWS-LC for MLS and Iroh FastV1 without advisory exceptions,
cargo-deny relaxation or TLS backend change. This laboratory patch lacks
upstream release or independent audit. Require three-OS CI before portability
claims.

## Consequences and limits

- The dependency policy rejects the vulnerable rustls version without an
  advisory exception. Existing MLS ownership, HPKE cross-provider, wrapped-key
  byte fixture, and FastV1 tests must continue to pass.
- Upgrading AWS-LC's native library changes the implementation beneath several
  cryptographic boundaries. Passing fixtures and API tests do not establish
  equivalent side-channel, secure-deletion, FIPS, or production properties.
- No wire format, ciphersuite, admission, transport profile, or stored-record
  contract is intentionally changed. Any observed change in those contracts
  requires separate fixtures, negative tests, and review.
- The local patch is a maintenance burden. Remove it when an upstream provider
  release supports the fixed rustls graph, after locked policy, API, fixture,
  and Linux/macOS/Windows checks pass. Do not silently broaden the patch to
  other provider changes.
- The unrelated Windows L2 output timeout seen on 2026-09-14 remains an
  intermittent test/runner observation. Later master runs passed that job; no
  storage or recovery property is inferred from the timeout.

# ADR 0019: Use Argon2id and AES-GCM for the portable key-wrapper laboratory

Status: accepted for a bounded conformance laboratory; production baseline
unselected

Date: 2026-08-24

ADR 0036 superseded the AWS-LC pin without changing records or suites. At RC5
[Cargo.toml](../../Cargo.toml) pins `argon2` 0.6.0 and `aws-lc-rs` 1.18.1. The
original version-specific evidence below does not validate those upgrades.

## Context

ADRs 0016–0018 require external database keys and one macOS/Windows/Linux
baseline before native enhancements. A passphrase-derived key-encryption key
(KEK) can wrap random database/session keys. Copies permit unlimited offline
guessing. Argon2id increases cost without adding entropy, device binding, fresh
user presence or rollback resistance.

## Decision

Use this profile only for conformance measurements.

- RustCrypto `argon2` 0.5.3 without defaults, only `zeroize`. Standard-library
  adapter owns block memory.
- Argon2id v1.3, 32-byte KEK, 1 to 1,024 passphrase bytes, fixed measurement tuple
  `m=65,536 KiB`, `t=3`, `p=4`.
- AWS-LC 1.16.3 AES-256-GCM. Require fresh random 16-byte salt, 12-byte nonce
  and 32-byte wrapped key. Fail closed on provider randomness failure.
- Fixed 102-byte v1 record, big-endian integers, no extensions or trailing
  bytes.

| Offset | Length | Field |
| ---: | ---: | --- |
| 0 | 8 | fixed Session Chat magic `SCVKWRP\0` |
| 8 | 2 | object version `1` |
| 10 | 2 | Argon2 profile identifier `1` |
| 12 | 2 | AEAD suite identifier `1` |
| 14 | 4 | Argon2 memory cost in KiB |
| 18 | 4 | Argon2 time cost |
| 22 | 4 | Argon2 parallelism |
| 26 | 16 | salt |
| 42 | 12 | nonce |
| 54 | 48 | encrypted 32-byte key and 16-byte authentication tag |

Authenticate exact `session-chat/portable-wrapped-session-key/v1\0` domain,
54-byte prefix through nonce and caller's expected `SessionId`. Omit session ID
from record. Reject cross-session substitution.

Validate exact length, magic, version, profile, suite and parameter tuple before
KDF or parameter-driven allocation. Expose only coarse failures for malformed
records, wrong passphrases and authentication errors including wrong sessions.

## Evidence and limits

- [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html) covers Argon2id,
  vectors, wiping and a 64 MiB constrained profile. Measure before production
  selection.
- [`argon2` 0.5.3 documentation](https://docs.rs/crate/argon2/0.5.3) and
  [source](https://github.com/RustCrypto/password-hashes/tree/master/argon2)
  support caller-owned memory. Require `Zeroizing<Vec<Block>>` because
  convenience allocation cannot establish complete wiping. No independent
  version-specific audit found. Review and vectors cannot substitute.
- [AWS-LC 1.16.3 AEAD API](https://docs.rs/aws-lc-rs/1.16.3/aws_lc_rs/aead/)
  includes randomized nonces. Its [partial AES-256-GCM
  verification](https://github.com/awslabs/aws-lc-verification) covers named
  configurations only, excluding wrapper/AAD assurance. Native context cleanup
  cannot establish complete key-schedule cleansing.

Use zeroizing owners where possible for passphrases, KEKs, blocks, decrypt
buffers and temporary plaintext. Omit `Clone`, `Debug` and `Display`. No secure
memory or deletion guarantee across registers, allocator copies, swap, dumps, UI
or snapshots.

Bound passphrase bytes before KDF and product concurrency before work.
Synchronous 0.5.3 runs through cleanup despite generation invalidation. Discard
late results. Never infer four-way execution from `p=4`.

## Consequences

Common fixtures need no OS identifier. Rewrapping cannot revoke older copies.
Native protectors must separately report `DeviceBound` and `FreshUserPresence`.
No SQLCipher wiring, recovery, rekey transaction, rollback anchor, UI or
production storage.

ADR 0020 allows only deterministic exact-session use. Own the record, consume
one credential per attempt, share a nonzero concurrency limit and return
generation-bound candidates.

Require three-OS latency/memory measurements, dependency review, desktop
capture, passphrase policy, offline-cost modeling and UX, production
scheduling/isolation, atomic persistence and key handoff, rollback policy and
independent review before durable or product use.

## Alternatives

### AES-256-GCM-SIV

Deferred. Misuse resistance merits reconsideration if evidence improves. AWS-LC
retained stronger GCM verification. Require fresh salt and nonce without
claiming misuse resistance.

### Native platform protector first

Rejected under ADR 0018 until portable three-OS passage.

### Use the passphrase-derived value as the database key

Rejected. Wrap random provider keys with the derived KEK.

### Call the portable baseline production-ready

Rejected pending operational, persistence, rollback, recovery, endpoint and UX
evidence.

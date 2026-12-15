# Platform key-protector decision packet

Status: bounded portable conformance adapter selected; production baseline and
native enhancements unselected

Reviewed: 2026-08-24

## Decision question

What key-protection baseline can one Session Chat local app provide on macOS,
Windows, and Linux without letting one native API shape the core vault?

## Executive conclusion

No OS keychain guarantee is universal. ADR 0018 withdrew macOS-first
ordering. Prove one portable baseline behind a common contract before
adding native enhancements.

ADR 0019's laboratory used RustCrypto `argon2` 0.5.3 for a 32-byte KEK
(Argon2id v1.3, `m=65,536 KiB`, `t=3`, `p=4`). AWS-LC 1.16.3 AES-256-GCM
wrapped one random 32-byte vault/database key with 16-byte random salt
and 12-byte random nonce. These are review versions. At `4a1934c`,
`Cargo.lock` pins `argon2` 0.6.0 and `aws-lc-rs` 1.18.1 (see ADR 0036
for AWS-LC).

ADR 0020 added process-local one-shot handoff, pre-provider cancellation
checks, concurrent-work rejection and stale-result discard. SQLCipher and
product integration remain outside this evidence.

## Evidence

- [Apple keychain accessibility](https://developer.apple.com/documentation/security/restricting-keychain-item-accessibility) and [user presence](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/userpresence) — Device-only passcode class requires a passcode, excludes
  iCloud sync and cross-device restore. `userPresence` requires biometrics
  or device passcode.
- [Microsoft DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) — `CryptProtectData` normally binds credentials and computer.
  Machine scope allows any local user. Neither proves fresh presence.
- [Secret Service locking](https://specifications.freedesktop.org/secret-service/latest/unlocking.html) — Unlock can span collections and apps. Handle arbitrary relock races.
- [keyring API guidance](https://docs.rs/keyring/latest/keyring/) — For concrete control replace the
  `keyring` facade with `keyring-core` with explicit stores.
- [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html) — Argon2id vectors, parameter selection, wiping guidance and
  64 MiB constrained profile inform measurements.
- [`argon2` 0.5.3](https://docs.rs/crate/argon2/0.5.3) and [upstream source](https://github.com/RustCrypto/password-hashes/tree/master/argon2) — `hash_password_into_with_memory`
  accepts caller memory. Review observed defaults disabled and only `zeroize`
  enabled. Own `Zeroizing<Vec<Block>>` explicitly because convenience
  allocation lacks full wiping evidence. No independent version-specific
  audit found. Vectors and source review cannot substitute.
- [AWS-LC AEAD API](https://docs.rs/aws-lc-rs/1.16.3/aws_lc_rs/aead/) and [verification inventory](https://github.com/awslabs/aws-lc-verification) — AES-256-GCM and randomized nonces available. Verification
  covers named paths/configurations only. Rust wrapper, AAD composition
  and complete native key-schedule cleansing remain unproved.
- [Rust platform support](https://doc.rust-lang.org/rustc/platform-support.html) — Hosted-tool Tier 1 includes 64-bit macOS, Windows MSVC and
  GNU Linux. Core builds cannot prove UI, storage or packaging.
- [GitHub-hosted runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) — `ubuntu-24.04`, `macos-15` and `windows-2025` represent mutable
  images without reproducible-build guarantees.
- Observed `session-storage` dimensions include storage, device binding,
  presence and backup independently. `DeviceBound` or `FreshUserPresence`
  rejects the deterministic protector before unsealing.

## Option comparison

| Option | Cross-platform baseline | Main limitation | Status |
| --- | --- | --- | --- |
| Passphrase-derived KEK wrapping a random vault key | Same design can run on all three families | Offline guessing, parameter tuning, recovery, rollback, cancellation, and memory handling | Selected only for bounded conformance laboratory by ADR 0019 |
| Native credential store on each family | Same interface, different factual guarantees | No uniform device-binding, prompting, backup, or availability semantics | Optional enhancement after baseline |
| One generic keyring facade as policy | Superficially portable | Backend selection hides the exact security properties policy needs | Rejected |
| macOS native adapter first | Strong fresh-presence candidate on one family | Allows one platform to shape the contract and leaves parity unproved | Withdrawn by ADR 0018 |

## Decision consequences

1. Validate factual capabilities of reviewed compiled adapters before retrieval.
2. ADR 0019 fixes a closed 102-byte v1 record with 54-byte authenticated
   public prefix and 48-byte ciphertext/tag bound to out-of-band expected
   `SessionId`. Reject unknown versions, suites, profiles, parameters,
   lengths and trailing bytes before KDF work.
3. Require identical fixtures and measurements on all three OS families
   before baseline claims. Tune from RFC 9106.
4. Best-effort zeroizing Rust owners cover phrases, KEKs, Argon2 memory
   and temporary plaintext. Registers, swap, dumps, UI copies, OS snapshots
   and native cleanup remain uncertain.
5. Synchronous Argon2 runs to completion and cleanup. Deterministic
   `session-storage` deadline recheck after return proves result discard only.
   Generations cannot preempt KDF work.
6. Evaluate enhanced macOS device-only prompts later. Investigate Windows
   Hello/CNG separately and label DPAPI weaker. Test specific Linux unlock
   sharing without assuming device binding or prompting. Fail closed on
   unsupported semantics.
7. Before production require evidence on credential capture, atomic SQLCipher
   handoff, cancellation/discard, scheduling and isolation, rekey, rollback,
   recovery, offline guessing, three-OS UX and resources, secret memory,
   screen lock, biometric changes, backup, entitlements, signing and headless CI.

# session-crypto-mls

Isolated Phase 1 adapter around the exact `mls-rs` and AWS-LC boundary selected
by ADR 0012.

It implements the provider-neutral established-session `MessageSession`
contract from ADR 0013. Applications using that contract do not import
`mls-rs` types or errors. The concrete API remains explicit for KeyPackage
validation, group creation/joining, membership transitions, and Welcome
ownership because those security semantics are not yet generalized across
multiple implementations.

This crate is a protocol laboratory. It does not provide durable storage,
rollback resistance, admission proof verification, a network transport, or a
production-security claim.

## Retained boundary

The adapter currently provides:

- MLS 1.0 with the exact `CURVE25519_AES128` ciphersuite and pinned reduced
  `mls-rs`/AWS-LC feature graph from ADR 0012;
- adapter-generated random 32-byte session credential identities and nonzero
  32-byte group identifiers supplied by the caller;
- atomic one-shot transient identity use: one inviter group, or one KeyPackage
  followed by one Welcome attempt consumed before provider processing;
- a one-hour KeyPackage lifetime checked against caller-supplied time, and a
  refusal of any KeyPackage leaf that lasts more than 3,600 seconds in total, in
  a package the host validates or in the tree a guest joins
  ([ADR 0041](../../docs/adr/0041-cap-total-leafnode-lifetime.md)). Loading a
  stored group does not repeat this check;
- a bounded external KeyPackage validator that returns a private, non-`Clone`
  value owning the exact validated message, reference, credential identity,
  and leaf signature key;
- in-memory two-member Add/Welcome, application-message, path-update, and
  removal transitions with explicit prepare/apply stages;
- sealed transient and durable storage-mode markers carried through clients,
  groups, and prepared Adds; only transient groups expose the explicitly named
  raw provider-write test seam;
- a non-forgeable, one-shot persistence operation derived from an applied Add,
  tied to the exact group instance and state revision, and carrying its exact
  KeyPackage reference, credential identity, leaf key, group, epoch transition,
  and Welcome; any intervening state-changing operation invalidates it before
  durable staging, while a one-shot thread-bound authority plus an MLS-owned
  domain-separated digest of the exact group-state and ordered epoch callback
  records rejects callbacks substituted by caller-supplied storage; staging
  callbacks cannot read Welcome ciphertext, while the configured provider can
  read it only during the matching active write; durable groups retain that
  obligation after staging or provider failure, and release Welcome/Commit
  transport outputs only in the successful persisted result; and
- a versioned opaque durable-identity contract that creates once, reloads the
  same credential and AWS-LC signing key, and rejects a stored group whose local
  member does not match that reconstructed client; and
- coarse adapter errors that do not expose provider errors.

Untrusted serialized input is copied only after these outer bounds:

| Object | Maximum |
| --- | ---: |
| KeyPackage | 16 KiB |
| Welcome, Commit, or application wire message | 64 KiB |
| Application plaintext | 16 KiB |

Exact TLS decoding rejects trailing bytes. The Phase 1 policy accepts only
BasicCredential identities of the required length, no leaf or KeyPackage
extensions, the exact singleton `CURVE25519_AES128` leaf ciphersuite capability,
no custom proposal capabilities, and at most two distinct members. Adapter
clients use an AWS-LC provider narrowed to that same singleton list; KeyPackages
created before this policy correction fail closed and must be regenerated, and
persisted groups created under the former broad provider fail closed on reload
and must be recreated during this laboratory phase.
If an authenticated incoming Commit violates those roster invariants, the
local group instance fails closed and becomes unusable.

The selected upstream `BasicIdentityProvider` is only an MLS credential-format
mechanism here. It does not authenticate a person or implement Session Chat
admission. The separate capability adapter implements the current exact-key
admission proof and simulated approval path; external providers and human
approval UX remain unimplemented.

## Evidence and limits

Retained tests cover malformed, trailing, oversized, expired, replayed,
reordered, delayed, duplicate-identity, abandoned-pending-Commit, path-update,
third-member, transient identity reuse, second-Welcome, shared-KeyPackage-store
owner substitution, and removal cases. A recording storage provider verifies that
create/prepare/apply cause no implicit group-state write, an explicit transient
provider write causes one write, and a durable Add rejects ordinary persistence
until its exact bound stage-and-write succeeds.

The default client helper still uses process memory. The durable helper requires
one exact group identifier and a caller-owned identity store, inserts exactly
one 141-byte version-1 record behind an opaque non-`Clone`, non-`Debug` secret
type, and has a separate load-only path that never generates a replacement. The
record binds MLS 1.0, the selected ciphersuite, the pinned AWS-LC representation,
the 32-byte BasicCredential identity, 32-byte signing public key, and 64-byte
signing secret; malformed, unknown, absent, conflicting, and key-mismatched
records fail closed. Storage binds the record to that exact group, and the
durable client rejects create, load, or join under another group identifier.
It may generate replacement KeyPackages carrying that same exact-group
credential and signer. A transient client instead rejects a second group or
KeyPackage, consumes its pending identity on its first Welcome attempt, and
verifies the joined local member against its own credential and signing key.
The separate SQLCipher laboratory owns this record and the
MLS group/KeyPackage stores. This crate does not itself coordinate invitation,
replay, approval, outbox, or KeyPackage-deletion transactions. Remote
acknowledgement must not gate or roll back the inviter's committed membership.
An exact committed identity-v1 hex fixture uses RFC 8032 test-only Ed25519
material and proves the expected credential/public key can reload and sign a
KeyPackage accepted by the independent validation boundary.
Cross-implementation fixtures, crash/rollback recovery, old-secret deletion,
platform coverage, fuzzing, and an independent review of the exact
`mls-rs`/AWS-LC boundary remain release gates.

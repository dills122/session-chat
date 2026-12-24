# Security Hardening Proposal: Seal client secret state outside active use

## Decision

How can an inactive desktop client keep secrets sealed while receiving
bounded opaque envelopes? Shell, database and cryptographic dependencies
remain open.

## Executive Recommendation

Spike **Option 2, Session-scoped sealed vault** for desktop containment.
Keep **Option 1, Whole-store device wrapping** as the minimum baseline.
Defer **Option 3, Dual-wrapped portable recovery** pending single-device
evidence. Neither SQLCipher nor Tauri Stronghold alone establishes user
presence, atomicity, rollback resistance, deletion or UI isolation.

## Implementation status

ADR 0016 and `session-storage` model Option 2 deterministically. See the
work packages below. The model selects no protector or store and supplies
no durability, user-presence, rollback, crash, rekey, backup or deletion proof.

## Evidence

The review compared architecture, threats, storage backlog and MLS
persistence with platform and storage documentation. MLS depends on adapters
deleting obsolete state. Platform unlock semantics vary.

| Evidence | Finding or document | What it establishes |
| --- | --- | --- |
| `V001` | [Local storage boundary](../../../THREAT_MODEL.md) | Keychains and secure hardware reduce at-rest exposure but cannot protect a compromised unlocked endpoint; backups, swap, crashes, and retention remain in scope. |
| `V002` | [Client ownership and core boundary](../../../ARCHITECTURE_V2.md) | The client owns device, invitation, mailbox, and MLS secrets; UI code is not cryptographic or membership authority. |
| `V003` | [Current MLS persistence decision](../../../adr/0012-select-mls-rs-for-the-phase-1-laboratory.md) | The inviter must locally transact MLS, invitation, replay, approval, and encrypted Welcome-outbox state; separately, the joiner must locally transact joined state and one-time KeyPackage deletion. Cross-device acknowledgement must not roll back committed membership. |
| `V004` | [Apple Keychain access control](https://developer.apple.com/documentation/security/restricting-keychain-item-accessibility) | Keychain items can be device-only and gated by user presence; the selected accessibility class changes background and backup behavior. |
| `V005` | [Windows DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) and [CNG KSPs](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers) | DPAPI normally binds decryption to a user and machine; a TPM-backed CNG provider is a separate, stronger primitive that needs its own integration. |
| `V006` | [Secret Service locking](https://specifications.freedesktop.org/secret-service/latest/unlocking.html) | Linux collection/item unlock can vary by implementation and may extend beyond one application, so “keychain unlocked” is not a uniform user-presence guarantee. |
| `V007` | [SQLCipher design](https://www.zetetic.net/sqlcipher/design/) | Authenticated page encryption and encrypted journals are available, but key management remains the application’s responsibility. |
| `V008` | [RFC 9106 Argon2](https://www.rfc-editor.org/info/rfc9106) | Argon2id supplies a standardized memory-hard recovery KDF, but parameters must be measured on target devices and passphrase entropy still bounds security. |

## Current Design And Failure Mode

At review, no client storage implementation specified lock behavior.
Opening one encrypted database at startup could leave every secret reachable
through an unlocked desktop or compromised UI. Stopping networking loses
offline delivery and encourages exceptions. The inferred gap is ownership of
secret lifetime and locked privileges, with no observed plaintext-file finding.

## Desired Invariants

1. Copied files, backups and inboxes require an independent factor to reveal
   secrets or plaintext.
2. Sealed clients permit only bounded opaque receipt and non-sensitive settings.
   Enforce all validation-plan denials before storage access.
3. Configured platform protection releases minimum selected-session keys.
4. UI receives no vault/device root, database key, MLS secret or unrestricted
   mailbox capability.
5. Idle timeout, explicit lock, screen lock, sleep, logout and exit close
   storage and zeroize owned buffers where possible.
6. Preserve V003, including approval/results in the inviter transaction.
7. Separately test monotonic stale-snapshot rejection. Encryption alone
   cannot detect rollback.
8. Prevent plaintext histories in logs, notifications, panic reports, indexes,
   swap, temporary files or backups.
9. Report actual device binding, presence, backup and biometric-change
   semantics. Fail closed or name weaker modes.

## Constraints And Non-Goals

Defer multi-device sync, escrow, account reset and silent recovery.
Exclude sealed background MLS and plaintext notifications. Review versions,
features and audits of libraries and platform APIs. Avoid custom primitives.

Unlocked malware, malicious signed updates, screenshots, accessibility capture
and peers can expose plaintext. Rust zeroization cannot guarantee removal of
allocator, kernel, dump, hibernation, hardware or backup copies.

## Before Architecture

[Diagram source](../diagrams/client-state-vault-before.mmd)

```mermaid
flowchart LR
  A["Copied device files"] --> D["Unspecified local client state"]
  UI["Desktop UI"] --> D
  N["Hostile network"] --> D
  D --> K["All device, mailbox, and MLS secrets"]
  D --> P["Plaintext and history"]
```

## Options

### Option 1: Whole-store device wrapping

Wrap one random vault master key with the strongest available OS user/device
protector. A platform prompt opens the entire transactional store until relock.
This simplifies testing but exposes all sessions and capabilities throughout
active UI use. Measure actual guarantees across platforms (V004–V006).

[After-diagram source](../diagrams/client-state-vault-whole-store-after.mmd)

```mermaid
flowchart LR
  A["Copied files"] --> E["Encrypted whole store"]
  OS["OS protector"] -->|"unwrap"| V["Vault key in core process"]
  UI["UI"] --> C["Privileged core"] --> V --> E
```

Core command authorization keeps roots outside UI. Each OS needs an
adapter. Device binding avoids a recovery oracle at the cost of potential
device-loss data loss. Start with a laboratory storage trait and deterministic
mock. To roll back, delete test data and remove the dependency.

### Option 2: Session-scoped sealed vault

A dedicated core process or isolated Rust boundary owns the wrapped root
and per-session data-encryption keys. User presence unseals the root. Unwrap
only selected keys and MLS state. Give UI narrow commands and necessary
rendered plaintext. Require the desktop-shell ADR to establish actual OS
and shell restrictions on commands.

Sealed networking may authenticate service connections and append encrypted
envelopes to an external opaque inbox under public size, count and TTL limits.
On unlock import via bounded network decoders. Per-session wrapping complicates
cross-session atomicity. Keep Phase 1 two-party and single-device.

[After-diagram source](../diagrams/client-state-vault-session-scoped-after.mmd)

```mermaid
flowchart LR
  N["Network"] --> O["Bounded opaque inbox"]
  UI["Untrusted UI"] --> API["Narrow commands"] --> CORE["Vault-owning core"]
  OS["OS user presence"] --> CORE
  CORE -->|"selected session only"| S["MLS state in memory"]
  EVT["Idle, sleep, screen lock"] -->|"relock"| CORE
```

Costs include separate quotas and import, key metadata migrations,
IPC authorization and lifecycle tests, relock races and UX interruptions.
Reduced generic reads limit UI/XSS exposure. V003 requires more than a
generic key-value wrapper.

### Option 3: Dual-wrapped portable recovery

Keep device unlock as default. Add an Argon2id phrase-derived second root
wrapper only in explicit encrypted exports for escrow-free transfer or restore.
Never silently fall back. Copies invite offline guessing. Reset policy
affects identity, device continuity and deferred multi-device design.

[After-diagram source](../diagrams/client-state-vault-recovery-after.mmd)

```mermaid
flowchart LR
  OS["OS protector"] --> W1["Device wrapper"] --> C["Vault core"]
  P["Recovery phrase"] --> A["Measured Argon2id"] --> W2["Portable wrapper"] --> C
  B["Encrypted recovery package"] --> W2
```

Require Option 2 evidence and a recovery ADR distinguishing restored data
from new admission, with peer warnings. Budget for social engineering,
export revocation and custody. Roll back by deleting only portable wrapper
and recovery package.

## Comparison

These estimates require measurement.

| Dimension | Whole store | Session scoped | Portable recovery |
| --- | --- | --- | --- |
| Security | All sessions exposed together | Contains inactive sessions | Additional guessing target |
| Performance | One prompt/open | Inbox import, unwraps, IPC | Recovery-only KDF |
| Memory | Broader page cache | Smaller intended working set | Vault plus temporary KDF |
| Reliability | Simple, protector loss strands data | Event races, offline receipt | Versioned KDF compatibility |
| Operations | Three adapters, diagnostics | Added identifier-free lock telemetry | Export and incident support |
| Migration | Simplest encrypted format | Key and inbox schemas | Wrapper and visible device policy |

## Recommendation

Option 2 narrows exposure while preserving offline receipt. Prefer Option 1
if atomicity or shell isolation proves unreliable, or crash/migration risk
rises materially without reducing UI exposure. Consider Option 3 only after
choosing recovery over deliberate loss and user-testing continuity warnings.

## Evidence Coverage And Residual Risk

| Evidence | Option 1 | Option 2 | Option 3 | Residual risk |
| --- | --- | --- | --- | --- |
| `V001` — local storage boundary | Mitigates | Addresses more narrowly | Mitigates but expands backup scope | Unlocked malware, swap, dumps, and copied plaintext remain possible |
| `V002` — client/core ownership | Mitigates | Addresses through narrow core | Inherits selected vault | A malicious signed core defeats the boundary |
| `V003` — MLS persistence | Partially addresses | Addresses as a design constraint | Inherits selected vault | Rollback-resistant atomic storage remains unimplemented |
| `V004`–`V006` — platform protectors | Mitigates where supported | Mitigates with explicit adapter claims | Adds independent recovery path | OS compromise and inconsistent prompts remain |
| `V007` — encrypted database | Candidate mechanism | Candidate mechanism | Candidate mechanism | Page encryption alone is not rollback protection |
| `V008` — Argon2id | Unaffected | Unaffected | Mitigates offline guessing | Human-chosen phrase entropy remains decisive |

## Migration And Rollout

Model versioned `VaultState` with synthetic data, fake time and lock events.
Separate public hints and opaque envelopes from secrets. Add platform
protectors individually, then encrypted persistence. Keep identical capability
tests and mock control throughout. Until format selection, rollback deletes lab
data. There is no production plaintext to migrate.

Stop if V003 needs eventual consistency. Without enforceable user presence,
name the weaker device-unlock mode or require an application passphrase.

## Validation Plan

- Model `Sealed -> Unlocking -> Open(session) -> Relocking -> Sealed` with races
  for timeout, screen lock, sleep, crash, and concurrent network receipt.
- Assert a locked-mode capability matrix: opaque append is allowed; decrypt,
  sign, admit, receive-capability read, acknowledgement, rotation, and MLS
  mutation are rejected before storage access.
- On macOS, Windows, and two representative Linux secret-service providers,
  record prompt behavior, device binding, unlock sharing, backup/restore, user
  switch, biometric enrollment change, and screen-lock behavior.
- Compare SQLCipher, Tauri Stronghold if Tauri is selected, and a minimal
  record-encryption adapter against transaction, deletion, migration, audit,
  license, and platform-support requirements. A feature table is evidence, not
  a dependency decision.
- Crash at every write boundary of invitation reservation, MLS Commit,
  consumption, replay state, result, and Welcome outbox; accept only the two
  states defined by ADR 0008.
- Restore stale database and OS snapshots and require deterministic rollback
  rejection. An authentication failure or unrecoverable-state response must not
  downgrade to older MLS state.
- Benchmark unlock latency, steady-state send/receive latency, peak RSS, and
  relock completion with one, 100, and 1,000 expired sessions. Establish UX and
  resource thresholds before choosing KDF or cache parameters.
- Inspect logs, notifications, crash reports, temporary files, swap/hibernation
  configuration, search indexes, and backups using known canary secrets.

## Implementation Work Packages

- `session-storage` models linear transitions, forced relock, capability and
  error contracts with fake protector, clock and event-race tests. Quotas,
  canonical receipt, generation-bound import and race rejection cover only
  part of the inbox. Durable failure recovery remains open.
- Build factual OS `KeyProtector` probes and test stores against atomic MLS.
- After desktop-shell ADR add platform lifecycle adapters and UI command
  policy. Document design, exact dependencies and rollback by ADR before claims.

## Open Questions

- Must every unlock require fresh user presence, or may a short OS-authenticated
  grace period be configured?
- Is the unit of unlock one session, a small user-selected set, or all active
  sessions on platforms where atomicity makes finer scoping unsafe?
- Which non-secret routing fields are safe to expose while sealed without
  creating a durable social graph?
- What monotonic anchor can reject a whole-device snapshot rollback on each
  target OS without creating a remote availability dependency?
- Should a received opaque envelope be acknowledged while sealed? The default is
  no, because acknowledgement authority and durable validated processing are
  both secret-bearing.
- What evidence would justify portable recovery without weakening visible device
  continuity?

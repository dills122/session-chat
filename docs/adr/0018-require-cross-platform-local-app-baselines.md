# ADR 0018: Require cross-platform local-app baselines

Status: accepted

Date: 2026-08-20

## Context

Desktop credential stores, prompts, backups, packaging and integration differ.
Starting with one convenient native path risks incompatible or weaker clients
elsewhere.

## Decision

Support macOS, Windows and Linux from the first retained local-app increment.
Defer minimum versions and architectures to the desktop-shell ADR. Require all
three conditions.

- One provider-neutral core contract and canonical storage/protocol format
  without platform APIs, IDs, serialized values or conditionals.
- Common workflow with equivalent security intent and failures, explicit
  measured capability reporting and fail-closed policy.
- Immediate pinned CI matrix for builds, lint and conformance. Compile, run
  Clippy and pass all tests everywhere. Formatting and rustdoc may run once on
  Linux.

Until parity, single-platform work remains experimental. Stronger optional
native modes may follow behind the same contract. Label measured properties.
Never silently alter or weaken common formats.

Replace macOS-first vault plans with a tested portable baseline before Keychain,
Windows or Secret Service adapters. Reviewed Argon2id and AEAD wrapping was a
candidate pending selection.

## Consequences

Two extra required Rust jobs expose portability issues early. macOS evidence
alone cannot establish readiness. UI must distinguish baseline convenience and
protection from enhancements. Keep platform-specific code outside core vault,
MLS, storage, transport and recovery decisions.

## Alternatives

### Implement one native client first and port later

Rejected. Other clients would inherit platform-specific migration burdens.

### Use only the lowest common operating-system credential-store behavior

Rejected. Optional modes should preserve stronger protections.

### Treat each platform as a separate product

Rejected. Separate products fragment formats, security claims, tests and
recovery.

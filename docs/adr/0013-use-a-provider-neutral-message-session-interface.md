# ADR 0013: Use a provider-neutral message-session interface

Status: accepted; established-session message seam implemented

Date: 2026-08-19

## Context

ADR 0012 permits replacing the reviewed `mls-rs`/AWS-LC graph after equivalent
review. Isolate messages from provider generics, errors and serialization. New
sessions could choose a backend after review. Live groups require migration and
interoperability work for ratchets, pending operations, storage, protocol
behavior and deletion.

## Decision

Define an implementation-free `session-crypto` contract.

- `ProtectedMessage` owns opaque bytes limited to 64 KiB before parsing or
  storage.
- `ApplicationMessage` enforces shared plaintext bounds and redacts `Debug`.
  Concrete `IncomingMessage::Application` shows only variant and length in
  ordinary, pretty and nested Debug.
- `MessageEvent` reports bounded application bytes, epoch advancement or
  removal.
- Object-safe `MessageSession` exposes epoch, member count, protection and
  processing. `session-crypto-mls` maps all provider failures to
  `MessageSessionError` variants `InputTooLarge` or `Rejected`. Its concrete
  lifecycle alone creates, validates, joins and manages membership.

Future composition may select `Box<dyn MessageSession>` per new session from a
compiled reviewed allowlist covering MLS implementation, crypto provider,
features, suite policy, persistence and platform packaging together. Prohibit
downloaded code, arbitrary libraries and caller primitives.

Pin active backend, protocol version, suite and storage format. Forbid silent
switching. Migration requires separate protocol/storage decisions, versioned
fixtures, rollback tests, visible failures and applicable cross-implementation
evidence.

Keep admission binding, exact KeyPackage ownership, membership prepare/apply,
Welcome ownership, one-time package deletion and owner-local transactions
explicit until two implementations demonstrate safe common semantics.

## Consequences and limits

Message loops need no `mls-rs` types. Protected messages neither send data nor
replace `OpaqueEnvelope`. Require `MessageSession` conformance plus dependency,
malformed-input, lifecycle, persistence, platform and interoperability review.
Backend selection needs signed versioned negotiation, still unimplemented. This
decision supplies no deployable client, durable group, network, migration or
production assurance.

## Alternatives considered

### Expose `mls-rs` types to the application

Rejected to avoid coupling messages, errors and UI to one backend.

### Support arbitrary runtime crypto plugins

Rejected. Dynamic loading expands supply-chain risk, complicates platform
hardening and bypasses provider review.

### Define a universal creation and membership factory now

Deferred. A single implementation could conceal critical ownership and
persistence differences.

## Upgrade and removal conditions

- Keep the shared message bounds at least as strict as every concrete backend.
- Treat changes to event meaning, error classification, or protected-message
  ownership as contract changes requiring negative and compatibility tests.
- Do not add a selectable backend until its identifier, dependency graph,
  supported suites, storage behavior, and evidence packet are reviewed.
- Supersede this ADR before permitting active-session migration or external
  provider loading.

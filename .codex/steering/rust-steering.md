# Rust

Use pinned Rust, workspace lints and locked dependencies. Model authority
with narrow types and one-shot transitions. Separate transient and durable
results. Reject stale completions.

Bound lengths before allocation. Use checked arithmetic and explicit errors.
Reject malformed, partial, trailing or noncanonical inputs before mutation.
Sign only validated canonical bytes. Preserve [CBOR fixtures](../../docs/adr/0005-use-deterministic-cbor-for-v2-wire-objects.md).
Redact Debug and snapshots. Bound concurrency and clean up on cancellation.

Forbid unsafe by default. Isolate FFI behind safe APIs. Document obligations
and justify each unsafe block with `SAFETY:`. Verify ownership, lifetimes,
thread safety and ABI per target. Prevent unsupported unwinding. Require
proof and tests for unsafe `Send` or `Sync`.

# Rust

Follow [AGENTS.md](../../AGENTS.md), the pinned toolchain, workspace lints
and locked dependency graph. Keep platform details behind safe, narrow APIs.

Validate lengths, variants and encodings before allocation or state changes.
Use checked arithmetic and explicit errors. Reject partial or malformed data.
Keep secrets out of diagnostics and snapshots. Bound concurrent work and
release resources on cancellation.

Forbid unsafe code by default. Isolate necessary FFI, document safety
obligations and justify each unsafe block with a `SAFETY:` comment. Verify ownership, lifetimes,
thread safety and ABI behavior on supported targets. Never unwind across an
unsupported boundary. Require proof and tests for unsafe `Send` or `Sync`.

# Verification

Follow [AGENTS.md](../../AGENTS.md). Start with a deterministic offline
example. Check both the expected result and forbidden effects on each client.
Separate simulated approval, human decisions and deployed evidence.

- Extend the [state model or input corpus](../../docs/GENERATED_TESTING.md).
  Cover malformed, oversized, expired, unauthorized, replayed, duplicate,
  reordered and rollback cases as applicable. Retain minimized regressions.
- Verify that new members cannot read past epochs and removed members
  cannot read future ones. Test opaque delivery under faults and resource
  limits, and recovery before retry. Crash recovery cannot prove rollback resistance.
- Run [local checks](../../Readme.md#local-checks) and [CI gates](../../docs/SECURE_DEVELOPMENT.md).
  Diagnose failures before retrying. Never weaken a gate to get a pass.

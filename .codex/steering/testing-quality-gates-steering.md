# Verification

Start offline with deterministic inputs and controlled clocks. Check both
clients for expected outcomes and forbidden attempts on first contact,
retry and restart. Distinguish simulation, human judgment and deployed evidence.

- Exercise malformed, oversized, unauthorized, replayed, duplicate, reordered
  and rollback cases. Test before, at and after each applicable expiry.
- Verify new members cannot read past epochs and removed members cannot
  read future ones. Test opaque delivery under faults and resource limits.
  Crash recovery cannot prove rollback resistance.
- Run [local checks](../../Readme.md#local-checks) and [CI gates](../../docs/SECURE_DEVELOPMENT.md).
  Diagnose failures before retrying. Never weaken gates for a pass.

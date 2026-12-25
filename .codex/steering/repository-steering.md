# Repository patterns

[AGENTS.md](../../AGENTS.md) owns security rules. The [roadmap](../../docs/ROADMAP_V2.md#build-queue)
sets priorities. Issues track dependencies and acceptance criteria.
Match each [scenario](../../docs/plans/FIRST_CONTACT_GAP_REVIEW.md)
to its [test](../../docs/plans/REAL_WORLD_E2E_TESTING.md#canonical-scenario-catalog)
and [owner](../../docs/ARCHITECTURE_V2.md#platform-boundaries).

- Keep clients thin. Validate inputs in the core. Give each transition one owner.
  Swapping providers must preserve shared protocol, policy and membership rules.
- Separate deposit, receive, acknowledgement and rotation rights.
  Identifiers confer no authority.
- For durable joins, commit membership, approval, consumption, replay state
  and outbox atomically before releasing Welcome. Commit guest import before
  acknowledgement. Recover the exact committed result without repeating Add.
- Keep Phase 1 headless, two-party, capability-only and local. Online
  `sessionctl` experiments stay separate. Use `spikes/` for prototypes
  and `legacy-v1` for history. Keep [site claims](../../Readme.md#project-site)
  evidence-based.

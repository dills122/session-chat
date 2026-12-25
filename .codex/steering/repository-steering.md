# Session Chat scope

Follow [AGENTS.md](../../AGENTS.md) for the shared security rules, required
reading and verification. The [roadmap](../../docs/ROADMAP_V2.md#build-queue)
owns priorities. Keep the open protocol and separate service roles usable
by different clients. Test the flows headlessly before choosing another UI.

## Where to work

- [Architecture](../../docs/ARCHITECTURE_V2.md#current-phase-1-evidence)
  maps Rust packages to their actual implementation boundaries.
- `apps/sessionctl/` contains the headless, conformance and terminal tools.
  A simulated approval is not a human identity check.
- [Scenarios](../../docs/plans/FIRST_CONTACT_GAP_REVIEW.md) connect use
  cases to current evidence and the next negative tests.
- `site/` is a static project guide. Preserve claim limits and regenerate
  its copy dump after editing content.
- `spikes/` is disposable research. Use `legacy-v1` for historical reference
  only.

Keep changes scoped. Do not refactor security semantics without explicit
direction. Update the relevant contract, ADR and threat model when the
security model changes. Use [testing guidance](testing-quality-gates-steering.md)
for commands.

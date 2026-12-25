# Testing And Quality Gates

Testing must protect protocol behavior, security invariants, serialized contracts,
and adapter boundaries.

## Default Expectations

- Add or update focused tests for every behavior change.
- Cover malformed, missing, oversized, expired, replayed, duplicated, reordered,
  unauthorized, and rollback inputs where applicable.
- Keep fixtures small, explicit, deterministic, and free of real secrets.
- Treat captured wire objects and persisted state as evidence: assert that they
  contain no plaintext, group key material, bearer capability, or provider token.
- Use live services only in explicitly named integration suites.
- Map first-contact cases to [existing evidence](../../docs/plans/FIRST_CONTACT_GAP_REVIEW.md).
  Separate modeled outcomes, human decisions, local integration, deployed
  measurements and interoperability. Test forbidden effects on both clients.

## State machines, properties and fuzzing

- Start with the contract and a named example. Identify what must change
  and which effects are forbidden, including on another client's state.
- Extend the nearest model when outcomes depend on history. Compare after
  each action, including rejected attempts and ambiguous failures before retry.
- For wire changes, keep independent valid vectors and malformed boundary
  cases. Replay minimized fuzz findings in portable tests.
- Follow the [generated testing guide](../../docs/GENERATED_TESTING.md)
  for budgets, replay commands and failure handling. Verify that a plausible
  faulty implementation fails and report which transitions the run reached.

## Before Finishing Work

Run the smallest reliable command that validates the changed area:

- Invitation-provider spike: `node --test spikes/sealed-invitation-provider/test/provider.test.mjs`
- AI Central link tooling: `node --test scripts/setup-codex-links.test.mjs`
- Repository policy: `node --test scripts/check-repository.test.mjs && node scripts/check-repository.mjs`
- Rust formatting: `cargo fmt --all --check`
- Rust lint: `cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings`
- Rust tests: `cargo test --workspace --all-features --locked --offline`
- Rust documentation: `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked --offline`
- Rust dependency policy: `cargo deny --all-features --locked check`
- Documentation hygiene: `git diff --check`

If a command cannot run locally, document why and the risk that remains.

## Quality Gates

- No known failing tests or new warnings are introduced.
- No unrelated formatting, generated artifact, or lockfile churn is included.
- Public contracts and fixtures change with behavior.
- Security-boundary changes include positive, negative, and adversarial tests.
- Membership tests prove new members cannot read past epochs and removed members
  cannot read future epochs.
- Separate application-crash recovery from stale-snapshot rollback. Keep
  rollback protection open until evidenced under [ADR 0029](../../docs/adr/0029-split-phase-one-crash-atomicity-from-rollback-resistance.md).
- Transport tests operate on opaque envelopes and exercise loss, duplication,
  reordering, replay, and bounded-resource failure.
- Docs and ADRs reflect changes to setup, commands, protocol, or security claims.

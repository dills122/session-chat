## Scope

- [ ] The change is one bounded behavior, contract, test, documentation, or tooling increment.
- [ ] Unrelated formatting, generated files, and dependency churn are excluded.

For platform work, name the relevant [first-contact cases](https://github.com/dills122/session-chat/blob/master/docs/plans/FIRST_CONTACT_GAP_REVIEW.md),
the existing protocol test IDs, and any evidence that still depends on a
human decision, operator or independent client.

## Security and protocol contracts

- [ ] I classified every changed claim as implemented, accepted-but-unimplemented, proposed, or deferred.
- [ ] Serialized or state-machine changes include compatibility fixtures and malformed/boundary tests.
- [ ] Security-boundary changes include the applicable expired, replayed, duplicated, reordered, unauthorized, rollback, and resource-exhaustion tests.
- [ ] Admission changes bind the exact KeyPackage, credential identity, and leaf key; transport changes preserve right-specific authority and private-mode no-downgrade.
- [ ] A consequential security or protocol decision updates its ADR and the threat model.
- [ ] Local-app changes preserve one macOS/Windows/Linux baseline and keep
  native enhancements behind provider-neutral capability contracts.
- [ ] No plaintext, key, bearer capability, provider token, or stable external identity was added to envelopes, logs, fixtures, or CI artifacts.

## Verification

For lifecycle or parser changes, name the invariant, the [model or corpus](https://github.com/dills122/session-chat/blob/master/docs/GENERATED_TESTING.md)
you exercised, and any uncovered cases. Include a sanitized replay command
for new regressions and measured runtime when changing exploration budgets.

For a [protocol foundation](https://github.com/dills122/session-chat/blob/master/docs/GENERATED_TESTING.md#when-a-change-touches-a-protocol-foundation),
give the rule and its owner, one success and each refusal, the effects that must
not happen, the control that passes, the broken double that fails, and what
stays untested. Label behavior the contract does not settle as observed.

List exact local commands and results, including anything that could not run:

```text

```

## Remaining risk

Describe unimplemented preconditions, follow-up research, and stop conditions. Use “none” only when that is evidence-backed.

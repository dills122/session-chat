# Admission and approval histories

The [review model](../../crates/admission-capability/tests/capability_approval/review_model.rs)
covers one verifier and one shared deadline. The
[admission histories](../../crates/admission-capability/tests/support/admission_history.rs)
add a second verifier, separate request and endpoint deadlines, capacity,
reused identifiers, altered requests and prepared Adds. A short byte string
chooses the actions, so ordinary tests and libFuzzer run the same checks. See
the [byte table](../../fuzz/README.md#admission-and-approval).

The rules come from [ADR 0009](../adr/0009-bind-admission-to-the-mls-key-package.md),
[ADR 0008](../adr/0008-use-an-inviter-owned-transactional-invitation-lifecycle.md)
and the [ADR 0022 amendment](../adr/0022-use-a-provider-neutral-approval-context.md#amendment-bind-one-answer-to-one-live-review).
The [expected result](../../crates/admission-capability/tests/support/admission_history/model.rs)
is worked out from labels and small integers. It calls no production decision
code. The [host](../../crates/admission-capability/tests/support/admission_history/host.rs)
is the real HPKE opening, verifiers, registry, reviews and MLS, new for each
input. After every action the test compares the result, both replay ledgers,
each reservation, what each review shows, approvals, members and epochs. At
the end every guest tries one Welcome, and only the added guest may join.

No production defect was found. No runtime, wire or production dependency changed.

## Would it notice a broken check?

Each production check was broken in a disposable copy and the ordinary tests
were run there. **All 38 broken versions failed the named histories.**

| Checks broken | Versions |
| --- | ---: |
| Verification: deadline, endpoint deadline, future issue time, three package claims, no lifetime limit, a limit one second short | 8 |
| Replay and capacity: ID, nonce, both together, expired entries, one too many | 6 |
| Reservation: foreign verifier, taken invitation, other invitation, entries matched by fields | 4 |
| Answers: any review accepted, equal details accepted, foreign verifier, decline that releases nothing, deadlines | 7 |
| Cancel: foreign verifier, invitation kept | 2 |
| Add: foreign verifier, deadlines at prepare and apply, late refusal, reuse after a join, abandoned Add | 11 |

The first histories missed five of these. Each now has a named history and its
own required event:

- an Add prepared, or applied, exactly when only the response endpoint ends
- capacity, or an identifier, freed exactly when a request ends
- a request longer than the policy allows. A request of exactly 240 seconds is
  accepted and one of 241 is refused. The [timing tests](../../crates/admission-capability/tests/capability_admission/timing.rs)
  already failed without that limit.

**Four more breaks cannot be seen, by design.** Each made only the request's
deadline inclusive, in verification, approval, prepare or apply. A
[request cannot be built](../../crates/session-protocol/tests/protected_capability_join.rs)
with an endpoint that ends after it, so the endpoint check refuses first or at
the same second. As a control, the table's deadline rows break both checks
together, and those versions fail.

Eleven [broken hosts](../../crates/admission-capability/tests/admission_history.rs)
stay in the suite. Each must fail at its first wrong action. One history has
two allowed outcomes, because the contract does not say whether a review may
open after the request's deadline. A host that refuses and frees the entry must
pass, and the corpus still reaches all 70 events. One that refuses and keeps
the entry, or that later approves, must fail.

**Discovery without seeds.** One disposable copy treated reviews with equal
details as interchangeable, as before [#523](https://github.com/dills122/session-chat/pull/523).
Five empty 90-second runs with different seeds found it twice, after 9,150 and
24,825 executions. The inputs were seven and nine bytes: submit a request, end
its review, submit it again and use the old answer. Three runs of about 30,000
executions missed it. An empty search is therefore no guarantee. The named
histories find this defect every time. Stable replay of both inputs failed at
the same action in that copy and passed on the real code.

## Seeded and empty starts

Measured locally on macOS arm64 from base `680f731`, with nightly
`12c36e253`, stable Rust 1.97.1, cargo-fuzz 0.13.2 and Node 22.23.4. Each
start ran for 30 seconds. The machine was shared, so do not compare speed.
The corpus grew during review from 29 to 35 histories, and the required events
from 65 to 70.

| Histories | Seed | Executions seeded / empty | Retained | Events | Pairs shared / seeded only / empty only | Coverage points shared / seeded only / empty only |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 29 | 20261225 | 9,481 / 13,068 | 461 / 412 | 65 / 41 | 123 / 235 / 48 | 4,605 / 2,769 / 6 |
| 33 | 1 | 9,326 / 13,632 | 485 / 381 | 69 / 40 | 110 / 265 / 37 | 4,582 / 2,840 / 3 |
| 33 | 2 | 9,137 / 12,971 | 477 / 404 | 69 / 40 | 111 / 246 / 46 | 4,569 / 2,842 / 0 |
| 35 | 20261225 | 9,738 / 13,496 | 465 / 425 | 70 / 41 | 131 / 216 / 40 | 4,624 / 2,765 / 6 |
| 35 | 20261225, repeated | 9,562 / 13,247 | 470 / 409 | 70 / 38 | 121 / 239 / 53 | 4,596 / 2,805 / 1 |

No empty start added an event. A pair is two neighbouring events in one history.

**What the extra pairs taught.** Two more runs with 33 histories wrote to one
log, so the table leaves them out, but their corpora count here. Across all
four, 126 pairs appeared in an empty start and not in its seeded partner.
Another run's seeded start had 85 of them. Of the other 41, one appeared in
three runs, nine in two and the rest once. Nearly all put two unrelated
actions side by side, such as an altered request before a restart. The most
frequent was a refused second request followed by a misdirected approval.
Other histories already check each of those.

One was worth keeping. A verified copy is released through a verifier whose
own copy is under review. That review must stay valid and still add its guest.
It is now the history "releasing a copy does not disturb the other verifier's
review". The last two runs had 55 pairs that neither seeded start reached, four
of them in both. None shows a new rule, so none was added. The pair count is
not a target for CI.

## Replay and random keys

The input fixes the actions, labels, times and expected results. Stable
replay of one input gives the same events each time, and a test checks this.
Keys and other secrets come from the system random source and never from the
input. The same 33 histories on one build started at between 7,227 and 7,234
coverage points, and two runs with one seed ended with different corpora. Use
events to compare runs. A fault that needs particular key bytes might not
replay from its saved input.

The failures above were inspected. The driver printed a fixed message and no
input. Its private log held the input bytes, decoded actions, labels, times and
result names. The saved unit was the same seven or nine bytes.

## Cost

| Step | Time |
| --- | ---: |
| Ordinary test suite, local debug build | 2 s |
| First local instrumented build | 34 s |
| Stable replay of a retained corpus | 2 to 4 s |
| Coverage comparison | 5 to 7 s |
| Peak memory, 30 s / 90 s | 507 / 530 MiB of 1,024 allowed |

A Linux arm64 container ran the first 29 histories and an empty start for 30
seconds each with leak detection on. It found no leak, and the seeded corpus
replayed to all 65 events.

**On hosted runners**, the first run on the pull request passed with all 70
events from the seeds and 40 from an empty start. The whole job took 9 minutes:
six targets in 364 seconds, including 49 seconds to build this one, and 88
seconds to compile and run the ordinary replay first. The limit is 20 minutes
instead of 15, because the weekly run compares all six targets with an empty
start and should need about 13.

Ordinary Rust jobs replay the named histories on Linux, Windows and macOS. The
suite took 21 seconds on Linux and 39 on Windows. The macOS PR job is advisory.

The `admission-history` feature adds 55 packages to the isolated fuzz
lockfile, all at versions the main lockfile already uses. The default fuzz
build does not compile them.

## What this does not show

- Concurrent callers, real restarts, SQLCipher records or `sessionctl` prompts.
- The invitation's own deadline, which the [invitation model](../../crates/session-core/tests/invitation_model.rs)
  covers, or a registry that did not issue it, which has a
  [fixed test](../../crates/admission-capability/tests/capability_approval/reviews.rs).
- Clock skew beyond one refused request, or time moving backward.
- What a person saw or understood, or a guest on another MLS implementation.
- Changes to the join codec or vendored crypto provider. They run the ordinary
  replay but do not start this target.

## Commands

Run from the repository root after [tool setup](../../fuzz/README.md#coverage-guided-runs).
The last command uses the installed nightly alias matching the pinned build.

```sh
cargo test --locked --offline -p admission-capability --test admission_history --test capability_approval
cargo clippy --manifest-path fuzz/Cargo.toml --all-features --locked --offline --bins -- -D warnings
cargo deny --manifest-path fuzz/Cargo.toml --config deny.toml --all-features --frozen check
node --test fuzz/*.test.mjs
actionlint .github/workflows/invitation-fuzz.yml
FUZZ_TOOLCHAIN=nightly node fuzz/run.mjs --target admission_history --seconds 30 --seed 20261225 --compare
```

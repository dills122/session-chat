# Policy before contact

2026-12-25 · Decision table for [#480](https://github.com/dills122/session-chat/issues/480),
checked against source at `479e4fd`. Rows changed by [#481](https://github.com/dills122/session-chat/issues/481),
[#482](https://github.com/dills122/session-chat/issues/482),
[#398](https://github.com/dills122/session-chat/issues/398), [#509](https://github.com/dills122/session-chat/issues/509),
[#483](https://github.com/dills122/session-chat/issues/483) and [#484](https://github.com/dills122/session-chat/issues/484) say so.

Each client decides whether it may make contact, using its own policy,
before it starts an endpoint or calls a provider. This table says who decides,
on what evidence, what may happen next and what must not. Different clients
can implement it without sharing code. It covers P01, P02, A05, B05 and D07
from the [scenario catalog](FIRST_CONTACT_SCENARIOS.md).

This is a design contract. It adds no wire field or trust authority. The
terminal applies its startup rows. Tests exercise the retry gate, but no
client uses it yet. [Current behavior](#current-behavior-and-gaps)
separates what the code does from what remains open. All values are synthetic.

It covers secret invitations. [Public cards](#public-cards-proposed) would differ in
a few rows.

## Which routes are eligible

A route is a transport profile plus the operators it contacts. It is eligible
only if every applicable source below allows it. Take the intersection.
No source can add a route that another one refuses.

| Source | Decided by | May do | Cannot do |
| --- | --- | --- | --- |
| Local policy | The client's user or administrator, before the invitation is opened | Require a profile, operator, realm or type of evidence | Be relaxed by an invitation, peer, provider or retry |
| Realm minimum | A realm the client already trusts independently | Narrow local policy | Introduce itself through the invitation it is meant to judge |
| Authenticated invitation | The inviter, within fields the format actually signs | Narrow the choice for this invitation | Supply its own trust root, or widen local or realm policy |
| Provider capability | A reviewed manifest matched by the local binder | Show that an implementation fits the selected profile | Prove privacy, choose a profile or offer a fallback |

Absent and unknown differ. If policy does not require a source, its absence
adds no restriction. If policy requires it and it is missing, unverified, stale
or unreadable, refuse. A signature on an invitation proves who signed those
bytes. It does not make the signer trusted.

**What today's invitation can constrain.** The [v2 format](../specs/PROTECTED_CAPABILITY_JOIN_V1.md#signed-capability-invitation-v2)
signs its validity period, single use, admission mode and a transport value
fixed to local memory. The terminal carries the same invitation over Fast.
That value therefore scopes the Phase 1 Welcome contract. It neither permits
nor refuses Fast. The terminal file adds one signed constraint, the host
endpoint ID. No realm, operator or route offer is present. Leave profile
negotiation to a [new versioned format](../specs/TRANSPORT_ABSTRACTION_V1.md#profile-selection-negotiation-and-change).

### Conflicts

Each case is evaluated separately on each client. The provider offers only
Fast unless stated. "Silent" means the invitation makes no route statement.

| ID | Local policy | Realm | Invitation | Provider | Decision on this client |
| --- | --- | --- | --- | --- | --- |
| K1 | Fast allowed | None required | Silent | Fast manifest matches | Eligible for Fast. Says nothing about the peer's policy. |
| K2 | Private required | Any | Any | Fast only | Refuse. Do not construct an endpoint. |
| K3 | Fast allowed | Trusted realm requires Private | Silent | Fast only | Refuse. The stricter rule applies. |
| K4 | Realm evidence required | Missing, unverified or stale | Any | Any | Refuse. Do not fetch it from a source policy has not approved. |
| K5 | Private required | None required | Claims Fast is acceptable | Fast only | Refuse. An invitation cannot relax policy. |
| K6 | Fast allowed | None required | Signed restriction to Private, in a future format | Fast only | Refuse. Unsupported today because no field carries this. |
| K7 | Named realm required | Trusted | Names another realm or supplies its own root | Any | Refuse before lookup, sign-in or contact. |
| K8 | Fast allowed | None required | Silent | Manifest mismatched or declares wider egress | Refuse at binding. Do not try another adapter. |
| K9 | Operator A only | None required | Silent | Operator B reachable | Refuse. Reachability is not permission. |
| K10 | Missing or unreadable | Any | Any | Any | Refuse. Do not assume a default route. |

## Decision table

The *owner* makes the decision. A user interface or adapter only supplies
input to it. *First prohibited effect* is the earliest thing a test must
observe zero times after a refusal. Every step also requires the earlier
steps to remain valid. A later stricter policy, expiry or clock failure
overrides an earlier success, but it cannot recall information already sent.

### 1. Host startup

| ID | Actor and inputs | Required evidence | Decision owner | Allowed effects | First prohibited effect after refusal |
| --- | --- | --- | --- | --- | --- |
| S1-H | Host. Local policy, realm minimum if required, provider manifest, current time | One eligible route and known time. No guest is needed. | Host route policy, above the adapter | Create the invitation. Start one endpoint on the selected route. Wait until the earlier of the host wait and invitation expiry. | Endpoint construction, including DNS, relay setup and address lookup |
| S1-G | Guest. Nothing yet | None | None | None | Any contact. The host's readiness does not involve the guest. |

### 2. Guest preview

| ID | Actor and inputs | Required evidence | Decision owner | Allowed effects | First prohibited effect after refusal |
| --- | --- | --- | --- | --- | --- |
| S2-G | Guest. Private invitation file, local policy, any independently held expectation about the host, current time | Canonical signed invitation within its validity period and host binding. Any required realm or recipient expectation from a separate source. | Guest core and route policy | Read and verify locally. Show the route's exposure and the option to leave. | Directory, issuer, preview or DNS request. Even a lookup can reveal interest. |
| S2-H | Host. No signal | None | None | Keep the existing wait | Inferring that the invitation was opened |

### 3. Proof acquisition

| ID | Actor and inputs | Required evidence | Decision owner | Allowed effects | First prohibited effect after refusal |
| --- | --- | --- | --- | --- | --- |
| S3-G capability | Guest. Invitation secret and fresh session keys | Consent to ask to join | Guest admission policy | Create the bound request locally. Make zero provider calls. | Any identity-provider call |
| S3-G issuer | Guest. Required account or role proof, intended audience, issuer named by independent policy | Consent to this disclosure, plus an eligible route to that issuer | Guest admission policy, then route policy for issuer egress | One bounded proof request to the approved issuer | Issuer contact, sign-in or automatic account selection |
| S3-H | Host. Admission method it already required | None at this point | Host admission policy | Wait | Contacting the issuer for the guest or switching admission methods |

Allowing a chat route does not allow an issuer. Decide the two separately.

### 4. Join

| ID | Actor and inputs | Required evidence | Decision owner | Allowed effects | First prohibited effect after refusal |
| --- | --- | --- | --- | --- | --- |
| S4-G contact | Guest. S2 result, S3 proof, consent, fresh time | Everything in S2 rechecked now | Guest route policy | Start one endpoint and connect to the bound host. Send one request for one KeyPackage. | Endpoint construction |
| S4-H reserve | Host. Protected request, live invitation, KeyPackage | [Full proof binding](../adr/0009-bind-admission-to-the-mls-key-package.md), unused request, live request and invitation | Host admission core | Reserve one exact request and ask for a decision | Approval prompt. Malformed or expired input must not reach a person. |
| S4-H approve | Host. The live reservation and an explicit answer given after the prompt | An answer before the prompt deadline, with request, response endpoint and invitation still live | Host admission core. The person supplies the answer. | Authorize one Add for that reservation | MLS Add |
| S4-H commit | Host. Approved authorization, exact Add and Welcome | Everything rechecked under the database write lock. See [commit time](#time-at-durable-commit). | Durable store | Commit MLS state, consumption, replay record and Welcome outbox together | First durable write. No Welcome may leave earlier. |

### 5. Readiness

| ID | Actor and inputs | Required evidence | Decision owner | Allowed effects | First prohibited effect after refusal |
| --- | --- | --- | --- | --- | --- |
| S5-H deliver | Host. Committed outbox item, same route binding | Live outbox and endpoint, attempts remaining, route still eligible | Host route policy, then outbox owner | Deposit the exact stored Welcome | Deposit. Refusing here must not undo or repeat the commit. |
| S5-G import | Guest. Welcome, original client state, open vault where one is used | Live receive right, valid Welcome for the pending KeyPackage | Guest MLS and storage owner | Import once, then acknowledge | Import. Never acknowledge an import that did not commit. |
| S5-G ready | Guest. Joined group and any required recipient expectation | Two members. Actual creator matches the independent expectation, and its evidence is fresh now. | Guest admission policy | Send one encrypted ready message, then open the conversation | Ready message or application data |
| S5-H ready | Host. Authenticated ready message from the added member | A valid MLS message in the committed epoch | Host session core | Open the conversation | Application data. "Committed" and "deposited" do not mean "joined". |

### 6. Retry and restart

| ID | Actor and inputs | Required evidence | Decision owner | Allowed effects | First prohibited effect after refusal |
| --- | --- | --- | --- | --- | --- |
| S6-H retry | Host. Failed or uncertain deposit of one named transaction | S5-H deliver rechecked. Same profile, operator, destination and bytes, as the adapter and resolver in use are set up. Remaining attempts and original deadline. One clock reading for the decision and the lease. | Host route policy, then outbox owner | One more bounded attempt for that transaction | Any new connection, lookup or lease, or any change to another transaction |
| S6-G retry | Guest. Lost connection or missing Welcome | S4-G contact rechecked, original request still live and the operation still permitted once | Guest route policy, then admission core | One bounded attempt on the same route, where the protocol supports it | Endpoint construction, fallback route, new sign-in or a second use of spent transient state |
| S6-H restart | Host. Durable state only | Exact committed or uncommitted result from the store. Current policy, binding, time and vault state. | Durable store first, then route policy | Report recovered facts. Resume an eligible committed outbox item. | Add, approval, endpoint or provider call based on state from before the restart |
| S6-G restart | Guest. Durable state only | As above, plus a durable import record where supported | Durable store first, then route policy | Report recovered facts. Otherwise start over with a fresh request. | Rejoining with a used transient identity, or acknowledging an unproven import |

Provider advice to retry is an input. It never grants permission to change
profile or operator, extend a deadline, reset an attempt count or sign in again.

### Public cards, proposed

**Not in force.** The project owner approved the [design](PUBLIC_CARD_CHAT.md). Nothing is
built, and nobody outside the project has reviewed it. The
[format specification](../specs/PUBLIC_CARD_V1.md#checks) has its own checks. These rows
would differ most. A retry still changes neither operator nor profile.

| Rows | Today | For a public card |
| --- | --- | --- |
| S1-H, S4-G contact | One eligible route, then one endpoint | Tor for every connection of both people. The app only connects out, to the card's website, list servers and mailboxes. If Tor fails, refuse. No connection at all before the person has [agreed once to use Tor](../specs/PUBLIC_CARD_V1.md#agreeing-to-use-tor). The answer is saved. |
| S2-G | No lookup before the guest has reviewed a private file | Typing an address contacts nothing. The app first says that the website may match the fetch with a visit in an ordinary browser. Only the person's confirmation allows it to fetch that card, through Tor. It contacts no mailbox until the guest has seen who vouches and has written a message. |
| S4-H reserve | One reserved request for a live invitation | Up to 200 waiting messages, each with its own review. The host remembers every request until the card's opening key is destroyed. |
| S6-H restart | Report facts and resume a committed outbox item | A waiting message is loaded, checked again and reviewed afresh. An acceptance that was not saved grants nothing. A chat that was cut off does not go on. The app tells the host and asks the chat's mailbox to close, with a [saved right](../specs/PUBLIC_CARD_V1.md#the-used-mark). |
| [Unix time that moved back](#time-that-is-unknown-moves-or-stops) | Any earlier value is unknown | Up to 300 seconds back, use the last value. More is unknown. The host's app saves that value, so this also holds after a restart. A person can [confirm the clock](../specs/PUBLIC_CARD_V1.md#confirming-the-clock) if the saved value was wrong. A card or waiting message that was seen to end stays ended, and cards that start after the confirmed time are finished. **If the confirmed time is too early, keys live longer, and an ended request that the app has no record of can be accepted.** The same can happen without confirming when the clock is slow but [above the last value](../specs/PUBLIC_CARD_V1.md#what-this-rule-cannot-notice). |
| Request dated after `now` | Refuse. The host allows [0 seconds](../specs/OPEN_PROTOCOL_PROFILE_V1.md#request-issue-time). Only the check in memory allows 5, and the store then refuses. | Keep a first message and show it with a note. Refuse to accept it until `now` reaches its issue time. It never changes the app's time. |

## Independent limits

Each limit has one owner. None extends another. When several apply to an
action, all must hold. "Exclusive" means the authority has ended when the
time equals the limit.

| Limit | Clock | At equality | What ending it does | What it must not do |
| --- | --- | --- | --- | --- |
| Host wait | Elapsed time in this process | Ended | Retires the endpoint and pending invitation file | Extend for keystrokes or candidates. Outlive the invitation. |
| Invitation validity | Unix time | Exclusive | No new reservation, approval or commit | Get a new life from a saved file or a new endpoint |
| Request and proof validity | Unix time | Exclusive | Releases the reservation. Retains the replay record. | Be extended by the approval prompt or a repeated request |
| Approval prompt | Elapsed time in this process | Ended | Counts as refusal. No Add. | Prove that the invitation or request is still valid |
| Role status age | Unix time minus observation time | Maximum age still passes. Older is stale. | Blocks contact or readiness that needs the role | Count an observation dated in the future as fresh |
| Role authorization expiry | Unix time | Exclusive | Blocks even with a fresh status | Be overridden by a recent status observation |
| Welcome outbox | Unix time | Exclusive | Ends delivery. Membership stays committed. | Trigger another Add, revive the invitation or imply receipt |
| Delivery lease | Unix time | Ended | Another bounded attempt may claim the work | Accept a late result from the old lease |
| Mailbox and its rights | Unix time | Exclusive | Rejects deposit, receive and acknowledgement | Be renewed by a retry with the same bytes |
| Operation budget | Elapsed time in this process | Ended | Stops the call. The remote effect may be unknown. | Be treated as proof that nothing happened |
| Vault unlock and idle | Clock owned by the vault | Exclusive | Seals. Discards a late unlock. | Expire replay or recovery records early |
| Session and idle | Elapsed time in this process | Ended | Closes this client's session | Claim removal or erasure on the peer |

The role status maximum age is the one inclusive bound. In the B05 exercise,
age 5 passes, age 6 is stale and the separate expiry at 110 is exclusive.

## Time that is unknown, moves or stops

Unix time answers whether an absolute expiry has passed. Elapsed time measures
a live wait. Neither substitutes for the other. **Uncertain time may reduce
authority. It may never create or prolong it.**

| Observation | Required outcome |
| --- | --- |
| Equality with an exclusive limit | Expired. No grace period. |
| Unix time unavailable | Refuse new contact, proof, approval, commit, readiness and delivery. Never use zero, the build date or the last known value. Reading committed results and sealing remain allowed. |
| Unix time earlier than a value this owner already accepted | Treat as unknown. Refuse until time is established again. Do not revive something seen as expired. |
| Elapsed clock earlier than its starting point | Treat as unknown. Refuse. Do not clamp the difference to zero. |
| Unix time jumps forward | Apply the expiry. This can end valid work early, and later correction does not restore it. |
| Overflow in deadline arithmetic | Refuse |
| Process restart | Discard every elapsed-time reading, prompt, wait and live handle. Compare absolute expiries again using a new reading. |
| Time unknown while releasing a reservation | Keep it reserved or make it unusable. Do not return it to available. |
| Time unknown during cleanup of replay records | Keep them |

### Time after suspension

A process that was merely delayed can measure the delay. A device that slept
may not be able to. Rust leaves it unspecified whether `Instant` counts
system sleep. In the pinned 1.97.1 toolchain, macOS uses `CLOCK_UPTIME_RAW`,
which does not advance while the system sleeps. Do not rely on any platform.

| Evidence after waking | What it establishes | Decision |
| --- | --- | --- |
| Measured elapsed time reaches the limit | At least that much time passed | Expired |
| Measured elapsed time is below the limit, and the system may have slept | Only a lower bound. The limit may have passed. | Not evidence that authority is live |
| A new Unix reading is at or past the expiry | Expired according to the local clock | Expired |
| A new Unix reading is before the expiry, and has advanced at least as much as elapsed time | Consistent, if the local clock is trusted | May continue after every other check |
| A new Unix reading advanced less than elapsed time, beyond the stated rounding tolerance | The Unix clock moved backwards | Unknown. Refuse. |
| No usable Unix reading | Nothing | Unknown. Refuse. |

After a known or suspected suspension, seal the vault and end live prompts
and host waits. A new prompt needs a live request. Recheck policy, route
binding, vault generation and every absolute expiry before the next effect.
A local Unix clock is a trusted input, not an independent authority. A user,
administrator or network time source can change it. This table does not
establish protection against a malicious local clock.

### Time at durable commit

The store decides at the last moment before writing. The
[transaction specification](../specs/INVITER_JOIN_TRANSACTION_V1.md) describes the implementation.

1. Read the clock after acquiring the write lock and before the first write.
   A value sampled by the caller before a lock wait is too early.
2. Use that one value for the request, invitation, reservation and outbox
   checks. Each requires `now < expires_at`.
3. Count all time since the caller read the Unix clock. Count a partial second
   [as a whole one](#rounding-elapsed-time).
4. Refuse before writing if either reading is unknown, earlier than staging
   or cannot be added safely.
5. A refusal for time writes no MLS, outbox, consumption or committed record.
   Resolve that attempt as abandoned. Do not stage it again or repeat Add.
6. If the commit may have succeeded, ask the store. Expiry never hides an
   existing committed result and never turns an uncertain one into a failure.

Since #398 the store reads elapsed time as soon as staging is requested. Waits
for its own mutex, for the database lock and for the application all count while
the system runs. Two gaps remain. Nothing measures the time between the
caller's Unix reading and the staging request, and a system sleep may not count.
Closing them needs a second Unix reading under the lock, which is an
[unadopted boundary change](#boundary-changes-not-adopted).

#### Rounding elapsed time

The store adds elapsed time, [rounded up](../adr/0023-use-restartable-durable-capability-authorization-shadows.md#amendment-round-elapsed-time-up)
to a whole second, to a Unix time that is already in whole seconds. For an
expiry two seconds after staging, elapsed times of 0 and 1.0 seconds commit.
1.000000001 and 2.0 seconds refuse.

The Unix time at staging has already lost up to a second. Rounding down as well
could accept a commit less than one second after its deadline. Keeping
subseconds in the elapsed time alone does not remove that window. Rounding up
does, and refuses less than one second early instead. A caller with one second
or less remaining cannot commit once any time is measured.

These bounds assume the caller requests staging immediately after reading Unix
time. Any longer gap can still make a commit late. So can the disk commit, which
finishes after the check.

## Bounded retry and restart authority

- **Bound first.** Fix the attempt count and total deadline before the first
  attempt. A retry spends what remains. A restart does not refill it.
- **Recheck in order.** Known time, local and realm policy, route binding,
  vault, live scoped right, then attempts. Stop at the first failure, before I/O.
- **Repeat the same thing.** Reuse the same bytes, idempotency identity,
  destination, profile and operator. A different one needs a fresh decision
  and normally a fresh session.
- **Spend only what was checked.** Permission covers one transaction, one
  configured adapter and resolver, and one clock reading. Lease that transaction
  by name, even when another sorts first. A caller's description of the route
  does not show where an adapter will connect, so ask the adapter too.
- **Recover facts, not permission.** Durable records show what happened.
  Approval, leases, prompts and unlocks from an earlier process grant nothing.
- **Resolve uncertainty with its owner.** The store resolves a commit. The
  mailbox resolves a deposit by exact retry. Neither proves the guest joined.
- **Keep exposure visible.** Report possible earlier contact after a refusal.
  Do not describe it as undone.

## Worked trace: expiry while waiting

Ticks extend the [scenario conditions](FIRST_CONTACT_SCENARIOS.md#fixed-starting-conditions).
They are not proposed lifetimes. The invitation ends at 120, the host wait
at 118 and the request at 110. The approval prompt lasts five ticks. The
Welcome outbox and mailbox end at 110. The guest also requires desk status,
observed at 98 with maximum age 5 and authorization expiry 110.

| Tick | Actor | Decision | Allowed effect | Must not happen |
| ---: | --- | --- | --- | --- |
| 100 | Host | Fast eligible, time known | One Fast endpoint, one invitation | Second route |
| 101 | Guest | Signature valid, status age 3 | Local review | Any contact |
| 102 | Guest | Everything rechecked, age 4, explicit consent | One connection and one request | Sign-in, second request |
| 103 | Host | Request bound and unused | Reserve it. Open a prompt ending at 108. | Add |
| 103 | Guest | Status age 5 passes freshness | Keep waiting | Treating that as approval |
| 104 | Guest | Status age 6 is stale. An approved source supplies status observed at 104. | Keep waiting with the new status, usable to age 5 at 109 | Fetching from an unapproved source, or extending the expiry at 110 |
| 107 | Host | Request details shown again | None beyond display | Moving the prompt deadline from 108 |
| 108 | Host | Approval arrives at equality | Refuse. Release the reservation and keep its replay record. | Add, commit or Welcome |
| 108 | Guest | Connection ends | Report that contact occurred and admission did not | Automatic retry or claiming a reason it was not given |

The invitation has not expired at 108, but this host wait is over. A new
session needs a fresh invitation and approval. Changing one event shows that
the other limits are separate.

| Change | Host result | Guest result |
| --- | --- | --- |
| Approve at 107. The write lock arrives at 110. | Request expired at equality. No durable write. Attempt abandoned. | Never receives a Welcome |
| Approve at 107 and commit at 108. Nothing is delivered by 110. | Membership committed and invitation consumed. Outbox expired. Guest readiness unknown. No second Add. | Knows only that no usable Welcome arrived |
| Commit at 108. Guest imports at 109 and reaches readiness at 110. | Stays committed and sees no readiness | Role authorization expired. Sends no ready message or data. |
| Unix time becomes unavailable at 107 | Refuses approval | Continues its own wait until its own limit |
| Device sleeps at 105. On waking, elapsed time shows 106 and Unix time shows 125. | Expired. The short elapsed reading does not help. | Same rule on its own device |
| As above, with no usable Unix time | Time unknown. Refuses. | Same rule on its own device |

## Worked trace: required route unavailable

The guest requires Private. Only Fast is installed. The host's own policy
allows Fast.

| Order | Actor | Decision | Attempts by this actor |
| ---: | --- | --- | --- |
| 1 | Host | K1. Fast eligible before any guest appears. | One Fast endpoint, with its disclosed lookup and relay activity |
| 2 | Guest | K2. Private required and unavailable. Verifies the file locally, then refuses. | Endpoint 0, DNS 0, relay 0, directory 0, issuer 0, peer 0 |
| 3 | Guest | Tries again or restarts under the same policy | All counters stay 0 |
| 4 | Host | Host wait ends | Endpoint retired. No statement about the guest. |

The guest sees "No permitted route". It sends no refusal to the host, because
that would also be contact. Reverse the roles and the host refuses at step 1.
It creates no endpoint. A guest holding an older invitation still applies its
own policy, and any contact it makes is its own exposure.

**When the route disappears after the request.** Both clients allow Fast
through operator A. The guest has sent its request.

| Order | Event | Decision | Forbidden effects |
| ---: | --- | --- | --- |
| 1 | Operator A stops responding | Report an interruption and possible earlier contact | Operator B, another profile, new sign-in |
| 2 | Adapter advises a later retry | Recheck policy, time, binding, right and remaining attempts | Retry based on the advice alone |
| 3 | All checks pass | One attempt, same operator and bytes, original deadline | A new deadline or reset count |
| 4 | Local policy changes to Private | Refuse before I/O. Keep any committed state. | Another Fast attempt or a silent migration |
| 5 | Process restarts | Recover durable facts, then apply the current policy | Using the old binding, approval or lease as permission |

## Current behavior and gaps

*Enforced* names a check exercised by a cited test within that component.
*Partial* means some of the requirement is enforced. *Gap* means no such check
exists on this path. A component check does not establish the whole flow.

| Rows | Status | What the code does | Missing, and where it is tracked |
| --- | --- | --- | --- |
| K1–K10 | Partial | Since #481, [`decide_route_v1`](../../crates/session-transport/src/route_policy.rs) takes the intersection and binds one profile. [Tests](../../crates/session-transport/tests/route_policy.rs) cover each row and every combination of profile statements. | The realm and invitation inputs are synthetic. No realm authority exists, the terminal passes "not required" and today's invitation is always silent. |
| S1-H | Enforced in the terminal | Since #481, [`run_role`](../../apps/sessionctl/src/l1_process/chat.rs) needs a permit before it creates a runtime, endpoint or invitation. [Offline tests](../../apps/sessionctl/src/l1_process/chat/route.rs) run the real host role with no guest present. | Choosing Host is still the explicit choice of Fast. The terminal has no setting for another profile. `sessionctl-net` and `sessionctl-fast-adapter` start public endpoints without this check. |
| S2-G, S4-G contact | Partial | The guest [verifies the file and host binding](../../apps/sessionctl/src/l1_process/chat_invitation.rs) before binding. [Cancelling review makes no connection](../../apps/sessionctl/tests/terminal_chat.rs). Since #481, the guest role needs its own permit after that check and before an endpoint, [even with a valid invitation](../../apps/sessionctl/src/l1_process/chat/route.rs). | Invitation validity uses a fixed laboratory time. Policy is not read again between endpoint startup and connection. No independent recipient expectation, [#485](https://github.com/dills122/session-chat/issues/485). |
| S3 | Partial | Live admission supports [secret capability only](../../crates/session-admission/src/lib.rs), so there is no provider to call. The [GitHub example](../adr/0039-preview-github-targeting-offline.md) is offline and separate. Since #483, a [test-only laboratory](../../apps/sessionctl/tests/signed_admission_lab.rs) counts zero issuer contacts when the guest declines, and stops at review. Since #484, [alternating runs](../../apps/sessionctl/tests/mixed_admission.rs) complete capability sessions through a simulated provider outage with zero account calls. | Shared approval support for a second method. No shipped path selects between methods, so S3 is untested in a client. |
| S4-H reserve, approve | Enforced | [Admission](../../crates/admission-capability/tests/capability_approval.rs) rechecks request, endpoint and invitation expiry at decision, prepare and apply. The [prompt test](../../apps/sessionctl/src/l1_process/chat.rs) covers just before, equality and after. | Prompt behavior across system sleep is untested. Human comparison cannot be observed. |
| S4-H commit | Partial | Since #398, [the commit clock](../../crates/storage-sqlcipher/src/commit_clock.rs) counts store, lock and application waits from the staging request, reads again under the write lock and refuses regression. It [rounds elapsed time up](#rounding-elapsed-time), so it can refuse less than one second early. Since #509, [72 histories](../../crates/storage-sqlcipher/tests/unit/commit_history.rs) cross request, invitation and outbox deadlines, lose replies, stop, reopen and recover. A refusal leaves no member, Welcome or consumed invitation. | Time before the staging request, the disk commit after the check and system sleep are not measured. Reopening happens in one process. |
| S5-H deliver | Partial | The [coordinator](../../crates/session-transport/src/coordinator.rs) makes one attempt per lease within a time budget. [Three attempts at most](../../crates/storage-sqlcipher/tests/durable_outbox.rs) are stored per Welcome. Since #482, `run_once_on_route` also checks the route before leasing. It leases [one named transaction](../../crates/session-transport/src/outbox_port.rs) and leaves others unchanged. | Current clients still call the ungated `run_once`, with in-process or local file adapters. The terminal sends its Welcome on the open link without rechecking policy. An item with less life left than one full lease is not leased, although it has not expired. |
| S5-G import | Partial | The laboratory guest imports into memory, then acknowledges its own local mailbox. The [durable joiner commit](../../crates/storage-sqlcipher/tests/joiner_transaction.rs) is atomic but receives no time. | Expiry at guest commit and acknowledgement after restart. [Proposed contract](../specs/GUEST_WELCOME_RECOVERY_V1.md) for [#486](https://github.com/dills122/session-chat/issues/486). |
| S5-G ready, S5-H ready | Partial | The guest sends an encrypted ready message after MLS validation. The host waits for it. | The guest does not compare the creator with an expectation. The [comparison of options](../research/RECIPIENT_AUTHENTICATION.md#two-ways-to-authorize-the-creator) for [#485](https://github.com/dills122/session-chat/issues/485) recommends keeping this unavailable. |
| S6 retry | Partial | Fast declares that its coordinator owns retries. A [failed connection cannot be reused](../../crates/transport-iroh/tests/conformance.rs). The host accepts at most 32 candidates under one deadline. The terminal guest has no retry. Since #482, [`decide_retry_v1`](../../crates/session-transport/src/route_policy.rs) reruns the whole decision and requires the original profile, operator settings and adapter. The gate asks the adapter and resolver for their own route as well as reading the caller's description, and one clock reading covers the decision and the lease. A new terminal session [reads policy again](../../apps/sessionctl/src/l1_process/chat/route.rs). | A change during a running attempt needs cancellation. Time is compared only with the original selection, and a clock that steps back after the lease is not rechecked. An adapter that misreports its own route is not detected. No store links a binding to its transaction, so the caller must pair them. Activity inside the Fast library is not counted. |
| S6 restart | Partial | [Store recovery](../../crates/storage-sqlcipher/tests/durable_authorization.rs) abandons approvals from before a restart and resolves the exact commit result. Handles from an earlier open are refused. The terminal never resumes. Since #482, a gated retry without a binding [refuses](../../apps/sessionctl/tests/route_retry.rs). | The store keeps no selected profile or operator, so a restarted host cannot resume a gated delivery. Persisting the binding is [not adopted](#boundary-changes-not-adopted). |

### Current clocks

| Rule | Status | Evidence and limit |
| --- | --- | --- |
| Equality | Enforced per component | Tested for the [invitation](../../crates/session-core/tests/invitation_model.rs), prompt, [outbox](../../crates/storage-sqlcipher/tests/durable_outbox.rs) and [inbox](../../crates/session-storage/tests/inbox_history.rs). No role status exists to test. |
| Host wait within invitation life | Gap | Both are five minutes. The wait starts after issuance and is not capped by the invitation expiry. |
| Unknown Unix time | Partial | [Dispatch](../../crates/session-transport/tests/dispatch_contract.rs) refuses before adapter work. Core, storage and the vault take a plain number and cannot express unknown, so their callers must refuse. The elapsed clock has no unavailable result, so the commit tests cover regression and overflow only. |
| Regressing Unix time | Gap | No owner remembers the latest time it accepted. The core check is stateless, so an earlier value can pass after a later one failed. The store does retire an invitation it has seen expire. |
| Regressing elapsed time | Enforced at commit | Since #398, a reading earlier than staging refuses before any write, and the staged attempt cannot be reused. Other elapsed waits have no such test. |
| System sleep | Gap | The vault model has a [sleep event](../../crates/session-storage/tests/vault_lifecycle.rs) that seals it. Nothing connects this to an operating system. Live waits use the elapsed clock alone. |
| One time domain | Gap | Terminal admission uses a [fixed laboratory time](../../apps/sessionctl/src/lib.rs) in 2030. Welcome dispatch reads the real system clock against those future expiries. The terminal therefore gives no evidence about real credential or outbox expiry. |
| Restart | Partial | No elapsed reading is persisted. There is no stored lower bound for Unix time, and an [older snapshot](../adr/0029-split-phase-one-crash-atomicity-from-rollback-resistance.md) could remove one. |

### Unavailable evidence

No result here supports a claim about any of the following.

- A working Private route, or zero DNS, relay or peer traffic on a real network
- Verified desk roles, realm policy or an intended named recipient
- Correct expiry after system sleep, a changed clock or a restored snapshot
- Behavior of an independent client, hosted operator or live issuer
- Whether a person compared a code or understood a refusal

## Boundary changes not adopted

This table applies existing rules from [ADR 0003](../adr/0003-private-transport-fails-closed.md),
[ADR 0008](../adr/0008-use-an-inviter-owned-transactional-invitation-lifecycle.md),
[ADR 0015](../adr/0015-bind-transport-adapters-to-versioned-profiles.md) and
[ADR 0023](../adr/0023-use-restartable-durable-capability-authorization-shadows.md).
It changes none of them, so it adds no ADR. Each proposal below needs an accepted
ADR and a [threat model](../THREAT_MODEL.md) update in the same change before use.

| Proposal | Why it changes a boundary |
| --- | --- |
| Read Unix time again under the commit lock. Refuse if it is earlier than staging, otherwise use the later result. | Replaces the ADR 0023 elapsed-time rule and makes the store trust a second clock |
| Persist the latest accepted Unix time | Adds security state and a schema change. A bad forward jump could block a client, and snapshot rollback stays possible. [Proposed for public cards only](#public-cards-proposed), where a person can confirm the clock after such a jump. Snapshot rollback stays possible there too. |
| Persist the selected route binding for restart checks | Adds sensitive route metadata to durable state |
| Add realm policy or an operator allowlist | Introduces a trust authority that needs issuance, freshness and revocation rules |
| Offer or negotiate profiles in an invitation | Needs a new wire version and downgrade tests |

## Fixtures for the next work

[#481](https://github.com/dills122/session-chat/issues/481) and
[#482](https://github.com/dills122/session-chat/issues/482) turned the
two traces into deterministic tests. For each client count endpoint, lookup,
relay, directory, issuer, peer and off-profile attempts, including failures.
Test K1 as the positive control, or a gate that refuses everything will pass.
Run each limit just before, at and after its boundary. Record decisions using
row IDs only. The route cases precede `E2E-PRIVATE-001`. Late approval belongs
to `E2E-JOIN-002`, and delivery expiry to `E2E-MSG-002` and `E2E-RETENTION-001`
in the [test catalog](REAL_WORLD_E2E_TESTING.md#canonical-scenario-catalog). A zero count from a test double is local evidence, not a packet capture.

The #481 tests count three terminal operations: endpoint construction, waiting
for a relay path, and lookup with connection. Attempts count before they can
fail. Iroh performs DNS and directory work inside those calls, so they have no
separate counters. The terminal has no identity-provider call to count.

The #482 traces start from a real committed Welcome in SQLCipher and reconnect
the Fast adapter over loopback for each attempt. Two operators count arrivals
separately from the client. The traces cover a removed route, another operator,
restart without a binding, exhausted attempts and expiry. They also give the
adapter, the resolver or both the other operator while the caller still describes
the original. A second pending Welcome sorts first and must never change. It is a
copied row, because one store holds one client identity. Each trace runs twice with
fresh keys and must give the same decisions and counts. The durable attempt
count stays visible after a refusal, because earlier exposure is still possible.
A test resolver supplies the Fast right, since the store holds only LocalV1 endpoints.

### Histories on both clients

The [#510](https://github.com/dills122/session-chat/issues/510) model tries
every useful history of up to five actions for the host and the guest: preview,
start, wait, tightened policy, route loss and return, another operator, an
adapter that no longer matches its description, a clock that steps back, retry
and restart. A second delivery sorts first, and any attempt taken from it is a
mismatch. Expected results are written from this table without calling the
production decision. Results, attempts and six effect counters must match after
every action. The table gives cumulative attempts in the replayed traces.

| Trace | Host: endpoint, DNS, relay, directory, issuer, peer | Guest |
| --- | --- | --- |
| Start | 1, 1, 1, 1, 0, 0 | 1, 1, 1, 1, 0, 1 |
| Then lose the route and retry | 2, 2, 2, 1, 0, 0 | 2, 2, 2, 1, 0, 1 |
| Then require Private, and retry, restore or restart | Unchanged | Unchanged |
| Or restore the route and retry on the same operator | 3, 3, 3, 2, 0, 1 | 3, 3, 3, 2, 0, 2 |
| Or start, change only the adapter, and retry | 1, 1, 1, 1, 0, 0 | 1, 1, 1, 1, 0, 1 |
| Or start, step the clock back past the selection, and retry | 1, 1, 1, 1, 0, 0 | 1, 1, 1, 1, 0, 1 |

A client that starts an endpoint before refusing is caught by the two-step
history of tightened policy, then start. Other broken clients touch each
boundary early, fall back to Fast, accept another operator, repeat the caller's
description instead of their own route, lease whichever delivery sorts first,
renew the budget on restart or hide earlier exposure. All are caught on both sides. A second, smaller
set of histories runs the terminal's real host and guest roles.

These limits apply:

- The model uses the real route, retry and invitation checks. Its network and
  delivery owner are doubles. The split between DNS, relay, directory and peer
  is declared by the double, not observed inside Iroh.
- No product path here calls an issuer. Its counter shows only that the model
  would notice one.
- A restart loses the route binding, so retry is refused. The model also hands a
  restarted client its original binding to show that this renews nothing. No
  code persists that binding yet.
- The guest has no delivery retry in the product, and no client uses the gated
  retry. Guest retry rows test the shared rule only.
- Private stays unsupported. These tests show refusal, not Private delivery.

```sh
cargo test --locked --offline -p session-transport --test route_policy
cargo test --locked --offline -p session-transport --test coordinator
cargo test --locked --offline -p session-inviter-transaction --test coordinator_integration
cargo test --locked --offline -p storage-sqlcipher --test durable_outbox
cargo test --locked --offline -p sessionctl --lib l1_process::chat::route
cargo test --locked --offline -p sessionctl --test route_retry
cargo test --locked --offline -p sessionctl --test route_history_model -- --nocapture
cargo test --locked --offline -p storage-sqlcipher --all-features --lib
node scripts/check-repository.mjs
git diff --check
```

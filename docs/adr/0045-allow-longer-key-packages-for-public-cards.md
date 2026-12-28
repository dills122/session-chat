# ADR 0045: Allow longer KeyPackages for public cards

Status: proposed, not in force

Date: 2026-12-28

## Context

A **KeyPackage** is a one-use set of public keys. A guest sends one so that the
host can add them to a chat under MLS, the group encryption standard we use. It
states when it starts and when it ends.

[ADR 0041](0041-cap-total-leafnode-lifetime.md#decision) refuses any KeyPackage
that lasts more than 3,600 seconds in total. In a
[public card chat](../plans/PUBLIC_CARD_CHAT.md), a guest may write while the host
is offline. A host who was away for more than an hour could never accept.

## Proposed decision

**For the public card profile only, a KeyPackage may last at most 604,800 seconds
(7 days) in total.** Exactly 604,800 is accepted and 604,801 is refused. Every
other profile keeps 3,600.

- **The total is still the end time minus the start time.** Time before "now"
  counts, as in ADR 0041.
- **Both apps set the start early.** Each takes its own clock, subtracts 300
  seconds and rounds down to the hour. The guest does this for its KeyPackage. The
  host does it for its own member entry in the new group, which carries the same
  kind of lifetime and has the same limit. All of the added time counts towards
  the 604,800.
- **The check itself allows nothing extra.** By the checking app's own clock, the
  start must not be in the future and "now" must be before the end. The end second itself
  is refused. Because the start is early, two clocks up to 5 minutes apart still agree that it has begun.
- **Both apps check at the same two points as ADR 0041.** The host checks the
  guest's KeyPackage before it can be added. The guest checks every member entry
  that carries a lifetime, including the host's, before using the group.
- **Each app takes the limit from the profile it is running.** It never takes it
  from a KeyPackage, a card or the other person. The same KeyPackage offered in
  any other profile is held to 3,600.

| | Example 1 | Example 2, just after the hour |
| --- | --- | --- |
| Made, by the maker's clock | Monday 14:40 | Monday 14:02 |
| Minus 300 seconds | Monday 14:35 | Monday 13:57 |
| Starts, rounded down | Monday 14:00 | Monday 13:00 |
| Latest end | The next Monday, 14:00 | The next Monday, 13:00 |
| Total | 604,800 seconds, accepted | 604,800 seconds, accepted |
| Time left when made | 6 days, 23 hours, 20 minutes | 6 days, 22 hours, 58 minutes |

In example 2, a checker whose clock says 13:58 accepts the start. Rounding alone
would have given 14:00, which that checker refuses.

**Why the host does it too.** Without it, a guest whose clock is one second slow
could refuse a group that the host has already made. The
[local stream profile](../specs/LOCAL_STREAM_PROFILE_V1.md#limits-and-boundaries)
records this for today's clients. It would use up the guest's one join attempt.

**Why the hour.** The design
[rounds any time that others can see](../plans/PUBLIC_CARD_CHAT.md#hiding-timing).

## Existing rules this changes

All three are in [ADR 0041](0041-cap-total-leafnode-lifetime.md#decision). The adapter
it names is our code around the MLS library. "Application 1 with transport 1" is
the pair of [numbers](../specs/PROTECTED_CAPABILITY_JOIN_V1.md#code-point-registry)
that marks today's secret invitations.

| Rule today | If this is accepted |
| --- | --- |
| The limit "applies to every profile that uses this adapter, including application 1 with transport 1". | One limit for each profile: 604,800 for public cards, and 3,600 for all others, including application 1 with transport 1 |
| "Our clients still start a leaf at its creation second." A leaf is a member entry. | For public cards, both apps start it 300 seconds early and round down to the hour. All other profiles keep the rule they have. |
| Both sides check that the leaf is valid at the current time, "inclusive at both ends". | For public cards, the end second is refused, as for every other end in the [format specification](../specs/PUBLIC_CARD_V1.md#starts-and-ends). The start second is still accepted. The MLS library accepts the end second (read, not run), so our code must check this itself. All other profiles stay inclusive at both ends. |

These parts of ADR 0041 stay: how the total is counted, the refusal of a range
that ends before it starts, that a KeyPackage must be valid now, and the two points
where the apps check. RC10, the current release candidate, keeps
one hour and does not start early.

## Consequences and limits

- **A first message can wait slightly less than 7 days.** Starting early costs
  from 300 to 3,899 seconds, which is just under 65 minutes. A host whose clock
  runs 5 minutes ahead sees the end 5 minutes sooner. After the KeyPackage ends,
  the host cannot accept it, so the app must not promise a longer wait.
- **A late acceptance can still fail.** The host may accept just before the end
  and the guest may read the answer just after. The guest's app then refuses. The
  host has already added the guest and may show two members. ADR 0041 has the same
  gap. The guest has to write again.
- **A stolen key is useful for longer.** The guest's app keeps the matching
  private keys while it waits, for up to 7 days instead of one hour. Someone who
  takes over the guest's device in that time could open the answer. In the first
  version these keys end when the app closes.
- **A KeyPackage is still for one use.** The host refuses one whose init key it has
  already seen on any of its cards whose opening key still exists
  ([ADR 0043](0043-admit-a-guest-through-a-public-card.md#repeats-and-restarts)).
  Our app also gives each KeyPackage one join attempt
  ([ADR 0033](0033-make-transient-mls-identities-one-shot.md)).
- **Reuse can go unnoticed after the old card's opening key is destroyed,** because the
  host's record goes with it. ADR 0033 prevents both cases in our own app, but a guest
  could run a changed one:
  - *The same KeyPackage.* This needs a clock error. The
    [format specification](../specs/PUBLIC_CARD_V1.md#host-checks-a-first-message) requires
    it to start before the old card's end, and it lasts at most 7 days. By a correct clock
    it has ended when that key is destroyed. The host could accept it only if its clock
    were set back after that, or if the old card was finished early: the person confirmed an
    [earlier clock](../specs/PUBLIC_CARD_V1.md#confirming-the-clock) or
    [destroyed the card](../specs/PUBLIC_CARD_V1.md#destroying-a-card-early).
  - *The same keys, signed again with new dates.* This needs no clock error.

  In both, the host would still have to approve it, and that would make a separate chat.
  The guest would have the same member keys in both, so the two chats could be linked.
  **The [formal model](../models/public-card/README.md#how-the-model-works) does not cover
  this.** It assumes that no init key is ever recorded twice.
- **This does not limit how long a chat lasts.** ADR 0041 does not either.
- **Clocks more than 5 minutes apart can still cause a refusal.** Clock rules for
  other profiles stay open as
  [gap G1](../specs/OPEN_PROTOCOL_PROFILE_V1.md#gaps).
- If this is accepted, these pages change with it:
  [ADR 0041](0041-cap-total-leafnode-lifetime.md), the
  [open profile](../specs/OPEN_PROTOCOL_PROFILE_V1.md#mls-settings), the
  [local stream profile](../specs/LOCAL_STREAM_PROFILE_V1.md#related-decision-lifetime-ceiling),
  the [security invariants](../SECURITY_INVARIANTS.md#sec-009--expired-or-revoked-authority-stays-inactive)
  and the [threat model](../THREAT_MODEL.md#mls-and-session-state). Tests must
  cover both sides of both limits, a 7-day KeyPackage offered to another profile,
  and clocks 5 minutes apart in each direction.

## Alternatives considered

- **Raise the limit for every profile.** RC10 and the proposed local stream
  profile end a chat within an hour. They would take on the longer risk and gain
  nothing.
- **Keep one hour.** The host would have to be online when the guest writes. That
  removes the reason for a public card.
- **Have the guest send a new KeyPackage every hour.** It would fill the card's
  mailbox and show its operator that someone is still waiting.
- **Allow 604,800 seconds plus the early start.** Two apps could then disagree
  about the limit. One exact number is easier to test.
- **Accept a start that is up to 5 minutes in the future.** The "valid now" check
  would then differ between profiles. Starting early needs no change to it.
- **Limit only the time remaining.** ADR 0041 already rejected this, because a
  KeyPackage made to last a year would pass near its end.

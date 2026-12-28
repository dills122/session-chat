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
- **The guest's app rounds the start time down to the hour.** The design
  [rounds any time that others can see](../plans/PUBLIC_CARD_CHAT.md#hiding-timing).
  The rounded part counts towards the 604,800.
- **Both apps check it at the same two points as ADR 0041.** The host checks the
  guest's KeyPackage before it can be added. The guest checks every member entry
  that carries a lifetime, including the host's, before using the group.
- **Each app takes the limit from the profile it is running.** It never takes it
  from a KeyPackage, a card or the other person. The same KeyPackage offered in
  any other profile is held to 3,600.

| Example | Value |
| --- | --- |
| Made | Monday 14:40 |
| Starts, rounded down | Monday 14:00 |
| Latest end | The next Monday, 14:00 |
| Total | 604,800 seconds, accepted |
| Time left when made | 6 days, 23 hours and 20 minutes |

## Existing rule this changes

ADR 0041 says its limit "applies to every profile that uses this adapter,
including application 1 with transport 1". The adapter is our code around the MLS
library. If this is accepted, that sentence becomes one limit for each profile:
604,800 for public cards and 3,600 for all others, including application 1 with
transport 1.

Everything else in ADR 0041 stays. That includes how the total is counted, the
refusal of a range that ends before it starts, and the check that the KeyPackage
is valid now. RC10, the current release candidate, keeps one hour.

## Consequences and limits

- **A first message can wait slightly less than 7 days.** Rounding costs up to
  3,599 seconds. After the KeyPackage ends, the host cannot accept it, so the app
  must not promise a longer wait.
- **A late acceptance can still fail.** The host may accept just before the end
  and the guest may read the answer just after. The guest's app then refuses. The
  host has already added the guest and may show two members. ADR 0041 has the same
  gap. The guest has to write again.
- **A stolen key is useful for longer.** The guest's app keeps the matching
  private keys while it waits, for up to 7 days instead of one hour. Someone who
  takes over the guest's device in that time could open the answer. In the first
  version these keys end when the app closes.
- **A longer life does not allow a second use.** The host refuses a KeyPackage it
  has seen since the card's key was made. The guest still gets one join attempt
  ([ADR 0033](0033-make-transient-mls-identities-one-shot.md)).
- **This does not limit how long a chat lasts.** ADR 0041 does not either.
- **Rounding does not settle clock differences.** Suppose the guest's clock is
  four minutes ahead and it writes at 14:02 by its own clock. The KeyPackage
  starts at 14:00, but the host's clock says 13:58. The design allows 5 minutes
  of difference. The [format specification](../plans/PUBLIC_CARD_FORMATS.md) must
  say how the check does so without raising the 604,800 total. Clock rules for
  other profiles stay open as
  [gap G1](../specs/OPEN_PROTOCOL_PROFILE_V1.md#gaps).
- If this is accepted, these pages change with it:
  [ADR 0041](0041-cap-total-leafnode-lifetime.md), the
  [open profile](../specs/OPEN_PROTOCOL_PROFILE_V1.md#mls-settings), the
  [local stream profile](../specs/LOCAL_STREAM_PROFILE_V1.md#related-decision-lifetime-ceiling),
  the [security invariants](../SECURITY_INVARIANTS.md#sec-009--expired-or-revoked-authority-stays-inactive)
  and the [threat model](../THREAT_MODEL.md#mls-and-session-state). Tests must
  cover both sides of both limits, and a 7-day KeyPackage offered to another
  profile.

## Alternatives considered

- **Raise the limit for every profile.** RC10 and the proposed local stream
  profile end a chat within an hour. They would take on the longer risk and gain
  nothing.
- **Keep one hour.** The host would have to be online when the guest writes. That
  removes the reason for a public card.
- **Have the guest send a new KeyPackage every hour.** It would fill the card's
  mailbox and show its operator that someone is still waiting.
- **Allow 604,800 seconds plus the rounding.** Two apps could then disagree about
  the limit. One exact number is easier to test.
- **Limit only the time remaining.** ADR 0041 already rejected this, because a
  KeyPackage made to last a year would pass near its end.

# ADR 0040: Require a complete profile before claiming interoperability

Status: proposed, not in force

Date: 2026-12-25

## Context

The invitation, protected request and Welcome endpoint are specified byte
for byte. A client still needs four things that exist only in our source or
in a library default: the network link, the clock, the message body and
several MLS choices. The [open protocol profile](../specs/OPEN_PROTOCOL_PROFILE_V1.md#gaps)
lists each gap.

Two facts make copying the current terminal unsafe as a standard. Its wire
says local transport while the client uses Fast. Its admission time is fixed
in March 2030. A second client that copied both could work with ours in
the laboratory and still have no protocol for real use.

## Proposed decision

1. An interoperable profile is one closed, versioned set. It names the
   existing invitation, admission and MLS values plus a link, a message body,
   time rules and one reviewed choice for every open row in the
   [MLS table](../specs/OPEN_PROTOCOL_PROFILE_V1.md#mls-settings).
2. Each link gets its own transport value, including a stream between two
   local processes. Value 1 keeps meaning local memory and is never reused.
3. Each closed set gets its own application protocol value. That value stands
   for the message body, the MLS choices, the times and the limits together.
   Otherwise nothing would authenticate the last three. Value 1 keeps its
   current meaning, which defines no body.
4. Both clients use real time. Unknown time refuses. The rules state skew for
   the invitation, request, KeyPackage, mailbox and envelope separately.
5. Both clients authenticate the selected profile. An unknown or different
   value refuses before membership.
6. An operator can change only between sessions. A retry stays with the
   operator the session started with.

### First profile, for a laboratory experiment

The [local stream profile](../specs/LOCAL_STREAM_PROFILE_V1.md) is the first
proposed set: application 2 with transport 2, valid only together. Two
headless clients use it on one computer. It needs its own review, fixtures and
rejection tests before anyone adopts it. The main choices are:

| Choice | Reason | Cost |
| --- | --- | --- |
| A private local byte stream, no service | Tests two separate clients without choosing a network | Says nothing about Fast, relays or mailboxes |
| The host sends only the Welcome. Holding the stream is the right to deliver. | The endpoint secret never leaves the encrypted request | One attempt. No delivery after the stream ends. |
| The host approves by entering the guest's full 32-byte KeyPackage reference | Ties approval to one exact request | Too long for people to read aloud. The terminal code is unchanged. |
| One epoch, a hard end 30 minutes after the invitation is issued, and 1,024 messages per sender | Settles commit framing, update schedule, old epochs and resumption | No recovery if session state is copied during the session |
| A sequence number in every message body | The pinned library accepts gaps without reporting them | Up to three more bytes per message |
| One request per invitation, no retry or resume | Every failure has the same simple result | A new run needs a new invitation and handoff |

A network profile must choose its own values. It cannot reuse this pair.

The [in-memory experiment](../specs/LOCAL_STREAM_PROFILE_V1.md#in-memory-experiment-under-adr-0040)
allows explicit laboratory entry points and focused process tests of one
implementation in both roles. This leaves the decision proposed. Existing
(1,1) entry points, the terminal and durable stores must still refuse (2,2).
The experiment cannot substitute for independent clients or recovery tests.

A separate [guest](../../spikes/stream-guest/README.md), written from the
documents without the existing client's source, has completed the same script
with the unchanged host. A separate [host](../../spikes/stream-host/README.md),
also written from the documents, has completed it with the unchanged guest and
with that separate guest. Each covers one role only. All use the same MLS library,
provider and Ed25519 library, on one computer and with two fixed scripts. These runs
do not decide what counts as independent. This decision stays proposed, and
[#514](https://github.com/dills122/session-chat/issues/514) stays open.

The pair grants no storage right to the guest and identifies nobody. The shared
lifetime ceiling for all profiles is decided separately in
[ADR 0041](0041-cap-total-leafnode-lifetime.md).

## Consequences

- New values break compatibility on purpose. RC10 invitations would not open
  a session under a new profile, and nothing falls back to them.
- Shared contracts, compatibility fixtures and the [threat model](../THREAT_MODEL.md)
  change together when values are chosen.
- The terminal stays an experiment until it implements such a profile.
- [ADR 0015](0015-bind-transport-adapters-to-versioned-profiles.md) and
  [ADR 0038](0038-interactive-fast-terminal.md) are unchanged by this proposal.
- Interoperability still needs two independent implementations
  ([#514](https://github.com/dills122/session-chat/issues/514)).

## Alternatives considered

### Publish the terminal format as the standard

Fastest. It would freeze a private test frame, a fixed clock and a transport
value that says the wrong thing.

### Keep the values and explain them in prose

No wire change. Two peers still could not detect that they disagree, and an
older client would accept a network session labeled local.

### Echo the response endpoint beside the Welcome

The terminal does this. On a plain local stream it would show the deposit
secret to anyone reading the stream. The Welcome already names its recipient
in clear, so the guest can check that instead.

### Allow encrypted key updates in the first profile

Safer for long sessions. It also needs rules for commit order, old epochs and
failed updates. A short session avoids them and keeps the first test small.

### Negotiate each option separately

Flexible, but it creates combinations nobody has reviewed and more ways to
downgrade. A closed set is easier to test and refuse.

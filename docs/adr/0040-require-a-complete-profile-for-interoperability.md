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
2. A network profile gets its own transport value. Value 1 keeps meaning
   local memory and is never reused for Fast or any other network.
3. Each message body gets its own application protocol value. Value 1 keeps
   its current meaning, which defines no body.
4. Both clients use real time. Unknown time refuses. The rules state skew for
   the invitation, request, KeyPackage, mailbox and envelope separately.
5. Both clients authenticate the selected profile. An unknown or different
   value refuses before membership.
6. An operator can change only between sessions. A retry stays with the
   operator the session started with.

This proposal picks no values, link format, padding or commit framing. Each
needs its own review, fixtures and rejection tests.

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

### Negotiate each option separately

Flexible, but it creates combinations nobody has reviewed and more ways to
downgrade. A closed set is easier to test and refuse.

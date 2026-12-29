# ADR 0024: Use Iroh for the Fast online link

Status: accepted; bounded link, headless composition, and first connected
delivery-adapter slice implemented; Task 10 external-network evidence open; exception for
public cards proposed in [ADR 0043](0043-admit-a-guest-through-a-public-card.md), not in force

Date: 2026-09-04

Last reviewed: 2026-09-06

## Context

Carry the local two-terminal flow's canonical public objects across computers
without changing admission, MLS membership or durable state. Fast permits direct
or relay delivery without anonymity.

Iroh 1.1.0 authenticated QUIC peers by endpoint public key over direct sockets,
relay or both. N0 adds lookup and relay observers. Relays provide connectivity
only. The original review used these sources.

- <https://docs.rs/iroh/1.1.0/iroh/#connection-establishment>
- <https://docs.rs/iroh/1.1.0/iroh/#encryption>
- <https://docs.rs/iroh/1.1.0/iroh/#relay-servers>
- <https://docs.rs/iroh/1.1.0/iroh/endpoint/struct.RecvStream.html#method.read_exact>
- <https://docs.rs/iroh/1.1.0/iroh/endpoint/struct.Builder.html#method.alpns>

## Decision

The first ordered FastV1 IPC link pinned `iroh` 1.1.0 and Tokio separately.
Disable defaults. Enable only AWS-LC TLS and port mapping. At RC5
[Cargo.toml](../../Cargo.toml) pins Iroh 1.3.0.

- Require one dedicated ALPN and lowercase hexadecimal host endpoint ID. Connect
  only to the authenticated expected host. Host observes authenticated remote
  endpoint ID. Require separate Session Chat admission before membership.
- Prefix frames with fixed-width lengths. Reject zero and oversized frames
  before fallible allocation. Cap caller limits at 256 KiB. Retain canonical
  decoders.
- Require positive bounds up to five minutes. Share one checked absolute
  deadline across each operation's setup, frame I/O and graceful shutdown.
  Require peer acknowledgement of outbound bytes and clean inbound finish. Reset
  or connection failure supplies no receipt.
- Poison the ordered link on failed, timed-out or cancelled frames to prevent
  reuse after partial reads/writes.
- Create the durable invitation before acceptance. Transfer separately through
  an authenticated confidential channel within the bounded five-minute handoff
  before initial join timeout. Accept only bounded regular files. Begin the
  stream with HPKE-protected join. Never send the invitation to the first
  connector or publish it. Disclose scripted automatic approval of valid
  capability requests. Endpoint identity cannot identify the intended person.
- Use ephemeral headless endpoint keys. Reserve N0 for explicit Fast commands.
  Binding can contact relay, lookup, DNS and discovery services. Ignore N0 tests
  by default. Deterministic local direct-only tests disable relay and lookup.
  Never serve Private or automatically switch profiles.

**Task 10 connected adapter**

`EnvelopeDelivery` uses separate deposit, poll and acknowledgement capabilities,
versioned canonical CBOR, bounded volatile service and authenticated mailbox
cursor. FastV1-only manifest records ambient egress, declared background work,
in-process execution, coordinator retries and exact envelope, batch, count and
cursor limits. Memory and direct-loopback Iroh share one delivery case.

The operator harness issues a short-lived mailbox and one bounded canonical v2
handoff binding path policy and all three rights. Authorize each counted
operation before serving exactly the shared request count. ADR 0027 bounds
candidates before ownership and poisons interrupted client exchanges. Joiner
decodes and checks CLI mode before public network work, authenticates embedded
service endpoint and runs the shared case. Never treat this handoff as product
invitation, sender endpoint or provisioning contract.

`auto` permits direct or relay. `relay-only` removes direct IP transports while
retaining N0 relays and lookup. Both expose address-free initial/final classes
through Iroh's public path API. Both roles render the complete stable disclosure
before endpoint creation, covering direct peers, relay, lookup, DNS, NAT,
online-only operation and lack of anonymity.

No offline storage, durable cursors or acknowledgements, rotation, reconnect or
service-loss recovery.

## Security and privacy consequences

- Direct peers may learn addresses. Relays observe endpoint IDs, addresses,
  timing and volume without QUIC plaintext. Lookup and DNS observe
  publication/query metadata even in relay-only mode.
- Preserve HPKE, MLS and signature checks despite endpoint authentication.
  Peers, relays or networks can drop, delay, duplicate, replay, reorder across
  reconnects or refuse traffic.
- ADR 0027 bounds stray connections to 32 candidates in five minutes. Before
  peer commitment require exact invitation HPKE open or mailbox operation
  authority. Neither grants membership. Exhaustion and legitimate bearer abuse
  can deny service.
- Deadlines, wrong peers, noncanonical IDs, oversized declarations and reset
  before receipt fail closed without payload diagnostics. Ephemeral keys offer
  no durable identity, recovery or rollback protection.
- Operator handoff holders can deposit, receive and acknowledge until expiry.
  Require authenticated confidential transfer.

## Dependency-policy review

Scope checks to x86_64 Linux GNU, Apple Silicon macOS and x86_64 Windows MSVC.
Exclude WebAssembly-only dependencies without granting their licenses globally.

The 2026-09-05 Task 10 review retained four exact transitive exceptions for
unmodified `attohttpc 0.30.1` (MPL-2.0), `foldhash 0.2.0` (Zlib), `spez 0.1.2`
(BSD-2-Clause) and TLS root data `webpki-roots 1.0.9` (CDLA-Permissive-2.0).
Repository policy only, without general license exceptions or legal advice.

Original `paste 1.0.15` review was due 2026-12-04. [`deny.toml`](../../deny.toml)
records 2026-12-12 review under Iroh 1.3.0 and repins `webpki-roots` 1.0.12 for
RUSTSEC-2026-0381. Two unmaintained transitive exceptions lack safe upgrades or
protocol/crypto authority.

- RUSTSEC-2024-0436, Linux macro `paste 1.0.15` via netwatch and
  netlink-packet-core.
- RUSTSEC-2026-0543, Windows WMI timestamp parsing `chrono 0.4.45` via netwatch
  and wmi.

## Alternatives considered

### Ad hoc TCP framing

Rejected. New authentication and NAT design would delay cross-computer evidence.

### Treat the Iroh relay as an offline mailbox

Rejected. Encrypted forwarding lacks durable deposit, poll, acknowledgement,
cursor and rotation semantics.

### Put Iroh endpoint identity into MLS credentials

Rejected. Keep routing independent of admission and MLS membership.

## Follow-up gates

- Require bounded link, direct-only same-host tests, adapter rights and shared
  loopback case on Linux, macOS and Windows.
- Retain [two-computer scripted
  evidence](../evidence/sessionctl-net-2026-12-12.md) for protected join,
  Welcome, messaging, update, removal and subsequent rejection. Require
  [separate adapter runs](../evidence/transport-iroh-fast.md), observer evidence
  and packet captures before stronger claims.
- Require separate durable mailbox and lifecycle conformance before claiming
  offline delivery.
- `@dills122` must remove or re-review both advisory exceptions by 2027-03-12.
  Re-review all Iroh license exceptions whenever the graph changes.

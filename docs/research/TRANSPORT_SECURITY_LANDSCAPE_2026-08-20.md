# Transport and security technology landscape

Date: 2026-08-20

Status: retained research; recommendations are inputs to ADRs and roadmap
decisions, not dependency selections or product-security claims

Decision owner: Session Chat maintainers

## Decision question

How can Session Chat 2.0's `session-transport` support diverse networks without embedding
provider fields in envelopes or letting adapters weaken privacy?

## Scope and method

The review compared primary specifications, official documentation and
available security reviews. Criteria covered bounded opaque delivery, separate
rights, observers and operator diversity, offline/disruption behavior, Rust
desktop fit, maturity, operations and dependencies, failure/downgrade testing
and reversibility. Related work covers lookup, abuse, identity consistency,
software delivery and standardized post-quantum migration.

No candidate was installed or reproduced. Experiment priorities leave Phase 1
unchanged and authorize no production integration or security claims.

## Executive conclusion

Evaluate Iroh or equivalent for low-latency **Fast**, Tor/Arti for **Private
Interactive**, Katzenpost against Nym for delayed **Private Mixnet**, SMP
for asynchronous mailboxes and later Veilid/Reticulum for routed or off-grid
use. Expose observable semantics and enforce policy above adapters. A scalar
privacy rating cannot represent these profiles.

Prioritize OHTTP lookup, Privacy Pass deposit limits, transparent desktop
updates and monitorable receive-bundle history alongside transport work.

## Transport candidates

### Tor onion services through Arti

Tor onion services offer self-authenticating addresses, Tor-internal
end-to-end encryption, service-location hiding and outbound NAT traversal.
Modular Rust Arti supports hosting and access. Observers at both ends can
still correlate timing and volume.

The established public network suggests testing a separately named
low-latency onion mailbox after generic memory delivery. Apply ADR 0003,
without mixnet equivalence. Measure desktop resources, service lifecycle,
key storage, suspension, bootstrap, censorship and isolation controls.

Sources:

- [Tor onion-service overview](https://community.torproject.org/onion-services/overview/)
- [Tor traffic-correlation limitations](https://support.torproject.org/about-tor/security/attacks-on-onion-routing/)
- [Arti documentation](https://arti.torproject.org/)

### SimpleX Messaging Protocol

SMP uses persistent asynchronous one-way queues with separate sender and
recipient IDs and credentials, fixed 16 KiB blocks and two-router onion
forwarding through independent operators. SimpleX reports Trail of Bits
implementation (2022) and protocol (2024) reviews. The scheduled June 2026
assessment result was unverified.

Compare carrying canonical envelopes over SMP with independently implementing
deposit/receive/acknowledgement semantics. Avoid duplicating MLS with full
chat encryption. Resolve interoperability, block overhead, Rust/process
boundary, audit status and AGPL licensing before embedding code.

Sources:

- [SimpleX Messaging Protocol](https://github.com/simplex-chat/simplexmq/blob/stable/protocol/simplex-messaging.md)
- [SimpleX network architecture and threat model](https://github.com/simplex-chat/simplexmq/blob/stable/protocol/overview-tjr.md)
- [SimpleX security policy](https://github.com/simplex-chat/simplex-chat/security)

### Katzenpost

Sphinx-based continuous-time mixing offers client-selected delays, service
nodes and single-use reply blocks without reliable ordering or delivery.
Use as primary Phase 5 experiment for delay, loss, duplication, reordering,
polling, acknowledgement, outages and exhaustion.

Measure latency, public availability, operator diversity, entry linkability,
integration boundaries and cover budgets. A small realm network supports
failure tests only. Public privacy claims need deployment evidence.

Sources:

- [Katzenpost specifications](https://katzenpost.network/docs/specs/)
- [Katzenpost mixnet specification](https://katzenpost.network/docs/specs/pdf/mixnet.pdf)
- [Katzenpost administration guide](https://katzenpost.network/docs/admin_guide/)

### Nym

Nym combines independently operated nodes, cover traffic, Cosmos-based
Nyx and Rust/TypeScript integration. Its public anonymity set might exceed
a new private deployment's. Keep chain, credentials and token economics
outside protocol and membership trust.

Compare with Katzenpost under identical conformance tests. Investigate
Rust API stability, mailbox/reply semantics, authentication linkability,
latency distribution, availability, cost, governance and exact audit coverage.

Sources:

- [Nym network overview](https://nym.com/network)
- [Nym source organization](https://github.com/nymtech)
- [Nym security review](https://nym.com/nym-audit-report-draft-202109-3.pdf)

### Veilid

Veilid's beta-like Rust core offers encrypted DHT and public/private routing.
Its handbook cautions against production use. Test abstraction beyond relays
and mixnets at P2 after generic conformance. Independent review, Sybil and
route exposure, offline behavior, stability, realistic anonymity and
availability remain uncertain.

Sources:

- [Veilid developer handbook](https://gitlab.com/veilid/developer-book)
- [Veilid core](https://gitlab.com/veilid/veilid/-/blob/main/veilid-core/README.md)

### Reticulum and Briar-style disruption tolerance

Reticulum spans IP, packet radio, LoRa, serial and slow links. It documents
encrypted single-destination traffic, forward-secret links, multi-hop routing
and ordinary packets without source addresses. Briar synchronizes directly
via offline Bluetooth/Wi-Fi or online Tor without central content authority.

After Phase 1 study explicitly selected off-grid operation. Treat Briar as
prior art only. Forbid automatic Private fallback. Investigate Reticulum
protocol and implementation review, Rust support, shared-radio metadata,
regulation and fragmentation.

Sources:

- [Reticulum overview](https://reticulum.network/manual/whatis.html)
- [Reticulum network construction](https://reticulum.network/manual/networks.html)
- [Briar architecture](https://briarproject.org/how-it-works/)

## Cross-cutting security technologies

### OHTTP for private first-contact lookup

With non-collusion, the relay sees client address without HTTP plaintext.
The decrypting gateway lacks client address. Traffic analysis remains.
Keep the P1 spike and compare HTTPS, OHTTP and mixnet lookup with shared
observer matrices and packet captures.

Source: [RFC 9458](https://www.rfc-editor.org/rfc/rfc9458)

### Privacy Pass for anonymous bounded deposit authorization

Token unlinkability depends on roles, anonymity sets, uniform configuration
and separating issuance from redemption in time or network context. Test
one-use stamps alongside capabilities and strict TTL, object, queue and global
work limits.

Sources:

- [RFC 9576: Privacy Pass Architecture](https://www.rfc-editor.org/rfc/rfc9576)
- [RFC 9577: Privacy Pass HTTP Authentication](https://www.rfc-editor.org/rfc/rfc9577)
- [RFC 9578: Privacy Pass Issuance](https://www.rfc-editor.org/rfc/rfc9578)

### Key transparency

IETF KEYTRANS targeted publicly verifiable identity/key bindings and global
consistency. Architecture and protocol remained drafts. Preserve monotonic
generations, prior digests, auditor hooks and client monitoring. Avoid custom
transparency and wire dependencies on drafts.

Sources:

- [IETF KEYTRANS working group](https://datatracker.ietf.org/group/keytrans/)
- [KEYTRANS protocol draft](https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/)

### Secure updates and release transparency

The Update Framework targets arbitrary installation, rollback, freeze,
fast-forward and compromised signing keys. Sigstore logs signing events.
Sigsum offers smaller witness-oriented transparency.

Compromised updates bypass messaging protections. Before Phase 7 or desktop
security claims, evaluate offline or threshold keys, TUF root, targets,
snapshot and timestamp metadata, client rollback state and independently
witnessed releases.

Sources:

- [TUF overview](https://theupdateframework.io/docs/overview/)
- [TUF security model](https://theupdateframework.io/docs/security/)
- [Sigstore signing overview](https://docs.sigstore.dev/cosign/signing/overview/)
- [Sigsum documentation](https://github.com/sigsum/sigsum)

### Credential presentation and unlinkable proofs

Final OpenID for Verifiable Presentations 1.0 requires verifier- and
transaction-bound holder proofs against replay. Use OpenID4VP for future
wallets. Treat W3C BBS (Candidate Recommendation Draft) as experimental.
Selective disclosure alone cannot establish application unlinkability.

Sources:

- [OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html)
- [W3C BBS cryptosuite](https://www.w3.org/TR/vc-di-bbs/)

### Post-quantum hybrids

TLS 1.3 standardized hybrid ML-KEM/traditional agreement. PQ/hybrid MLS
suites and HPKE KEMs remained drafts, with experimental OpenMLS code points
and possible interoperability limits. Keep explicit suite IDs, downgrade
rejection and migration fixtures. Require stable, interoperable and reviewed
standards and implementations before changing Phase 1 MLS or making PQ claims.

Sources:

- [RFC 10024: PQ/T hybrid TLS groups](https://www.rfc-editor.org/rfc/rfc10024)
- [MLS ML-KEM ciphersuite draft](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/)
- [OpenMLS post-quantum experiment](https://blog.openmls.tech/posts/2024-04-11-pq-openmls/)

### PAKE-based manual pairing

SPAKE2 derives strong keys without disclosing shared passwords. Standardized
augmented PAKE OPAQUE avoids password-equivalent server storage and limits
post-compromise offline guessing within its model.

Reserve PAKE for future low-entropy human pairing or device linking. Bound
online attempts and retain high-entropy invitation capabilities.

Sources:

- [RFC 9382: SPAKE2](https://www.rfc-editor.org/rfc/rfc9382)
- [RFC 9807: OPAQUE](https://www.rfc-editor.org/rfc/rfc9807)

## Comparative recommendation

| Candidate | Metadata objective | Decentralization | Offline delivery | Maturity signal | Disposition |
| --- | --- | --- | --- | --- | --- |
| Iroh | Fast encrypted direct/relay delivery; no anonymity claim | Self-hostable relays | Requires separate mailbox | Rust-native project; exact production version remains a selection gate | Retain for Fast evaluation |
| Tor/Arti | Endpoint-IP hiding and censorship resistance; timing correlation remains | Large volunteer network | Requires mailbox/service availability | Long-lived network; official Rust implementation | High-priority experiment |
| SimpleX SMP | Queue unlinkability, fixed blocks, two-router separation | Independently operated routers | Native asynchronous queues | Published protocol and security reviews | High-priority spike |
| Katzenpost | Delayed mixing against stronger traffic analysis | Deployment-dependent | Service/mailbox integration required | Research-oriented implementation and specifications | Primary mixnet experiment |
| Nym | Public mixnet with cover traffic | Independent operators plus chain governance | Integration-dependent | Live network and reviewed components | Comparative mixnet benchmark |
| Veilid | Private routed P2P and DHT operations | Peer-to-peer | DHT-dependent | Project describes itself as beta-like | Watch/laboratory |
| Reticulum | Disruption-tolerant encrypted multi-hop networking | Community-operated nodes | Medium-dependent store/forward | Stable reference API; review evidence unknown | Future off-grid research |

The table records objectives, not proven guarantees. Every named profile still
requires an explicit adversary model, deployment description, conformance
evidence, and user-visible limitations.

## Rejected shortcuts

- Do not store invitations, membership state, or message traffic directly on a
  blockchain. Public persistence, linkability, cost, and deletion conflicts do
  not improve MLS security.
- Do not publish message or invitation ciphertext permanently to IPFS or an
  unscoped public DHT. Encryption does not remove enumeration, retention,
  access-pattern, and traffic-analysis concerns.
- Do not infer anonymity from decentralization. Operator diversity, route
  selection, cover traffic, timing, and client behavior remain decisive.
- Do not invent cryptographic packet splitting, mixing, onion routing, or
  post-quantum combiners.
- Do not allow automatic transport hopping. A deliberately named composite
  profile may use multiple paths only when every path satisfies that profile's
  contract and the composition is separately tested.

## Implications for the transport abstraction

The common contract must:

1. accept only canonical, bounded opaque envelope bytes and minimal delivery
   metadata;
2. preserve distinct deposit, receive, acknowledgement, and rotation rights;
3. expose unordered, duplicate-capable bounded attempts with no eventual-delivery
   guarantee as the portable baseline;
4. keep durable outbox truth in the owner-local transaction store while making
   adapter-independent expiry, deduplication, and retry policy coordinator-owned;
5. separate stable profile identifiers from local adapter/vendor identifiers;
6. bind an adapter to locally authorized profile requirements before I/O;
7. prohibit adapter-selected fallback and ambient network or mailbox authority;
8. expose typed, redacted, bounded errors and retry advice;
9. support network-broker or process-isolation enforcement for private modes;
10. provide a conformance harness shared by memory, Iroh, Tor, SimpleX,
    Katzenpost, Nym, and later experimental adapters; and
11. treat adapter capability declarations as configuration inputs, not proof of
    metadata privacy.

These implications are developed in
[`TRANSPORT_ABSTRACTION_V1.md`](../specs/TRANSPORT_ABSTRACTION_V1.md) and the
associated proposed ADR.

## Confidence, limitations, and evidence that would change the recommendation

High confidence in fail-closed profile binding. Medium confidence in ordering
without local tests. Documentation may omit caveats, audits may miss versions
or features and network size alone says little about Session Chat anonymity.
Mobile background behavior and detailed dependency/license review remain open.

Reject candidates exposing transport identity with bounded envelopes,
collapsing rights, permitting forbidden egress, lacking maintainable integration
or failing shared adverse-network or packet-capture tests. Prioritize current
independent audits, stable Rust APIs and reproducible deployment evidence.

## Next gate

First test generalized `session-transport` and deterministic memory controls.
Then probe Tor/Arti and SMP before comparing Katzenpost and Nym with a shared
simulator, observer matrix and packet-capture format.

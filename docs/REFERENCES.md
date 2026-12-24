# Reference ledger

External research snapshot from 2026-08-20. For current workspace versions
check [Cargo.toml](../Cargo.toml) and [Cargo.lock](../Cargo.lock).

This is a research starting point, not a dependency manifest. Standards and
project maturity must be rechecked when an implementation decision is made.

## Session cryptography

### Invitation signatures

- [RFC 8032: Edwards-Curve Digital Signature Algorithm](https://www.rfc-editor.org/rfc/rfc8032)
- [`ed25519-dalek` 3.0.0 documentation](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/)
- [`zeroize` 1.9.0 documentation](https://docs.rs/zeroize/1.9.0/zeroize/)

Relevance: ADR 0007 uses strict Ed25519 verification for invitation integrity,
an application-defined signature domain, invitation-scoped signing keys, and
zeroization of owned capability and temporary signing buffers.

Caveat: an embedded verifying key authenticates the descriptor against
mutation; it does not by itself identify the inviter or authenticate the
channel that delivered the invitation.

### Messaging Layer Security

- [RFC 9420: The Messaging Layer Security Protocol](https://www.rfc-editor.org/rfc/rfc9420)
- [RFC 9750: The Messaging Layer Security Architecture](https://www.rfc-editor.org/rfc/rfc9750)
- [`mls-rs` 0.56.0 tagged source](https://github.com/awslabs/mls-rs/tree/0.56.0)
- [`mls-rs` security notice and provider status](https://github.com/awslabs/mls-rs/tree/0.56.0#security-notice)
- [AWS-LC platform and safety documentation](https://github.com/aws/aws-lc)
- [OpenMLS 0.8.1 signed release](https://github.com/openmls/openmls/releases/tag/openmls-v0.8.1)
- [OpenMLS 0.8.1 immutable changelog](https://github.com/openmls/openmls/blob/openmls-v0.8.1/CHANGELOG.md#081-2026-02-13)
- [OpenMLS persistence documentation](https://book.openmls.tech/user_manual/persistence.html)
- [May 2026 OpenMLS audit notice](https://blog.phnx.im/openmls-independent-security-audit/)
- [SRLabs OpenMLS security assurance report](https://blog.openmls.tech/SRL-OpenMLS_security_assurance_assessment.pdf)

Relevance: MLS provides asynchronous group end-to-end encryption, membership
changes, forward secrecy, and post-compromise security. Its architecture
separates the Authentication Service from the Delivery Service, matching the
proposed identity/admission and transport split.

ADR 0012 selects `mls-rs` 0.56.0 and its AWS-LC 0.25.0 provider
(see ADR 0036 for the manifest patch). Capability admission implements
ADR 0009 binding. See the [comparison](research/MLS_IMPLEMENTATION_COMPARISON.md)
and ADR 0011's rejected [OpenMLS graph](research/OPENMLS_0_8_1_APPLICABILITY.md).
The [laboratory](evidence/phase1-closeout.md) demonstrates bounded atomic
transactions and process recovery. Concurrent Commits, broader migration,
independent review, physical faults and interoperability remain open.

### Pre-membership encryption

- [RFC 9180: Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180)
- [`mls-rs-core` 0.27.0 HPKE provider API](https://docs.rs/mls-rs-core/0.27.0/mls_rs_core/crypto/trait.CipherSuiteProvider.html)
- [`mls-rs-crypto-awslc` 0.25.0](https://docs.rs/mls-rs-crypto-awslc/0.25.0/mls_rs_crypto_awslc/)
- [`hpke` 0.14.1](https://docs.rs/crate/hpke/0.14.1)
- [`hpke-rs` advisories](https://rustsec.org/packages/hpke-rs.html)
- [RFC 6750: OAuth 2.0 Bearer Token Usage](https://www.rfc-editor.org/rfc/rfc6750.html)
- [RFC 8707: Resource Indicators for OAuth 2.0](https://www.rfc-editor.org/rfc/rfc8707.html)
- [RFC 4086: Randomness Requirements for Security](https://www.rfc-editor.org/rfc/rfc4086.html)

Relevance: HPKE supplies the accepted standard construction for the local
capability join request before the joiner is an MLS member.

Decision record: the
[HPKE join-request packet](research/HPKE_JOIN_REQUEST_PROFILE.md) recommends
RFC 9180 PSK mode with X25519/HKDF-SHA256/AES-128-GCM and the already pinned
AWS-LC provider boundary. The companion
[response-deposit and verifier-context packet](research/PHASE1_RESPONSE_DEPOSIT_AND_VERIFIER_CONTEXT.md)
supplies the closed local one-Welcome descriptor, invitation-key verifier
context, exact 21-field inner request, and right-specific analysis. Its bearer
token and resource-audience guidance uses RFC 6750 and RFC 8707 by analogy only;
it does not adopt OAuth. RFC 4086 supports the requirement that capabilities
come from a reviewed CSPRNG rather than merely having the right length. ADR 0014
and the [normative specification](specs/PROTECTED_CAPABILITY_JOIN_V1.md) accept
the local contract. The laboratory implements typed contexts, test vectors
and restartable replay. Hosted verifier context and production key lifecycle
remain open.

## Identity and credentials

### Verifiable Credentials

- [W3C Verifiable Credentials Data Model 2.0](https://www.w3.org/TR/vc-data-model-2.0/)
- [W3C Verifiable Credential Data Integrity 1.0](https://www.w3.org/TR/vc-data-integrity/)
- [W3C Data Integrity ECDSA Cryptosuites 1.0](https://www.w3.org/TR/vc-di-ecdsa/)
- [W3C Bitstring Status List 1.0](https://www.w3.org/TR/vc-bitstring-status-list/)

Status at review: VC Data Model 2.0 and the listed companion specifications
became W3C Recommendations on 2025-05-15.

Relevance: portable issuer/holder/verifier claims, data minimization, securing
mechanisms, and status information.

Caveat: the data model explicitly warns about identifier-, signature-,
metadata-, device-, validation-, and usage-based correlation. A verifiable
credential is not automatically an unlinkable credential.

### Decentralized identifiers

- [W3C Decentralized Identifiers 1.0](https://www.w3.org/TR/did-core/)
- [DID specification history](https://www.w3.org/standards/history/did-core/)

Status at review: DID 1.0 is a W3C Recommendation; DID 1.1 was on the Candidate
Recommendation track.

Relevance: subject-controlled key and service discovery where a use case
actually requires a DID.

Caveat: stable DIDs, verification methods, and service endpoints can be
correlating. Pairwise DIDs can help but do not help if their documents reuse
correlating material.

### Presentation protocol

- [OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html)
- [OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)

Status at review: both were OpenID Final Specifications.

Relevance: interoperable wallet-facing request, presentation, audience,
challenge, holder-binding, and credential-query behavior.

Open questions: wallet support on target platforms, initial credential format,
verifier identity, cross-device flow, and session-key binding.

### Unlinkable presentations

- [W3C Data Integrity BBS Cryptosuites 1.0](https://www.w3.org/TR/vc-di-bbs/)

Status at review: Candidate Recommendation Draft dated 2026-04-07, not a final
Recommendation.

Relevance: selective disclosure and unlinkable derived proofs.

Caveat: application, issuer, status, and network metadata can defeat
cryptographic unlinkability. The first Session Chat credential adapter should
not depend on BBS or claim unlinkability.

## GitHub admission

- [GitHub OAuth app best practices](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/best-practices-for-creating-an-oauth-app)
- [GitHub App authorization](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps)
- [GitHub commit signature verification](https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification)

Relevance: authorization-code and PKCE behavior, scope minimization, secure
token handling, and possible advanced bridge-free proofs.

Open questions: GitHub App versus OAuth App, desktop callback behavior, stable
subject claims, organization installation, minimum scopes, and bridge
attestation format.

## Client shell and crypto implementation

- [Tauri 2 deep linking](https://v2.tauri.app/plugin/deep-linking/)
- [Tauri security documentation](https://v2.tauri.app/security/)
- [Tauri Stronghold plugin](https://v2.tauri.app/plugin/stronghold/)
- [Apple Keychain accessibility and user-presence controls](https://developer.apple.com/documentation/security/restricting-keychain-item-accessibility)
- [Apple Secure Enclave key protection](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave)
- [Windows DPAPI `CryptProtectData`](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
- [Windows CNG key storage providers](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers)
- [freedesktop.org Secret Service locking](https://specifications.freedesktop.org/secret-service/latest/unlocking.html)
- [RFC 9106: Argon2](https://www.rfc-editor.org/rfc/rfc9106)
- [SQLCipher design](https://www.zetetic.net/sqlcipher/design/)
- [SQLCipher key-material guidance](https://www.zetetic.net/sqlcipher/database-key-material/)

Relevance: installed-client deep links, constrained native/webview boundary,
platform integration, user-presence-gated key wrapping, encrypted local stores,
and optional password-based recovery. MLS implementation evidence is tracked
above.

Open questions: desktop-shell and UI-framework selection, platform key storage,
Tauri command surface, encrypted-store selection, rollback-resistant atomicity,
recovery policy, and signed update design. Platform key stores do not expose one
uniform user-presence or backup guarantee, and neither Stronghold nor SQLCipher
is selected by citation alone.

## Portable realm packaging and discovery

- [Docker Compose production guidance](https://docs.docker.com/compose/how-tos/production/)
- [Docker Compose secrets](https://docs.docker.com/compose/how-tos/use-secrets/)
- [Docker Compose service health, restart, and read-only settings](https://docs.docker.com/reference/compose-file/services/)
- [OCI image specification](https://github.com/opencontainers/image-spec/blob/main/spec.md)
- [Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https)
- [RFC 8615: Well-Known URIs](https://www.rfc-editor.org/rfc/rfc8615)
- [PostgreSQL backup and restore](https://www.postgresql.org/docs/current/backup.html)
- [`pg_dump` portability and restore behavior](https://www.postgresql.org/docs/current/app-pgdump.html)

Relevance: a portable single-host deployment can use content-addressed images,
declarative services, scoped secret files, automatic TLS, stable discovery, and
tested database restore. These mechanisms do not make a hostname a realm trust
root, prove rollback resistance, or protect a host administrator from metadata.

Open questions: exact service graph and versions, realm descriptor schema,
offline-root custody, restore objectives, stale-snapshot rejection, active
session endpoint migration, and minimum supported host resources.

## Fast transport

- [Iroh documentation](https://docs.iroh.computer/)
- [Iroh relays](https://docs.iroh.computer/iroh-services/relays)

Relevance: encrypted QUIC connectivity, NAT traversal, direct paths, and relay
fallback.

Caveat: direct peers learn network addresses; relays and discovery services can
observe connection metadata. A relay is not automatically an offline mailbox.

[Connected FastV1](evidence/transport-iroh-fast.md) uses authenticated
endpoints. Evaluate production services, relay operation, mailbox separation
and project maturity separately.

## Mixnets and routed privacy transports

The dated comparison and evidence labels are retained in the
[transport and security technology landscape](research/TRANSPORT_SECURITY_LANDSCAPE_2026-08-20.md).

### Privacy partitioning and anonymous resource control

- [RFC 9458: Oblivious HTTP](https://www.rfc-editor.org/rfc/rfc9458)
- [RFC 9614: Partitioning as an Architecture for Privacy](https://www.rfc-editor.org/rfc/rfc9614)
- [RFC 9576: Privacy Pass Architecture](https://www.rfc-editor.org/rfc/rfc9576)
- [RFC 9577: Privacy Pass HTTP Authentication Scheme](https://www.rfc-editor.org/rfc/rfc9577)

Relevance: separating a client-facing relay from a request-decrypting gateway
can prevent one non-colluding service from learning both requester address and
target lookup. Privacy Pass is a candidate building block for bounded anonymous
deposits without stable sender accounts.

Caveat: collusion, low-volume traffic, padding differences, issuer metadata,
token timing, and distinct configurations can partition anonymity sets. These
standards do not remove the need for strict mailbox resource bounds.

Status note: the older IETF per-origin rate-limited token draft expired in
2024. Anonymous Rate-Limited Credential cryptography and Privacy Pass issuance
were active Working Group drafts when reviewed, while batched token issuance
had been submitted to the IESG for publication. None should be treated as a
finished anonymous per-sender quota solution for the first prototype.

- [Privacy Pass batched token draft](https://datatracker.ietf.org/doc/draft-ietf-privacypass-batched-tokens/)
- [Privacy Pass ARC protocol draft](https://datatracker.ietf.org/doc/draft-ietf-privacypass-arc-protocol/)
- [Privacy Pass ARC cryptography draft](https://datatracker.ietf.org/doc/draft-ietf-privacypass-arc-crypto/)
- [Expired rate-limited token draft](https://datatracker.ietf.org/doc/draft-ietf-privacypass-rate-limit-tokens/)

### Key transparency

- [IETF KEYTRANS architecture draft](https://datatracker.ietf.org/doc/draft-ietf-keytrans-architecture/)
- [IETF KEYTRANS protocol draft](https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/)

Relevance: a receive-bundle directory can otherwise associate an
attacker-controlled public key with a recipient address or show different key
histories to different senders. Key transparency is designed to make such
modification and forked views detectable while supporting targeted lookup.

Status at review: both were active Internet-Drafts, not final RFCs. The v2
prototype should preserve monotonic bundle generations, prior-bundle digests,
and monitoring hooks but must not invent a custom transparency protocol or
claim mature KEYTRANS protection.

### Oblivious pseudorandom functions

- [RFC 9497: Oblivious Pseudorandom Functions](https://www.rfc-editor.org/rfc/rfc9497)

Relevance: VOPRFs are a building block for privacy-preserving protocols in
which a server does not learn a client's input.

Caveat: using a VOPRF on an address is not by itself a complete private
directory, private information retrieval system, enumeration defense, or
authenticated receive-bundle protocol.

### Katzenpost

- [Katzenpost specifications](https://katzenpost.network/docs/specs/)
- [Katzenpost mix network specification](https://katzenpost.network/docs/specs/pdf/mixnet.pdf)
- [Katzenpost administration guide](https://katzenpost.network/docs/admin_guide/)

Relevance: Sphinx/Loopix-style mixnet substrate, SURBs, service nodes, and a
metadata-sensitive transport experiment.

Caveat: the transport is neither reliable nor in order and is not itself a
user-facing messaging system. Privacy also depends on topology, traffic,
padding, cover traffic, delays, providers, and operator diversity.

Open questions: client/service API, public versus realm networks, interactive
latency, polling, acknowledgements, cover traffic, mobile constraints, and
credible anonymity sets.

### Veilid

- [Veilid project](https://veilid.com/)
- [Veilid developer documentation](https://veilid.gitlab.io/veilid/)

Relevance: possible later experiment with privacy-oriented routed P2P and DHT
operations.

Open questions: maturity, security review, metadata threat model, offline
delivery, interoperability, and operational fit. It is not selected as the v2
foundation.

### Tor and Arti

- [Tor onion-service overview](https://community.torproject.org/onion-services/overview/)
- [Tor traffic-correlation limitations](https://support.torproject.org/about-tor/security/attacks-on-onion-routing/)
- [Arti documentation](https://arti.torproject.org/)

Relevance: a separately named low-latency Private Interactive experiment with
self-authenticating onion-service endpoints and an official Rust integration
boundary.

Caveat: Tor is a low-latency onion-routing network, not a mixnet. An observer
that sees both ends may correlate timing and volume. It must not be an automatic
fallback from a mixnet profile.

### SimpleX Messaging Protocol

- [SimpleX Messaging Protocol](https://github.com/simplex-chat/simplexmq/blob/stable/protocol/simplex-messaging.md)
- [SimpleX network architecture and threat model](https://github.com/simplex-chat/simplexmq/blob/stable/protocol/overview-tjr.md)
- [SimpleX security policy and review history](https://github.com/simplex-chat/simplex-chat/security)

Relevance: asynchronous unidirectional queues, separate sender and recipient
identifiers and credentials, fixed-size transport blocks, queue rotation, and
two-router forwarding are close prior art for ADR 0010 mailbox rights.

Caveat: Session Chat must not import SimpleX chat membership or encryption over
MLS. Exact revision, assessment applicability, integration boundary, and AGPL
implications require review before code reuse.

### Nym

- [Nym network overview](https://nym.com/network)
- [Nym source organization](https://github.com/nymtech)
- [Nym security review](https://nym.com/nym-audit-report-draft-202109-3.pdf)

Relevance: comparative public mixnet experiment with independently operated
nodes, cover traffic, and application integration paths.

Caveat: the Nyx chain, credentials, and token economics are additional
dependencies and do not become Session Chat admission, membership, or message
authority.

### Reticulum and disruption-tolerant prior art

- [Reticulum overview](https://reticulum.network/manual/whatis.html)
- [Reticulum network construction](https://reticulum.network/manual/networks.html)
- [Briar architecture](https://briarproject.org/how-it-works/)

Relevance: possible later off-grid profile over local, radio, or intermittent
links and design evidence for explicit rather than automatic path changes.

Open questions: independent review, shared-medium metadata, fragmentation,
Rust integration, regulatory constraints, and supported store-and-forward
semantics.

## Secure software delivery

- [The Update Framework overview](https://theupdateframework.io/docs/overview/)
- [The Update Framework security model](https://theupdateframework.io/docs/security/)
- [Sigstore signing overview](https://docs.sigstore.dev/cosign/signing/overview/)
- [Sigsum documentation](https://github.com/sigsum/sigsum)

Relevance: protect desktop update authenticity and freshness against signing-key
compromise, rollback, freeze, and fast-forward attacks, while making release
signing observable or independently witnessed.

Open questions: Tauri integration, offline/threshold key ceremonies, client
rollback state, witness policy, privacy of public signing identity, and
reproducible artifact evidence.

## Cryptographic migration and pairing

- [RFC 10024: PQ/T hybrid TLS groups](https://www.rfc-editor.org/rfc/rfc10024)
- [MLS ML-KEM ciphersuite draft](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/)
- [OpenMLS post-quantum experiment](https://blog.openmls.tech/posts/2024-04-11-pq-openmls/)
- [RFC 9382: SPAKE2](https://www.rfc-editor.org/rfc/rfc9382)
- [RFC 9807: OPAQUE](https://www.rfc-editor.org/rfc/rfc9807)

Relevance: preserve suite agility for later hybrid post-quantum migration and
consider a standardized PAKE only if a future manual-pairing mode intentionally
uses a low-entropy shared code.

Caveat: the Phase 1 MLS suite remains pinned by ADR 0012. Draft PQ MLS/HPKE
mechanisms and experimental code points are not a product claim. PAKE does not
replace high-entropy invitation capabilities and still requires strict online
attempt limits.

## Comparative systems

- [SimpleX Chat](https://simplex.chat/)
- [Signal specifications](https://signal.org/docs/)
- [Matrix specifications](https://spec.matrix.org/)
- [Cwtch documentation](https://docs.cwtch.im/)
- [Session documentation](https://docs.getsession.org/)

These systems should be studied for invitation semantics, asynchronous
delivery, metadata threat models, group state, recovery, self-hosting, abuse
resistance, and failure behavior. Their existence does not establish that a
specific design is suitable for Session Chat.

## Research hygiene

For every implementation decision:

1. Recheck the primary source and current specification status.
2. Record the exact library/version or protocol profile evaluated.
3. Distinguish standardized behavior from project-specific extensions.
4. Record security-review results and unresolved assumptions.
5. Add testable acceptance criteria, not only a technology name.
6. Update the relevant ADR when the decision changes a foundational boundary.

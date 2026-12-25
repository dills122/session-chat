# What Session Chat should build for people facing targeted surveillance

2026-12-25 · Product and architecture recommendation for Session Chat maintainers
at `d91d57f`. No change to the [roadmap](../ROADMAP_V2.md), threat model or
release claims. **Use synthetic conversations only.** The current terminal
is an experimental Fast client.

## Decision in brief

Build a way for **two people to have one bounded text conversation without
having to become permanent contacts**. Each person should be able to tell
who has been authenticated, what the other side learns, which operators
observe contact and what remains afterwards. An organization should be able
to run one service without acquiring authority over every conversation.

Start with **follow-up after a trusted introduction**. For example, a reporter
and a source who already have a suitable introduction want to clarify a fact
without exchanging personal numbers. A researcher and a maintainer may want
the same experience. Test with stand-ins and invented cases. For an existing
relationship that works well in another messenger, the case for switching
is weak. Find out whether people actually value the bounded relationship.

The most important change to our [earlier recommendation](FIRST_CONTACT_ROADMAP_REVIEW.md)
is **which side must prove identity first**. A public GitHub collaboration
can require the guest to prove account control. In source protection, the
source may need evidence about the recipient while revealing no account.
Keep GitHub as the second provider in Phase 2. Add a separate recipient
verification case to the [headless plan](../plans/FIRST_CONTACT_VALIDATION.md)
and defer client design.

| Read next | Decision it supports |
| --- | --- |
| [User needs and source protection](HIGH_RISK_USER_NEEDS.md) | When a conversation helps and when a specialist intake service is safer |
| [Messaging architectures](PRIVATE_MESSENGER_ARCHITECTURES.md) | Which patterns transfer to a short-lived, two-person protocol |
| [Independent trust services](INDEPENDENT_TRUST_SERVICES.md) | Which services to split and what their operators can still learn |
| [Build and evaluation plan](HIGH_RISK_BUILD_PLAN.md) | What to prototype, implement, stop and test before expanding scope |

## Who needs what?

These are hypotheses for participatory research. The evidence spans different
populations and years. No interviews with Session Chat users have taken place
as part of this work.

| People | Job to test | First design consequence | When to decline the use case |
| --- | --- | --- | --- |
| Investigative journalists and sources | Confirm the intended desk or journalist, then discuss a lead | Evidence about the recipient must be visible to the source before disclosure. Allow a fresh, account-free source identity. | A shared newsroom queue or journalist handoff would add readers without consent. |
| Whistleblowers | Understand the recipient, return path, retention and consequences of losing access | Distinguish a temporary conversation from an official report. Name the responsible recipient and show if a response is pending. | A filing receipt, protected case record, document submission or guaranteed future response is required. |
| Human rights defenders | Check in with one trusted contact on a shared or intermittently available device | Local language, keyboard access, content-free notifications, explicit lock, bounded delayed delivery and a clear lost-contact state. | Device compromise, confiscation or organizational monitoring makes the endpoint unsafe. |
| People under restrictive governments | Understand what the network can observe and whether delivery will work | Show profile and availability before network use. Budget bandwidth. Demonstrate outages without silently switching networks. | Installation or mere service contact creates unacceptable exposure. No promise of access through a shutdown. |
| Security researchers and maintainers | Authenticate the designated contact for a time-limited clarification | Respect the project's published reporting policy. Keep GitHub proof optional for a reporter who needs separation. | Coordinated disclosure needs an authoritative record, evidence retention or multiple parties. |
| Privacy enthusiasts and people distrustful of centralized operators | Audit the client, choose services and leave a provider | Publish protocol fixtures, signed build provenance, operator disclosures and a tested migration path. Offer a directory-free option. | The user needs anonymity against colluding operators or a global observer without deployment evidence. |
| Organizations handling sensitive work | Limit a discussion to two approved endpoints under visible policy | Pin trusted roles and enforce minimum protection locally. Show the guest any identifying requirement in advance. | Mandatory transcript capture, invisible supervision, central key escrow or legal archival contradicts the proposed mode. |

There is evidence for the tensions in this table. [The Guardian](https://www.theguardian.com/tips)
offers multiple contact methods and conditions its app recommendation on
whether using it is safe. [Amnesty International's Security Lab](https://securitylab.amnesty.org/latest/2025/03/serbia-birn-journalists-targeted-with-pegasus-spyware/)
documented targeting of journalists' phones. [OONI measurements](https://ooni.org/post/2025-turkiye-throttling-social-media/)
found several messaging services affected during the same disruption in
Türkiye. A desktop-only plan may exclude people who rely on a shared phone.
Measure device access before treating a desktop trial as representative.

## Where the product should compete

The ranking reflects fit with two-party text, minimal identity, informed
admission, independent operation and evidence we could realistically collect.
It does not rank the security of other products.

| Order | Product direction | Why | What would change the order |
| --- | --- | --- | --- |
| 1 | Invitation-only follow-up with explicit device approval | Exercises the existing core. No directory or persistent account required. A private introduction is still necessary. | If participants stay in their original channel, prioritize the next workflow. |
| 2 | Recipient-authenticated conversation with a pseudonymous guest | Distinctive need across journalism, advocacy and disclosure. Avoids asking the vulnerable participant to identify themselves. | Move first if people can independently establish a trusted recipient and the first connection meets their exposure limits. |
| 3 | Account-targeted invitation | Useful for contacting a known public collaborator. Tests provider independence. | Prefer for developer outreach where linking to the account is wanted. Exclude it from workflows requiring separation from that account. |
| 4 | Optional hosted, delayed invitations and replies | Solves missed meetings and removes the external handoff for enrolled recipients. Adds presence, storage, abuse and restore risks. | Advance if missed overlap dominates failed trials and durable client custody is ready. |
| 5 | Open-ended anonymous tip intake | Needs specialist operations, abuse handling, endpoint protections and a credible population sharing the same traffic patterns. | Reconsider only with a partner, independent threat model and specific gaps in available tools. |

### What to borrow and what to leave to others

- [SecureDrop](https://docs.securedrop.org/en/stable/what_is_securedrop.html)
  and [CoverDrop](https://www.coverdrop.org/) address difficult first contact.
  CoverDrop draws on the surrounding news app's readers. A dedicated chat
  installation or a five-person self-hosted instance cannot inherit that
  population. Do not market a chat mailbox as a replacement.
- [OnionShare Chat](https://docs.onionshare.org/2.7/en/features.html) lets a
  host serve a temporary room to browser guests. Each participant's onion
  connection ends at the host's server. Borrow the short lifecycle. Keep
  Session Chat message protection between admitted clients even when a third
  party hosts delivery. [Ricochet Refresh](https://www.ricochetrefresh.net/)
  illustrates the alternative of connecting services on user devices.
- [Signal requests](https://signal.org/blog/message-requests/) and
  [SimpleX invitations](https://simplex.chat/docs/guide/making-connections.html)
  are useful interaction models. Keep pending requests free of arbitrary chat
  text, profile media and unsolicited files. An address may be reusable,
  but a membership decision must apply to one exact request.
- [GitHub private reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)
  already supports a continuing advisory process where enabled. Respect
  [published security contacts](https://www.rfc-editor.org/rfc/rfc9116.html)
  and the [coordination process](https://certcc.github.io/CERT-Guide-to-CVD/print_page/).
  Test a short discussion alongside those systems. Keep disclosure records
  where the parties have agreed to manage them.

## Design the conversation from both ends

### A private introduction

The host creates a short-lived invitation. The guest opens it locally and
sees the session lifetime, network exposure and available evidence about
the host. The guest must choose to request access. The host compares the
request with the intended guest through a trusted path before deciding.
In person, both can do this side by side. A code is not a second secret.
Do not add the code to the invitation. A matched request does not certify
the legal identity of either participant.

Preserve the [terminal comparison rule](../adr/0038-interactive-fast-terminal.md#host-approval).
The client cannot observe whether a person compared codes. If a known guest
is essential and the trusted check is unavailable, stop. A public handle on
an account is a different kind of evidence.

### A verified recipient without requiring a named source

This is a **new research proposal**, separate from the existing guest proof.
Prototype the following sequence without connecting to a live directory.

1. The source selects an expected recipient from a channel they already
   trust. A profile, key and “verified” label supplied together by one
   unfamiliar link cannot establish that expectation.
2. The client checks a current binding between that recipient, the intended
   role, the realm and this invitation's host key. Specify who made the
   assertion, what they checked, how to handle reassignment and when it
   expires. A receiving-address attestation alone cannot confer membership
   or prove the identity of the live host.
3. Show what has been checked **before** requesting anything from the peer.
   If checking freshness itself requires a network lookup, first explain
   what it reveals and enforce the chosen profile. If required evidence
   is missing, stale or inconsistent, stop.
4. The guest uses fresh session keys. Their request must disclose no stable
   source identity to an issuer, host or mailbox under this policy. A
   verified recipient has no general right to query a directory of sources.
   The host sees an unnamed requester and must explicitly approve that exact
   device. First contact without an existing capability needs a separately
   reviewed, bounded admission method. Never publish the present bearer file.
5. Any later transfer to another staff member requires a new decision.
   A desk credential authenticates a role only. It cannot promise that a
   particular reporter is reading.

Sample **future fixture** for the source, with a fictional desk:

> **North Desk** · Organization key matches the one you chose.
>
> The organization selected the recipient. You haven't checked an individual reporter.
>
> No account is required from you. The selected network may reveal your address.
>
> **Cancel** · **Review connection details**

If the source requires address protection and the only route is Fast, show
**Unavailable** and explain why before any connection attempt.

There is useful prior art in the [SOAP study](https://www.usenix.org/conference/usenixsecurity24/presentation/linker)
and a [2024 adversarial usability study](https://www.usenix.org/conference/soups2024/presentation/haring)
where volunteers playing whistleblowers verified journalists. The latter
reported different outcomes after an interface change in small cohorts.
Test the decision under misleading conditions. Neither study validates our
proposed use of a bridge or justifies adopting a new protocol.

## How the pieces fit

```text
           Host client                                      Guest client
     local policy and vault                            local policy and vault
      approval and MLS                                  evidence checks and MLS
              |                                                  |
              +---- one confidential invitation or a future -----+
              |     separately authenticated public descriptor    |
              |                                                  |
              +---- protected request and encrypted Welcome ------+
              |        opaque delivery, scoped rights             |
              +-------- MLS application messages ----------------+

Optional services, each with a separate authority
  Attestor          signs a scoped statement about an address or account
  Directory         returns the receiving bundle for an enrolled recipient
  Invitation inbox  accepts a bounded sealed invitation
  Rendezvous        moves encrypted join, Welcome and message envelopes
  Relay             carries traffic within the selected network profile
  Realm operator    publishes allowed services and policy
```

The simplest deployment skips the directory and the post office. An
organization can run several services on one host for convenience. Show
that as one administrative domain. In the [draft bundle](../spikes/SEALED_INVITATION_PROVIDER_PROTOCOL.md)
the address binding and mailbox deposit identifier coexist. Anyone with that
mapping and mailbox logs could connect an identity to traffic. If public
lookup returns that bundle, the mailbox operator could perform the lookup
itself. Separate names or containers do not remove that exposure.
[OHTTP](https://www.rfc-editor.org/rfc/rfc9458.html)
splits who observes the requester and the query under its deployment
assumptions. It cannot hide data the query itself supplies to the gateway.

Support **open protocols with reviewed local adapters**. Publish canonical
fixtures, interoperability tests and a disclosure of operator roles. The
client chooses compatible services under local policy. A realm cannot
install code, change a live session's route, release a key, authorize a
member or silently lower the other participant's minimums.

### Choose guarantees, not a security slider

| User requirement | Engineering consequence | Residual limitation |
| --- | --- | --- |
| No account | Provider-free invitation path with no external identity lookup | A network observer or invitation channel can still associate people. |
| No direct connection to the peer | Evaluate a separately enforced relay-only profile end to end | A relay, resolver or discovery service can still observe endpoints. The current adapter test is insufficient. |
| Protect network addresses from peers with interactive delivery | Evaluate an isolated Tor/Arti mailbox with suppressed out-of-profile traffic | [Tor documents timing correlation](https://support.torproject.org/about-tor/security/attacks-on-onion-routing/). An observer may recognize use of the network. |
| Reduce timing correlation | Compare delayed, padded [Katzenpost](https://katzenpost.network/docs/specs/mixnet/) and [Nym](https://nym.com/mixnet) experiments on one trace | Cover bandwidth, delay, operator independence and deployment size matter. No general anonymity claim. |
| Minimize retained data | Distinguish local history, recovery state, queue retention and copies held by peers | Device compromise, screenshots, backups and stale state remain separate risks. |

Keep one-tap defaults for ordinary users. Explain a choice in terms of its
consequence, such as “The other person may see your network address.”
Offer technical details on demand. An authenticated policy mismatch stops
before contact. No fallback to a different service class on timeout.

## What would make us change course?

If a trusted existing channel wins every meaningful follow-up task, narrow
the product to authenticated introductions and interoperable service hosting.
If participants cannot trust the destination before disclosure, stop that
workflow. If installation creates unacceptable exposure, partner with an
established intake system or revisit delivery after a separate review. If
the required confidentiality, accessibility or operational support is
unavailable, leave the profile disabled.

**Confidence.** High for the distinction between the documented systems and
the current laboratory. Moderate for the proposed component boundaries. Low
for user demand, safe defaults and performance until tested with representative
participants and independent reviewers. The appendices distinguish documented
behavior, observations and proposals. No competitors were deployed or audited.

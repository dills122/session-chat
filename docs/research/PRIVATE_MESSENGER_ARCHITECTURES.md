# What privacy-focused messengers teach us about two-person delivery

Research for Session Chat maintainers · 2026-12-25 · Baseline `d91d57f`

**Decision question.** Which design choices let two people hold a temporary
conversation without creating a lasting address, relying on one trusted
operator or mistaking encryption for anonymity?

**Recommendation.** Preserve the [four separate responsibilities](../adr/0001-separate-security-layers.md)
and start with a short-lived, opaque mailbox per direction for an admitted
pair. Use a separate, optional receiving address for people who want to be
reachable again. Test offline reliability before considering replication.
Test network privacy independently of both. Prefer a smaller set of
configurations with known observers and failure behavior over offering
every possible combination of transports and services.

This appendix extends the [first-contact review](FIRST_CONTACT_AND_INVITATIONS.md)
through delivery, locking, recovery and operation. The descriptions below
draw on product manuals, design notes, published reviews and research papers.
Each **Design implication** is a proposal. None of these systems was
installed, audited or benchmarked here. The repository index lagged the
checkout, so the project contracts were read directly.

## Five distinct answers to where a message waits

| System and scope | What makes the recipient reachable | Where a message can wait | Main cost for a temporary conversation |
| --- | --- | --- | --- |
| SimpleX direct chat | Separate queue addresses per connection | Recipient-selected messaging relay | Queue and connection activity remain observable to parts of the network |
| Signal messaging | An account, optionally discovered by username | Signal service queue for each device | Established account infrastructure and possible contact linkage |
| Briar private messages | Mutually added contact | A peer or an optional dedicated Mailbox device | Background availability, device and power requirements |
| Cwtch peer-to-peer chat | A profile onion address | Both parties need to be online for the direct exchange | A known address can reveal when its owner is reachable |
| Session messenger direct messages | A reusable pseudonymous Account ID | A subset of storage nodes assigned to that ID | Correlation under a stable destination and management of multiple copies |

### SimpleX · Give each connection its own delivery addresses

[SimpleX uses unidirectional queues](https://simplex.chat/docs/simplex.html).
Its [glossary](https://simplex.chat/docs/glossary.html) distinguishes sender,
recipient and notification subscriber identifiers and credentials. The
[connection guide](https://simplex.chat/docs/guide/making-connections.html)
allows a reusable contact address to be replaced after spam while retaining
established connections. A one-time invitation can still reach the wrong
person first.

The [private routing design](https://simplex.chat/blog/20240604-simplex-chat-v5.8-private-message-routing-chat-themes.html)
lets the sender select a forwarding relay and the receiver select the
destination relay. The first can see the sender's connection while the second
handles the destination queue. The [operator policy](https://simplex.chat/privacy/)
describes a preference for different operators, preset message retention
until delivery or 21 days, and a separate dependency for instant iOS push.
Self-hosting a queue alone says little about notification infrastructure.
Common ownership, a shared network observer or timing can undermine isolation.

The [database guide](https://simplex.chat/docs/guide/privacy-security.html)
documents an important desktop distinction. Skipping a custom passphrase
leaves the generated passphrase in plaintext app settings. Compare what an
observer with the settings and database together can access. The project
[describes the 2026 review scope](https://simplex.chat/blog/20261121-simplex-chat-security-audit-trail-of-bits-security-process.html)
across apps, storage and networking. [Trail of Bits lists the report](https://github.com/trailofbits/publications/blob/master/reviews/2026-11-simpleXchat-securityreview.pdf).
That review does not extend to a future Session Chat adapter or deployment.

**Design implication.** Borrow queue separation, address revocation and
operator visibility. Preserve our [distinct deposit, receive, acknowledgement
and rotation rights](../adr/0010-use-right-specific-mailbox-capabilities.md).
Compare SimpleX Messaging Protocol carriage with an independent mailbox using
the same opaque workload. Reject an integration requiring broad credentials,
new member identities or an unreviewed dependence on provider availability.

### Signal · Distinguish what the service sees from what it retains

[Username discovery](https://support.signal.org/hc/en-us/articles/6712070553754-Phone-Number-Privacy-and-Usernames)
lets a person start a chat without giving a new contact their number.
Registration still uses a number. A prior conversation by phone can merge
with the username conversation and reveal the relationship. For someone
working under different names, that merge can matter more than the username.

Signal's [sealed sender design](https://signal.org/blog/sealed-sender/)
describes concealing the sender in the delivery envelope while routing to
the intended recipient. The design explicitly leaves IP and timing correlation
as separate concerns. Signal also describes [request thresholds and challenges](https://signal.org/blog/keeping-spam-off-signal/)
to reduce spam. In one [published 2026 disclosure](https://signal.org/bigbrother/district-of-columbia-2/)
it reported giving the creation timestamp and last connection date for the
one matching account. This demonstrates what was returned in that case.
It cannot establish what a live traffic observer could learn.

[Independent device queues](https://support.signal.org/hc/en-us/articles/5532268300186-Disappearing-Messages-with-a-Linked-Device)
illustrate a subtle trade-off. Selectively clearing timed messages on other
devices could tell the service when they were read or which device read
them. [Mobile screen lock](https://support.signal.org/hc/en-us/articles/360007059572-Screen-Lock)
controls app access. [Optional encrypted backup](https://support.signal.org/hc/en-us/articles/9708267671322-Signal-Secure-Backups)
has a separate recovery key and excludes some short-lived content.

**Design implication.** Never merge temporary sessions because a provider
subject matches. Keep mailbox acknowledgement independent of opening or
reading a chat. Compare timing traces for read, unread, locked and expired
states. Show recovery, screen lock and key availability as distinct facts.
Test what an operator can return from its actual retained data.

### Briar · Make offline availability an explicit responsibility

[Briar](https://briarproject.org/how-it-works/) synchronizes between devices
over Tor and supports local communications through Bluetooth and Wi-Fi.
Its threat model assumes more limited observation of short-range links.
The [manual](https://briarproject.org/manual/) describes reciprocal remote
links, mutual QR scans and introductions. Account material lives locally.
Losing the password or uninstalling can mean losing the account.

An [optional Mailbox](https://briarproject.org/news/2023-briar-mailbox-released/)
on a spare Android device accepts encrypted messages while the primary client
is away. That device needs power and connectivity. The [2017 Cure53 review](https://briarproject.org/raw/BRP-01-report.pdf)
predates the Mailbox release. In [July 2026](https://briarproject.org/news/2026-maintenance-mode/)
Briar announced maintenance mode and described costs including battery use,
background reliability, contact setup, offline UX and limited project funding.

**Design implication.** Give a self-hosted operator a concrete duty and
failure budget. Measure how many invitations survive laptop sleep, software
updates, mailbox outages and missed polling windows. Show a missed delivery
as pending or expired. Keep nearby radio synchronization a separate experiment
with explicit consent. Budget for maintaining the adapters we release.

### Cwtch · Presence itself can be sensitive

Cwtch's [direct chat](https://docs.cwtch.im/docs/chat/introduction/) connects
two online profiles using Tor onion services. Its [server documentation](https://docs.cwtch.im/docs/servers/introduction/)
describes a different arrangement for asynchronous group communication.
The [network threat notes](https://docs.cwtch.im/security/components/connectivity/tornetwork/)
explain that a known profile address can reveal online periods. Outbound-only
startup reduces exposure to strangers but cannot connect two parties both
waiting for the other to accept inbound connections. [Profile creation](https://docs.cwtch.im/docs/profiles/create-a-profile/)
distinguishes password-protected profiles from those accessible to anyone
with device access.

**Design implication.** For a proposed low-latency private profile, test
what a previous contact can infer after expiry. Keep personal online status
off the default surface. Treat a profile where neither party can receive
as unavailable. A direct Fast connection would change the exposure.

### Session messenger · Replication extends the state that needs governing

[Session](https://sessionapp.zendesk.com/hc/en-us/articles/4439026470169-How-does-Session-protect-my-identity)
requires neither phone nor email. People share a reusable
[Account ID or QR](https://sessionapp.zendesk.com/hc/en-us/articles/4439092554649-How-do-I-add-a-contact-on-Session)
and can decline [new message requests](https://sessionapp.zendesk.com/hc/en-us/articles/9347841807897-How-do-I-find-my-message-requests).
Its [routing description](https://github.com/session-foundation/session-docs/blob/main/session-network/session-protocol/onion-requests-and-message-routing.md)
maps the recipient's Account ID to a swarm of nodes. The sender uses onion
requests and the swarm replicates the message for polling.

The [desktop development documentation](https://github.com/session-foundation/session-desktop/blob/dev/ARCHITECTURE.md)
lists a default 14-day lifetime for direct messages and 30 days for some
configuration records. These are distinct from [account restoration](https://sessionapp.zendesk.com/hc/en-us/articles/4439010996505-What-is-a-recovery-password)
and endpoint history. The branch is mutable. [Quarkslab's 2021 review](https://blog.quarkslab.com/audit-of-session-secure-messaging-application.html)
describes protocol changes during the assessment, so its client findings
cannot establish the current swarm deployment's behavior.

**Design implication.** A pseudonym used repeatedly can tie conversations
together. Keep a directory address optional and outside session delivery.
Consider replicating ciphertext only after defining expiry, stale replica
handling, storage amplification bounds and a test for restored old state.
Every additional copy adds a retention obligation and may expose activity
to another observer.

## What privacy at scale costs

Research prototypes measure different tasks and make different trust
assumptions. These figures illustrate what to measure. They are not forecasts
for our deployment, user counts of live services or head-to-head rankings.

| Published system | Workload and result | Question for Session Chat |
| --- | --- | --- |
| [Alpenhorn, OSDI 2016](https://www.usenix.org/conference/osdi16/technical-sessions/presentation/lazar) | Private call setup, three servers with at least one honest, ten million modeled users, 150 seconds average dial latency | Can a first contact tolerate private lookup and waiting before the approval timer starts? |
| [Loopix, USENIX Security 2017](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/piotrowska) | Cover traffic and randomized delays, end-to-end latency on the order of seconds in the prototype | How much background traffic and operator diversity are present during quiet hours? |
| [Groove, OSDI 2022](https://www.usenix.org/conference/osdi22/presentation/barman) | Delegated work for offline clients. At one million modeled users with 50 contacts each, 100 servers achieved 32 seconds latency. Pixel 4 tests reported about 100 MB per month and 50 mW extra power. | What does protecting an idle or disconnected client cost the operator and participant? |

Count active independent operators, concurrent activity per time window,
traffic per idle client and cost per successfully delivered conversation in
controlled trials. A large installation count says little about who shared
a given path at a given time. A quiet, privately hosted two-person service
can make participants stand out. Never promise anonymity based on hop count.

## A practical comparison to run before selecting a provider

Use the same synthetic invitation, join, Welcome and two-way message workload
for every candidate. Start with a single operator, then repeat with roles on
independently administered infrastructure. Include an idle control, a short
burst of activity, an extended offline interval, a full queue and a failed
operator. Keep concurrent simulated load constant across providers for each
trial. Vary it separately to expose low-volume effects.

- **Sender and recipient.** Measure time to first reply separately from time
  spent waiting for human approval. Record median and tail delay, extra
  prompts, retry volume, expired messages and resource consumption while idle.
- **Directory and relays.** List the fields each service sees transiently,
  the fields it persists and what remains after expiry and restore. Include
  DNS, network ingress, reverse proxies, metrics, crash handling and backups.
  Distinguish service behavior from promises made by a particular operator.
- **Locked client.** Deliver bounded opaque objects during lock. Confirm
  that no preview, automatic account check, decryption, read indication or
  remote acknowledgement occurs. Unlock only the intended session, then
  verify that stale work from a previous lock generation has no effect.
- **Overload.** Verify that a public invitation burst cannot consume a
  private session's reserved capacity or trigger unbounded retry costs.
  Compare the cost of a legitimate first request with the cost of declining
  unsolicited traffic. A provider requiring a permanent identifier to
  control abuse cannot support account-free first contact as designed.

Set latency, resource and availability budgets with representative users
before testing. Keep safety failures separate from performance trade-offs.
Any unauthorized membership or out-of-profile network access stops the trial.

## What would change the recommendation?

Use synthetic pairs and controlled operators. Apply the [transport boundaries](../TRANSPORTS.md),
[sealed-vault rules](../adr/0016-use-a-session-scoped-sealed-vault-contract.md)
and [threat objectives](../THREAT_MODEL.md#primary-security-objectives).
For each test record observer roles and redacted outcomes. Keep raw invitation
values, identifiers, addresses, content and secrets out of shared evidence.

| Candidate decision | Evidence that should change it |
| --- | --- |
| Separate short-lived queues by default | If ordinary operation reveals the same identifier to the directory and both mailboxes, redesign the boundary before claiming separation. Test single-operator and colluding-operator views. |
| One durable mailbox before replication | If measured missed delivery during realistic outages is unacceptable, test replicated delivery against the same expiry, deduplication, restart and stale-restore cases. Never equate a deposit acknowledgement with receipt. |
| Independent private transport research | If first contact, unlock, status checks or failures generate out-of-profile traffic, withhold that profile. If the latency budget fails, redesign the experience or drop the profile proposal. Never silently change the route. |
| Account-free disposable sessions | If participants need later contact, test a separately consented receive address with rotation and quotas before adding persistent identity. Losing a disposable session must remain understandable. |
| Operator choice | If two nominal operators share administrators, storage, observability or update authority, document that shared control. Withhold claims that depend on independence until verified. |

Confidence is highest in the documented workflows and named study conditions.
Real-world user acceptance, deployed operator independence, recovery after
device loss and transfer of any measured privacy property remain open.
The [roadmap](../ROADMAP_V2.md) still gates product and release claims.

# Starting a two-person chat with one invitation

Research for Session Chat maintainers, 2026-12-25. This is a design
recommendation. The current admission rules and release claims remain unchanged.
See the [roadmap and security review](FIRST_CONTACT_ROADMAP_REVIEW.md) before
using these rankings to plan delivery. It recommends keeping comparison in
the current workflow and testing browser access only with synthetic data.

## Candidate workflows

These options compare future designs. Today the terminal uses a private
handoff and independent comparison. The [platform plan](../plans/FIRST_CONTACT_VALIDATION.md)
keeps those rules while testing a forwarded invitation first.

- **Someone I send a private invite to.** Test a one-use link or in-person
  QR code, one explicit join request and one host decision. A copied link
  lets someone else request the seat. If the host needs to know who is asking,
  offer the comparison before approval. Without it, show that the person's
  identity is unknown. This weaker option requires a separate policy decision.
- **A specific GitHub account.** Aim for a public invitation where only a
  matching account proof reaches host review. The guest proves account control and the host
  approves that device. This is the strongest reason to switch from a public
  thread. It works even when neither person has the other's contact details.
- **Someone standing next to me.** Show the invitation on the host's device.
  Scan it directly, compare the pending request together and approve. This
  avoids sending anything through a second app. A forwarded QR image loses
  the in-person context.

If two friends already have an encrypted chat that meets their needs, staying
there is a reasonable choice. Test whether a bounded conversation without
an ongoing contact, a separate work identity or a temporary guest experience
is valuable enough to switch.

## What the current client does

At revision `d91d57f`, the [terminal workflow](../../apps/sessionctl/README.md#interactive-terminal-chat)
uses an authenticated confidential file transfer and independent comparison
before host approval. The twelve hex digits represent part of the **guest's
proposed MLS KeyPackage reference**. They are neither a second secret to
send with the file nor a password to enter. A comparison with a known friend
can tie the pending request to that friend's device. The digits alone identify
no person. They do not authenticate the host to the guest. A replacement
invitation can carry its own valid signature.
See [ADR 0038](../adr/0038-interactive-fast-terminal.md#host-approval)
and the [threat model](../THREAT_MODEL.md).

The [GitHub preview](../IDENTITY_AND_ADMISSION.md#try-the-offline-preview)
uses signed synthetic accounts offline. It cannot log in, approve anyone or
grant membership. Neither a browser guest nor a publicly postable Chat link
is a current product feature.

## Ranking for Session Chat

These are judgments about first contact, not security scores. Priorities in
order are keeping guests outside the chat until approved, avoiding a second
remote exchange, minimizing lasting identifiers and setup, and making mistakes
recoverable. Ties favor a model usable by two strangers. A person who needs
strong assurance about a known contact should prioritize an authenticated
comparison over speed.

| Rank | Approach | What makes it useful | Main cost or failure |
| --- | --- | --- | --- |
| 1 | One-use private invite plus an approval screen | One share, no directory, host keeps control. Combine SimpleX's link lifetime with Proton Meet's waiting room. | A forwarded copy can win the race if the host approves blindly. Works only with a private handoff. |
| 2 | Target one existing account plus approval | Best for a public issue. People can meet without first exchanging personal details. Keybase is the closest identity precedent here. | Login, provider visibility, issuer trust and account compromise. Both sides need clarity on whose account was checked. |
| 3 | Direct QR exchange | Best in person. No remote delivery channel or transcription. Delta Chat and Briar show different versions. | Requires proximity and suitable devices. A scan of an invite alone says nothing about who scanned it. |
| 4 | Reachable ID and message requests | Effective for repeat contacts, spam triage and asynchronous replies. | Creates a lasting destination to correlate or contact again. Adds setup for a single chat. |
| 5 | Mandatory remote comparison or reciprocal exchange | Good when a known person matters and a trusted path exists. | Recreates the original coordination problem for strangers. A reciprocal exchange alone cannot authenticate a compromised channel. |
| 6 | Room URL alone grants entry | Lowest interaction cost. | The wrong recipient can get in before the host intervenes. Incompatible with explicit admission. |

Browser access is an independent decision. It can remove an installation
from any suitable flow. It does not establish who is on the other end.

## Evidence from 14 products

The middle column summarizes published product behavior. The right column
contains design judgments. Links point to the underlying documentation.
Features from different modes of one product are identified separately.

| Product | Documented first contact | What to borrow and what to avoid |
| --- | --- | --- |
| **SimpleX Chat** | [One-time link or QR](https://simplex.chat/docs/guide/making-connections.html) opens a new connection. A separate reusable address supports requests. The guide warns about an intercepted invite and [code comparison](https://simplex.chat/docs/guide/privacy-security.html) for substitution risk. | Best private invitation model. Keep the one-time path free of a stable handle. Pair it with our own mandatory host approval. A one-use invitation can still be used first by the wrong person. |
| **Proton Meet** | [Guests can join without signing in](https://proton.me/support/meet-get-started) and [use a browser](https://proton.me/support/meet-web-app). A [premium waiting room](https://proton.me/support/meet-waiting-rooms) holds guests outside the MLS meeting and chat. The [link contains a meeting password](https://proton.me/blog/meet-security-model). | Best model for separating waiting from membership. Adapt the lobby to one guest. Avoid bulk approval and treating a typed name as evidence. Its meeting-password design is specific to Proton. |
| **Delta Chat** | [Scan a QR or send one invite privately](https://delta.chat/en/help). The [SecureJoin design](https://securejoin.delta.chat/en/latest/summary.html) describes exchanging and checking keys through the messaging channel after one out-of-band handoff. | Best example of removing manual steps by doing more inside the apps. Its handoff assumptions matter. A public post cannot substitute for the private invite. The cited specification describes an earlier implementation. |
| **Keybase** | [Start a chat by GitHub username](https://book.keybase.io/chat). A new recipient needs a Keybase account. [Account proofs](https://book.keybase.io/account) publicly link identities. | Borrow the ability to start from a handle the host already knows. Avoid a new permanent profile and public cross-site history. Session-scoped account proof would be a different design. |
| **Signal** | [Username links or QR codes](https://support.signal.org/hc/en-us/articles/6712070553754-Phone-Number-Privacy-and-Usernames) start requests. Registration still requires a number. [Group links](https://support.signal.org/hc/en-us/articles/360051086971-Group-Link-or-QR-code) support approval, reset and disable. [Automatic key verification](https://support.signal.org/hc/en-us/articles/10223569377562-Automatic-Key-Verification) needs a phone-number association. | Borrow request, replace and disable. Key transparency can help with account-to-key consistency where there is a directory. It cannot identify an unknown holder of a disposable invite. |
| **Wire** | A team member creates a [guest link](https://support.wire.com/hc/en-us/articles/360000574069-Create-guest-rooms). Desktop browser guests without accounts leave after 24 hours. The link remains usable until revoked. Wire documents [message encryption](https://support.wire.com/hc/en-us/articles/10898523878173-End-to-end-encryption) separately. | Good guest banner and explicit removal. Guest lifetime and invitation validity are separate. Avoid reusing an old link after the two-person session ends. |
| **DiffWeb** | Its [temporary room page](https://diffweb.com/temporary-rooms) describes browser guests, link or QR, approval in the passwordless flow and link replacement. It says the room key travels in the URL fragment. | Closest visual reference for disposable text chat. Borrow the controls. Keep the message keys out of invitations. The page alone cannot establish how cryptographic membership is enforced. |
| **Chitchatter** | [Browser peers join a named WebRTC room](https://github.com/jeremyckahn/chitchatter). Knowing a public room name is sufficient. Private rooms add a password. Peers can supply history to newcomers. | Excellent simplicity benchmark. A room name as sole admission and backfilling to a newcomer are poor fits. A password sent alongside a link adds little against disclosure of that message. |
| **Threema** | An [ID link](https://threema.com/en/faq/share-link) opens the app or a QR/download page. [Verification levels](https://threema.com/en/faq/levels-expl) distinguish a directory entry, address-book match and personal scan without changing encryption strength. | Best example of explaining how a contact was checked. Use words beside indicators. A stable ID and address book are unnecessary here. |
| **Olvid** | [Remote contacts](https://www.olvid.io/faq/add-contacts-remotely/) accept an invitation and exchange codes over an authentic channel. A [trusted introduction](https://olvid.io/faq/introduce-your-contacts-to-each-other/) can replace the code exchange. | Good high-assurance reference. Introductions shift trust to someone both parties know. Requiring that network for first contact would defeat our stranger use case. |
| **Briar** | [Remote contacts exchange links both ways](https://briarproject.org/manual/), nearby contacts scan each other's screens, and a mutual contact can introduce two people. Internet sync uses Tor. | Good model for nearby confirmation and mutual consent. Two remote handoffs and a persistent contact are costly for a one-off chat. |
| **Session messenger** | [Share an Account ID or QR](https://sessionapp.zendesk.com/hc/en-us/articles/4439092554649-How-do-I-add-a-contact-on-Session), send a first message and accept or deny it. [Registration needs no phone or email](https://sessionapp.zendesk.com/hc/en-us/articles/4439026470169-How-does-Session-protect-my-identity) and messaging uses onion routing. | Useful separation of unsolicited requests. Reusing the same ID links encounters. Keep chat content out of our pending requests. |
| **Element / Matrix** | [Direct chat](https://docs.element.io/latest/element-support/matrix-rooms/getting-started-creating-a-room/) can target a full Matrix ID or use an invite link. [Element's guest FAQ](https://docs.element.io/latest/element-support/frequently-asked-questions/) describes guests who can enter a room but lack its encrypted history keys. | A room invite, account access and decryption ability are distinct. Test that an approved guest can actually exchange text before reporting success. |
| **Cwtch** | [Share a profile address](https://docs.cwtch.im/docs/chat/share-address-with-friends/) and [add the contact](https://docs.cwtch.im/docs/chat/add-contact/). Its [Tor documentation](https://docs.cwtch.im/security/components/connectivity/tornetwork/) explains how people who know the address may observe availability. | Best reminder to consider presence privacy. Avoid publishing a persistent endpoint for a temporary conversation. |

## What users should see

**Lower-assurance research variant only.** The host chooses *Start chat → Share
privately*. Show a countdown and *Replace invite*. The guest opens the invite
and chooses *Request to join*. Opening a preview must have no admission side
effects. Show the host a single pending request with the following copy.

> Someone with your invitation wants to join.
> We have not checked who they are. If this needs to be a specific person,
> compare codes with them before approving.
>
> **Compare codes** · **Decline** · **Approve without checking identity**

Use that last choice only in a mockup testing a possible lower-assurance
policy. In the current workflow the host compares before approving. A
mismatch, expired request or failed required proof must stop the join.
Do not offer a shortcut after a failed check. Keep an unchecked state
visible during chat. Avoid displaying a guessed name from the host's
address book or a name supplied by the guest as though it were verified.

**Targeted prototype.** The host chooses *Invite a GitHub account*, confirms
the resolved account and shares a public-safe request link. The guest sees
what will be disclosed and who, if anyone, authenticated the host. After
account proof, show the host *This device proved control of the GitHub
account you selected* with the login, proof time and device information.
Keep **Decline** and **Approve**. A wrong account must never reach review.
Do not silently switch to private-invite admission if proof fails.

Resolve the [durable GitHub user ID](https://docs.github.com/en/rest/users/users#get-a-user-using-their-id)
before sharing and bind proof to the [exact request and MLS device](../adr/0009-bind-admission-to-the-mls-key-package.md).
Account takeover, a dishonest identity bridge and a replacement host link
remain separate risks. A public post can reveal who invited whom. Determine
what a reader, the provider and the bridge each learn before calling an
invitation publicly shareable.

**End of chat.** Distinguish “invite expires”, “chat ends” and “local history
removed”. Say what the client actually removes. [Signal's timer guidance](https://support.signal.org/hc/en-us/articles/360007320771-Set-and-manage-disappearing-messages)
explains why a recipient can still save a copy. For Fast, explain that peers
and infrastructure may see network addresses and timing. Keep transport
privacy separate from account checks.

## Later usability comparisons

In a [2017 study of 36 pairs](https://www.usenix.org/conference/soups2017/technical-sessions/presentation/vaziripour),
average success finding and completing verification across three messengers
rose from 14% to 79% between phases with additional instruction. A
[2018 experiment with 30 pairs](https://www.usenix.org/conference/soups2018/presentation/vaziripour)
found that prompts and a simplified Signal flow helped people finish faster,
yet many remained unsure why they did it. These older studies motivate tests.
They do not estimate today's conversion or security outcomes.

1. **Test a public collaboration.** Give pairs a public issue and
   only a GitHub handle. Compare a synthetic targeted invitation with the
   current private handoff. Record whether they need to exchange personal
   details, whose identity they think was checked and whether they can send
   a first reply. Ask whether they would actually use it instead of a DM.
2. **Test private sharing with known friends.** Compare mandatory comparison,
   guided in-person QR and the proposed unchecked option, using mock data.
   Include a forwarded link, an unexpected requester with a familiar name,
   mismatched codes, an expired invitation and a replacement. Measure incorrect
   approvals and comprehension separately from speed. Any mistaken approval
   in a task requiring a specific person should trigger redesign and retest.
3. **Isolate the installation cost.** Compare an installed client, a fresh
   installation and a browser guest mockup with identical admission steps.
   Measure time from receiving the invite to the first two-way exchange,
   abandonment, extra messages and requests for help. Report first-time and
   repeat use separately. If installation dominates abandonment, prioritize a
   browser feasibility review. If distrust of the link dominates, work on
   inviter provenance first.

Use synthetic sessions and record aggregate outcomes without invitation
contents, messages, personal identifiers or codes. These are proposed tests.
No usability results are claimed.

## Engineering gates and confidence

- A [URL fragment](https://developer.mozilla.org/en-US/docs/Web/URI/Reference/Fragment)
  stays out of the normal HTTP request, but [page scripts can read it](https://developer.mozilla.org/en-US/docs/Web/API/Location/hash).
  Review web code distribution, key custody, link previews, clipboard, history,
  redirects, logging and deep-link handling. Test that a preview cannot spend
  an invite, request access or contact the peer. Never put group keys in a URL.
- Keep host approval tied to one pending request. Test copied and concurrent
  invites, replacement, stale decisions, replay, forged evidence, timeout and
  cleanup. No chat or history before successful membership. Bound requests
  even for public links. Keep the current capability file confidential.
- Resolve the [identity bridge and deep-link questions](../RESEARCH_BACKLOG.md)
  before live integration. A changed admission policy, public invite format
  or web client needs explicit maintainer review, a threat-model update,
  a governing decision and negative tests. This research authorizes none.

**Method and limits.** The linked vendor manuals, project documentation and
protocol descriptions establish published flows. The two studies provide
independent usability evidence. Confidence is highest in the documented steps,
lower in vendor security claims and lowest in predicted user preference. No
clients were installed, traffic inspected or cryptography audited. Browser
room marketing is treated as UX evidence only. This focused first-contact
comparison leaves broader transport, recovery and deployment research open.

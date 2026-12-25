# When a private conversation could put someone at risk

Research appendix for Session Chat maintainers, 2026-12-25. Decision input
for the [early validation track](../ROADMAP_V2.md#early-product-validation-track).
No change to the threat model, release claims or approved admission policy.

## Choose the job before choosing the technology

**Start by testing a short, two-person follow-up after an introduction.**
Use a fictional reporter and source who have agreed to speak again, or a
rights advocate and a colleague checking a detail. Success means they can
understand who will receive the text, what their devices and networks might
reveal, how long the conversation lasts, and when to decline. Sometimes the
right outcome is to keep using their existing channel.

Three superficially similar jobs have different requirements.

| Job | What one participant needs from the other | Product decision |
| --- | --- | --- |
| Follow-up with a known contact | Confirm this request belongs to the intended device without creating a permanent contact record. | Prototype first. Preserve explicit approval and an independent check. |
| First tip from a stranger | The source needs confidence in the destination. The reporter may need no personal identity from the source. They may never be online together. | Study separately. A public inbox, recipient authentication, abuse controls and a return path require more than an expiring link. |
| Formal whistleblowing report | A recipient may need to preserve evidence, involve other reviewers and provide updates over weeks. | Keep the case in a dedicated reporting system. A disposable chat cannot serve as the authoritative record. |

**Safety boundary today.** The [terminal experiment](../adr/0038-interactive-fast-terminal.md#limits)
uses one live Fast connection with public infrastructure, a laboratory clock
and no resumption. Its [invitation](../TRANSPORTS.md#invitation-publication-is-separate)
contains a secret. Closing cannot promise erasure. Use synthetic material only.
Do not ask anyone to move a confidential source relationship into this build.

## What the evidence says about the people involved

These are findings from published work. The design implications are proposals.
Different studies sampled different communities. None measured Session Chat.

**Investigative reporters and sources.** [McGregor and colleagues](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/mcgregor)
interviewed 15 journalists in the US and France. Sources often influenced
channel choice, and tools could interfere with reporting work even when
their controls were usable. [Freedom of the Press Foundation's newsroom checklist](https://freedom.press/digisec/blog/journalists-digital-security-checklist/)
also asks who will monitor an intake channel and maintain the equipment.
Let the guest decline before disclosing account information. Identify whether
the destination is an individual or an institutional desk. Do not quietly
turn a one-person conversation into shared staff access when a shift changes.

**Whistleblowers.** [Stubben and Welch](https://onlinelibrary.wiley.com/doi/full/10.1111/1475-679X.12303)
studied nearly two million internal reports at 1,135 publicly traded US
companies. Mean time to closure was 43.9 days. That figure describes an
organizational workflow, not a recommended retention period. Ask whether
the person expects an acknowledgment, a reply or proof of submission. If
they expect a tracked case, direct them to the organization's established
process. An encrypted transport receipt proves none of those outcomes.

**Human rights defenders and people facing transnational repression.**
[Berkeley's 2024 study](https://cltc.berkeley.edu/publication/cyber-resilience-for-transnational-dissidents/)
interviewed 17 women in the US affected by digital transnational repression
and five current or former digital rights staff. It highlights identity-based
harassment and the need for language support. A separate
[Hong Kong study](https://www.usenix.org/conference/usenixsecurity21/presentation/albrecht)
interviewed 11 protest participants and documented concerns about compromised
participants, pseudonyms and reliance on administrators. Test whether a user
can distinguish a familiar name from a new device and refuse a replacement.
Translate the actual refusal, outage and recovery screens alongside onboarding.
These small studies cannot establish worldwide preferences.

**People with monitored devices or unreliable access.** [Amnesty Security Lab](https://securitylab.amnesty.org/latest/2026/02/angola-prominent-journalist-hacked-with-predator-spyware/)
documented a successful spyware infection of an Angolan journalist.
[Access Now and #KeepItOn](https://www.accessnow.org/wp-content/uploads/2026/03/KeepItOn-Internet-Shutdowns-2025-Annual-Report.pdf)
recorded at least 313 shutdowns across 52 countries in 2025. A compromised
endpoint can expose readable text. A working encrypted channel still requires
connectivity. Never present this product as an emergency lifeline. Show an
honest unavailable state, with no silent change to a more revealing route.

## Three architectures worth studying

### SecureDrop · A newsroom accepts asynchronous submissions

The [source interface](https://docs.securedrop.org/en/stable/source/source.html)
supports documents, messages and return visits. The
[documented deployment](https://docs.securedrop.org/en/stable/what_is_securedrop.html)
separates source access, journalist access and sensitive document viewing.
In the deployment described by the [stable threat model](https://docs.securedrop.org/en/stable/threat_model/threat_model.html),
the application server processes plaintext submissions while storing encrypted
submissions on disk. Sources can return under a codename. Possession of that
codename matters.

Borrow the explicit staffing model, return expectations and separation of
roles. Preserve Session Chat's stricter [client-held content boundary](../PRODUCT_V2.md#product-promises).
No invitation service, host administrator or shared desk should acquire
chat decryption keys merely by accepting a request. Defer document handling.
It adds separate risks from file metadata and unsafe content.

### CoverDrop · A source initiates contact inside a news app

[The Guardian deployed Secure Messaging in 2025](https://www.theguardian.com/gnm-press-office/2025/jun/09/the-guardian-launches-secure-messaging-a-world-first-from-a-media-organisation-in-collaboration-with-the-university-of-cambridge).
[CoverDrop's design](https://www.coverdrop.org/) combines end-to-end encryption
with routine traffic from the wider news app population. One side is a
trusted journalist. It depends on correct operation of newsroom services and
acknowledges limits on compromised phones. The [2024 OTF audit](https://www.opentech.fund/wp-content/uploads/2024/06/COV-01-CoverDrop-Report-Public-RC1.2.pdf#page=4)
covered reference mobile builds and explicitly excluded the Guardian's own
integrations.

Borrow the asymmetric trust question. A source may want proof that the
recipient represents a newsroom without revealing any external account.
Hosting an encrypted mailbox for a handful of users does not reproduce the
traffic population of a major news app. Test the shipped integration and
document its observers before making any participation-privacy claim.

### GlobaLeaks · An organization manages a report

The [reporting workflow](https://docs.globaleaks.org/en/stable/reporting/reporting.html)
provides a personal receipt for return access and updates. Its
[features](https://docs.globaleaks.org/en/stable/technical/features.html)
include retention policies and a custodian role for authorizing access to
identity information. The [threat model](https://docs.globaleaks.org/en/stable/technical/security/threat-model.html)
explains how the information in a report itself can identify a source.

Borrow clear explanations of who can read, retain and act on a report. Keep
a receipt that grants access distinct from Session Chat's comparison digits.
The latter grant no rights. Never market a message timer as a guarantee
against identification from content, copies or subsequent reporting.

## Design proposals to test

1. **Show the destination before disclosure.** Use a local invitation preview.
   Separate the claimed name, authenticated evidence, device continuity,
   delivery profile and retention. If the destination cannot be confirmed,
   say so before prompting for a provider login or permission to connect.
   Never fetch an avatar or preview to make an unknown sender look familiar.
   A public GitHub-targeted workflow can suit a known collaborator. It would
   disclose an external persona in a source workflow that requires none.
2. **Require a decision about this device.** Connect approval to the one
   pending request. A replacement must invalidate the earlier decision.
   Explain in plain language what comparison can establish. Example copy
   for the host is *The invitation was used. Compare this request with the
   person you expected. If the codes differ, decline.* A matching code
   cannot establish the truth of a tip. A signature on an invitation alone
   cannot establish newsroom affiliation.
3. **Make interruption safe.** On lock, hide content and deny sensitive
   actions under the [sealed-session contract](../adr/0016-use-a-session-scoped-sealed-vault-contract.md).
   Suppress message and contact details in notifications. Test idle lock,
   sleep, clipboard, task switcher, operating-system search, backups and
   crash reports across supported desktops. Do not imply that a locked vault
   protects an already compromised, unlocked endpoint.
4. **Describe the end before the beginning.** For the proposed offline
   client, distinguish waiting for approval, delivery pending, expired and
   ended. Let each participant see what happens to local history and what
   the other person can retain. When a [post office](../spikes/SEALED_INVITATION_PROVIDER_PROTOCOL.md)
   is available, use it only for sealed invitations. Receiving a knock
   cannot mean that a report was accepted or even viewed.

## Safe discovery and a decision rule

Start with newsroom security staff, civil society trainers and reporting
program administrators as design partners. Invite representative volunteers
for simulated tasks only after an independent participant-risk review.
Adapt [Human Rights Watch's consent and interview safeguards](https://www.hrw.org/our-research-methodology).
Explain the risks of participation, allow refusal or withdrawal at any point
and agree on deletion before collecting data. Use invented roles, local
fixtures and researcher-provided devices. Avoid collecting participant
contact graphs, case details, credentials, recordings or raw transcripts.
Never recruit through a live tipline.

| Simulated task | Observe | Pause and redesign if |
| --- | --- | --- |
| Accept a follow-up after an introduction, then encounter a familiar name on a different device | Which evidence participants can explain and whether they refuse substitution | They approve the wrong device or infer that software verified the person |
| Contact a fictional desk without disclosing an external account | Whether the guest recognizes unverified destinations and can leave before disclosure | They treat a display label as institutional proof or believe login is anonymous |
| Lose connectivity while waiting, then lock and reopen | Whether participants understand the last confirmed state and required next decision | Content appears while sealed, a route changes silently or pending is read as delivered |
| End the conversation and ask for a case receipt | What each participant believes remains accessible | They expect a guaranteed reply, formal filing or deletion of the recipient's copy |

Stop the study immediately if a participant begins disclosing real sensitive
material, feels unsafe or a fixture contacts a live service. Follow the
pre-agreed participant safety process. Keep aggregate task outcomes and
withhold small cells that could identify participants. Measure time and
abandonment separately from comprehension. A [30-pair Signal study](https://www.usenix.org/conference/soups2018/presentation/vaziripour)
found that simpler prompts sped verification while confusion about its purpose
persisted. A quick completion is insufficient.

**Decision rule.** Advance the follow-up prototype only if people understand
the choice, reject mismatches and find a reason to switch. If most need
institutional intake, evidence retention or phone-only access, revisit the
target use case before expanding scope. If they cannot independently check a
destination, keep the scenario out of sensitive use pending a reviewed trust
design. A successful usability round cannot substitute for the
[release gates](../ROADMAP_V2.md#phase-7-hardening-and-external-review).

**Method and limits.** This review compared published field studies,
operational guidance, project manuals and a scoped independent audit. Local
contracts were read directly at `d91d57f` because graph metadata was stale.
No clients were exercised, interviews conducted or deployments audited for
this appendix. Confidence is highest in the documented workflows. Actual
switching demand, acceptable wait times, accessible device availability and
regional feasibility remain open questions.

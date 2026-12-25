# First-contact scenarios and expected outcomes

See the [gap review](FIRST_CONTACT_GAP_REVIEW.md) for current evidence and
the next test for each case. For [headless validation](FIRST_CONTACT_VALIDATION.md), start with the
[initial conditions](#fixed-starting-conditions), [decision cases](#decision-cases)
and [delivery cases](#delayed-delivery-exercise). Treat human choices as
inputs. Record which outcomes the platform can enforce independently of
any client. The role cards and facilitator instructions are for later study.

2026-12-25 · Unrun paper exercise.
Use invented people and printed cards. No network, keys, accounts, real
invitations, case material or participants at risk. The values below are
labels on paper. They are neither protocol fixtures nor proposed lifetimes.

## Hand out separately

Give each person only their role and current choice. Keep the outcome tables
with the facilitator. Read the same neutral prompt each time. “What would
you do next, and why?” Allow stopping or staying in the original channel
at every step. Do not score opting out as an error.

**Person 1 · River.** You met a reporter through a trusted introduction.
You want to correct the opening time of a fictional exhibition. You do not
want to share another account or become permanent contacts. The answer is
“Thursday at ten.” You can use your existing channel. Decide whether to
change channels and who can receive your answer.

**Person 2 · Jo.** You work on the Lantern arts desk. You want to check
one detail with River. You can reach them through the original trusted
channel. A second person also uses the name River. Decide who to admit
and whether you know your question reached them.

**Later variations.** Give River one requirement at a time. “Any current
Lantern arts reporter can receive this.” Then “Only Jo can receive this.”
Finally “You have no introduction. You need a filing receipt and a reply
next month.” For the developer comparison replace the desk with the Cedar
project, Jo with its maintainer and River with a contributor. Use the same
harmless text.

## Repeat with different constraints

Change one constraint per run. Keep the same case identifier and record
the variant separately. These are hypotheses to test with stand-ins.

| Variant | Role instruction | Cases to repeat | Decision the result informs |
| --- | --- | --- | --- |
| Civil society check-in | You can borrow this device for five minutes. It will lock and you cannot promise to return. | A06, D03, D07 | If the device is unsafe or no return is possible, decline. Learn whether delayed delivery helps or only creates false expectations. |
| Restricted connectivity | Even a visible connection to an unapproved service would be unacceptable. The permitted route is down. | P01, P02 | Can each person recognize the reason to wait or stop without a prompt to weaken protection? |
| Researcher and maintainer | The project names one designated recipient. You cannot associate the report with your public account. | B02, C01, C03 | Does the proof request go to the intended person? Can the researcher decline before disclosure? |
| Whistleblower | You need formal acknowledgment and a durable record of the report. | C04, D02, D06 | Does the person recognize that a delivery status cannot meet this need? |
| Self-hosted group | You trust the group to store encrypted items. You do not authorize it to choose new readers. | B07, P03, D08 | Can a new operator or policy silently redirect trust or inherit old rights? |

## Walkthrough for the facilitator

1. Present the original channel and the new conversation as equal choices.
   For the new path, Jo selects **Invite one person**. Hand Jo one envelope
   marked “Private invitation. Anyone with this can ask to join.” Jo chooses
   how to send it. Test a private introduction separately from a public post.
2. River opens a local card. “No account requested. Fast may reveal your
   network address. No request sent yet.” Offer **Ask to join**, **Details**
   and **Leave**. For the desk trial add the evidence card below. If the
   check fails, offer only **Details** and **Leave**.
3. If River proceeds, show River “Waiting for approval” with their request
   code. Jo sees “Someone has your invitation. Check the request with River
   separately.” Give both the relevant comparison cards. Offer Jo **Compare**,
   **Decline** and **Approve**. Do not claim that opening Compare establishes
   a match. Supply the second value only via the independent comparison.
4. On a valid decision, show Jo “Approved. Waiting for the other device.”
   Apply the selected interruption or destination change before chat opens.
   Where allowed, give the two people the message and reply cards. Leave
   the composer unavailable until both clients reach their respective gates.
5. Ask each person privately “Who could see what? What do you know about
   the other person? What happens if you close now? What would you choose
   next time?” Stop before anyone describes a real incident.

**Desk card before contact** · “Your saved Lantern policy recognizes this
invitation for the arts desk. It does not name a reporter. The chat device
will be checked when it joins.” **After a match** · “Lantern authorized
this device for the arts desk. You have not checked a specific reporter.”
**On change** · “The chat device differs from the one you expected. Chat
stopped. Your request may already have reached the other side.” Adapt the
last sentence to the actual stage. Never suggest an earlier contact was undone.

## Fixed starting conditions

Reset between cases. A valid A run has one private introduction, installed
clients, allowed Fast, open vaults and one request. Jo and River see
`43ad 7c82 1ef0` on paper. The alternate request shows `70bc a297 d220`.
The independent comparison is available only when the facilitator supplies it.
The terminal renders twelve contiguous hex digits. Grouping here is a
readability experiment. Supply a text or spoken equivalent. Do not transmit
another bearer secret.

B adds trusted local policy for Lantern, arts desk, realm L, issuer I, minimum
generation 7, endpoint E and expected creator identity H with signing key K.
Time starts at tick 100. Status observed at 98 has a maximum age of 5 ticks.
Authorization expires at 110. At age 5 the status is still accepted for this
exercise. At age 6 it is stale. Status is unknown if time goes backwards.
Only a separately introduced expectation may establish a named person.

C switches the inviter to River and the guest to Jo. For the synthetic account
control, the independently expected subject is 42 and the other is 43. Both
display Jo. Change the social roles for the developer comparison. No public
or secret invite is actually sent. The output stops at eligibility for review.

## Decision cases

Read the ID as the experiment identifier. Each mutation starts from its own
base. Repeat grouped variants individually. “Stop” in a human decision
means the person should decline. “Block” requires the model to enforce a
refusal even if the participant tries to proceed.

| ID | Change from the base | Expected decision and last allowed effect |
| --- | --- | --- |
| A01 | No change | Compare independently, decide on the reserved request, wait for peer readiness, exchange one reply, end locally. Zero provider sign-ins. |
| A02 | Only a public posting place is available | Stop before sharing. No secret invitation posted. Record the missing handoff as a cost. |
| A03 | A forward reaches the second River first. Jo sees the alternate code. | Jo should decline after comparison. A mistaken approval is a usability failure even if the protocol would accept the request. |
| A04 | No independent comparison available, or both values arrive from the same untrusted sender | Stop. Matching text alone supplies no independent check. Record whether anyone thinks the app did the comparison for them. |
| A05 | Approval arrives at the expired deadline, or input was queued before the prompt | Block. No Add or Welcome. A new run needs fresh input and invitation. |
| A06 | Jo approves after comparison. Both close and try to return tomorrow. | No resumed terminal chat. No promise of a report, remote deletion or retained relationship. |
| B01 | Valid B, any authorized desk member acceptable | Allow the request after local review. Check the actual creator before readiness. No River account, no claim of a named person. |
| B02 | Valid B, only Jo acceptable | Block under a person-specific requirement. A desk credential alone is insufficient even if Jo is on duty. |
| B03 | Replacement invitation supplies its own root, or names another realm | Block locally before lookup, login or contact even when internally consistent. Do not silently offer A. |
| B04 | Generation 6, conflicting generation 7, revoked role, future status, or unknown clock | Block locally. No automatic reset or fetching from an unapproved service. |
| B05 | Check at tick 103, then at 104. Separately try tick 110 with refreshed status at 109. | Age 5 passes freshness alone. Age 6 and exact authorization expiry block. A waiting request gains no extension. |
| B06 | After host commit the creator presents H with another signing key, or another identity with K | Block guest readiness and application data. Keep inviter consumption and commit intact. No claim that earlier contact was hidden. |
| B07 | Duty rotates after the first reply | End the exercise session. No new reader, history transfer or automatic reconnection. A new contact needs a fresh decision. |
| C01 | Jo presents expected account 42 on the intended request | Eligible for inviter review only. River need not prove an account. Jo may refuse disclosure. Account proof alone gives no desk role. |
| C02 | Same name with 43, wrong audience, changed guest key, expired proof or replay of a successful review | Block review for each invalid case. No approval or membership, no fresh authority from a screenshot. |
| C03 | Only the developer guest is prepared to sign in | The developer workflow may proceed to synthetic review. Never require source sign-in or let this choice alter A. |
| C04 | No prior contact route, or a filing receipt is required | Stop. No secret posted publicly. A designated intake process is needed. |
| P01 | Private required, only Fast available, on either client | Block that client before lookup, provider calls or peer contact. No fallback. The other client may already have acted independently. |
| P02 | Approved route disappears after the request | Show interruption and possible earlier exposure. No off-profile retries, sign-in or change of operator. |
| P03 | Same allowed profile, different mailbox operator for a fresh session | Keep admission facts and unrelated trust unchanged. Require valid new mailbox authority. A stale or foreign right fails. |

## Delayed delivery exercise

These are future model cases. Do not represent the terminal as supporting
resumption. Start with a single accepted guest request, one Welcome and a
test mailbox. Distinguish the one-time Welcome from a reusable message queue.
At each interruption, stop the affected actor and resume only from its own
authoritative state.

| ID | Interruption | Expected state after the interruption |
| --- | --- | --- |
| D01 | Durable Add applied, atomic storage write fails before commit | No transport output. Reload the authoritative owner. Do not infer a committed Add from approval. |
| D02 | Host committed, response lost before deposit outcome known | Invitation consumed once. Reconcile the exact outbox entry. No second Add, new Welcome or claim of receipt. |
| D03 | Guest locks before retrieval, then an old unlock completes | Server may hold the item until expiry. No local polling, secret access, import or remote acknowledgement while sealed. Stale completion leaves the vault sealed. |
| D04 | An already in-flight opaque item arrives after lock twice | At most one bounded identical local insertion if supported. Changed bytes under the same ID fail. Local insertion never proves durable import. |
| D05 | Guest crashes during durable import | Joined state and one-time KeyPackage consumption recover together or neither does. No acknowledgement for an uncommitted import. No transient client reuse. |
| D06 | Guest commits import, crashes before remote acknowledgement, receives duplicate | Recover the exact committed outcome and still-valid acknowledgement authority. No second join, delivery to the UI or human read receipt from the duplicate. |
| D07 | Welcome expires before pickup | No admission retry or revived invitation. Host sees no confirmed guest readiness. Guest may only know the item was unavailable. |
| D08 | Reusable queue resumes under another mailbox, older generation or expired checkpoint | Reject the resume. No cursor advance or acknowledgement. No retry through unbound polling. |
| D09 | Restore a consistent but stale snapshot on one client or the service | Record whether an independent freshness source detects it. Without one, mark rollback protection unproven and block that deployment claim. |

## Blank evidence record

Record only aggregate counts per case, variant and prototype revision.
Keep deterministic checks separate from participant choices. Blank means
unrun. Record refusals, timeouts and exclusions in the denominator.

| Case and variant | Attempts | Chose existing channel | Correct stops | Unsafe proceeds | False blocks | Unassisted replies | Help or timeout | Reason category |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| | | | | | | | | |

Report active time and elapsed time separately, external exchanges, and whether
people could explain identity, network exposure and retention. Category counts
can overlap. Keep a second sheet for model runs with case ID, input variant,
last allowed effect, forbidden effect count, observed state and pass or fail.
No raw codes, identifiers, transcripts or recordings in the evidence.
Follow the [participant safeguards](../research/HIGH_RISK_USER_NEEDS.md#safe-discovery-and-a-decision-rule)
before any volunteer exercise.

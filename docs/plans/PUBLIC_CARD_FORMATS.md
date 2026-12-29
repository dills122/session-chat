# Public card formats: work plan

> **For agentic workers:** use superpowers:subagent-driven-development or
> superpowers:executing-plans to carry out this plan task by task. Steps use
> checkbox syntax for tracking.

**Goal:** Write the decisions, exact formats and a checked model for starting a
chat from a public card, so that someone outside the project can review them.

**Approach:** Paper only. No product code and no fixtures until the outside
review is done. Every new document says "proposed, not in force".

**Spec:** [Public card chat](PUBLIC_CARD_CHAT.md), part 1. It can run at the same
time as the [network test](PUBLIC_CARD_NETWORK_TEST.md). They share no files.

## Limits that apply to every task

- Object on the wire: exactly 15,000 bytes, unless the network test changes it.
- Card: at most 16 KiB, at most 4 mailboxes, valid at most 14 days. Its opening
  key lives 7 days longer.
- First message: at most 2,000 characters, waits at most 7 days.
- Clock difference allowed: 5 minutes. RC10 keeps its formats and 1-hour
  KeyPackage limit.
- Encoding: the restricted CBOR rules in
  [the join spec](../specs/PROTECTED_CAPABILITY_JOIN_V1.md#restricted-encoding-profile).
- Use the existing suites only: Ed25519 strict, HPKE with X25519, HKDF-SHA256
  and AES-128-GCM, and MLS ciphersuite 1.
- ADR numbers start at 0043. An unmerged branch uses 0042.

## Review focus

Situations the design implies that are easy to miss. Each is assigned below.

1. A host replaces a card while a first message to the old card is waiting.
   It should still open for 7 days. (Task 2)
2. The same first message is dropped in two mailboxes on one card. The host
   shows it once. (Task 2)
3. The guest's clock is four minutes ahead. The request still works. (Task 2)
4. A website serves a correct card to the host and a false one to the guest.
   The model must find this attack. (Task 3)
5. A signed list is old and names a replaced key. The app says "out of date",
   not "vouched for". (Task 2)

---

### Task 1: Three decisions

**Files:** create in `docs/adr/`:
`0043-admit-a-guest-through-a-public-card.md`,
`0044-require-tor-and-separate-mailboxes-per-direction.md`,
`0045-allow-longer-key-packages-for-public-cards.md`.

- [ ] **Step 1: Write 0043.** It adds admission mode 2, "public card". It states
  what replaces the confidential handoff and code comparison: a checked card, a
  signed statement and explicit approval. Secret invitations keep both rules. It
  lists the three ways to vouch and what each does not prove.
- [ ] **Step 2: Write 0044.** Tor is required for this profile, with no fallback.
  One component opens every connection. Each direction of a chat may use a
  different network, so one chat may bind two adapters. Adapters declare the five
  mailbox facts in the design. It names the rules it changes in
  [the transport contract](../specs/TRANSPORT_ABSTRACTION_V1.md): the one-adapter
  binding, conflict refusal by the mailbox, and separate rights where a network
  has only one key.
- [ ] **Step 3: Write 0045.** Total KeyPackage lifetime for this profile is at
  most 604,800 seconds, including rounding down to the hour. 604,801 is refused.
  Every other profile keeps 3,600.
- [ ] **Step 4: Check.** Run `node scripts/check-repository.mjs`. Expect
  "Repository policy passed".
- [ ] **Step 5: Commit** as `docs: propose public card admission decisions`.

### Task 2: The format specification

**Files:** create `docs/specs/PUBLIC_CARD_V1.md`.

**Produces:** the names, numbers and labels in these tables. Later code uses them
exactly.

| Registry | Value | Meaning |
| --- | ---: | --- |
| Object type | 7 | `ContactCardV1`, public and signed |
| Object type | 8 | `FirstMessageV1`, only inside a locked object |
| Object type | 9 | `AnswerV1`, only inside a locked object |
| Object type | 10 | `AcceptanceStatementV1`, inside `AnswerV1` |
| Object type | 11 | `MailboxAddressV1` |
| Object type | 12 | `VouchListV1`, public and signed |
| Admission mode | 2 | Public card |
| Encryption suite | 2 | The suite 1 algorithms in HPKE base mode |
| Application protocol | 3 | Everything on that page |
| Transport value | 3 | Mailboxes reached through Tor |

| Label | Used for |
| --- | --- |
| `session-chat/contact-card/v1` | Card signature |
| `session-chat/card-key-fingerprint/v1` | The part after `#` |
| `session-chat/first-message-hpke/v1` | Locking a first message |
| `session-chat/answer-hpke/v1` | Locking an answer |
| `session-chat/chat-object-hpke/v1` | Locking each chat object again |
| `session-chat/acceptance-statement/v1` | Statement signature |
| `session-chat/vouch-list/v1` | List signature |

- [ ] **Step 1: Define the locked object.** 32 bytes of HPKE key, then
  ciphertext, 15,000 bytes in all, and **no visible header or type**. Padding is
  inside. The reader knows which label to try from the mailbox and its own state.
- [ ] **Step 2: Define each object as a numbered field table** with exact type and
  size. `FirstMessageV1` holds: card digest, request ID (16 bytes), KeyPackage
  (at most 4 KiB), text, chat mailbox, reply key, issue time, end time.
  `AcceptanceStatementV1` covers: card digest, digest of the exact locked first
  message, digest of the exact Welcome, group ID, epoch, both leaf signature
  keys, host chat mailbox, reader key for that mailbox, end time. Chat text keeps message body type 6 from the
  [local stream profile](../specs/LOCAL_STREAM_PROFILE_V1.md), with this page's
  application and transport values.
- [ ] **Step 3: Define the address.** `site[/name][#fingerprint]`. The fingerprint
  is the first 120 bits of SHA-256 over the label, a zero byte and the signing
  key, written as 24 Crockford base32 characters in groups of four. Give one
  worked example computed with a published test key.
- [ ] **Step 4: Write the ordered checks** for guest and host, with what each
  refusal shows and what it leaves behind. Include review focus 1, 2, 3 and 5.
- [ ] **Step 5: Write the state tables** for host and guest, including one answer
  for each request, identical bytes on retry, and junk that never uses the
  guest's join attempt.
- [ ] **Step 6: List the refusal cases** a later test must contain. There is at
  least one for every field and every check.
- [ ] **Step 7: Check and commit** as `docs: propose public card formats`. Run
  `node scripts/check-repository.mjs`.

### Task 3: A checked model

**Files:** create `docs/models/public-card/public-card.pv` and `README.md`.

**Consumes:** the field lists and labels from task 2.

Use ProVerif. HPKE and signatures are ideal. MLS is one key that only holders of
the KeyPackage secret and the host can derive. The attacker runs every mailbox,
the network and, in some runs, the website.

- [ ] **Step 1: Write the queries and expected answers:**

| Query | Website honest | Website hostile, short address | Website hostile, full address |
| --- | --- | --- | --- |
| First message stays secret | holds | **attack found** | holds |
| Chat key stays secret | holds | **attack found** | holds |
| Guest finishes only with the card's owner | holds | **attack found** | holds |
| One request gives at most one chat | holds | holds | holds |

- [ ] **Step 2: Run each.** `proverif docs/models/public-card/public-card.pv`.
  If the middle column finds no attack, the model is wrong.
- [ ] **Step 3: Break it on purpose.** Remove the Welcome digest and then the
  locked first message digest from the statement. Record what each run finds.
- [ ] **Step 4: Write the README:** version, commands, results, and what the
  model leaves out, including timing, sizes and real MLS.
- [ ] **Step 5: Commit** as `docs: model public card joining`.

### Task 4: Threat model and project rules

**Files:** modify `docs/THREAT_MODEL.md`, `docs/PRODUCT_V2.md`,
`docs/ROADMAP_V2.md`, `docs/TRANSPORTS.md`, `docs/README.md`, `AGENTS.md`.

- [ ] **Step 1: Threat model.** Add the website, card mailbox, chat mailboxes,
  Tor and the signed list as actors. Copy the design's "who can see what" table.
- [ ] **Step 2: Product, roadmap and transports.** Apply the changes listed under
  "If this is accepted" in the design. Independent clients stay on the roadmap.
- [ ] **Step 3: `AGENTS.md`.** Limit the confidential handoff and comparison rules
  to secret invitations. Add: "Public cards contain no secret. Name who vouched.
  Never connect outside Tor."
- [ ] **Step 4: Check.** Run `node scripts/check-repository.mjs` and
  `node --test scripts/*.test.mjs`. Expect no failures.
- [ ] **Step 5: Commit** as `docs: align project rules with public card chat`.

### Task 5: The request for review

**Files:** create `docs/plans/PUBLIC_CARD_REVIEW_REQUEST.md`.

- [ ] **Step 1: Write one page** the owner can send to a reviewer: what the system
  is, what to read, and five questions. Is the statement complete? Can a mailbox
  or website do more than we say? Is reusing the card key for 21 days acceptable?
  Is the warning for a short address honest enough? What did we not ask?
- [ ] **Step 2: State what the review holds up:** vouching and joining code.
- [ ] **Step 3: Have someone who wrote none of tasks 1 to 4 read all of it** and
  try to answer the five questions. Fix what they find.
- [ ] **Step 4: Commit** as `docs: request public card review`.

## Done when

An outside reader can check the whole handshake from task 2 alone, the model
gives every expected answer, and nothing claims that the design is reviewed.

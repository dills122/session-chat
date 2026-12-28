# Proposed spec: open protocol profile v1

Proposed for review, checked against source at `0c4d26b`. Read this first if
you want to write a client in another language or replace a service. It says
what you can replace, what must stay the same and what is still missing.

It adds no wire field, code point or behavior. The linked specs and accepted
ADRs define the rules and win over this page. [Proposed rules](#proposed-rules-not-in-force)
are listed separately.

**You cannot build an interoperable client from the documents yet.** The
invitation, protected request and Welcome endpoint are specified byte for
byte. The network link, clock, message body and some MLS settings are not.
See the [gaps](#gaps).

## Four words used precisely

| Term | Meaning | Example | To change it |
| --- | --- | --- | --- |
| Service role | A job with its own rights | Host client, mailbox, relay, admission method | Needs a new architecture decision |
| Protocol profile | One closed set of versions, limits and rules | The set below, or `session-chat.transport.fast.v1` for delivery | Needs a new profile version. Never a fallback. |
| Provider instance | One operator and configuration filling a role | Mailbox operator A | Fresh session only |
| Local implementation | Code on one side of the boundary | MLS library, storage engine, adapter | Free for a new session, if every rule below still holds. A live session keeps its cryptography backend, suite and storage format ([ADR 0013](../adr/0013-use-a-provider-neutral-message-session-interface.md)). |

A provider that says it supports a profile has not proved it. Local policy
decides what is allowed.

## The first profile

One host invites one guest with a private capability. No account is involved.
This page calls the set `private-capability-two-person`. **That name is for
documents only.** Never send it, parse it or treat it as negotiated.

The limits, paths and gaps below describe (1,1). The opt-in
[local stream experiment](../../apps/sessionctl/README.md#headless-local-stream-lab)
uses (2,2) in memory. Neither profile accepts the other.

| Choice | Only accepted value | Defined in |
| --- | --- | --- |
| Invitation | Schema 2, Ed25519 strict signature, single use | [Invitation v2](PROTECTED_CAPABILITY_JOIN_V1.md#signed-capability-invitation-v2) |
| Protected request | Join schema 1, encryption suite 1 in PSK mode | [Cryptographic profile](PROTECTED_CAPABILITY_JOIN_V1.md#cryptographic-profile) |
| Admission | Mode 1, proof version 1, bound to the exact KeyPackage | [ADR 0009](../adr/0009-bind-admission-to-the-mls-key-package.md) |
| Membership | MLS 1.0, ciphersuite 1, Basic credential, two members | [ADR 0012](../adr/0012-select-mls-rs-for-the-phase-1-laboratory.md) |
| Welcome and messages | Opaque envelope v1 | [Layout](../../crates/session-protocol/README.md#version-1-opaque-envelope), with the encoding rules in [ADR 0005](../adr/0005-use-deterministic-cbor-for-v2-wire-objects.md) |
| Application protocol | Value 1, no message body defined | [Code points](PROTECTED_CAPABILITY_JOIN_V1.md#code-point-registry) |
| Transport value | 1, local memory | [Code points](PROTECTED_CAPABILITY_JOIN_V1.md#code-point-registry) |

These values only work together. Invitation v1 has no request encryption key,
so it cannot start this join. Refuse any other value. Do not guess a nearby
one or combine rows from different versions.

| Limit | Value |
| --- | --- |
| Invitation, protected request, decrypted request, KeyPackage | 512 B, 32 KiB, 24 KiB, 16 KiB |
| Envelope, its ciphertext, one application message | 64 KiB, 60 KiB, 16 KiB |
| Request lifetime accepted by the current host | 3,600 s |
| Request issue time ahead of the host's clock | **0 s.** The in-memory verifier alone allows 5 s, but [durable reservation](#request-issue-time) refuses it before review. |
| Total KeyPackage leaf lifetime accepted by both current clients | 3,600 s |
| Pending requests held by the current host | 8 |
| Delivery attempts for one Welcome | 3 |

The first two rows come from the wire specs. The rest are the current clients'
policy, not values a peer can learn from the wire.

### Request issue time

The host checks a request twice before anyone reviews it. The in-memory
verifier accepts an issue time up to 5 seconds ahead. The durable store then
refuses any issue time its clock has not reached, even with a valid KeyPackage.
It stores nothing, and the invitation stays available there. The in-memory
reservations are already made and end with the terminal's run. So a client must
not rely on the 5 seconds. A [test](../../crates/storage-sqlcipher/tests/capability_composition.rs)
records both decisions for one request. Whether to allow any skew is open, in [G1](#gaps).

## What can be replaced

| Role | You may replace | You must preserve | Missing today |
| --- | --- | --- | --- |
| Host or guest client | Language, user interface, process layout | Pinned bytes, [check order](PROTECTED_CAPABILITY_JOIN_V1.md#processing-order), explicit approval, one Add of the exact verified KeyPackage | [G1–G6](#gaps) |
| Cryptography library | Implementation of HPKE, MLS and Ed25519 | Exact suites and [MLS settings](#mls-settings). Private keys never leave the client. New sessions only. | Real test vectors, G5 |
| Local storage | Engine and private record format, for new sessions | One atomic commit of membership, approval, invitation use, replay record and pending Welcome. [Exact recovery](INVITER_JOIN_TRANSACTION_V1.md#recovery-api) after an unknown result. | Crash evidence for a second engine |
| Mailbox or delivery provider | Operator, address, adapter | Envelope bytes unchanged. Separate deposit, receive and acknowledgement rights. [Delivery semantics](TRANSPORT_ABSTRACTION_V1.md#portable-delivery-semantics) and [error codes](TRANSPORT_ABSTRACTION_V1.md#error-contract). | Durable remote mailbox. Way to name an operator to the peer. |
| Relay and address lookup | Nothing in the current terminal. It uses the public N0 preset. | Private keys and envelopes stay out of reach. No route outside policy. | Operator choice, G3 |
| Handoff channel | Any confidential channel where the guest can authenticate the sender | Exact file bytes | Depends on people. A replaced file can be [valid and signed](../adr/0038-interactive-fast-terminal.md#single-file-handoff-rc7). |
| Admission method | Nothing. Only the capability method has a code point. | The ADR 0009 binding and explicit host approval | Shared approval interface, [ADR 0022](../adr/0022-use-a-provider-neutral-approval-context.md) |

Storage records, including the 73-byte approval record, are private to one
client. Treat them as opaque. Never read a profile or admission method out of
an older record.

### Example: change the mailbox operator

**Allowed.** End or abandon session 1. Start session 2 on operator B with a
fresh invitation, session keys, group, mailbox, three fresh rights and a
fresh route binding. Invitation format, admission, MLS and envelope stay the same. Each
client's local policy must allow B before contact.

**Forbidden.** Send session 1's committed Welcome, a retry or a poll to
operator B. The route check refuses with `RouteChanged`. B receives no
connection, the Welcome stays pending and the membership commit is unchanged.
A retry on operator A can still succeed. History H9 runs both halves.

The check asks the adapter and the resolver which operator each is set up for.
It trusts their answers, so a substitute that names A but contacts B defeats it.
Permission covers one committed Welcome, not any other that is waiting. No
client uses this checked delivery yet.

Changing Fast to Private is a different profile, not a different operator.
No Private provider exists, so requiring it refuses today.

## One session, end to end

| Step | Who decides | Protocol bytes | Must be true first | If it fails |
| --- | --- | --- | --- | --- |
| 1. Choose route | Each client's local policy | None | Known policy, time and compatible provider | No endpoint, lookup or invitation |
| 2. Issue | Host | Signed invitation v2 | Opening keys saved durably | Nothing to share |
| 3. Hand off | Two people | Same bytes, confidential channel | Guest trusts the sender | Outside the protocol |
| 4. Request | Guest | Protected join request | Valid unexpired invitation, own route allowed, fresh KeyPackage and mailbox | Nothing sent. [Contact may already have happened](#contact-before-the-request). |
| 5. Verify | Host | None | Size, version, time, HPKE opening, exact KeyPackage tuple and replay, before any reservation. Then durable reservation, which also requires the [issue time](#request-issue-time) to have arrived. | No durable reservation or review. One coarse error. |
| 6. Approve | Host's person | None | Verified request reserved. Expiry checked again. | No Add. See [what a refusal leaves](#refuse-do-not-repair). |
| 7. Commit | Host's store | None | Exact approved KeyPackage | [Unknown result](INVITER_JOIN_TRANSACTION_V1.md#recovery-api) stays reserved. Ask the store. Never repeat Add. |
| 8. Deliver | Host, deposit right only | Envelope holding the MLS Welcome | Commit known to have succeeded | Membership stays. Retry the same bytes on the same route. |
| 9. Import | Guest | None | Welcome matches the guest's own KeyPackage | Guest not joined. Host may still show two members. |
| 10. Ready | Host waits for guest | Protected message | Guest imported | Host does not open chat. Membership is not undone. |
| 11. Data | Either member | Envelope holding an MLS PrivateMessage | Both joined | Reject the message. Epoch unchanged. |
| 12. End | Either member | Protected message | — | Link ends. MLS removal does not happen. |

Verification, approval, commit, delivery, import and readiness are separate
facts. None proves the next. The guest may only learn that joining failed,
with no reason, even when the host committed.

### Contact before the request

Only a failed **local check** guarantees no contact: a bad or expired invitation,
or a route the client's own policy refuses. The terminal guest runs those first.
It then looks up and connects to the host, and only after that builds its request.

A request can still fail there. The terminal asks for a fixed 120 seconds. An
invitation with 60 seconds left passes the local checks, but its request would
outlive it, so sealing fails. No request leaves the guest, yet the lookup service
and the host may already have seen the connection. Do not report that as a route
refusal. Nothing requires a client to check this before contact.

### Two existing paths

Both use the pinned tuple, including transport value 1. Neither is an
independent client.

| | Headless LocalV1 | Experimental Fast terminal |
| --- | --- | --- |
| Run | [`sessionctl`](../../apps/sessionctl/README.md) | [`sessionctl-chat`](../../apps/sessionctl/README.md#interactive-terminal-chat) |
| Approval | Automatic | Person, within 60 seconds |
| Welcome carriage | Local mailbox with three rights | Sent on the open link. Guest puts it in its own memory mailbox, imports, then acknowledges itself. The host sees no acknowledgement. |
| Messages | Local mailboxes, polled and acknowledged | One ordered link, no mailbox |
| Step 10 | **None.** The script goes straight to data. | Exact payload `ready` |
| Message body | Raw bytes | `text:` plus 1–1,024 bytes |
| Step 12 | None. The script updates keys, removes the guest and checks a later message fails. | `close` answered once by `close`. No update or removal is ever sent. |
| Restart | Host transaction only | None. Start a new session. |

So the application value 1 covers two different message bodies. Transport
value 1 travels over a Fast link in the terminal. Read it as the Welcome
contract used, not as permission to use a network or a refusal of one.

## Three kinds of object

Keep these apart when you implement or test.

**Protected objects** belong to the common contract: the signed invitation,
the protected request, the Welcome endpoint inside it and the envelopes that
hold MLS bytes. A link or mailbox carries them unchanged.

**The handoff** belongs to people. The common object is the signed invitation.
The terminal wraps it in a [`SCINV001` file of at most 616 bytes](../adr/0038-interactive-fast-terminal.md#single-file-handoff-rc7)
that also names the host endpoint. Its signature proves the invitation signer
chose that endpoint. It does not prove who the sender is.
The Fast adapter's `.v2` mailbox file is unrelated and grants all three rights.

**The link** belongs to one delivery provider. The current terminal link is
private and experimental. It is recorded here so you can recognize it, not
as something to adopt:

| Layer | Bytes | Source |
| --- | --- | --- |
| Connection | Iroh with ALPN `session-chat/fast-link/1`, one two-way stream opened by the guest. Other Session Chat tools use the same ALPN. | [`transport-iroh`](../../crates/transport-iroh/src/lib.rs) |
| Frame | 4-byte big-endian length, then that many bytes. Never empty. | [`transport-iroh`](../../crates/transport-iroh/src/lib.rs) |
| First frame each way | `SCCHAT01`, `SCL1IPC1`, then one byte each for version `1`, kind, sequence and part count. Each part has a 4-byte big-endian length. | [`ipc.rs`](../../apps/sessionctl/src/l1_process/ipc.rs) |
| Guest's first frame | Kind 1, sequence 1, one part: the protected request | [ADR 0038](../adr/0038-interactive-fast-terminal.md#interactive-wire-contract) |
| Host's first frame | Kind 2, sequence 2, two parts: Welcome endpoint, then envelope | [ADR 0038](../adr/0038-interactive-fast-terminal.md#interactive-wire-contract) |
| Later frames | One bare envelope. No `SCCHAT01` or `SCL1IPC1`. | [`chat.rs`](../../apps/sessionctl/src/l1_process/chat.rs) |

## MLS settings

[RFC 9750 section 7](https://www.rfc-editor.org/rfc/rfc9750.html#section-7)
lists choices two MLS deployments must share. The middle column is enforced.
The right column is what `mls-rs` 0.56.0 or our store happens to do. It is
**unresolved** and not a requirement.

| Topic | Enforced now | Unresolved |
| --- | --- | --- |
| KeyPackage | Exactly MLS 1.0, ciphersuite 1 and Basic in its capabilities. No extensions or extra proposals. Adding even an unknown value is refused. | None |
| KeyPackage lifetime | At most 3,600 s in total, including any backdating. The host checks the guest's package and the guest checks every leaf in the joined tree that has a lifetime ([ADR 0041](../adr/0041-cap-total-leafnode-lifetime.md)). It must also be valid at the checking client's time. Ours starts at its creation second and lasts an hour. A clock one second behind refuses it, whatever [issue time](#request-issue-time) the request has. [Tested at admission](../../crates/admission-capability/tests/capability_admission/timing.rs) too. | Clock skew, part of [G1](#gaps) |
| Identities | Fresh random 32-byte credential and group ID per session | None. Multiple devices are unsupported. |
| Welcome | Ratchet tree is the only GroupInfo extension accepted | None |
| Joins and proposals | One Add of the approved KeyPackage. Any result other than a message or commit is refused, including reinitialization. | Which proposals a commit may contain. External joins are only off by library default. |
| Authenticated data | Empty when sent. An **application message** with any is refused. | Commits with any. Our adapter does not check them. |
| Commit framing | Nothing | Update and removal commits are signed but **not encrypted** |
| Reordering | Replays and future-epoch messages are refused. Future messages are not buffered. | Library accepts up to 1,024 skipped messages per sender. Buffering policy. |
| Past epochs | Nothing | Memory store keeps 3. SQLCipher store never deletes them. |
| Padding, key update schedule, resumption PSK | Nothing | Library padding steps. No schedule. PSK retention not chosen. |

[ADR 0045](../adr/0045-allow-longer-key-packages-for-public-cards.md), proposed and not in
force, would allow 604,800 s and an earlier start for [public cards](PUBLIC_CARD_V1.md) only.
This profile keeps 3,600 s.

### Who can see what

Content stays inside HPKE and MLS. Metadata depends on where you stand.
This table follows from the formats and code. It is not a packet capture.

| Actor | Sees | Never receives |
| --- | --- | --- |
| Host and guest | Each other's session credential, public keys and plaintext. On a direct Fast path, each other's network address. | An account identity through the protocol. The other's private keys. |
| Handoff channel | The whole invitation. Anyone who can read it can try to join. | Approval or membership |
| Relay or lookup service on a Fast link | Endpoint public keys, addresses, timing and sizes | Envelopes or MLS headers. The link encrypts them. |
| Mailbox operator | Every envelope's expiry and size. In application messages and commits, the **MLS group ID and epoch in clear**. Commits also show their sender position. A Welcome shows neither group ID nor epoch. | Message text, the invitation, private keys |
| Identity provider | Nothing from this profile. Its client code makes no such call. | Any request |

The group ID lets an operator link mailboxes that carry messages or commits of
the same session. It does not link a mailbox that holds only a Welcome. Timing,
size or network address might.

The live terminal has no mailbox operator and sends no commits, so there only
the two members see that header. The scripted path and any future mailbox differ.
Changing operators does not remove data an earlier operator already saw.

## Refuse, do not repair

- An unknown or missing version, suite, policy or time stops the step that
  needs it. Never substitute a default.
- Requiring Private refuses today. Never offer Fast in its place.
- A code, name or preview shown on screen grants nothing. In this profile an
  Add needs the exact pending request and explicit approval.
- Expected desk, role or named-person checks are unsupported. Do not present
  a valid invitation signature as one. See the [recipient analysis](../research/RECIPIENT_AUTHENTICATION.md#recommendation).

A refusal stops the next effect. It does not undo earlier ones:

| Refused at | Must not follow | May remain |
| --- | --- | --- |
| First route decision | Endpoint, lookup or peer contact in this attempt | Nothing from this attempt |
| Route decision on retry | Further contact | Earlier exposure and spent attempts |
| Request verification | A reservation or Add for this request | The connection already made. The invitation stays available, reserved, consumed or expired, as it was. |
| Approval: declined, late or cancelled | Add for this request | A still-valid invitation becomes available again, unless the client ends the run as the terminal does. Replay memory below. |
| Commit with unknown result | Second Add or release | Reservation, until the store proves the result |
| Delivery, import or readiness | Chat opening | Committed membership and a consumed invitation on the host |

**Replay memory differs.** The in-memory verifier forgets a request when it
is declined or expires. The durable store keeps its ID, nonce and fingerprint
until the invitation expires, across decline and restart. Only the durable
store may answer whether a declined request was seen before.

## Histories to reproduce

A substitute must reach the same decision with the same effects at that step.
Compare counts and states, not error text, timing or random bytes. Put longer
or generated histories in the [models and corpora](../GENERATED_TESTING.md).

| ID | What happens | Expected decision and effects | What can still happen | Evidence |
| --- | --- | --- | --- | --- |
| H1 | Private invitation, approval, ready, text both ways, close | One Add, two members, texts arrive in order | A new session with a new invitation | `terminal_chat` |
| H2 | Host declines | No Add or Welcome. Guest sees only a failed join. | Terminal ends the run. Host may start again. | `terminal_chat` |
| H3 | Approval arrives after 60 seconds, even after review | Refused. No Add. | As H2 | `approval_clock` |
| H4 | The same request again, or its proof moved to another KeyPackage | Refused before review. No Add from it. | Whatever the invitation already allowed. A review in progress continues. | `l1_process`, `capability_approval` |
| H5 | Someone else with the invitation sends their **own valid request** | It is not a replay. Alone, it reaches review, and approval would add that device. During another review it is refused. | Host can decline it, then review a fresh request while the invitation is valid | `capability_approval` |
| H6 | Unknown version, suite or profile | Refused when decoded or bound | Nothing for that input. No fallback. | `protected_capability_join`, `profile_binding` |
| H7 | Private required, Fast offered | Refused. No endpoint, lookup, peer or invitation in this attempt. | Only a person changing local policy | `chat::route` |
| H8 | Commit result unknown | Reserved. No second Add. | Store proves commit or non-commit, then continue | `durable_authorization` |
| H9 | Operator A fails, client tries B | `RouteChanged`, no contact with B. Retry on A succeeds. A fresh session on B succeeds. | A for session 1, B for session 2 | `route_retry` |
| H10 | Welcome deposited twice, then a different one | Same bytes are one delivery. Different bytes refused. An acknowledged Welcome does not return. | Acknowledge the original | `local_welcome_mailbox` |
| H11 | Messages arrive late, twice or before their epoch | Late accepted once. Replay and future epoch refused. State stays usable. | Continue after the missing commit arrives | `lifecycle` |
| H12 | Capability session while the account issuer is down | Joins. No account calls. | Unaffected | `mixed_admission` |

Run them offline with pinned Rust. Each line must report at least one test:

```sh
# Controls that must succeed, by part
cargo test --locked --offline -p sessionctl --test terminal_chat approved_pair_can_chat_in_both_directions_and_close
cargo test --locked --offline -p sessionctl --test phase_one headless_flow_joins_exchanges_updates_and_removes
cargo test --locked --offline -p sessionctl --lib an_explicit_fast_choice_reaches_a_real_conversation_once
cargo test --locked --offline -p admission-capability --test capability_approval intended_holder_joins_once
cargo test --locked --offline -p session-crypto-mls --test lifecycle exact_validated_key_package
cargo test --locked --offline -p storage-sqlcipher --test durable_authorization exact_committed_membership
cargo test --locked --offline -p transport-iroh --test conformance
cargo test --locked --offline -p transport-conformance --test delivery_contract
# H2, H3, H7
cargo test --locked --offline -p sessionctl --test terminal_chat declined_request_never_receives_a_welcome
cargo test --locked --offline -p sessionctl --lib approval_clock
cargo test --locked --offline -p sessionctl --lib chat::route
# H4, H5, and replay after decline in the durable store
cargo test --locked --offline -p sessionctl --test l1_process hostile
cargo test --locked --offline -p admission-capability --test capability_approval holders
cargo test --locked --offline -p storage-sqlcipher --test durable_authorization explicit_rejection
# H6
cargo test --locked --offline -p session-protocol --test protected_capability_join rejects_unknown
cargo test --locked --offline -p session-transport --test profile_binding binding_rejects_unknown
# H8
cargo test --locked --offline -p storage-sqlcipher --test durable_authorization outcome
cargo test --locked --offline -p storage-sqlcipher --test durable_authorization ambiguous
# H9, H10
cargo test --locked --offline -p sessionctl --test route_retry
cargo test --locked --offline -p session-transport --test local_welcome_mailbox
# H11, visible MLS header, KeyPackage clock
cargo test --locked --offline -p session-crypto-mls --test lifecycle update_and_reordered
cargo test --locked --offline -p session-crypto-mls --test lifecycle current_framing
cargo test --locked --offline -p session-crypto-mls --test lifecycle no_allowance
# H12
cargo test --locked --offline -p sessionctl --test mixed_admission
```

What stands behind these results:

- **Real parts:** MLS, HPKE and SQLCipher in H1, H4, H5 and H8 to H11 as
  applicable, and an Iroh link on this computer in H1, H2 and H9.
- **Doubles:** H7 replaces the public network with a counting stand-in. H12's
  account issuer runs in the test. H3 moves only the prompt clock. H9's
  outage is an operator that drops a request.
- **Counts:** H7, H9 and H12 count attempts in normal runs. They are not
  packet captures.
- **Limits:** H9 covers host delivery, not a guest collecting from B. The
  framing and clock tests record current behavior. A reviewed change of
  setting should update them.

### Generated checks

These suites try many histories or values for the same rules. The [guide](../GENERATED_TESTING.md#run-and-replay)
has their seeds and budgets. The first block of commands above still comes
first, because a generated refusal needs a passing control too.

| Cases | Generated check | Still not covered by it |
| --- | --- | --- |
| H1, H2, H12 | [Admission sequences](../../apps/sessionctl/tests/admission_sequence_model.rs). `cargo test --locked --offline -p sessionctl --test admission_sequence_model` | Readiness, chat text and close. Account sessions are simulated. |
| H3 | [Approval prompt](../../apps/sessionctl/tests/unit/approval_history.rs). `cargo test --locked --offline -p sessionctl --lib approval_history` | Membership. The fixed `approval_clock` case checks that no Add follows. Also system sleep, real time and what a person understood. |
| H4 | [Admission time](../../crates/admission-capability/tests/capability_admission/timing.rs). `cargo test --locked --offline -p admission-capability --test capability_admission timing::` | A real clock and durable storage. The in-memory verifier's 5 s allowance does not help a KeyPackage made in the same second. [Durable reservation](#request-issue-time) allows none. |
| H4, H6 | [Join values](../../crates/session-protocol/tests/join_wire.rs), with a fuzz target. `cargo test --locked --offline -p session-protocol --test join_wire` | Encryption, policy and unknown versions, which have fixed tests |
| H5 | [Two holders](../../crates/admission-capability/tests/capability_approval/holders.rs) checks 12 competing orders against a model. [Two open reviews](../../crates/admission-capability/tests/capability_approval/reviews.rs) adds a rival, swapped answers and restart. [Admission histories](../../crates/admission-capability/tests/admission_history.rs) add a second verifier and have a fuzz target. Command above, and `cargo test --locked --offline -p admission-capability --test capability_approval review` and `cargo test --locked --offline -p admission-capability --test admission_history`. | More holders. Shipped hosts review one request at a time. |
| H7, H9 | [Route histories](../../apps/sessionctl/tests/route_history_model.rs). `cargo test --locked --offline -p sessionctl --test route_history_model` | Real networks. Only H9's named test starts a fresh session. |
| H8 | [Durable commit histories](../../crates/storage-sqlcipher/tests/unit/commit_history.rs). `cargo test --locked --offline -p storage-sqlcipher --lib commit_history`. [Approval record histories](../../crates/storage-sqlcipher/tests/approval_record/histories.rs). `cargo test --locked --offline -p storage-sqlcipher --test approval_record`. An [in-memory model](../../crates/session-inviter-transaction/tests/join_history.rs) also has a fuzz target. | Power loss and restored older storage |
| H10 | [Welcome mailbox](../../crates/session-transport/tests/welcome_mailbox_model.rs). `cargo test --locked --offline -p session-transport --test welcome_mailbox_model` | Concurrent callers, storage, a remote operator and [time moving backward](../GENERATED_TESTING.md#replay-admission-time-welcome-mailbox-and-join-values) |
| H11 | [Commit order](../../crates/session-crypto-mls/tests/membership_history.rs) and [message delivery](../../crates/transport-conformance/tests/memory/model.rs). `cargo test --locked --offline -p session-crypto-mls --test membership_history` and `cargo test --locked --offline -p transport-conformance --test memory` | Loss across a real link, and the 1,024-message limit |

### Test a substitute

A part that refuses everything passes every refusal test. So start with a
control that uses the part you replaced:

| Part replaced | Must succeed first |
| --- | --- |
| Host or guest client on the Fast link | H1, once in each role |
| Welcome or message mailbox | The shared [connected delivery case](../../crates/transport-conformance/src/delivery.rs), then the fresh session in H9. **H1 uses no provider mailbox, so it proves nothing here.** |
| Local storage | `phase_one` and `exact_committed_membership` |
| Cryptography library | `exact_validated_key_package`, then H1 or `phase_one` |
| Admission verification | `intended_holder_joins_once` |
| Route policy | `an_explicit_fast_choice` |

1. Run the control with the current parts. Replace **one** part and run it
   again. If it fails, stop. Its refusals prove nothing.
2. For each refusal, change one input. Record the decision, contacts started,
   Adds, epoch, pending delivery and remaining rights.
3. Put that input back in a **fresh** session and require success. This
   catches a part that rejects everything or stays broken afterward.
4. Break one rule on purpose, such as ignoring the operator. The comparison
   must fail. This shows the test can detect a fault. It is not a measured
   result. The [route model](../../apps/sessionctl/tests/route_history_model.rs)
   keeps such broken clients for every route rule.
5. Report exact versions, histories run, histories skipped and open gaps.

Rust delivery providers can run the shared case today, as
[Iroh](../../crates/transport-iroh/tests/conformance.rs) and
[memory](../../crates/transport-conformance/tests/delivery_contract.rs) do.
The memory file also keeps an adapter that deletes on poll, which the case
must catch. There is no way yet to attach a client from another language.

Passing shows that this implementation works with that part. It is not
interoperability. That needs two independent implementations of one profile
([#514](https://github.com/dills122/session-chat/issues/514)).

## Gaps

| ID | Missing | Effect | Needed |
| --- | --- | --- | --- |
| G1 | **Real clock.** Both paths use a [fixed time in March 2030](../../apps/sessionctl/src/lib.rs) for invitations, requests, KeyPackages and envelopes. | A client using real time cannot join. Real expiry has no evidence. The live link also ignores message envelope expiry and duplicate envelope IDs. It relies on MLS to refuse a replay. | Shared time and skew rules, including for KeyPackages. Unknown-time refusal. Tests at each boundary. |
| G2 | **Link specification.** ALPN use, lengths and the first frame are defined only in source. | Copying them couples a client to a private test format | A versioned link contract with fixtures |
| G3 | **Transport binding.** The wire says 1 (local) while each client separately binds Fast. No value for Fast exists. Nothing authenticates a shared choice. | Peers cannot detect that they disagree. No operator can be named. | New code point and downgrade tests |
| G4 | **Message body.** One value covers two formats. | A peer cannot tell which it will receive | A body specification with its own value |
| G5 | **Vectors.** The [`join-v1` hex files](../../crates/session-protocol/tests/fixtures/join-v1/README.md) check serialization only. Their package and ciphertext are placeholders. No real KeyPackage, sealed request, Welcome or message is published. | An author cannot check cryptography without running our code | Synthetic complete vectors and an independent reader |
| G6 | **MLS choices** marked unresolved [above](#mls-settings) | Clients may join, then fail on reordering, or expose more than expected | One reviewed value per row |
| G7 | **Guest recovery.** A guest restart loses its identity. | No resume. Start again. | [Guest Welcome proposal](GUEST_WELCOME_RECOVERY_V1.md) |
| G8 | **Restored older storage** is not detected | Old state may look current | Freshness source outside the store ([#515](https://github.com/dills122/session-chat/issues/515)) |

[Proposed ADR 0040](../adr/0040-require-a-complete-profile-for-interoperability.md)
asks for G1–G6 to be settled together under new values. The proposed
[local stream profile](LOCAL_STREAM_PROFILE_V1.md) addresses G1–G4 and G6
for one synthetic script with separate host and guest processes on one
computer. In the example both roles use the same implementation. The guest
cannot inspect the unsent Commit or every private GroupSecrets field.
**G5 remains open.** [Synthetic examples](fixtures/local-stream-v1/README.md)
now cover the unencrypted (2,2) structures, one KeyPackage, message order and
times. There are no complete vectors: no sealed request, Welcome or message.

One [independent guest](../../spikes/stream-guest/README.md) and one
[independent host](../../spikes/stream-host/README.md) have each completed that
script with the unchanged example, and with each other. Later builds
of the same programs also completed a [fixed dialogue](../../spikes/stream-interop/README.md#dialogue-script)
of up to eight rounds. These were
[recorded runs on macOS](../../spikes/stream-interop/README.md#evidence), on one
computer. Both share no Session Chat code but use the same MLS library, provider
and Ed25519 library, so agreement says little about those. This does not complete
the profile's [evidence list](LOCAL_STREAM_PROFILE_V1.md#evidence-before-any-claim).
[#514](https://github.com/dills122/session-chat/issues/514) stays open and
ADR 0040 stays proposed. To repeat the runs, use the
[local demonstration](../../spikes/stream-interop/DEMO.md).

None of these experiments adopts a profile. The gaps above stay open for (1,1) and
every network.

## Proposed rules, not in force

These come from cross-checking the admission, recipient and recovery research.
None is adopted by listing it here. The second column says where one already
applies.

| Proposed rule | Today |
| --- | --- |
| The admission method is fixed when the invitation is issued | True for this profile, which signs mode 1. A second method has no code point. |
| Each review has one local handle that works once | In force for capability requests, inside one process ([ADR 0022](../adr/0022-use-a-provider-neutral-approval-context.md#amendment-bind-one-answer-to-one-live-review)). No other method can be approved. |
| A policy or context change cancels an open review | A review can be cancelled without an answer, and expiry is checked again before the Add. A policy change during review is not noticed. |
| Work before proof is bounded, and reservation comes only after verification | In force for capability requests |
| An independent expectation is checked before import when required, and again before ready | Unsupported. No verified-recipient mode ([#512](https://github.com/dills122/session-chat/issues/512)). |
| Expiry of a role and expiry of a mailbox are separate limits | No role exists |
| Guest import, KeyPackage retirement and "acknowledgement owed" commit together, even if resume is allowed only after import | The first two commit together in the storage test. The third is not recorded ([#513](https://github.com/dills122/session-chat/issues/513)). |
| Recovering readiness and detecting a restored store are separate decisions | Neither exists |

Whether people compare codes correctly is a separate experiment. No result
here measures it.

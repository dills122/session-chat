# ADR 0038 — One interactive Fast conversation

Status: accepted for the terminal laboratory; exception for
public cards proposed in [ADR 0043](0043-admit-a-guest-through-a-public-card.md), not in force

Date: 2026-12-12

## Decision

Keep the scripted evidence tools unchanged. Give `sessionctl-chat` its own
two-person session over one ordered [Fast link](0024-use-iroh-for-the-fast-online-link.md).
Use the existing [offline import](0037-import-fast-handoffs-offline.md),
capability verification, SQLCipher transaction and Welcome delivery path.
There is no new admission method, membership factory or persistent chat log.

### Single-file handoff (RC7)

The host publishes one private `.v2` file. **Import and join** accepts
the quoted or unquoted path. Keep the ID visible for direct commands.
For RC6, enter the separate host ID first, then the original signed v2
invitation path. RC6 readers cannot import the new wrapper.

The local file is the following concatenation, capped at 616 bytes.

| Bytes | Content |
| --- | --- |
| 8 | ASCII `SCINV001` |
| 32 | Host endpoint public key in binary form |
| 64 | Ed25519 host binding signature |
| 1–512 | Exact canonical signed capability invitation v2 |

During issuance the invitation signer also signs
`session-chat/invitation-host/v1` followed by one NUL byte, the 32-byte
host key and the 64-byte signature of that exact signed invitation. The
signing key stays inside the provider and is discarded after issuance.
The outer binding is disposable. The stored descriptor, HPKE contexts,
MLS membership rules and network frames are unchanged.

Verify the canonical descriptor, scripted validity, endpoint and binding
offline at import and again on protected-file join. Reject an explicit ID
mismatch. Only the original canonical v2 format accepts an unbound ID
supplied separately. Never retry a failed wrapper as a raw invitation.
Use a trusted, confidential handoff. A replacement file can carry its own
valid invitation and host key.

Each path or ID prompt allows three attempts and `/quit`. The menu cleans up its
private copy on return and leaves the original untouched. Direct `join`
still requires an imported file and explicit ID.

### Direct open (RC8)

`sessionctl-chat open <file>` accepts only a signed host-bound invitation
at an absolute path. Reuse the menu import and private copy. Require an
interactive terminal, show the Fast network notice and ask for an exact
`/join` line after offline verification. Any other response or EOF cancels
before network use. Dispatch one ordinary join on confirmation and clean
up the private copy on return. Host approval remains mandatory.

### Guest review (RC10)

After **J** verifies the file offline, show the same review as direct
`open`. Explain that the sender is unverified and Fast can expose addresses
and timing. Require a fresh, exact `/join` line before starting the session,
including when the guest supplied a separate RC6 host ID. A blank line
or any other answer cancels. Check cleanup of the private copy before
returning to the menu. Loss of input ends the app after cleanup. The
original download and separate `import` and `join` commands are unchanged.

### Host approval

The joining terminal displays the first six bytes of its KeyPackage reference
as twelve lowercase hex digits. The host displays the same field from the
[approval context](0022-use-a-provider-neutral-approval-context.md) after
verification and reservation. Starting with RC3, the host compares the code
separately and types `/approve` within 60 seconds. Retyping the code added
friction without proving the host compared it with the guest. The client
holds one verified request throughout the prompt, so the decision applies
only to that reserved KeyPackage. The prompt takes that request's live review
and returns [its only answer](0022-use-a-provider-neutral-approval-context.md#amendment-bind-one-answer-to-one-live-review). The earlier `/approve CODE` form still
requires the exact code if supplied.

While awaiting approval, either terminal can use `/verify` to redisplay
the same code and explain the limits of invitation possession. The host
shows the time left on the original decision deadline and requires fresh
input. The guest keeps the pending Welcome read. Neither side sends a
frame or changes the request or decision.

Blank lines and unknown commands repeat the prompt for the same request
without extending its deadline. A mismatched supplied code, `/reject`,
`/quit`, stale input, EOF or timeout rejects the request, abandons the
pending authorization and ends the run.
The client rejects responses timestamped before the approval prompt even if
the code matches. It discards text timestamped before the connected prompt
to keep queued approval input out of messages. The [threat model](../THREAT_MODEL.md)
describes the limits of this local clock check. Local quit and EOF
still close the session. A new run uses a fresh invitation. The comparison
helps people match a request over a separate trusted channel. It provides no
independent proof of identity.

Before a guest arrives, `/invite` shows the host the original file path and
time left. It never reads or recreates the file. The host discards ordinary
input. The same pending accept keeps its deadline and candidate budget.
Once approval begins, `/invite` is an unknown command. While waiting for
the Welcome, the guest discards ordinary input without restarting the frame read.
Neither wait extends its deadline. In either role, `/quit` or loss of input
cancels the wait. The host explains local approval failures without
echoing input. No refusal reason is sent to the guest.

## Repeating menu

The no-argument app may run several independent conversations in sequence.
After a normal close, cancellation, refusal or expected connection failure,
return to the menu only after checked cleanup. A cleanup error ends the app.
Each conversation creates its own endpoint, invitation context, runtime and
private root. Nothing resumes. Direct commands remain single-use.

Only a menu host waiting for a guest can use `/new`. Cancel that wait,
drop the endpoint and complete invitation and session cleanup before
starting Host again. Discard input completed before the new invitation
prompt. A validated request takes priority over a simultaneous command.
During approval, `/new` cannot replace the request or extend its deadline.

While waiting, a menu host can type `/show` to select the current invitation
in Explorer, Finder or a Linux file manager supporting FileManager1.
Use the same path and time display as `/invite` even when the desktop is
unavailable or busy. Keep the pending accept, deadline and candidate budget.
After `/new`, only the replacement is eligible. Approval ignores `/show`.
Loopback tests skip desktop launches. On each native desktop, check that
`/show` selects the replacement and that leaving the window open through
session cleanup causes no missing-folder alert.

One bounded reader stays with the terminal so a blocked session reader
cannot consume the next menu command. Discard lines completed before each
new menu prompt. Menu paths and the reader in both modes are bounded at
4,096 bytes per line. A longer line stops input without interpreting its
tail as a command. Stop the menu reader on queue overflow.

Once connected, discard complete lines over 1,024 UTF-8 bytes locally
and show the limit without echoing the text. Keep the pending frame wait,
idle warning and deadline intact. The 1,024-byte limit on approval input
and wire text is unchanged.

## Windows invitation folder

The Windows host in RC3 displayed a file inside the disposable session tree.
Explorer could report a missing location after the guest quit and the host
removed that tree. The Windows terminal host now publishes a uniquely named
invitation in a reusable `Session Chat Invitations` folder under the local
temporary directory. The host keeps the [owner-only file checks](0035-bind-local-artifacts-to-created-filesystem-objects.md)
and removes its invitation by retained identity when the handoff ends.
It never recursively clears the reusable folder. Session state stays in
the disposable tree. Other platforms and the scripted tools keep their paths.

## Interactive wire contract

This private format is not a public client contract. The [open protocol profile](../specs/OPEN_PROTOCOL_PROFILE_V1.md#three-kinds-of-object)
separates its link, handoff and protected objects.

1. Prefix the existing canonical protected-join IPC frame (sequence 1) and
   Welcome deposit IPC frame (sequence 2) with the eight ASCII bytes
   `SCCHAT01`. Both peers require this prefix. The scripted client cannot
   silently take over approval. The host admits at most 32 candidates in five
   minutes with the existing short connection and initial frame budgets.
2. Each subsequent Fast frame carries one canonical opaque envelope containing
   an MLS protected application message. The guest first sends `ready`. The
   host waits for this exact authenticated payload before accepting chat.
3. Each direction can then send `text:` followed by 1–1024 bytes of nonblank
   UTF-8 without terminal controls, line separators or bidi formatting controls.
   The exact payload `close` ends chat. A peer that has not sent it replies
   once with `close`. Simultaneous close also works. Drain in-flight text
   while awaiting this reply, then require normal Fast shutdown.
4. Reject other events, invalid payloads and failed MLS processing. Racing
   keyboard input uses a cancellation-safe, one-byte readiness probe. Retain
   that byte for the bounded length decoder and refuse graceful shutdown with
   a buffered prefix. Cancelling a started frame still poisons the link.

## Limits

The owner uses the existing laboratory protocol clock. Monotonic limits bound
the live handoff, approval, idle wait (five minutes), close reply (five seconds)
and session (30 minutes). There is no restart, resumption, offline delivery,
MLS removal on close or secure erasure guarantee. Public N0 can expose metadata.
The [loopback tests](../../apps/sessionctl/tests/terminal_chat.rs) exercise
both roles locally. The earlier internet check covered only the scripted tool.

# sessionctl

The terminal is one experimental client of the [planned platform](../../docs/PRODUCT_V2.md).
Use the [scripted client](#scripted-client) for repeatable protocol evidence.
The controls below describe current source. For the RC10 download follow the
[build guide](TERMINAL_BUILD.md).

## Headless local stream lab

From the workspace root, with the pinned dependencies already available, run
one synthetic conversation with the [proposed (2,2) profile](../../docs/specs/LOCAL_STREAM_PROFILE_V1.md).

```sh
cargo run -j 2 --locked --offline -p sessionctl --example local_stream
```

The example starts a host and a guest from the same executable. Each uses
fresh in-memory state, a local opt-in and its own guarded clock. A trusted
parent transfers the signed invitation privately. After the host opens the
HPKE request and prompts, the parent requests the guest's full KeyPackage
reference and answers that prompt once. Only the checked MLS Add and local
commit release the Welcome. The guest checks and imports it, sends `ready`
and exchanges fixed synthetic text with the host. Success requires both
encrypted closes, both EOFs and successful exits. Output contains only a
short status. **Peer identity is unverified on both sides.**

Run only the parent command. The internal roles require inherited anonymous
pipes. The parent uses a separate control input for each child, reads private
outputs in fixed phases and forwards only bounded peer frames. It drops the
corresponding writer on half-close and checks for extra output. The lab
shortens approval to four seconds and aborts a stalled run after 15 seconds.
One failure ends the attempt. Run again to start fresh.

A child that refuses exits with the status of its phase, from 10 to 14. A child
that breaks exits with 1 instead: a panic on its main work, a reader or approval
thread that dies, or the 15-second limit. That is never an expected refusal, and
it does not say whether the host had committed. A result that comes after the
15-second limit counts as broken too. The four-second approval limit is a refusal.

```sh
cargo test -j 2 --locked --offline -p sessionctl --example local_stream
```

The process checks bracket refusal cases with successful runs. They cover
denied policy, a signed (1,1) invitation, a damaged request, wrong, early,
queued and withheld approval, a damaged Welcome after commit and a trailing
byte after close. This one script expects one text each and a host-initiated
close. It does not exercise arbitrary conversations or crossing text and
close frames. The lab makes no interoperability,
delivery, identity, secure erasure or production claim. No network, named
endpoint or store participates. The distributed terminal remains unchanged.

### Dialogue script

Dialogue mode sends several texts through the same proposed profile. Give a
round count from 1 to 8 and the side that starts the close.

```sh
cargo run -j 2 --locked --offline -p sessionctl --example local_stream -- --dialogue 3 guest
```

This is version 1 of the lab's launcher interface, not a wire or profile
version. A launcher starts each child with exactly one of these argument lists:

```text
--dialogue-host N CLOSER
--dialogue-guest N CLOSER
```

`N` is one ASCII digit from `1` to `8`. `CLOSER` is `host` or `guest`. Any
other value, order, prefix, suffix or extra argument is refused before the
child reads a pipe. Both children need the same two values. Arguments never
carry secrets. The opt-in, invitation, comparison, approval, half-close
signal, frames and time limits are the same as in the original script.
`--child-host` and `--child-guest` still run that original script.

| Step | Sender | Exact message |
| --- | --- | --- |
| Start | Guest | `ready` |
| Round `i`, from 1 to `N` | Host | text `synthetic question i of N` |
| Round `i`, from 1 to `N` | Guest | text `synthetic answer i of N` |
| Close | `CLOSER` | `close`, right after sending or accepting answer `N` |
| Close | The other side | `close`, after receiving the first one |

Replace `i` and `N` with ordinary decimal numbers. The first text of three is
`synthetic question 1 of 3`, with no quotation marks or line ending. Each side
sends the half-close signal after its own `close` and then needs actual EOF.
After the Welcome, the host sends `N + 1` frames and the guest `N + 2`. The
parent refuses any more.

Each client checks the kind, text and order of every message and ends the run
on the first difference. A missing answer, `close` or EOF is never a success.
Rounds strictly alternate, so this script does not exercise crossing texts.
If a launcher gives the children different closers, the closes can cross,
which the profile allows, or both sides can wait until the 15 second limit.
The children cannot report that mistake to each other.

The `cargo test` command above also checks dialogues of 1, 4 and 8 rounds with
each closer in fresh processes. It covers denied policy, a mismatched approval,
a damaged Welcome, an early stop, each missing closing reply, a trailing byte
and children started with different scripts. To list or run only these cases,
add `-- dialogue --list` or `-- dialogue`.

## Interactive terminal chat

Use the same revision on both machines. Build once before starting the host.
The integration test runs two local clients without public discovery.

```sh
cargo build -p sessionctl --bin sessionctl-chat --locked
cargo test -p sessionctl --bin sessionctl-chat --test terminal_startup --test terminal_chat --locked --offline
```

**Host and join use public Iroh N0.** Peers and infrastructure may observe
addresses, timing and traffic volume. Use a trusted interactive terminal.
Scrollback can retain plaintext.

Run `./target/debug/sessionctl-chat` on macOS or Linux, or
`.\target\debug\sessionctl-chat.exe` in Windows PowerShell. Type **H** to
host, **J** to import and join or **Q** to quit, then press Enter.
For **J**, paste the full path to the downloaded chat invitation or a
previously imported copy. Double quotes around the path are fine. The
[RC7 file](../../docs/adr/0038-interactive-fast-terminal.md#single-file-handoff-rc7)
includes the signed host ID. For an RC6 file, enter the host ID first.
You have three attempts to enter each ID or path. Type `/quit` to cancel.
The menu checks the file offline and makes a temporary private copy.
The sender is still unverified, and Fast can expose addresses and timing.
If you trust the sender, type `/join` to connect. Press Enter to cancel
without connecting.
The menu removes its private copy on return and leaves the download intact.

To skip the menu with a signed RC7–RC10 invitation, run
`./target/debug/sessionctl-chat open "$HOME/Downloads/invitation.v2"` or
`.\target\debug\sessionctl-chat.exe open "$HOME\Downloads\invitation.v2"`
in PowerShell. Use the actual file's absolute path. After the offline
check, type `/join` to connect or press Enter to cancel. Use **J** if
you prefer to keep the file path out of shell history.

The older direct `join` command still requires a separate import.

| Step | macOS or Linux | Windows PowerShell |
| --- | --- | --- |
| Host starts | `./target/debug/sessionctl-chat host` | `.\target\debug\sessionctl-chat.exe host` |
| Guest imports the download offline | `./target/debug/sessionctl-chat import "$HOME/Downloads/invitation.v2" "$HOME/guest.v2"` | `.\target\debug\sessionctl-chat.exe import "$HOME\Downloads\invitation.v2" "$env:LOCALAPPDATA\guest.v2"` |
| Guest replaces HOST_ID and joins | `./target/debug/sessionctl-chat join HOST_ID "$HOME/guest.v2"` | `.\target\debug\sessionctl-chat.exe join HOST_ID "$env:LOCALAPPDATA\guest.v2"` |

1. The host sends the invitation file over an authenticated, confidential
   channel within five minutes. Include the displayed host ID for RC6
   or the `join` command. For `import`, choose a new local destination.
   Windows hosts can leave
   `%TEMP%\Session Chat Invitations` open in Explorer. The client removes
   the uniquely named invitation when the handoff ends and keeps that
   folder separate from session data. See [handoff help](FAST_HANDOFF.md).
   While waiting, type `/invite` to see the same file path and time left
   or `/quit` to cancel. If you chose **H** in the menu, type `/show` to
   select the file in Explorer, Finder or a compatible Linux file manager.
   The terminal also shows the path and time left if no window appears.
   Before a guest requests access, type `/new` to replace the invitation.
   Use `/show` again to find the replacement and send only the new file.
   Copies of the old file cannot join the new session.
   After timeout and cleanup, choose **H** in the menu for a fresh invitation.
2. Compare the twelve hexadecimal digits independently over a separate
   trusted channel. If you cannot check with the intended guest, decline.
   While approval is pending, either person can type `/verify` to see the
   same code again. The code identifies the request. The host checks
   possession of the invitation. The guest's identity remains unverified.
   The host also sees the remaining approval time. This local command
   never extends the wait.
   If the codes match and you trust the guest, type **`/approve`** on the
   host within 60 seconds. No need to retype the code. Otherwise type
   `/reject`. A blank line or unknown command lets you try again within the
   same 60 seconds. The guest can use
   `/quit` to cancel. Other complete guest lines within the input limit
   are discarded while waiting. Check the host terminal for a local reason
   if the connection closes before approval completes.
3. Once connected, type a line and press Enter. Use `/help` for commands,
   `/status` for member count and time left or `/quit` to close. Keep each
   line within 1,024 UTF-8 bytes. If chat receives a line of 1,025 to
   4,096 bytes, it warns you and discards the line locally. Longer lines
   stop input and end the session. Some terminals buffer less. On macOS,
   if Enter stops responding after a long paste, try **Ctrl+U** to clear
   the pending line, then type a shorter message.
   Chat warns once after four idle minutes unless the 30-minute session
   limit comes first. Send a message to keep both sides active. Local
   commands leave your peer's five-minute idle timer unchanged.
4. In the repeating menu, closing, cancelling or declining a session returns
   you to **H**, **J** or **Q** after cleanup. Start again with a fresh
   invitation or choose **Q** to exit. Direct commands and RC6 still exit
   after one session. Remove downloaded and imported files separately.
   Forced termination may leave files behind.

This [experiment](../../docs/adr/0038-interactive-fast-terminal.md) has no
history, reconnect or offline inbox. [RC9 chat](../../docs/evidence/rc9-mac-droplet.md#chat)
passed menu and direct joins with Mac and Linux each hosting. The
[RC3 two-computer check](../../docs/evidence/sessionctl-chat-rc3.md)
covered a Windows host and a Mac guest.

## Scripted client

`sessionctl` is the headless Phase 1 composition and conformance client. One
run creates fresh Alice and Bob clients, durably retains a secret-capability
invitation before publication, protects and verifies the exact join request,
records an explicit simulated approval through the restartable authorization
owner, applies the MLS Add, and persists Alice's exact post-Add snapshot,
invitation consumption, approval/replay result, and encrypted Welcome outbox
atomically in a disposable SQLCipher database. Retained fault cases prove exact
rollback release and recover an ambiguous commit by authorization-attempt and
transaction IDs. The normal flow
closes Alice's initial MLS client, reloads her exact credential, signer, and
group from the database, reconstructs the coordinator owner, and delivers the Welcome through the
right-specific local mailbox. Application messages, the path update, removal,
and the post-removal rejection check cross the provider-neutral
`EnvelopeDelivery` boundary using bounded operations and distinct deposit,
receive, and acknowledgement rights over the deterministic memory adapter.

Alice uses the durable MLS mode: Add application withholds Welcome and Commit,
ordinary provider writes fail while persistence is pending, and only the exact
bound SQLCipher transaction returns transport-capable output. Process-local
provider fixtures use the separately named transient APIs.

```sh
cargo run -p sessionctl --locked --offline
```

To run the same scripted protocol proof from two terminals on one computer,
choose a new absolute run-directory path. Start the host first:

```sh
cargo run -p sessionctl --bin sessionctl-pair --locked --offline -- host /tmp/session-chat-pair
```

Then run the joining client in a second terminal:

```sh
cargo run -p sessionctl --bin sessionctl-pair --locked --offline -- join /tmp/session-chat-pair
```

The host permits up to five minutes for the operator to start the joiner, owns
a bounded local forwarder, retains a capability for its fresh run directory,
and removes that owned tree without recursively following a rebound pathname
after both commands report `status=complete`. This is a scripted
two-process protocol demonstration over local filesystem IPC, not yet an
interactive chat UI or network transport.

For the scripted proof across two computers, both machines must run this same
revision and have internet access to Iroh's public N0 address-lookup/relay
services. On the first computer, choose a new local state directory and run:

```sh
cargo run -p sessionctl --bin sessionctl-net --locked -- host /tmp/session-chat-network-host
```

The host prints a public `endpoint=` value, then creates the bearer invitation
at `/tmp/session-chat-network-host/direct/invitation.v2` and reports
`invitation=ready`. Transfer that invitation file to the second computer over
an authenticated, confidential channel independent of Iroh. The endpoint ID is
public; the invitation file is admission authority and must remain secret.
The scripted host automatically approves a valid capability request; it has no
human confirmation or intended-person identity check. A copied invitation can
therefore admit the copier before the intended recipient. The
host permits up to five minutes for this operator handoff and connection.

For this alpha, use an existing end-to-end encrypted messenger conversation
with the intended recipient whose contact identity you already trust, and send
the invitation as a file attachment. The public endpoint ID may travel in the
same conversation. Do not paste or post the invitation, upload it to a public
link, or send it through ordinary email. After both clients complete, remove
the downloaded invitation and the sent attachment or message where supported;
messenger backups or the recipient device may retain copies, so this is not a
secure-erasure guarantee. The messenger is only the temporary bearer-capability
handoff and is not part of the Session Chat protocol security boundary.

Use the [offline import instructions](FAST_HANDOFF.md) to create a protected
copy of the download. Windows joins require the protected DACL on this copy.
Choose a different new local state directory on the second computer and run:

```sh
cargo run -p sessionctl --bin sessionctl-net --locked -- join HOST_ENDPOINT_ID /tmp/session-chat-invitation.v2 /tmp/session-chat-network-join
```

Both commands report `status=complete` after the separately transferred
invitation authorizes a protected join, Welcome, two MLS application messages,
path update, removal, and post-removal rejection over the authenticated Iroh
link. The first network frame is the HPKE-protected join request; the host never
sends the bearer invitation to a connector. Each computer keeps its own
temporary SQLCipher/local capability state and removes only its marked state
directory on success. The join command does not delete the separately
transferred source file; remove it according to the transfer system's handling
policy after the proof completes.

This command explicitly selects the FastV1 experiment. A direct peer can learn
the other peer's address; N0 relay, address-lookup, and DNS infrastructure can
observe endpoint, address, timing, size, and lookup metadata. The command is
online-only, accepts one connection, uses ephemeral Iroh endpoint keys, and
provides no offline mailbox, reconnection, anonymity, production deployment,
or interactive free-form chat claim.

Output contains only coarse public milestones. Capability material,
invitation identifiers, KeyPackages, credentials, ciphertext, and plaintext
are not printed.

The join command accepts only an absolute path to a bounded regular invitation
file. Directories, symbolic links, FIFOs, and other special files fail closed
before protocol or public-network work.

## Common Fast adapter evidence harness

Start with the [terminal checklist](FAST_HANDOFF.md) for macOS, Windows and
Linux. The following local check exercises publication, import and the shared
delivery contract without using public N0 services.

```sh
cargo run -p sessionctl --bin sessionctl-fast-adapter --locked --offline -- loopback
```

Task 10 has a separate two-computer command that exercises the reusable
`EnvelopeDelivery` adapter itself. It does not run the full Phase 1 membership
flow above. Start its volatile mailbox service on the first computer:

```sh
cargo run -p sessionctl --bin sessionctl-fast-adapter --locked -- host auto /tmp/session-chat-fast-authority.v2
```

The host atomically publishes the new authority file without replacing an
existing path, uses owner-only permissions on Unix, and prints the complete
Fast privacy disclosure before creating a public endpoint. It then prints
`authority_handoff=ready`. This canonical v2 file binds the requested path
policy and contains the deposit, receive, and acknowledgement bearer
capabilities for one ten-minute test mailbox. Transfer it through the same
authenticated end-to-end encrypted messenger guidance used for the alpha
invitation. Import the download on the second computer before joining:

```sh
cargo run -p sessionctl --bin sessionctl-fast-adapter --locked -- import auto "$HOME/Downloads/session-chat-fast-authority.v2" "$HOME/session-chat-import.v2"
cargo run -p sessionctl --bin sessionctl-fast-adapter --locked -- join auto "$HOME/session-chat-import.v2"
```

The joiner rejects a CLI path mode that differs from the authenticated handoff,
prints the same complete disclosure before creating a public endpoint, then
executes the shared nine-operation adapter conformance case. It reports
`byte_identity=pass` only after exact retry, conflict, poll,
acknowledgement, acknowledgement retry, and final-empty checks pass. Both sides
print only address-free `direct`, `relay`, `custom`, or `undetermined` path
classes and booleans for open path families. The host removes its authority
file on completion after checking that the path still names the file it
published. This protects a replacement already present at comparison time; the
portable compare-then-remove sequence cannot exclude a concurrent pathname
swap. Remove the transferred copy separately.

For an explicit relay-only evidence run, replace `auto` with `relay-only` on
both computers. This removes Iroh's direct IP transports and fails unless the
selected application-data path is a relay with no open direct path. Address
lookup and DNS remain in use. An `auto` run may start on a relay and migrate to
a direct path, so the joiner reports snapshots both immediately after connect
and after the common contract completes.

This all-rights handoff exists only for the operator-driven conformance harness.
It is more powerful than the sender-facing deposit endpoint and is neither a
Session Chat invitation nor a product mailbox provisioning format. The harness
remains online-only and volatile.

`cargo run -p sessionctl --locked --offline -- --evidence-v1` emits a bounded,
versioned `key=value` scenario result for `E2E-JOIN-001`. The record declares
its actual `single-process-sqlcipher-local-v1` topology and contains no paths,
identifiers, authority, ciphertext, plaintext, or credential material. It is a
machine-readable scenario result, not the future complete independent-process
evidence manifest.

The library also exposes a narrow `PhaseOneFaultPlan` conformance seam. It can
stop the same flow only at named operation-result boundaries and observes only
coarse cleanup states; it receives no protocol bytes, identifiers, authority,
plaintext, or provider error values. The default binary injects no faults.

The in-process LocalV1 message path deliberately uses immediate cursorless
polls and does not claim durable receive-checkpoint persistence. Cursor-bound
restart and persist-before-acknowledgement behavior remains isolated in the
transport conformance models until a selected network adapter supplies those
semantics.

The independent-process runner uses the same durable authorization owner and
recovers a lost pre-approval provider value as abandoned while retaining replay
and reloading the exact invitation opening context. Its retained
`E2E-JOIN-002` matrix rejects malformed, expired, copied, wrong-invitation,
wrong-KeyPackage, wrong-verifier, reordered, and exact-replay inputs before
approval or MLS mutation, then reopens the authoritative store in a fresh
inspector process. The service sees only canonical public inputs, and the fixed
aggregate evidence is bounded and checked for secret-bearing terms.

This executable still composes both logical clients and the LocalV1 adapter in
one process. Alice's exact identity and group now cross a real SQLCipher
close/reopen boundary, but no operating-system process exits and Bob remains
live in memory. The binary does not provide a network service,
independent-process client recovery, rollback
protection, a sealed client vault, human approval UX, anonymity, or a production
client.

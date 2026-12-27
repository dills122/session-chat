# Independent local stream guest

A second, headless **guest** for the [proposed (2,2) local stream profile](../../docs/specs/LOCAL_STREAM_PROFILE_V1.md).
It is written from the published documents and shares no Session Chat code
with the existing client. It uses synthetic data in one laboratory run.

It adopts nothing. [ADR 0040](../../docs/adr/0040-require-a-complete-profile-for-interoperability.md)
stays proposed. It is one role only, so it does not close
[#514](https://github.com/dills122/session-chat/issues/514).

This page is the contract. It was committed before the source, at `7252a01`.
[Build and run](#build-and-run), [Evidence](#evidence) and the
[dialogue extension](#dialogue-extension) came later.

## Build and run

Run from the workspace root. Only the two fetches use the network. No account or
credential is needed. Each program has its own lockfile, and the launcher has no
dependencies. The [launcher](../stream-interop/README.md) starts both and is the
only supported parent.

```sh
cargo fetch --locked
cargo fetch --locked --manifest-path spikes/stream-guest/Cargo.toml
cargo build -j 2 --locked --offline -p sessionctl --example local_stream
cargo build -j 2 --locked --offline --manifest-path spikes/stream-guest/Cargo.toml
cargo build -j 2 --locked --offline --manifest-path spikes/stream-interop/Cargo.toml --target-dir target/stream-interop

LAUNCHER="$PWD/target/stream-interop/debug/stream-interop"
HOST="$PWD/target/debug/examples/local_stream"
GUEST="$PWD/spikes/stream-guest/target/debug/stream-guest"
"$LAUNCHER" pair "$HOST" "$GUEST"
"$LAUNCHER" pair "$HOST" "$GUEST" --test all
```

Each call starts two fresh processes and a new session. To use a host that is
already built, set `HOST` to its absolute path and skip the first build. The
private control bytes between launcher and child are laboratory only and are
defined in the [launcher's control boundary](../stream-interop/README.md#control-boundary),
not in the profile.

Check the guest alone:

```sh
cargo test -j 2 --locked --offline --manifest-path spikes/stream-guest/Cargo.toml
cargo clippy -j 2 --locked --offline --manifest-path spikes/stream-guest/Cargo.toml --all-targets -- -D warnings
cargo tree --locked --offline --manifest-path spikes/stream-guest/Cargo.toml --target all
```

The tree must name no Session Chat crate. The root workspace does not include
this one. The [Rust checks](../../.github/actions/rust/action.yml) run both spikes'
tests and `pair --test all` as separate steps on Linux, Windows and macOS. They do not
run Clippy or the format check here.

## Sources

| Used | For |
| --- | --- |
| [Local stream profile](../../docs/specs/LOCAL_STREAM_PROFILE_V1.md) | Pair, frames, times, group check, messages, closing |
| [Protected join](../../docs/specs/PROTECTED_CAPABILITY_JOIN_V1.md) | Invitation, outer and inner request, endpoint, HPKE inputs |
| [ADR 0005](../../docs/adr/0005-use-deterministic-cbor-for-v2-wire-objects.md) | Encoding rules |
| [Envelope table](../../crates/session-protocol/README.md#version-1-opaque-envelope) | Envelope layout, which ADR 0005 does not give |
| RFC 9180, RFC 9420, RFC 8949 | HPKE, MLS and CBOR |
| [Wire examples](../../crates/session-protocol/tests/fixtures/join-v1/README.md) | Fixed bytes in tests |

The author did not open, copy or call the source of any Session Chat crate,
application or test. The workspace must never depend on one.

## Shared libraries

**This is an independent client, not an independent cryptographic stack.**

| Part | Library | Also under the host |
| --- | --- | --- |
| MLS | `mls-rs` 0.56.0 | Yes. A shared fault stays invisible. |
| MLS provider | [`mls-rs-crypto-awslc`](../../vendor/mls-rs-crypto-awslc/README.md) 0.25.0, AWS-LC | Yes |
| HPKE request | `hpke` 0.14.1, RustCrypto and dalek | No. The repository uses it as a test oracle. |
| Invitation signature | `ed25519-dalek` 3.0.0, strict | Yes |
| CBOR, MLS headers, tree reader, clock, sequence | This crate | No |

The CBOR and MLS readers parse bytes. They perform no cryptography.

## Interface

```text
stream-guest --child-guest
```

Exactly that one argument. Anything else exits with 2 before any input. Only a
trusted parent can run it usefully, because all three standard streams must be
anonymous pipes:

| Stream | Direction | Carries |
| --- | --- | --- |
| Standard input | Host to guest | Peer frames only |
| Standard output | Guest to parent | Peer frames, plus the two private items below |
| Standard error | Parent to guest, **read-only** | Private control |

Nothing is ever printed, including on refusal or panic. The guest reads no
environment variable, opens no file and starts no network.

### Phases

| # | Guest does | Private control | Peer stream |
| ---: | --- | --- | --- |
| 1 | Checks that all three streams are pipes, starts its clock | | |
| 2 | Reads the local opt-in | exactly `local-stream-2-2`, 16 bytes | |
| 3 | Reads the invitation | 2-byte big-endian length 1–512, then those bytes | |
| 4 | Checks the invitation, creates keys, rechecks policy and time | | |
| 5 | Sends the request | | Frame 1, guest to host |
| 6 | Waits for the comparison request | `f2`, then actual end of input | |
| 7 | Gives its KeyPackage reference on standard output | | private `f2`, then 64 lowercase hex digits |
| 8 | Checks and imports the Welcome | | Frame 2, host to guest |
| 9 | Sends `ready` | | Guest number 0 |
| 10 | Reads the text `synthetic greeting` | | Host number 0 |
| 11 | Sends the text `synthetic reply` | | Guest number 1 |
| 12 | Reads `close`, answers `close` | | Host number 1, guest number 2 |
| 13 | Half-closes | | private `f4`, then no more output |
| 14 | Waits for the actual end of standard input | | |

The bytes `f2` and `f4` belong to the laboratory launcher and are not in the
profile. The parent must consume them and never forward them. They cannot be
confused with a frame. The parent knows each phase, and a frame length starts
with `00`.

**Early input is refused where it can be seen.** Control bytes already
waiting before phase 5 and peer bytes waiting before phase 7 end the run.
A pipe carries no send time, so this catches queued input and cannot prove
when it was written.

### Exit status

| Code | Meaning |
| ---: | --- |
| 0 | Closed. Both `close` messages, exact script, then end of input. |
| 2 | Wrong invocation |
| 10 | Not started. Refused before any peer output. |
| 11 | Join failed. **The host may have committed.** |
| 12 | Ended. Joined, then any other end. |
| 20 | No result. The run crashed, lost or could not start one of its threads, or reached the 15-second watchdog. **The host may have committed.** |

Codes 10 to 12 mean that the guest itself refused. They name the phase and never the
reason. A crash or a stall is a fault and not a refusal, so 20 names no phase. No
other diagnostic exists.

Each input pipe has its own reader thread. The end of a pipe, a read error and bad
bytes are real input and give a phase code. A reader that stops without reporting
one of them is a fault. So is any result that arrives after the watchdog's limit.

## Dialogue extension

This section was committed before its source, at `2042bd8`. It adds a longer
fixed script to the same guest, for laboratory runs with several messages each
way. It changes no profile rule, frame, control byte or time, and `--child-guest` behaves exactly as before.

```text
stream-guest --dialogue-guest N CLOSER
```

Exactly these three arguments. `N` is one digit from `1` to `8`. `CLOSER` is
the word `host` or `guest`. Signs, leading zeros, spaces, other case, prefixes,
suffixes and extra arguments exit with 2 before any input. So does
`--dialogue-host`, because **this program has no host role**. Neither argument is
secret, and the opt-in, invitation and comparison still use the control pipe only.

[Phases](#phases) 1 to 9 and the [exit statuses](#exit-status) are unchanged. Then
for each `i` from 1 to `N`, in order:

| Sender | Text, exact and with no quotation marks or line end |
| --- | --- |
| Host | `synthetic question i of N` |
| Guest | `synthetic answer i of N` |

Both numbers are ordinary decimal digits, for example `synthetic question 2 of 3`.

| Closer | After answer `N` |
| --- | --- |
| `host` | The guest waits for the host's `close`, answers `close`, half-closes with `f4`, then waits for the end of input. |
| `guest` | The guest sends `close` and `f4` at once, then waits for the host's `close` and the end of input. |

- **Counts after the Welcome** are the same for both closers: `N + 2` frames from the
  guest and `N + 1` from the host. The guest reads no further frame.
- **Each message must match** in kind, text and position. An early `close`, another
  text, a repeat, an extra text, a missing `close`, a cut frame or bytes after
  `close` end the run with 12. A shorter conversation never exits with 0.
- **Turns.** The host has nothing to send until it has the guest's `ready` or
  answer. Host bytes, or an end of input, already waiting just before the guest
  sends `ready`, an answer or its own first `close` end the run. As with other early
  input, this catches only what can be seen.
- **Time.** The guest's own `close` starts the 5-second wait for the host's `close` and the
  end of input. The session end and the one 15-second watchdog still cover
  the whole run. No message extends them.

The profile lets messages cross. This script does not, so the turn rule belongs
to the laboratory and not to the profile.

Build it outside the original guest's folder, so that both programs stay available:

```sh
cargo build -j 2 --locked --offline --manifest-path spikes/stream-guest/Cargo.toml --target-dir target/guest-dialogue
```

The program is `target/guest-dialogue/debug/stream-guest`. **No launcher or host
supported this script when it was written, so these first results do not include the
real host.** The [launcher's record](../stream-interop/README.md#dialogue) has the later
runs. On 2026-12-27, on macOS arm64 with Rust 1.97.1, for source `114d784`:

- Seven new tests passed with the original 15. They run the real MLS session over
  real pipes against the small test host, inside one process. They cover all 16
  combinations of `N` and closer with exact frame counts, a cut before every host
  message, other, repeated and extra texts, early input, bytes after `close`, a
  missing end of input, and the exact invocations.
- 11 wrong invocations ended with 2, and nine starts without permission or with a bad
  length ended with 10. None gave any output.
- `--child-guest` in this program passed one normal pair and `--test all`, 10 of 10,
  with the unchanged launcher `e6b0341` and host `bf8be41`.

## Checks

One failure ends the run. There is no retry, resume or second attempt.

**Before contact**, in this order: opt-in, known time, size, first nine bytes
`92 02 02 01 01 01 02 02 50`, complete canonical structure, strict signature,
then `U ≥ I − 5`, `now < E` and `E − I ≤ 600`. Keys exist only after these
pass. Policy and time are checked again just before the first write.

**Request.** Issued at `max(U, I)`, ending 120 seconds later or at `E`,
whichever is first. The response endpoint ends at the same second. Its
identifiers and secret are random and name nothing. The guest reads back its
own KeyPackage and requires the exact suite, credential, capabilities,
lifetime `I − 5` to `I + 3595` and reference before it sends or shows them.
The MLS library's reference must equal one computed here from RFC 9420.

**Welcome.** Envelope canonical, ID not zero, expiry equal to the request end.
Then header `00 01 00 03`, suite 1, exactly one recipient, equal to the guest's
own reference. Then the time again, one import, and the time after it.

**Group**, from the exported tree and group context: version, suite, epoch 1,
a nonzero 32-byte group ID, no group extensions, and only the ratchet tree in
GroupInfo. Exactly two leaves with a blank parent. Leaf 0 signed the GroupInfo. Leaf 1 equals the leaf this
guest created. The identities and signing keys differ. Both leaves carry the
closed capabilities, no extensions and the exact lifetime.

**Messages.** Expiry equal to `I + 1800`, ID not zero, exact 47-byte header,
canonical wrapper, MLS decryption, sender leaf 0, empty authenticated data,
canonical body, the pair, the next sequence number, then kind and text rules.
Each direction has its own counter.

**Time** follows the [one clock rule](../../docs/specs/LOCAL_STREAM_PROFILE_V1.md#one-clock-rule).
A refusal for unknown time is final. The clock is read again after every wait
and just before every effect. A 15-second watchdog may end the run sooner,
with status 20, and never extends a limit.

## Evidence

Run on 2026-12-26 on macOS arm64 with Rust 1.97.1. Linux and Windows were
neither built nor run for this record. The commit IDs name the author's branch
history. Pull request #527 landed as the squashed commit `488eed7`, whose history
does not contain them.

| Item | Value |
| --- | --- |
| Guest source | `0f30a7f`, committed before its first run against the host. Changed since for this script only to report its own faults as 20, in `c823f22` and `db771f1`. The [dialogue extension](#dialogue-extension) is separate and has its own results. |
| First host | `local_stream` example at `30d9117`, unmodified |
| Second host | The same example at `bf8be41`, merged here without edits |
| Launcher | `e6b0341`, by a separate author |

- **First attempt passed.** One invitation, approval, checked Welcome, `ready`,
  text each way, both closes and both ends of stream.
- **Both hosts passed the same set:** one normal pair, `--test all` with 10 of
  10 (eight refusals between two normal runs), then one more fresh pair. Each
  host was run as a build from its author's checkout and as a build from the
  guest's branch with the build commands above. The guest and launcher files were
  identical throughout.
- On 2026-12-27 the same guest and launcher sources also passed `--test all`, 10
  of 10, on the same system with the host at `2d87e11`.
- Those runs used a weaker [role check](../stream-interop/README.md#arguments), which
  also accepted a host that refused silently. The unchanged guest passes the stricter
  check in `cecb880`, and `--test all` with it, 10 of 10. The original host, a copy
  and a separate build of it each fail that check when given as the guest.
- Before `aa026ab` the launcher could also count two undelivered faults as refusals, and
  a crashed guest looked like one. With `aa026ab` and `c823f22`, `--test all` passes 10 of 10
  with the host at `12019d9`, and 16 guest tests pass.
- Before `db771f1` a guest that lost its reader thread also looked like a refusal, and
  passed both damaged and cut Welcome cases. A guest built to lose it now fails them.
  The normal guest passes `--test all`, 10 of 10, and 17 guest tests pass.
- 25 of 25 further fresh pairs passed with the first host.
- 15 guest tests passed. They use a small test peer written from the same
  documents, with each refusal beside a passing control. They cover the
  published wire examples, foreign pairs with a valid signature, every
  invitation byte, the time boundaries and clock histories, the HPKE context,
  Welcomes for another or a second recipient, group mismatches, and skipped,
  repeated, reordered and reflected messages.
- A named pipe, a device, a wrong opt-in, bad lengths, a (1,1) invitation and a
  silent parent each ended with 10 and no output. Wrong arguments ended with 2.

This is part of [item 3](../../docs/specs/LOCAL_STREAM_PROFILE_V1.md#evidence-before-any-claim)
in the profile's list: one role, one script, one computer. The second client has
never acted as host. There is no broken client per rule and no captured vector.
Both sides share the MLS library, so agreement there says little.

## Known limits

- Host, guest and documents come from one project. Separate code can still share
  a misreading.
- **Neither side's identity is verified.** A replaced invitation is still valid.
- The parent, the operating system and equally privileged programs can read
  the pipes. The guest can check that a stream is a pipe, not who holds it.
- The guest cannot see the host's Commit, the PSK list or the path secret. The
  library exposes none of them.
- The guest does not know the host's ready end. It sends `ready` at once.
- Buffers that this crate owns are cleared on drop where they hold secrets. Library copies,
  swap and a watchdog exit are not covered. **No secure erasure claim.**
- Each script is fixed. Other texts and crossing messages are not exercised. A guest
  that closes first has met the small test host and, in the [launcher's
  record](../stream-interop/README.md#dialogue), the original and the separate host.
- No storage, recovery, durable guest, network or real person comparing values.
- Windows can report that a stream is a pipe but not that it is anonymous.
  Rust itself creates child pipes there with random names.

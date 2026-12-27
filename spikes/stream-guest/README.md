# Independent local stream guest

A second, headless **guest** for the [proposed (2,2) local stream profile](../../docs/specs/LOCAL_STREAM_PROFILE_V1.md).
It is written from the published documents and shares no Session Chat code
with the existing client. It uses synthetic data in one laboratory run.

It adopts nothing. [ADR 0040](../../docs/adr/0040-require-a-complete-profile-for-interoperability.md)
stays proposed. It is one role only, so it does not close
[#514](https://github.com/dills122/session-chat/issues/514).

This page is the contract. It was committed before the source.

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

## Running it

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

No other diagnostic exists. The code names the phase and never the reason.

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
and just before every effect. A 15-second watchdog may end the run sooner and
never extends a limit.

## Known limits

- **Neither side's identity is verified.** A replaced invitation is still valid.
- The parent, the operating system and equally privileged programs can read
  the pipes. The guest can check that a stream is a pipe, not who holds it.
- The guest cannot see the host's Commit, the PSK list or the path secret. The
  library exposes none of them.
- The guest does not know the host's ready end. It sends `ready` at once.
- Buffers that this crate owns are cleared on drop where they hold secrets. Library copies,
  swap and a watchdog exit are not covered. **No secure erasure claim.**
- The script is fixed. Other texts, crossing messages and a guest that closes
  first are not exercised.
- No storage, recovery, durable guest, network or real person comparing values.
- Windows can report that a stream is a pipe but not that it is anonymous.
  Rust itself creates child pipes there with random names.

# Independent local stream host

A second, headless **host** for the [proposed (2,2) local stream profile](../../docs/specs/LOCAL_STREAM_PROFILE_V1.md).
It is written from the published documents and shares no Session Chat code
with the existing client. It uses synthetic data in one laboratory run.

It adopts nothing. [ADR 0040](../../docs/adr/0040-require-a-complete-profile-for-interoperability.md)
stays proposed and [#514](https://github.com/dills122/session-chat/issues/514)
stays open.

This page is the contract. It was committed before the source.

## Sources

| Used | For |
| --- | --- |
| [Local stream profile](../../docs/specs/LOCAL_STREAM_PROFILE_V1.md) | Pair, frames, times, approval, group check, messages, closing |
| [Protected join](../../docs/specs/PROTECTED_CAPABILITY_JOIN_V1.md) | Invitation, outer and inner request, endpoint, HPKE inputs |
| [ADR 0005](../../docs/adr/0005-use-deterministic-cbor-for-v2-wire-objects.md) | Encoding rules |
| [Envelope table](../../crates/session-protocol/README.md#version-1-opaque-envelope) | Envelope layout |
| [Launcher](../stream-interop/README.md) | Private control bytes and exit statuses |
| [Guest](../stream-guest/README.md) | Its README and manifest only. Its source was not opened. |
| RFC 9180, RFC 9420, RFC 8949 | HPKE, MLS and CBOR |
| [Wire examples](../../crates/session-protocol/tests/fixtures/join-v1/README.md) | Fixed bytes in tests |

The author did not open, copy or call the source of any Session Chat crate,
application or test. This workspace must never depend on one.

## Shared libraries

**This is an independent client, not an independent cryptographic stack.**

| Part | Library | Also under the independent guest |
| --- | --- | --- |
| MLS | `mls-rs` 0.56.0 | Yes. A shared fault stays invisible. |
| MLS provider | [`mls-rs-crypto-awslc`](../../vendor/mls-rs-crypto-awslc/README.md) 0.25.0 | Yes |
| HPKE opening | The same AWS-LC provider | No. That guest seals with `hpke` 0.14.1. |
| Invitation signature | Signed by AWS-LC, then checked strictly with `ed25519-dalek` 3.0.0 | `ed25519-dalek` only |
| CBOR | `minicbor` 2.3.0 | No. That guest has its own reader. |
| MLS headers, KeyPackage and tree reader, clock, sequence | This crate | No |

By [its spec](../../docs/specs/PROTECTED_CAPABILITY_JOIN_V1.md#tech-stack) the
existing client also uses AWS-LC HPKE and `minicbor`. A pair with that client's
guest therefore shares those two parts as well.

## Interface

```text
stream-host --child-host
```

Exactly that one argument. Any other role, argument or count exits with 2, reads
nothing and writes nothing. All three standard streams must be anonymous pipes
from a trusted parent. Standard error is a **read-only input**. Nothing is ever
printed, including on refusal or panic. The host reads no environment
variable, opens no store and starts no network.

| # | Host does | Private control | Peer stream |
| ---: | --- | --- | --- |
| 1 | Checks the three pipes, starts its clock | | |
| 2 | Reads the local opt-in | in: exactly `local-stream-2-2` | |
| 3 | Checks policy and time, creates keys, signs | | |
| 4 | Issues the invitation | out: `f1`, 2-byte length, invitation | |
| 5 | Reads and verifies one request | | in: frame 1 |
| 6 | Opens its one prompt | out: `f3`, fresh 32-byte challenge | |
| 7 | Reads one answer | in: that challenge, 64 lowercase hex digits, end of input | |
| 8 | Adds the exact package once, checks the group, commits | | |
| 9 | Sends the Welcome once | | out: frame 2 |
| 10 | Waits for `ready` | | in: guest number 0 |
| 11 | Sends the text `synthetic greeting` | | out: host number 0 |
| 12 | Reads the text `synthetic reply` | | in: guest number 1 |
| 13 | Sends `close` and gives up its writer | out: `f4` after the frame | out: host number 1 |
| 14 | Reads `close`, then the actual end of input | | in: guest number 2 |

`f1`, `f3` and `f4` belong to the laboratory launcher and are not in the profile.

### Exit status

| Code | Meaning | Membership |
| ---: | --- | --- |
| 0 | Closed. Exact script, both `close` messages, then end of input. | Committed |
| 2 | Wrong invocation | None |
| 10 | Not started. Ended before the first invitation byte. | None |
| 11 | Refused. Ended after that and before commit. | None |
| 12 | Committed, but no valid `ready` | Committed |
| 14 | Ended. `ready` accepted, then any other end. | Committed |

The status changes just before the matching effect. A crash or watchdog between
the two reports the later state, never the earlier one. No other diagnostic
exists. The code names the phase and never the reason.

## Rules this host applies

- **One request, one prompt, one Add, one Welcome.** The first failure ends the
  run. There is no retry, fallback or resume.
- **Approval is bound to one request.** The prompt exists only after the exact
  request and KeyPackage pass every check. The answer must repeat that prompt's
  challenge. An early, partial, queued, longer or late answer therefore refuses.
  The host never shows the reference it expects.
- **Commit is one step.** The Add is staged and applied to a private candidate.
  The candidate must pass the exact group check, its Welcome must name only the
  approved package, and policy and time are checked again. Only then is the
  invitation consumed and the group kept. Anything earlier discards it.
- **Nothing undoes a commit.** A failed send or missing `ready` ends with 12.
- **Time** follows the [one clock rule](../../docs/specs/LOCAL_STREAM_PROFILE_V1.md#one-clock-rule).
  Unknown time is final. The clock is read after every wait and before every effect.
- The invitation lasts 600 seconds. A shorter laboratory limit ends every wait
  14 seconds after start, and a watchdog ends the process at 15. Neither
  extends a profile limit.

## Assumptions and open points in the documents

These are readings, not decisions. Each stricter reading refuses more.

1. **Half-close.** The profile asks for a real half-close. Standard Rust cannot
   close handle 1 without `unsafe`. The host treats `f4` as the half-close, as the
   launcher contract does, writes nothing more, and handle 1 really ends at
   exit. Without that launcher this would not be enough.
2. **Bytes between the request and the Welcome.** The profile allows none but
   names no moment to check. This host refuses any that it sees before commit,
   and also refuses if the guest's stream has already ended.
3. **`ready` after the request end.** The frame table gives only the ready end.
   This host accepts `ready` after the request has ended.
4. **Policy recheck.** The profile does not say what can change in one process.
   The opt-in cannot be withdrawn here. The recheck is still a real call,
   and tests make it refuse at each step.
5. **Text after the host's `close`.** The profile accepts it until the peer's
   `close`. The message rules here accept it too, but the fixed script does not
   expect any, so the run ends with 14.
6. **Failed invitation write.** The parent may have part of it, so the status is
   11 and not 10.
7. **Windows** can report that a handle is a pipe but not that it is anonymous.

## Not covered

Neither side's identity is verified. There is no store, recovery, network, real
person comparing values, secure erasure claim or production use. Passing with
one launcher on one computer says nothing about any of them.

# Independent local stream host

A second, headless **host** for the [proposed (2,2) local stream profile](../../docs/specs/LOCAL_STREAM_PROFILE_V1.md).
It is written from the published documents and shares no Session Chat code
with the existing client. It uses synthetic data in one laboratory run.

It adopts nothing. [ADR 0040](../../docs/adr/0040-require-a-complete-profile-for-interoperability.md)
stays proposed and [#514](https://github.com/dills122/session-chat/issues/514)
stays open.

This page is the contract. It was committed before the source, at `e57738e`.
The [dialogue script](#dialogue-script) was added at `08fc5cc`, before its own
source. [Build and run](#build-and-run) and [Evidence](#evidence) also came later.

## Build and run

Run from the workspace root with the pinned dependencies already available. No
account, credential or network is needed.

```sh
cargo build -j 2 --locked --offline --manifest-path spikes/stream-host/Cargo.toml
cargo build -j 2 --locked --offline --manifest-path spikes/stream-guest/Cargo.toml
cargo build -j 2 --locked --offline --manifest-path spikes/stream-interop/Cargo.toml --target-dir target/stream-interop

LAUNCHER="$PWD/target/stream-interop/debug/stream-interop"
HOST="$PWD/spikes/stream-host/target/debug/stream-host"
GUEST="$PWD/spikes/stream-guest/target/debug/stream-guest"
"$LAUNCHER" pair "$HOST" "$GUEST"
"$LAUNCHER" pair "$HOST" "$GUEST" --test all
"$LAUNCHER" pair "$HOST" "$GUEST" --dialogue 3 guest
```

The last line needs a launcher and guest that know the dialogue script. The ones
in this checkout do.

Check the host alone:

```sh
cargo test -j 2 --locked --offline --manifest-path spikes/stream-host/Cargo.toml
cargo clippy -j 2 --locked --offline --manifest-path spikes/stream-host/Cargo.toml --all-targets -- -D warnings
cargo tree --locked --offline --manifest-path spikes/stream-host/Cargo.toml --target all
```

The tree must name no Session Chat crate. The root workspace and its automated
checks do not include this one. `cargo test` links the program again with
test-only library features, so its file hash changes. Run `cargo build` last
before you record a hash.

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

Exactly that one argument, or the [dialogue](#dialogue-script) form. Any other
role, argument or count exits with 2, reads nothing and writes nothing. All three standard streams must be anonymous pipes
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

### Dialogue script

An optional second script, defined with the
[existing client](../../apps/sessionctl/README.md) and the launcher at `fc3f30c`.
It is a laboratory option, not a wire or profile change. `--child-host` keeps
the script above.

```text
stream-host --dialogue-host N CLOSER
```

`N` is one digit from `1` to `8` and `CLOSER` is `host` or `guest`. Any other
value, order, count or role, including `--dialogue-guest`, exits with 2, reads
nothing and writes nothing. Steps 1 to 10, every check, all times and the exit
statuses stay the same. Then:

| Step | Sender | Exact message |
| --- | --- | --- |
| Round `i`, from 1 to `N` | Host | text `synthetic question i of N` |
| Round `i`, from 1 to `N` | Guest | text `synthetic answer i of N` |
| Close | `CLOSER` | `close`, right after sending or accepting answer `N` |
| Close | The other side | `close`, after receiving the first one |

The host sends `f4` straight after its own `close` in both cases, then needs the
guest's `close`, if it has not come yet, and the actual end of input. The first
message with another kind, text or number ends the run with 14.

### Exit status

| Code | Meaning | Membership |
| ---: | --- | --- |
| 0 | Closed. Exact script, both `close` messages, then end of input. | Committed |
| 1 | Broken. The program failed or ran out of laboratory time, so it decided nothing. | Unknown |
| 2 | Wrong invocation | None |
| 10 | Not started. Ended before the first invitation byte. | None |
| 11 | Refused. Ended after that and before commit. | None |
| 12 | Committed, but no valid `ready` | Committed |
| 14 | Ended. `ready` accepted, then any other end. | Committed |

The status changes just before the matching effect, so a refusal between the
two reports the later state, never the earlier one. No other diagnostic exists.
The code names the phase and never the reason.

Status 1 covers a panic on any thread, a thread that cannot start, the 14-second
laboratory limit and the 15-second watchdog, in every phase. A refusal that comes
only after that limit counts as broken too. None of these is a
refusal, and a launcher must never count one as an expected result. The host may
already have committed. A profile time that runs out is still a refusal and keeps
its phase status. So does a pipe that fails or ends early, because the other end
can cause that.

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

## Evidence

Run on 2026-12-27 on macOS arm64 with Rust 1.97.1. Linux and Windows were
neither built nor run.

| Item | Value |
| --- | --- |
| Host source | `1a2cbf3`, committed before its first run against any other program |
| Host file | SHA-256 `98c509eac5e48f7b4b011b29303d1d0f297909a9893faae5baa122b29aaca9ec`, debug build |
| Guest | [`stream-guest`](../stream-guest/README.md), source as at `110cdb5`, unmodified |
| Launcher | [`stream-interop`](../stream-interop/README.md), source as at `110cdb5`, unmodified, `pair` mode |

- **First attempt passed.** One invitation, approval, checked Welcome, `ready`,
  text each way, both closes and both ends of stream.
- `--test all` passed 10 of 10: eight refusals between two normal runs.
- 25 of 25 further fresh pairs passed.
- 58 host tests passed. They use a small test guest written from the same
  documents, with its own CBOR writer and `hpke` 0.14.1 for sealing. They cover the
  published wire examples, every request field and byte, foreign pairs, the
  KeyPackage rules, each deadline at its last live second and first refusal, the
  published clock histories, one-shot approval, policy refusal at each
  step, message order, and what is reported before and after commit.
- 58 broken variants of the host, each with one rule removed or moved, were run
  against these tests. 53 fail a test. Four of those first passed and led to
  stricter tests, without a source change. The other five remove a check that a
  second check repeats: the digit count, a zero identity, an empty frame, and the
  fixed message header beside the sender and data check. Removing that last pair
  together fails a test. The variants were a one-time scratch run and are not kept.

Both programs in this pair were written from the documents, without the existing
client's source. They share the MLS library and provider, so agreement there says
little about MLS. This is one script on one computer and does not complete the
profile's [evidence list](../../docs/specs/LOCAL_STREAM_PROFILE_V1.md#evidence-before-any-claim).

### Dialogue runs

A later build with the same date, computer and toolchain. The results above
belong to the first build and were not carried over.

| Item | Value |
| --- | --- |
| Host source | `dc41004`, committed before its first dialogue pairing. Contract `08fc5cc`. |
| Host file | SHA-256 `404229e86ca0cf5e5ee2d29fdfe4612a9786321d5fb2a37b6965df1ed25f5f77`, plain `cargo build` |
| Guest file | SHA-256 `355328332b2e2ebd68553a388d64951369e94edef2873e1dca98e9bf7b62c8bf`, the independent guest's dialogue build, supplied already built. Its builder later confirmed the source as `114d784`. |
| Launcher | Built from `1c792e4` |

- **First attempt passed**, with three rounds and the host closing. Rounds 1, 3 and
  8 then passed with the guest closing, and 1 and 8 with the host closing.
- The original script still passes `--test all`, 10 of 10, with these two files.
- The first guest build has no dialogue. Paired with it, the run fails.
- 64 host tests passed. The six new ones cover all eight lengths with each closer,
  a wrong, repeated, skipped, extra or missing answer, crossing closes, and the
  exact arguments. The broken variants above were not run again.

### Not shown by these runs

- The existing client's guest has not run against this host.
- `peer.is_silent` and the matching control check see only bytes that have already
  arrived. A byte in flight at that moment is caught later, or not before commit.
- Both scripts are fixed and strictly alternate. Crossing closes and long
  conversations are tested only against the test guest, inside one process.
- The remaining dialogue lengths and all launcher faults during a dialogue were
  not run here.
- Buffers that this crate owns are cleared on drop where they hold secrets. Growing
  buffers, library copies, swap and a watchdog exit are not covered.
- A weak leaf key is refused by a library call that no test reaches.

## Not covered

Neither side's identity is verified. There is no store, recovery, network, real
person comparing values, secure erasure claim or production use. Passing with
one launcher on one computer says nothing about any of them.

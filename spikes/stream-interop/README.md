# Two-executable launcher for the local stream lab

Status: local laboratory experiment. Synthetic data only. Not adopted.

This tool starts two separately built programs, a host and a guest, and
connects them for one run of the proposed
[local stream profile](../../docs/specs/LOCAL_STREAM_PROFILE_V1.md). One of them
is usually the unchanged [`local_stream` example](../../apps/sessionctl/README.md#headless-local-stream-lab),
called the original below. It can play both roles. The other is any program
that follows the control boundary below for its one role.

The launcher uses the Rust standard library only. It has no cryptography, network,
store or protocol decoder. It moves bounded bytes and checks exit statuses.

## What a pass means

| Mode | Host | Guest | Kind of result |
| --- | --- | --- | --- |
| `pair` | Original, or a separate host | Separate guest-only program | Two executables |
| `reverse` | Separate host-only program | Original, which can play both roles | Two executables, roles swapped |
| `self-control` | Original | The same file | **Control only** |

`pair` passes only if the two files have different contents, the guest file
[rejects the host role](#arguments), and the run shows the expected phases, frame counts,
half-closes, EOFs and exit statuses. The launcher cannot read the messages. Each
program checks the script and reports the result only through its exit status.

**A pass does not show that the programs were written independently.** Different
files can share source. Record who wrote each separate program, from which documents, and
both build commits and file hashes next to any result. A pass also does not
establish peer identity, network behavior, recovery, secure erasure or
production readiness. It rests on the real host's own checks: the launcher
cannot tell a real client from a program that only imitates the phases.

`reverse` makes the same checks with the roles swapped. It passes only if the
files differ, the host file refuses the guest role, the guest file accepts
the host role, and every run matches. `pair` does not check whether its
host can also be a guest, so its output does not say which host was used. Record
the host's name and hash.

`self-control` runs one executable in both roles to test the launcher itself. It
is labeled on every line and is never a two-program result.

## Running it

From the workspace root, build the unchanged host and the launcher. The launcher
output goes under the ignored root `target/` folder.

```sh
cargo build --example local_stream --locked --offline -j 2 -p sessionctl
cargo build --manifest-path spikes/stream-interop/Cargo.toml --target-dir target/stream-interop --locked --offline
```

Build the guest from its own folder. Then connect the two programs. Paths must be
absolute, and nothing is searched for or built by the launcher.

```sh
LAUNCHER="$PWD/target/stream-interop/debug/stream-interop"
HOST="$PWD/target/debug/examples/local_stream"
GUEST="$PWD/spikes/stream-guest/target/debug/stream-guest"
"$LAUNCHER" pair "$HOST" "$GUEST"
"$LAUNCHER" pair "$HOST" "$GUEST" --test all
```

For the other direction, give a host-only program first and the original second:

```sh
"$LAUNCHER" reverse "$SEPARATE_HOST" "$HOST" --test all
```

Two separate programs run together with `pair "$SEPARATE_HOST" "$GUEST"`.

Any mode can run one [dialogue](#dialogue-script) instead of the test cases:

```sh
"$LAUNCHER" pair "$HOST" "$GUEST" --dialogue 3 guest
```

On Windows the three files end in `.exe`. To test only the launcher, use
`"$LAUNCHER" self-control "$HOST" --test all`.

The launcher exits with 0 if every case matched, 1 on any failure and 2 for wrong
arguments. It stops at the first failure and prints one line per case.

### Test cases

Without `--test`, one normal run (`agree`) takes place. `--test` takes one name, or
`all`, which starts and ends with a normal run. Every fault is made by the launcher
between two unmodified programs. The cases, their order and the expected results
are the same in every mode.

| Case | What the launcher changes | Expected result |
| --- | --- | --- |
| `agree` | Nothing | Both close cleanly |
| `no-permission` | Sends zero bytes instead of the opt-in | Both stop before any output |
| `damaged-invitation` | Changes the last bit of the invitation, and keeps the control pipe open | Guest stops before any output, host refuses |
| `truncated-invitation` | Ends the control pipe one byte early | Guest stops before any output, host refuses |
| `damaged-request` | Changes the last bit of the request | Host refuses without a prompt, guest gives no comparison |
| `wrong-comparison` | Changes the first digit | Host refuses, no Welcome |
| `damaged-welcome` | Changes the last bit of the Welcome frame | Host committed, guest did not join |
| `truncated-welcome` | Ends the guest's input one byte early | Same |
| `trailing-byte` | Sends one byte after the host's `close` | Host closed, guest ended abnormally |
| `guest-trailing-byte`, **not in `all`** | Sends one byte after the guest's `close` | Guest closed, host ended abnormally |

`guest-trailing-byte` tests the host after `ready`. It was added later and stays
out of `all`, so ten of ten always means the same ten runs. Run it by name for
each host, with a normal run after it.

### Normalized outcomes

Exit numbers differ between programs, so each mode first translates them into
the names below. One table then decides every mode. A case that passes in two
modes therefore had the same row in both. These rows are what
[#514](https://github.com/dills122/session-chat/issues/514) can compare.

| Case | Host reports | Guest reports | Frames after approval, host / guest | Finished with `f4` |
| --- | --- | --- | --- | --- |
| `agree` | closed | closed | 3 / 3 | Both |
| `no-permission` | not started | not started | 0 / 0 | Neither |
| `damaged-invitation`, `truncated-invitation` | refused | not started | 0 / 0 | Neither |
| `damaged-request`, `wrong-comparison` | refused | not joined | 0 / 0 | Neither |
| `damaged-welcome` | committed without `ready` | not joined | 1 / 0 | Neither |
| `truncated-welcome` | committed without `ready` | not joined | 0 / 0 | Neither |
| `trailing-byte` | closed | ended | 3 / 3 | Both |
| `guest-trailing-byte` | ended | closed | 3 / 3 | Both |

Frames count only whole frames that were forwarded. The names repeat what a
child reported about itself. The launcher saw frames, tags, EOFs and exit
statuses. It did not see an approval, a commit or a membership, and one
side's status says nothing about the other's state.

**Order.** The launcher itself takes phases 1 to 8 below one after another, so
their order is observed. From phase 9 each direction has its own order. The
launcher does not record how the two directions interleave, or which
child exited first. No such order may be reported.

A comparison needs only the mode, case, row, commits and file hashes. Never add
frame bytes, lengths, challenges, comparisons, timings or paths.

A case passes only if its fault was really delivered and is the only reason to stop. A
guest that accepts the damaged invitation must not be stopped by an early end of
control. `truncated-welcome` fails if the host ends without sending a Welcome.
**Every case except `agree` fails unless both children end within 3 seconds of
launch.** A child that misses the fault can wait for more input, and then ends with
the same status when its own time runs out or the other child gives up.

### Checking the launcher

```sh
cargo clippy --manifest-path spikes/stream-interop/Cargo.toml --target-dir target/stream-interop --locked --offline --all-targets -- -D warnings
cargo test --manifest-path spikes/stream-interop/Cargo.toml --target-dir target/stream-interop --locked --offline
```

The tests cover frame limits, forwarding, control removal, and children that exit
early, write too much, stall or accept the wrong role. They need no host or guest.
The root workspace does not include this crate. The
[Rust checks](../../.github/actions/rust/action.yml) run these tests, then
`pair --test all` with the [independent guest](../stream-guest/README.md).

## Dialogue script

`--dialogue N CLOSER` comes last and replaces `--test`. `N` is one digit from `1`
to `8`. `CLOSER` is `host` or `guest`. Anything else is a usage error. It is one
normal run with more messages. The ten cases above never use it.

Both children must implement it. The [original](../../apps/sessionctl/README.md#headless-local-stream-lab)
and each separate program document their own side. The launcher starts them with
exactly these arguments, always with the same two values:

```text
--dialogue-host N CLOSER
--dialogue-guest N CLOSER
```

These replace `--child-host` and `--child-guest` in the role checks too. A
program that lacks the script therefore fails and never falls back to the
other one. Phases, tags, frame sizes, exit statuses and the 15-second limit stay the same.

| Step | Sender | Exact message |
| --- | --- | --- |
| Start | Guest | `ready` |
| Round `i`, from 1 to `N` | Host | text `synthetic question i of N` |
| Round `i`, from 1 to `N` | Guest | text `synthetic answer i of N` |
| Close | `CLOSER` | `close`, right after sending or accepting answer `N` |
| Close | The other side | `close`, after receiving the first one |

A pass needs exactly `N + 2` frames in each direction: the Welcome, `N` questions
and `close` from the host, and `ready`, `N` answers and `close` from the guest. It
also needs both `f4` tags, both EOFs and two closed statuses. One frame more is
never forwarded. One fewer fails the run, whatever the children report.

The launcher counts frames and cannot read them. Texts, their order and the side
that closed first are checked only by the two children. The launcher does not
show that they were given the same closer, only that it sent the same arguments.
Rounds alternate, so crossing texts are not tested.

## Control boundary

The launcher is trusted. It is the only reviewer, the private channel for the
invitation and comparison, and the owner of every pipe. Anyone with the same
operating system privileges can read or change a run.

Each program is started by absolute path with its role argument, an empty
environment, and three anonymous pipes. Only the [dialogue](#dialogue-script)
adds two more arguments. Arguments are never secret.

| Child handle | Direction | Carries |
| --- | --- | --- |
| 0, standard input | Launcher to child | Frames from the peer, and nothing else |
| 1, standard output | Child to launcher | Private controls and outgoing frames, in the fixed order below |
| 2, standard error | Launcher to child, **read-only for the child** | Private controls only |

Handle 2 is an input. A child must read it as a pipe, must refuse if any of the
three handles is a terminal, and must never write diagnostics there or to handle
1. Its exit status is its only report.

### Arguments

The host is started with `--child-host` and the guest with `--child-guest`, or
with the matching [dialogue](#dialogue-script) arguments. Before a run the launcher
also starts a file in the role that it should, or should not, know. These starts use the same
script as the run. **They send no opt-in**, so no program has permission to create
an invitation or a key:

| Mode | File | Role | Pipes | Must end within 3 seconds, without output, with |
| --- | --- | --- | --- | --- |
| `pair` | Guest | Host | Kept open | Exactly 2, wrong arguments |
| `reverse` | Host | Guest | Kept open | Exactly 2, wrong arguments |
| `reverse` | Guest | Host | Closed at once | Exactly 10, not started: it knows the role but got no permission |

A program with one role must therefore reject wrong arguments **before it reads or
waits for any pipe**. Any other status, any output or a longer wait fails before
launch, and a program still running after three seconds is killed and reaped.

Silence and any nonzero status would not be enough. A program that knows the role
waits for its opt-in, so with open pipes it runs out of time. Closed pipes or a wrong
opt-in would hide that, because a real host also refuses those silently, with 10.
The last row stops a guest-only program from passing `agree` as the original.

**Scope.** These checks catch a file given in the wrong place, the original, and
a rebuilt copy of a program with both roles. They do not catch a program that
pretends, such as one that hides a role behind another argument or status 2. **They do
not show who wrote a program or that it shares no source.** `self-control` has no
role check, because its one file has both roles.

### Phases

Tags are single bytes. A frame is a 4-byte big-endian length and that many bytes.
No valid length is above 65,536, so a frame always starts with `00` and never
looks like a tag.

| # | Path | Bytes |
| ---: | --- | --- |
| 1 | Launcher to each child, handle 2 | 16-byte opt-in, ASCII `local-stream-2-2`. Anything else means no permission. |
| 2 | Host, handle 1 | `f1`, 2-byte big-endian length 1–512, signed invitation |
| 3 | Launcher to guest, handle 2 | The same 2-byte length and invitation, without `f1` |
| 4 | Guest, handle 1, to host, handle 0 | One request frame, 1–32,768 bytes |
| 5 | Host, handle 1 | `f3`, 32-byte challenge. This opens the host's one prompt. |
| 6 | Launcher to guest, handle 2 | `f2`, then EOF. The guest must see both before it answers. |
| 7 | Guest, handle 1 | `f2`, 64 lowercase hex digits: its own full KeyPackage reference |
| 8 | Launcher to host, handle 2 | The 32-byte challenge, those 64 digits, then EOF |
| 9 | Host, handle 1, to guest, handle 0 | One Welcome frame, 1–65,536 bytes |
| 10 | Both directions at once | Message frames, 1–4,096 bytes each |
| 11 | Each child, handle 1 | `f4` straight after its `close` frame, then nothing more |

At `f4` the launcher closes the other child's handle 0, which gives it a real
EOF. It then requires EOF on the sender's handle 1. The other direction stays open.

The launcher removes every tag. It forwards a frame only after checking its
length, reading it whole and counting it: one request, then at most three frames
in each direction, or `N + 2` in a dialogue. The host's comparison is taken only from phase 7 on the guest's
own pipe, after phase 5, and only if it has the exact shape. No forwarded frame and
no host output can become part of that answer except the host's own challenge.

### Script after the Welcome

| # | Sender | Message |
| ---: | --- | --- |
| 1 | Guest | `ready` |
| 2 | Host | text `synthetic greeting` |
| 3 | Guest | text `synthetic reply` |
| 4 | Host | `close`, then `f4` |
| 5 | Guest | `close`, then `f4` |

Each side then waits for EOF on handle 0 and exits.

### Exit statuses

| Name | Meaning | Host, every mode | Guest in `pair` | Guest in `reverse` and `self-control` |
| --- | --- | ---: | ---: | ---: |
| closed | Closed cleanly, after both closes and EOF | 0 | 0 | 0 |
| | Wrong arguments. Never valid in a run. | 2 | 2 | |
| not started | Stopped before issuing the invitation or sending the request | 10 | 10 | 10 |
| refused | Host refused before commit | 11 | | |
| committed without `ready` | Host committed, but got no valid `ready` | 12 | | |
| not joined | Guest sent its request, but did not join | | 11 | 13 |
| ended | Joined, then ended any other way | 14 | 12 | 14 |

The `pair` guest column is the independent guest's published contract. The
original shares one numbering between its two roles. A separate host uses the
host column. The launcher never accepts one guest's numbers in the other mode.

Any other status fails the run. The independent guest reports a crash or its own
watchdog as 20. The original in either role and the separate host report theirs as 1.
So none of these can pass as a refusal.

### Limits

- One attempt lasts at most 15 seconds from launch, then both children are killed
  and reaped. Each child also needs its own watchdog of at most 15 seconds, because
  the launcher cannot clean up if it is killed itself.
- Each role check before a run and every case except `agree` have a limit of 3
  seconds, which covers the exits too. An exit that is seen at or after a limit fails,
  even with the expected status. That is shorter than the unchanged host's wait for
  approval below. It is the launcher's own limit and changes no child's deadline or
  profile time. A dialogue runs as `agree` and keeps the full 15 seconds.
- The unchanged host waits four seconds for its approval answer.
- Any failure ends the attempt at once. Every attempt starts two new processes
  with new pipes. Nothing is retried, resumed or stored.

### Limitations

- Output names only the case, the last stage, frame counts and exit statuses. It
  never includes lengths, paths, tags, challenges, comparisons or frame contents.
- Private bytes pass through ordinary launcher memory, which is not wiped.
- The file check happens before launch and trusts local files not to change.
- The launcher sees a comparison that is sent too early only when the run also
  refuses. The `damaged-request` case checks this: a guest that answers without
  being asked fails it.
- The launcher sees only an exit status. It cannot tell a refusal from a crash if a
  child reports both with the same status.
- The refusal cases change bytes blindly. A validly signed foreign pair, and
  early, queued or withheld approval, are covered by the original host's own
  tests. **No launcher case covers them for a separate host.**
- No fault is ever made during a dialogue.
- No case damages a guest message. The only check of the host after `ready` is
  `guest-trailing-byte`.
- The original's status for wrong arguments is not 2. It is started only with
  its two valid arguments.

## Evidence

Run on 2026-12-27 on macOS arm64 only, with Rust 1.97.1.

| Short name | File | Source | SHA-256 starts with |
| --- | --- | --- | --- |
| | Launcher | `8ffa6d4` | `0db706dad908c80e` |
| Original A | `local_stream` example | `bf8be41` | `40e3cef9f1de8e4a` |
| Original B | The same with the dialogue | `2de11f6` | `0160d7455692037e` |
| Host A | Separate host | `1a2cbf3` | `f72e5f1eeffbb8da` |
| Host B | The same with the dialogue | `dc41004` | `404229e86ca0cf5e` |
| Guest A | Separate guest | `0f30a7f` | `07dfbaa027e5470d` |
| Guest B | The same with the dialogue | `114d784` | `355328332b2e2ebd` |

The launcher and Host A were built for these runs, Host A from a clean checkout
of that exact commit with its own target folder, locked and offline. The other
commits are as their builders reported them. No file changed during the runs.

No run was repeated to get a pass: every result below is the only attempt at that
run in its set.

### Original script

| Host | Guest | Mode | Result |
| --- | --- | --- | --- |
| Original A, B | The same file | `self-control`, control only | All passed |
| Original A, B | Guest A, B | `pair`, all four combinations | All passed |
| Host A, B | Original A, B | `reverse`, all four combinations | All passed |
| Host A, B | Guest A, B | `pair`, all four combinations | All passed |

"All passed" means one normal run, `--test all` with 10 of 10,
`guest-trailing-byte`, and one more normal run after everything else.

### Dialogue

| Host | Guest | Mode | Result |
| --- | --- | --- | --- |
| Original B | The same file | `self-control`, control only | 16 of 16 |
| Original B | Guest B | `pair` | 16 of 16 |
| Host B | Original B | `reverse` | 16 of 16 |
| Host B | Guest B | `pair` | 16 of 16 |

Sixteen means every `N` from 1 to 8 with each closer. A normal run of the original
script passed afterward. The first two rows were run twice, before and after Host B was
available, with the same result.

**First attempts.** Every first run here passed, in both scripts and every row. For the
two separate programs these were not the first runs ever. The host's author ran both
scripts with a separate guest earlier and reports that the first attempts passed.
The author's page records no run with the original's guest.

### Wrong combinations

Refused before the run, with the original script and with a three-round dialogue
for each closer: Original B or Guest B as a `reverse` host, Guest B as a `reverse`
guest, Original B or Host B as a `pair` guest, and Host B given twice. The other
builds were refused the same way in the original script. A dialogue with
Host A, which lacks it, failed at the invitation and did not fall back.

Host B ends the guest role, in both scripts, and dialogue arguments that are missing,
extra or out of range with 2 and no output.

### Earlier builds of Host A

These are separate records of the same commit. Neither is the build above.

| Host build | Launcher | Notes |
| --- | --- | --- |
| `3f78b0cf7e9f0a01` | `abe8408`, `20b01a48305dc00a` | Interim. The first `reverse` run of all, which passed. |
| `98c509eac5e48f7b` | `8ffa6d4` | Run from a copy. The host's author traced the different hashes to `cargo test`, which links the debug file again, unlike a plain `cargo build`. |

Both gave the results in the first table with Original A and both guests. The
interim launcher still had a weaker role check in `pair`. It let the separate
host through as a guest, and only the run itself then failed.

### What this does not show

Each role has been filled by a second program, for two fixed scripts, on one computer,
with one launcher and in one project. Neither side's identity was verified. The
launcher counted frames. The texts, their order and who closed first rest on what the
two programs checked. No fault was made during a dialogue, and no texts crossed.
**It is not an independent cryptographic stack.** All programs use the same MLS
library, MLS provider and Ed25519 library. The [host's](../stream-host/README.md#shared-libraries) and
[guest's](../stream-guest/README.md#shared-libraries) pages list what is shared. Linux and Windows were not run. ADR 0040 stays proposed and
#514 stays open.

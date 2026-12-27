# Two-executable launcher for the local stream lab

Status: local laboratory experiment. Synthetic data only. Not adopted.

This tool starts two separately built programs, a host and a guest, and
connects them for one run of the proposed
[local stream profile](../../docs/specs/LOCAL_STREAM_PROFILE_V1.md). The host
is the unchanged [`local_stream` example](../../apps/sessionctl/README.md#headless-local-stream-lab).
The guest is any program that follows the control boundary below.

The launcher uses the Rust standard library only. It has no cryptography, network,
store or protocol decoder. It moves bounded bytes and checks exit statuses.

## What a pass means

`pair` passes only if the two files have different contents, the guest file
[rejects the host role](#arguments), and the run shows the expected phases, frame counts,
half-closes, EOFs and exit statuses. The launcher cannot read the messages. Each
program checks the script and reports the result only through its exit status.

**A pass does not show that the programs were written independently.** Different
files can share source. Record who wrote the guest, from which documents, and
both build commits and file hashes next to any result. A pass also does not
establish peer identity, network behavior, recovery, secure erasure or
production readiness. It rests on the real host's own checks: the launcher
cannot tell a real client from a program that only imitates the phases.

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

On Windows the three files end in `.exe`. To test only the launcher, use
`"$LAUNCHER" self-control "$HOST" --test all`.

The launcher exits with 0 if every case matched, 1 on any failure and 2 for wrong
arguments. It stops at the first failure and prints one line per case.

### Test cases

Without `--test`, one normal run (`agree`) takes place. `--test` takes one name, or
`all`, which starts and ends with a normal run. Every fault is made by the launcher
between two unmodified programs.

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

## Control boundary

The launcher is trusted. It is the only reviewer, the private channel for the
invitation and comparison, and the owner of every pipe. Anyone with the same
operating system privileges can read or change a run.

Each program is started by absolute path with exactly one argument, an empty
environment, and three anonymous pipes:

| Child handle | Direction | Carries |
| --- | --- | --- |
| 0, standard input | Launcher to child | Frames from the peer, and nothing else |
| 1, standard output | Child to launcher | Private controls and outgoing frames, in the fixed order below |
| 2, standard error | Launcher to child, **read-only for the child** | Private controls only |

Handle 2 is an input. A child must read it as a pipe, must refuse if any of the
three handles is a terminal, and must never write diagnostics there or to handle
1. Its exit status is its only report.

### Arguments

The host is started with `--child-host` and the guest with `--child-guest`. A
`pair` guest must reject any other argument **before it reads or waits for a pipe**:
exit status 2 and no output.

Before a `pair` run the launcher checks this once. It starts the guest file with
`--child-host`, sends nothing, not even the opt-in, and **keeps every pipe open**.

| The guest file | Result |
| --- | --- |
| Exits with exactly 2 and writes nothing | The run starts |
| Exits with any other status, even silently | Failed before launch |
| Writes anything | Failed before launch |
| Has not ended after 3 seconds | Killed, reaped, failed before launch |

A program that supports the host role waits for its opt-in here, so it runs out of
time. Closed pipes or a wrong opt-in would not show the difference: a real host
also refuses those silently, with 10. Without the opt-in no program creates an
invitation for this check.

This catches the original example, a rebuilt copy of it and a client with both
roles that is given as the guest by mistake. **It does not show who wrote the guest or
that it shares no source**, and a program written to deceive can pass it.
`self-control` skips this check, because its one file has both roles.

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
in each direction. The host's comparison is taken only from phase 7 on the guest's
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

| Meaning | Host | `pair` guest | `self-control` guest |
| --- | ---: | ---: | ---: |
| Closed cleanly, after both closes and EOF | 0 | 0 | 0 |
| Stopped before issuing the invitation or sending the request | 10 | 10 | 10 |
| Host refused before commit | 11 | | |
| Host committed, but got no valid `ready` | 12 | | |
| Guest sent its request, but did not join | | 11 | 13 |
| Joined, then ended any other way | 14 | 12 | 14 |

The `pair` column is the independent guest's published contract. The original
guest shares one numbering with the host. The launcher never accepts one
guest's numbers in the other mode.

Any other status fails the run. The independent guest reports a crash or its own
watchdog as 20, so neither can pass as a refusal.

### Limits

- One attempt lasts at most 15 seconds from launch, then both children are killed
  and reaped. Each child also needs its own watchdog of at most 15 seconds, because
  the launcher cannot clean up if it is killed itself.
- The role check before a `pair` run and every case except `agree` have a limit of 3
  seconds, which covers the exits too. An exit that is seen at or after a limit fails,
  even with the expected status. That is shorter than the unchanged host's wait for
  approval below. It is the launcher's own limit and changes no child's deadline or
  profile time.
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
  early, queued or withheld approval, are covered by the host's own tests.

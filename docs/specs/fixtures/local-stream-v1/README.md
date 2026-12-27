# Local stream v1 examples

Synthetic examples for the [proposed (2,2) local stream profile](../../LOCAL_STREAM_PROFILE_V1.md).
Use them to test an encoder, a decoder, message order and time rules in any
language. The profile stays **proposed**. If this folder and the profile
disagree, the profile wins.

**They cannot establish a session.** Payloads and ciphertexts are filler
bytes. This folder holds no private key, Welcome or MLS message, and no seed for a key.

- **Invitation.** It has the layout of the one in the repository's
  [parser seeds](../../../../fuzz/seeds/local_stream.hex) but its own inviter key and
  signature. That signing key was made at random for one run, used once and
  never written down. The capability, IDs and challenge are repeated bytes, and
  no host has issued it. Still, never accept it in a client.
- **Inner request.** Its leaf signing key is the public half of another discarded key.
  Its package is the ASCII text `key-package`.
- **Endpoint.** It is filler. It names no mailbox and opens nothing.

`key_package` is well formed and correctly signed. The second guest's code made it
once, for this file. Its private keys were never written down, so nobody can
join with it. The inner request does not use it.

## Check them

```sh
node docs/specs/fixtures/local-stream-v1/check.mjs
```

[check.mjs](check.mjs) reads [vectors.json](vectors.json) with its own small
decoder, built on Node alone. It contacts nothing and starts no client. It
prints one line, or fails and names the example without its bytes. CI does not
run it yet.

It first compares the whole file with one approved SHA-256 fingerprint, then runs
the ordinary structure, signature, order and time checks. Any changed value
fails, so a reviewed change of the examples must update the fingerprint too. The
fingerprint covers the parsed values. Line endings and spacing outside them do not
matter, so a Windows checkout needs no special setting. The check handles public values only. It cannot tell where a key came from or whether a
private key was kept. The descriptions above record how each value was made.

## What the file holds

Bytes are lowercase hex. Where an entry has `fill`, append that many `5a`
bytes. Conversation, wait and request times are seconds after `I`. Clock
readings start from 0 on both clocks.

| Section | Contents | How to use it |
| --- | --- | --- |
| `objects` | (2,2) invitation, endpoint, inner request, outer request and its associated data | Decode, encode again and compare every byte |
| `derived` | Signature input, PSK identifier and HPKE `info` for that invitation | Build each one from the invitation and compare |
| `key_package` | One package in MLS message form, the RFC 9420 reference input, and the reference | Take off the 4-byte header, build the input and hash it with SHA-256. That value is what the host compares. |
| `frame_lengths` | Zero, one, the limit and one more, for each frame | Decide from the 4 bytes alone |
| `frames` | One frame, cut short, left over and an incomplete length | Accept only the first |
| `envelopes`, `refused_envelopes` | Each payload width, both largest sizes, and one change each | `end` is the only expiry to accept |
| `bodies`, `refused_bodies` | Each number width, text limits, and one change each | `sequence` is the number the receiver expects next |
| `conversations`, `refused_conversations` | Both close orders, crossing closes, repeated texts, and runs with one wrong step | Run each side on its own. The step marked `refused` must fail. |
| `clocks` | Pairs of elapsed milliseconds and Unix seconds | `now` after the last reading. `null` is unknown. |
| `waits` | `U` and `now` at the start, length and other ends | The end that applies |
| `requests` | The guest's Unix clock, counted from `I` | The request's issue time and end |

In a conversation, `send` and `receive` give the plain body. A real client
protects it with MLS first. `end` means that side has read the end of the
stream and now decides whether the run was clean.

## Evidence

Run on 2026-12-27, on macOS arm64 only. The two clients' source is the one at
`110cdb5`, not changed.

### First set

These results are for the examples as committed at `16bd440`.

| Reader | Result |
| --- | --- |
| `check.mjs`, pinned Node 22.23.4 | All examples agree. Each of 21 faults put into a copy of the reader made it fail. |
| Host's crates | All examples agree. The KeyPackage passes the host's own validator, and fails with one bit of any byte changed, another issue time or outside its lifetime. |
| Second guest's own readers | Agree on objects, derived values, the KeyPackage, frames, envelopes, bodies, clocks and requests. For conversations, only each body and its number. For waits, nothing. |

A temporary test program held copies of the second guest's source and of the
two functions that build the host's HPKE inputs. It also gave both decoders every
value of every byte in the example bodies and short envelopes. All 100,608
answers were the same. That program is not in the repository, so this result
cannot be repeated from here. To keep it, each client's owner would need to add
a test that reads this file.

### After replacing two signing keys

The first set took its inviter key and inner request leaf key from existing test
material. Both were replaced with the public halves of fresh random keys. That changed only the
`invitation`, `inner-request`, `signature-input` and `hpke-info` values. Every
other example kept its bytes, so its first result still applies.

| Reader | Result for the new values |
| --- | --- |
| `check.mjs`, pinned Node 22.23.4 | All 137 examples agree, and the file matches the approved fingerprint. |
| Host's crates | Agree on all five objects and both HPKE inputs. The invitation passes the host's registry check at the first and last good second and fails one second outside each. |
| Second guest's own readers | The same objects, HPKE inputs and four times |

Both clients refuse the new invitation with one bit of any byte changed. This used a
temporary program like the first one, also not kept. The 21 faults, the
byte-by-byte comparison and the live runs were not repeated.

### Live runs

Separately, a temporary parent read the frames of three live runs: two with
the second guest and one with the example guest. Frame order, envelope
layout, expiry, the 47-byte message header and the sizes in the profile matched.
Nothing was saved. These runs made their own keys and used no example from here.

**Limits.** All readers come from one project and one set of documents, so they
can share a misreading. In these runs, at `110cdb5`, the second guest never closed
first and sent no other texts. Later builds have a [separate
record](../../../../spikes/stream-interop/README.md#dialogue). Agreement on bytes says nothing about cryptography, networks,
storage or the peer's identity.

## Still missing for G5

[G5](../../OPEN_PROTOCOL_PROFILE_V1.md#gaps) stays open.

| Missing | Why it matters |
| --- | --- |
| A sealed request with a key that opens it | These examples show the HPKE inputs, not that anyone can use them |
| A Welcome and the group it creates | Nothing here tests the recipient, signer or roster checks |
| Protected messages from both sides | Nothing here tests the 47-byte header, sender leaf or padding |
| A reader of all of these that shares no MLS library | Both clients use `mls-rs` today |

The first three need private keys that a reader can use, and none may be
committed, nor any seed that produces one. More fixed bytes in this folder cannot
fill that gap. The profile describes [scenarios with fresh keys](../../LOCAL_STREAM_PROFILE_V1.md#proposed-evidence-for-g5)
for it. That design is proposed and nothing has been built.

The [join v1 examples](../../../../crates/session-protocol/tests/fixtures/join-v1/README.md)
remain the baseline for (1,1) and are unchanged.

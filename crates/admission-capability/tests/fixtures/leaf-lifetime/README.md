# KeyPackages at the lifetime limit

Two real, signed MLS KeyPackages that differ from our clients' packages only in
their fixed test identity, and in length for the second. Each file holds one
public MLS message in lowercase hex. Trim the trailing newline and decode it.

| File | Lasts, seconds | Expected result under [ADR 0041](../../../../../docs/adr/0041-cap-total-leafnode-lifetime.md) |
| --- | ---: | --- |
| [one-hour.hex](one-hour.hex) | 3,600 | Accepted while current |
| [one-second-over.hex](one-second-over.hex) | 3,601 | Refused at any time |

Both start at 1700000000. The credential is readable text that says it is
synthetic. A separate `mls-rs` 0.56.0 client made them once with its lifetime
set to the value above.

**No private key was kept.** The signing, init and leaf keys existed only in the
memory of that one run, so nobody can join with these packages. New ones would
have different bytes. The [test](../../capability_admission/leaf_lifetime.rs)
reads both times from the bytes before it uses them.

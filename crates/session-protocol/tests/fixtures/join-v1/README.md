# Join v1 wire examples

Each file contains one canonical CBOR value in lowercase hex. Trim the
trailing newline and decode hex before reading the value. The objects use
schema version 1 with the [v2 invitation](../signed-invitation-v2.hex).
All data is synthetic. Package and ciphertext fields are placeholders for
serialization tests. These examples cannot establish a session.

| File | Expected result |
| --- | --- |
| [endpoint.hex](endpoint.hex) | Seven fields, LocalMemory deposit endpoint, expires at 1700003600 |
| [request.hex](request.hex) | 21 fields, issued at 1700000001, expires at 1700003600, field 14 (zero-based) contains ASCII `key-package`, field 20 equals the endpoint |
| [protected.hex](protected.hex) | Seven fields, protected request with ASCII `authenticated ciphertext` |
| [aad.hex](aad.hex) | Six fields, the associated data for the protected request |

Decode each object and compare its canonical encoding byte for byte. Derive
the associated data from the protected request and compare it separately.
The [Rust checks](../../protected_capability_join.rs) also vary the package
length at 1, 23, 24, 255, 256 and 16384 bytes. A response endpoint may
expire before or at request expiry. A later endpoint fails construction.
Keep the inputs and decoded material out of diagnostics.

Run `cargo test --locked --offline -p session-protocol --test protected_capability_join`.

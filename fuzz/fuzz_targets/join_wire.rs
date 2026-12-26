#![no_main]
#![forbid(unsafe_code)]

#[path = "../../crates/session-protocol/tests/support/join_wire.rs"]
mod scenario;

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    let _ = scenario::check(input);
});

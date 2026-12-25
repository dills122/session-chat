#![no_main]
#![forbid(unsafe_code)]

#[path = "../../crates/session-protocol/tests/support/invitation_decoder.rs"]
mod decoder;

libfuzzer_sys::fuzz_target!(|bytes: &[u8]| {
    // An ordinary parse refusal is a valid result. Contract failures panic.
    let _ = decoder::check(bytes);
});

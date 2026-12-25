#![no_main]
#![forbid(unsafe_code)]

#[path = "../../crates/session-storage/tests/support/inbox_history.rs"]
mod scenario;

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    let _ = scenario::check(input);
});

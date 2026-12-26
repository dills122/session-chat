#![no_main]
#![forbid(unsafe_code)]

#[path = "../../crates/admission-capability/tests/support/admission_history.rs"]
mod scenario;

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    let _ = scenario::check(input);
});

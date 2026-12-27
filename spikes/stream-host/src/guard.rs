//! What ends the process when the program itself fails.

use crate::run::BROKEN;
use std::{process::exit, thread, time::Duration};

/// Makes a panic on any thread, and running longer than `watchdog`, end the
/// process as broken. Neither is a refusal, so neither may look like one.
pub fn guard(watchdog: Duration) {
    // Standard error is an input here, so a panic must print nothing.
    std::panic::set_hook(Box::new(|_| exit(BROKEN)));
    // A thread that cannot start panics here too.
    thread::spawn(move || {
        thread::sleep(watchdog);
        exit(BROKEN)
    });
}

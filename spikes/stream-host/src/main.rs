//! `stream-host --child-host`. The exit status is the only report.

use std::{
    process::exit,
    sync::atomic::{AtomicI32, Ordering},
    time::Duration,
};
use stream_host::{
    clock::System,
    guard::guard,
    pipes,
    run::{CLOSED, NOT_STARTED, Policy, Step, USAGE, run},
    script::Script,
};

const LIMIT: Duration = Duration::from_secs(14);
const WATCHDOG: Duration = Duration::from_secs(15);

static PHASE: AtomicI32 = AtomicI32::new(NOT_STARTED);

/// Starting this laboratory program is the permission. The parent's exact
/// opt-in is a separate check inside the run.
struct Laboratory;

impl Policy for Laboratory {
    fn allows(&mut self, _step: Step) -> bool {
        true
    }
}

fn stop() -> ! {
    exit(PHASE.load(Ordering::SeqCst))
}

fn main() {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let Some(script) = Script::from_arguments(&arguments) else {
        exit(USAGE);
    };
    guard(WATCHDOG);
    let Ok(streams) = pipes::standard() else {
        stop();
    };
    match run(
        streams,
        System::new(),
        script,
        &mut Laboratory,
        &PHASE,
        LIMIT,
    ) {
        Ok(()) => exit(CLOSED),
        Err(_) => stop(),
    }
}

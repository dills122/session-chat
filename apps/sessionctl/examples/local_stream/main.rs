//! Explicit, synthetic ADR 0040 experiment. No terminal or transport startup.
#![forbid(unsafe_code)]

mod client;
mod pipes;
#[cfg(test)]
mod selection;
mod supervisor;

use std::{env, error::Error, process::ExitCode, time::Duration};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

// The watchdog can shorten a wait. It never authorizes an effect.
const LIMIT: Duration = Duration::from_secs(15);

fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or("refused".into())
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut value = [0; N];
    SystemRandom::new().fill(&mut value).map_err(|_| "rng")?;
    require(value != [0; N])?;
    Ok(value)
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Status {
    Closed = 0,
    NotStarted = 10,
    Refused,
    CommittedWithoutReady,
    JoinFailed,
    Ended,
}

fn main() -> ExitCode {
    // Raw diagnostics (including panics) never enter a pipe or the transcript.
    std::panic::set_hook(Box::new(|_| {}));
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [role] if role == "--child-host" => client::run(true),
        [role] if role == "--child-guest" => client::run(false),
        #[cfg(test)]
        _ => match selection::Selection::parse(&args) {
            Some(selection) if supervisor::tests(&selection).is_ok() => ExitCode::SUCCESS,
            _ => ExitCode::FAILURE,
        },
        #[cfg(not(test))]
        [] => demonstrate(),
        #[cfg(not(test))]
        _ => ExitCode::FAILURE,
    }
}

#[cfg(not(test))]
fn demonstrate() -> ExitCode {
    use std::io::{self, Write};
    let result = supervisor::demonstrate();
    let status = if result.is_ok() {
        "local_stream (2,2) synthetic lab test | peer identity unverified on both sides | signed invitation, HPKE, approval, MLS Add, Welcome, ready, text both ways, both closed with EOF"
    } else {
        "local_stream lab test failed | peer identity unverified on both sides"
    };
    if writeln!(io::stdout(), "{status}").is_ok() && result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

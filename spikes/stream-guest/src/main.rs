//! Independent headless guest for the proposed local stream profile. The
//! contract, the shared libraries and the limits are in `README.md`.
//!
//! Nothing is printed. Standard error is an input here, and a refusal has no
//! reason beyond the phase in the exit status.

mod body;
mod cbor;
mod clock;
mod dialogue;
mod invitation;
mod member;
mod mls_wire;
mod pipes;
mod request;
#[cfg(test)]
mod tests;

use clock::Clock;
use dialogue::Script;
use invitation::Invitation;
use pipes::{Inbox, Inherited, send, send_frame};
use request::Window;
use std::{
    env,
    ffi::OsString,
    panic,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// Every failure. It carries no reason on purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;
pub type Result<T> = std::result::Result<T, Refused>;

const USAGE: u8 = 2;
const NOT_STARTED: u8 = 10;
const JOIN_FAILED: u8 = 11;
const ENDED: u8 = 12;
const NO_RESULT: u8 = 20;

const OPT_IN: &[u8] = b"local-stream-2-2";
const COMPARE: u8 = 0xf2;
const WATCHDOG: Duration = Duration::from_secs(15);
const SETUP_WAIT: u64 = 15;
const LARGEST_WELCOME: usize = 64 * 1_024;

fn main() -> ExitCode {
    // Standard error is a read-only control pipe, so stay silent on a panic.
    panic::set_hook(Box::new(|_| {}));
    // One more than the longest form, so that an extra argument is seen.
    let arguments: Vec<_> = env::args_os().skip(1).take(4).collect();
    let Some(script) = script(&arguments) else {
        return ExitCode::from(USAGE);
    };

    ExitCode::from(supervise(move |phase| run(phase, &script), WATCHDOG))
}

/// Only a refusal that `work` returns gives its phase. A crash, a stall or a
/// failed start is a fault of this program and must not look like a refusal.
fn supervise(work: impl FnOnce(&AtomicU8) -> Result<()> + Send + 'static, limit: Duration) -> u8 {
    let start = Instant::now();
    let phase = Arc::new(AtomicU8::new(NOT_STARTED));
    let (done, outcome) = mpsc::channel();
    let shared = Arc::clone(&phase);
    let started = thread::Builder::new().spawn(move || {
        let _ = done.send(work(&shared));
    });
    // `None` for a failed start, a crash that drops `done`, and the watchdog.
    let result = started
        .ok()
        .and_then(|_| outcome.recv_timeout(limit).ok())
        // A result can already be waiting when this thread wakes up too late.
        .filter(|_| start.elapsed() < limit);
    status(result, phase.load(Ordering::SeqCst))
}

fn status(result: Option<Result<()>>, phase: u8) -> u8 {
    match result {
        Some(Ok(())) => 0,
        Some(Err(Refused)) => phase,
        None => NO_RESULT,
    }
}

/// The two exact invocations. There is no host role.
fn script(arguments: &[OsString]) -> Option<Script> {
    let arguments: Option<Vec<_>> = arguments.iter().map(|one| one.to_str()).collect();
    match arguments?[..] {
        ["--child-guest"] => Some(Script::original()),
        ["--dialogue-guest", count, closer] => Script::dialogue(count, closer),
        _ => None,
    }
}

/// The local opt-in. The policy allows this one profile and nothing else.
struct Policy(Zeroizing<Vec<u8>>);

impl Policy {
    fn check(&self) -> Result<()> {
        (*self.0 == OPT_IN).then_some(()).ok_or(Refused)
    }
}

fn run(phase: &AtomicU8, script: &Script) -> Result<()> {
    let Inherited {
        peer,
        mut output,
        control,
    } = Inherited::take()?;
    let mut clock = Clock::start()?;
    let mut control = Inbox::open(control);

    let setup_end = clock.read()?.unix.checked_add(SETUP_WAIT).ok_or(Refused)?;
    let policy = Policy(control.exact(OPT_IN.len(), &mut clock, setup_end)?);
    policy.check()?;
    let length = control.exact(2, &mut clock, setup_end)?;
    let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
    if length == 0 || length > invitation::LARGEST {
        return Err(Refused);
    }
    let invitation = Invitation::open(&control.exact(length, &mut clock, setup_end)?)?;
    invitation.check_time(clock.read()?)?;

    policy.check()?;
    let limits = invitation.check_time(clock.read()?)?;
    let candidate = member::new_candidate(limits)?;
    let window = Window::starting(&invitation, clock.read()?.unix)?;
    let request = request::seal(&invitation, &candidate.package, window)?;

    // Contact. From here on the host may act on this guest's request.
    control.quiet()?;
    policy.check()?;
    invitation.check_time(clock.before(window.end)?)?;
    phase.store(JOIN_FAILED, Ordering::SeqCst);
    let mut peer = Inbox::open(peer);
    send_frame(&mut output, &request, request::LARGEST)?;
    drop(invitation);

    // The parent asks for the comparison only after the host's prompt.
    if *control.exact(1, &mut clock, window.end)? != [COMPARE] {
        return Err(Refused);
    }
    control.end(&mut clock, window.end)?;
    peer.quiet()?;
    clock.before(window.end)?;
    send(&mut output, &comparison(&candidate.package.reference))?;

    let welcome = peer.frame(LARGEST_WELCOME, &mut clock, window.end)?;
    let session = candidate.join(&welcome, &mut clock, window.end, limits)?;
    phase.store(ENDED, Ordering::SeqCst);
    script.converse(session, &mut clock, &mut peer, &mut output, window.end)
}

/// `f2`, then the reference as 64 lowercase hex digits.
fn comparison(reference: &[u8; 32]) -> Vec<u8> {
    let digit = |nibble: u8| b"0123456789abcdef"[usize::from(nibble)];
    let mut line = vec![COMPARE];
    line.extend(
        reference
            .iter()
            .flat_map(|byte| [digit(byte >> 4), digit(byte & 15)]),
    );
    line
}

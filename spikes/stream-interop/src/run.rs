//! One fresh pair of processes per attempt. See the control boundary in README.
use std::{
    fmt,
    io::{self, PipeWriter, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};

use crate::wire::{self, Fault, Refused, Result};

/// Covers launch, every phase and both exits. It can only end a run.
const LIMIT: Duration = Duration::from_secs(15);
/// For the role check and every refusal, where both children must stop at once. It
/// ends before a child that only waits could give the same exit status. The
/// shortest such wait is four seconds, for the original host's approval.
const QUICK_LIMIT: Duration = Duration::from_secs(3);
/// The exit status for an argument that a child does not support.
const USAGE: i32 = 2;
/// After a failure, time for closed pipes to end the children by themselves.
const GRACE: Duration = Duration::from_millis(500);
const POLL: Duration = Duration::from_millis(5);

/// Exit statuses for the two outcomes on which the two guests differ.
#[derive(Clone, Copy)]
pub struct GuestCodes {
    pub join_failed: i32,
    pub ended: i32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Case {
    Agree,
    NoPermission,
    DamagedInvitation,
    TruncatedInvitation,
    DamagedRequest,
    WrongComparison,
    DamagedWelcome,
    TruncatedWelcome,
    TrailingByte,
}

impl Case {
    /// Every refusal sits between two agreed runs, each with new processes.
    pub const ALL: [Self; 10] = [
        Self::Agree,
        Self::NoPermission,
        Self::DamagedInvitation,
        Self::TruncatedInvitation,
        Self::DamagedRequest,
        Self::WrongComparison,
        Self::DamagedWelcome,
        Self::TruncatedWelcome,
        Self::TrailingByte,
        Self::Agree,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Agree => "agree",
            Self::NoPermission => "no-permission",
            Self::DamagedInvitation => "damaged-invitation",
            Self::TruncatedInvitation => "truncated-invitation",
            Self::DamagedRequest => "damaged-request",
            Self::WrongComparison => "wrong-comparison",
            Self::DamagedWelcome => "damaged-welcome",
            Self::TruncatedWelcome => "truncated-welcome",
            Self::TrailingByte => "trailing-byte",
        }
    }

    /// From launch to both exits.
    fn limit(self) -> Duration {
        match self {
            Self::Agree => LIMIT,
            _ => QUICK_LIMIT,
        }
    }

    /// Exit statuses, frames forwarded after approval, and both half-closes.
    fn expected(self, guest: GuestCodes) -> Outcome {
        let (host, guest, frames, finished) = match self {
            Self::Agree => (0, 0, [3, 3], true),
            Self::NoPermission => (10, 10, [0, 0], false),
            Self::DamagedInvitation | Self::TruncatedInvitation => (11, 10, [0, 0], false),
            Self::DamagedRequest | Self::WrongComparison => (11, guest.join_failed, [0, 0], false),
            Self::DamagedWelcome => (12, guest.join_failed, [1, 0], false),
            Self::TruncatedWelcome => (12, guest.join_failed, [0, 0], false),
            Self::TrailingByte => (0, guest.ended, [3, 3], true),
        };
        Outcome {
            exits: [Some(host), Some(guest)],
            frames,
            finished: [finished; 2],
        }
    }
}

#[derive(PartialEq, Eq)]
struct Outcome {
    exits: [Option<i32>; 2],
    frames: [usize; 2],
    finished: [bool; 2],
}

/// Safe to print: no path, byte, length or operating system error.
pub struct Failure {
    reason: &'static str,
    stage: &'static str,
    exits: [Option<i32>; 2],
    frames: [usize; 2],
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let exit = |code: Option<i32>| code.map_or("none".into(), |code| code.to_string());
        write!(
            f,
            "{} at {} | exit host {} guest {} | frames host {} guest {}",
            self.reason,
            self.stage,
            exit(self.exits[0]),
            exit(self.exits[1]),
            self.frames[0],
            self.frames[1],
        )
    }
}

struct Process(Child);

struct Ports {
    control: PipeWriter,
    input: ChildStdin,
    output: ChildStdout,
}

impl Process {
    fn spawn(program: &Path, role: &str) -> Result<(Self, Ports)> {
        let (reader, control) = io::pipe()?;
        let mut process = Self(
            Command::new(program)
                .arg(role)
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(reader)
                .spawn()?,
        );
        let ports = Ports {
            control,
            input: process.0.stdin.take().ok_or(Refused)?,
            output: process.0.stdout.take().ok_or(Refused)?,
        };
        Ok((process, ports))
    }

    fn ended(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(Some(_)))
    }

    /// `None` while running and after a signal, which is never expected.
    fn code(&mut self) -> Option<i32> {
        self.0.try_wait().ok().flatten()?.code()
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if self.ended() {
            return;
        }
        let _ = self.0.kill();
        // Reap, without an unbounded wait on an operating system failure.
        let start = Instant::now();
        while !self.ended() && start.elapsed() < Duration::from_secs(1) {
            thread::sleep(POLL);
        }
    }
}

/// The exit statuses, and whether every exit was seen before `limit`. The clock
/// is read after the statuses, so a late exit never counts as one in time.
fn exits<const N: usize>(
    mut processes: [&mut Process; N],
    start: Instant,
    limit: Duration,
) -> ([Option<i32>; N], bool) {
    loop {
        let ended = processes.iter_mut().all(|process| process.ended());
        let codes = processes.each_mut().map(|process| process.code());
        let in_time = start.elapsed() < limit;
        if ended || !in_time {
            return (codes, in_time);
        }
        thread::sleep(POLL);
    }
}

#[derive(Default)]
struct Progress {
    stage: Mutex<&'static str>,
    frames: [AtomicUsize; 2],
}

impl Progress {
    fn at(&self, stage: &'static str) {
        if let Ok(mut current) = self.stage.lock() {
            *current = stage;
        }
    }

    fn stage(&self) -> &'static str {
        self.stage.lock().map_or("unknown", |stage| *stage)
    }

    fn frames(&self) -> [usize; 2] {
        [0, 1].map(|side| self.frames[side].load(Ordering::Relaxed))
    }
}

/// Neither child may output anything more after an early refusal.
fn silent(host: &mut ChildStdout, guest: &mut ChildStdout) -> Result<[bool; 2]> {
    wire::eof(guest)?;
    wire::eof(host)?;
    Ok([false; 2])
}

/// The only path between the children. Returns which sides finished.
fn coordinate(
    mut host: Ports,
    mut guest: Ports,
    case: Case,
    progress: &Arc<Progress>,
) -> Result<[bool; 2]> {
    progress.at("opt-in");
    if case == Case::NoPermission {
        host.control.write_all(&[0; 16])?;
        guest.control.write_all(&[0; 16])?;
        return silent(&mut host.output, &mut guest.output);
    }
    host.control.write_all(wire::OPT_IN)?;
    guest.control.write_all(wire::OPT_IN)?;

    progress.at("invitation");
    wire::tag(&mut host.output, wire::INVITE)?;
    let mut invitation = wire::invitation(&mut host.output)?;
    let refuse_invitation = match case {
        Case::DamagedInvitation => {
            wire::damage(&mut invitation);
            true
        }
        Case::TruncatedInvitation => invitation.pop().is_some(),
        _ => false,
    };
    guest.control.write_all(&invitation)?;
    if refuse_invitation {
        // Only a missing byte needs the early end. After a damaged invitation
        // it would also stop a guest that did not notice the damage.
        if case == Case::TruncatedInvitation {
            drop(guest.control);
        }
        wire::eof(&mut guest.output)?;
        drop(host.input);
        return silent(&mut host.output, &mut guest.output);
    }

    progress.at("request");
    let mut request = wire::frame(&mut guest.output, wire::REQUEST_LIMIT)?;
    if case == Case::DamagedRequest {
        wire::damage(&mut request);
    }
    host.input.write_all(&request)?;
    if case == Case::DamagedRequest {
        // No prompt, so the guest is never asked and must not answer.
        wire::eof(&mut host.output)?;
        drop(guest.control);
        drop(guest.input);
        return silent(&mut host.output, &mut guest.output);
    }

    progress.at("prompt");
    wire::tag(&mut host.output, wire::PROMPT)?;
    let challenge = wire::exact::<32>(&mut host.output)?;

    progress.at("comparison");
    guest.control.write_all(&[wire::COMPARISON])?;
    drop(guest.control);
    // Only the guest's own pipe, in this one phase, supplies the answer.
    let mut comparison = wire::comparison(&mut guest.output)?;
    if case == Case::WrongComparison {
        comparison[0] = if comparison[0] == b'0' { b'1' } else { b'0' };
    }

    progress.at("approval");
    host.control.write_all(&challenge)?;
    host.control.write_all(&comparison)?;
    drop(host.control);

    progress.at("messages");
    let (finished, guest_finished) = mpsc::channel();
    let fault = match case {
        Case::DamagedWelcome => Fault::DamageWelcome,
        Case::TruncatedWelcome => Fault::TruncateWelcome,
        Case::TrailingByte => Fault::TrailingByte(guest_finished),
        _ => Fault::None,
    };
    // Two threads, so one blocked direction never stops the other.
    let shared = Arc::clone(progress);
    let from_guest = thread::spawn(move || {
        wire::relay(
            guest.output,
            host.input,
            wire::MESSAGE_LIMIT,
            &shared.frames[1],
            Fault::None,
            Some(finished),
        )
    });
    let from_host = wire::relay(
        host.output,
        guest.input,
        wire::WELCOME_LIMIT,
        &progress.frames[0],
        fault,
        None,
    );
    let from_guest = from_guest.join().map_err(|_| Refused)?;
    Ok([from_host?, from_guest?])
}

pub fn attempt(
    host: &Path,
    guest: &Path,
    case: Case,
    codes: GuestCodes,
) -> std::result::Result<(), Failure> {
    let start = Instant::now();
    let not_started = |_| Failure {
        reason: "could not start",
        stage: "launch",
        exits: [None; 2],
        frames: [0; 2],
    };
    let (mut host, host_ports) = Process::spawn(host, "--child-host").map_err(not_started)?;
    let (mut guest, guest_ports) = Process::spawn(guest, "--child-guest").map_err(not_started)?;

    let progress = Arc::new(Progress::default());
    let shared = Arc::clone(&progress);
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let _ = sender.send(coordinate(host_ports, guest_ports, case, &shared));
    });
    let limit = case.limit();
    let left = limit.saturating_sub(start.elapsed());
    let (finished, mut reason) = match receiver.recv_timeout(left) {
        Ok(Ok(finished)) => (Some(finished), "unexpected result"),
        Ok(Err(_)) | Err(RecvTimeoutError::Disconnected) => (None, "refused"),
        Err(RecvTimeoutError::Timeout) => (None, "watchdog"),
    };
    let stage = progress.stage();
    // Every launcher pipe is closed now, unless the watchdog fired.
    let end = match finished {
        Some(_) => limit,
        None => limit.min(start.elapsed() + GRACE),
    };
    let (exits, in_time) = exits([&mut host, &mut guest], start, end);
    let frames = progress.frames();
    if let Some(finished) = finished {
        let outcome = Outcome {
            exits,
            frames,
            finished,
        };
        if !in_time {
            reason = "watchdog";
        } else if outcome == case.expected(codes) {
            return Ok(());
        }
    }
    // Dropping both processes kills and reaps whatever is left.
    Err(Failure {
        reason,
        stage,
        exits,
        frames,
    })
}

/// A separate guest must reject the host role as a usage error, before it reads
/// a pipe. This catches the original example, a rebuilt copy of it or another
/// client with both roles. It says nothing about shared source.
///
/// The pipes stay open and empty. A real host then waits for its opt-in, while
/// closed pipes would make it exit silently as well.
pub fn rejects_host_role(guest: &Path) -> bool {
    let start = Instant::now();
    let Ok((mut process, ports)) = Process::spawn(guest, "--child-host") else {
        return false;
    };
    let Ports {
        control: _control,
        input: _input,
        mut output,
    } = ports;
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let _ = sender.send(wire::eof(&mut output));
    });
    let left = QUICK_LIMIT.saturating_sub(start.elapsed());
    if !matches!(receiver.recv_timeout(left), Ok(Ok(()))) {
        return false;
    }
    exits([&mut process], start, QUICK_LIMIT) == ([Some(USAGE)], true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_exit_seen_after_the_limit_is_late() {
        let run = || {
            let program = std::env::current_exe().expect("self");
            let mut command = Command::new(program);
            command.arg("--list").stdout(Stdio::null());
            let mut process = Process(command.spawn().expect("child"));
            assert!(process.0.wait().expect("exit").success());
            process
        };
        let (mut one, mut two) = (run(), run());
        let long = Duration::from_secs(60);
        let both = [Some(0); 2];
        let now = Instant::now();
        assert_eq!(exits([&mut one, &mut two], now, long), (both, true));
        // Both have ended with the right status, but the limit has passed.
        let late = exits([&mut one, &mut two], now, Duration::ZERO);
        assert_eq!(late, (both, false));
    }
}

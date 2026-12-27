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
/// For each role check and every refusal, where both children must stop at once. It
/// ends before a child that only waits could give the same exit status. The
/// shortest such wait is four seconds, for the original host's approval.
const QUICK_LIMIT: Duration = Duration::from_secs(3);
/// After a failure, time for closed pipes to end the children by themselves.
const GRACE: Duration = Duration::from_millis(500);
/// The published status for wrong arguments.
const WRONG_ARGUMENTS: i32 = 2;
/// The published status of either role without permission.
const NOT_STARTED: i32 = 10;
const POLL: Duration = Duration::from_millis(5);

/// How a child says its own run ended. It shows nothing about the other side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Closed,
    NotStarted,
    Refused,
    CommittedWithoutReady,
    NotJoined,
    Ended,
}

/// The published exit statuses of each kind of child.
#[derive(Clone, Copy)]
pub enum Numbering {
    Host,
    SeparateGuest,
    OriginalGuest,
}

impl Numbering {
    /// `None` for a number that this kind of child never publishes for a run.
    fn end(self, code: i32) -> Option<End> {
        Some(match (self, code) {
            (_, 0) => End::Closed,
            (_, 10) => End::NotStarted,
            (Self::Host, 11) => End::Refused,
            (Self::Host, 12) => End::CommittedWithoutReady,
            (Self::SeparateGuest, 11) | (Self::OriginalGuest, 13) => End::NotJoined,
            (Self::SeparateGuest, 12) | (Self::Host | Self::OriginalGuest, 14) => End::Ended,
            _ => return None,
        })
    }
}

/// What both children say after the Welcome. The launcher never reads it.
#[derive(Clone, Copy)]
pub enum Script {
    Original,
    /// One digit from 1 to 8, and the role that closes first.
    Dialogue {
        rounds: u8,
        closer: &'static str,
    },
}

impl Script {
    /// Both children always get their arguments from the same value.
    fn arguments(self, role: &str) -> Vec<String> {
        match self {
            Self::Original => vec![format!("--child-{role}")],
            Self::Dialogue { rounds, closer } => vec![
                format!("--dialogue-{role}"),
                rounds.to_string(),
                closer.into(),
            ],
        }
    }

    /// Whole frames in each direction after approval, in a complete run. The
    /// host's count includes the Welcome, the guest's includes `ready`.
    fn frames(self) -> usize {
        match self {
            Self::Original => 3,
            Self::Dialogue { rounds, .. } => usize::from(rounds) + 2,
        }
    }

    pub fn name(self, case: Case) -> String {
        match self {
            Self::Original => case.name().into(),
            Self::Dialogue { rounds, closer } => format!("dialogue {rounds} {closer}"),
        }
    }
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
    /// Added after the ten baseline runs, so never part of `ALL`.
    GuestTrailingByte,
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
            Self::GuestTrailingByte => "guest-trailing-byte",
        }
    }

    /// From launch to both exits. A dialogue is always `Agree`.
    fn limit(self) -> Duration {
        match self {
            Self::Agree => LIMIT,
            _ => QUICK_LIMIT,
        }
    }

    /// The same in every mode: both ends, frames forwarded after approval, and
    /// both half-closes.
    fn expected(self, script: Script) -> Outcome {
        use End::{Closed, CommittedWithoutReady, Ended, NotJoined, NotStarted, Refused};
        let all = [script.frames(); 2];
        let (host, guest, frames, finished) = match self {
            Self::Agree => (Closed, Closed, all, true),
            Self::NoPermission => (NotStarted, NotStarted, [0, 0], false),
            Self::DamagedInvitation | Self::TruncatedInvitation => {
                (Refused, NotStarted, [0, 0], false)
            }
            Self::DamagedRequest | Self::WrongComparison => (Refused, NotJoined, [0, 0], false),
            Self::DamagedWelcome => (CommittedWithoutReady, NotJoined, [1, 0], false),
            Self::TruncatedWelcome => (CommittedWithoutReady, NotJoined, [0, 0], false),
            Self::TrailingByte => (Closed, Ended, all, true),
            Self::GuestTrailingByte => (Ended, Closed, all, true),
        };
        Outcome {
            ends: [Some(host), Some(guest)],
            frames,
            finished: [finished; 2],
        }
    }
}

#[derive(PartialEq, Eq)]
struct Outcome {
    ends: [Option<End>; 2],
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
    fn spawn(program: &Path, script: Script, role: &str) -> Result<(Self, Ports)> {
        let (reader, control) = io::pipe()?;
        let mut process = Self(
            Command::new(program)
                .args(script.arguments(role))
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
    script: Script,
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
    let (host_done, host_finished) = mpsc::channel();
    let (guest_done, guest_finished) = mpsc::channel();
    let fault = match case {
        Case::DamagedWelcome => Fault::DamageWelcome,
        Case::TruncatedWelcome => Fault::TruncateWelcome,
        Case::TrailingByte => Fault::TrailingByte(guest_finished),
        _ => Fault::None,
    };
    let guest_fault = match case {
        Case::GuestTrailingByte => Fault::TrailingByte(host_finished),
        _ => Fault::None,
    };
    // Two threads, so one blocked direction never stops the other.
    let shared = Arc::clone(progress);
    let from_guest = thread::spawn(move || {
        wire::relay(
            guest.output,
            host.input,
            wire::Limits {
                first: wire::MESSAGE_LIMIT,
                frames: script.frames(),
            },
            &shared.frames[1],
            guest_fault,
            &guest_done,
        )
    });
    let from_host = wire::relay(
        host.output,
        guest.input,
        wire::Limits {
            first: wire::WELCOME_LIMIT,
            frames: script.frames(),
        },
        &progress.frames[0],
        fault,
        &host_done,
    );
    // Without the host's finish, the guest relay must see disconnection before we join it.
    drop(host_done);
    let from_guest = from_guest.join().map_err(|_| Refused)?;
    Ok([from_host?, from_guest?])
}

pub fn attempt(
    host: &Path,
    guest: &Path,
    case: Case,
    script: Script,
    guest_numbering: Numbering,
) -> std::result::Result<(), Failure> {
    let start = Instant::now();
    let not_started = |_| Failure {
        reason: "could not start",
        stage: "launch",
        exits: [None; 2],
        frames: [0; 2],
    };
    let (mut host, host_ports) = Process::spawn(host, script, "host").map_err(not_started)?;
    let (mut guest, guest_ports) = Process::spawn(guest, script, "guest").map_err(not_started)?;

    let progress = Arc::new(Progress::default());
    let shared = Arc::clone(&progress);
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let _ = sender.send(coordinate(host_ports, guest_ports, case, script, &shared));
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
            ends: [
                exits[0].and_then(|code| Numbering::Host.end(code)),
                exits[1].and_then(|code| guest_numbering.end(code)),
            ],
            frames,
            finished,
        };
        if !in_time {
            reason = "watchdog";
        } else if outcome == case.expected(script) {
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

/// Whether a file that should play only the other role refuses this one. It gets
/// no opt-in, and its pipes stay open until this returns. A program that knows
/// the role can end silently too, with another status or once its pipes close,
/// so only the status for wrong arguments counts. This shows nothing about
/// shared source or about a program that pretends.
pub fn refuses_role(program: &Path, script: Script, role: &str) -> bool {
    let start = Instant::now();
    let Ok((mut process, ports)) = Process::spawn(program, script, role) else {
        return false;
    };
    let _open = (ports.control, ports.input);
    ends_silently(&mut process, ports.output, start) == Some(WRONG_ARGUMENTS)
}

/// The guest of a reverse run must be the program that can play both roles, or
/// the result would carry the wrong label. It gets no permission here, so it
/// can only say that it knows the role.
pub fn accepts_host_role(guest: &Path, script: Script) -> bool {
    let start = Instant::now();
    let Ok((mut process, ports)) = Process::spawn(guest, script, "host") else {
        return false;
    };
    drop((ports.control, ports.input));
    ends_silently(&mut process, ports.output, start) == Some(NOT_STARTED)
}

/// The status of a child that ends by itself in time and without any output.
fn ends_silently(process: &mut Process, mut output: ChildStdout, start: Instant) -> Option<i32> {
    // The read can block, so it gets its own thread. Ending the child frees it.
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let _ = sender.send(wire::eof(&mut output));
    });
    let left = QUICK_LIMIT.saturating_sub(start.elapsed());
    if !matches!(receiver.recv_timeout(left), Ok(Ok(()))) {
        return None;
    }
    let ([code], in_time) = exits([process], start, QUICK_LIMIT);
    code.filter(|_| in_time)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The published statuses, written out so that a change to either the names
    /// or the numbering shows here.
    #[test]
    fn every_case_accepts_exactly_the_published_statuses() {
        use Numbering::{Host, OriginalGuest, SeparateGuest};
        for (case, host, separate, original) in [
            (Case::Agree, 0, 0, 0),
            (Case::NoPermission, 10, 10, 10),
            (Case::DamagedInvitation, 11, 10, 10),
            (Case::TruncatedInvitation, 11, 10, 10),
            (Case::DamagedRequest, 11, 11, 13),
            (Case::WrongComparison, 11, 11, 13),
            (Case::DamagedWelcome, 12, 11, 13),
            (Case::TruncatedWelcome, 12, 11, 13),
            (Case::TrailingByte, 0, 12, 14),
            (Case::GuestTrailingByte, 14, 0, 0),
        ] {
            let ends = case.expected(Script::Original).ends;
            for (numbering, end, expected) in [
                (Host, ends[0], host),
                (SeparateGuest, ends[1], separate),
                (OriginalGuest, ends[1], original),
            ] {
                let accepted: Vec<_> = (0..=255)
                    .filter(|code| end.is_some() && numbering.end(*code) == end)
                    .collect();
                assert_eq!(accepted, [expected], "{}", case.name());
            }
        }
    }

    #[test]
    fn a_dialogue_needs_two_frames_more_than_its_rounds() {
        assert_eq!(Script::Original.arguments("host"), ["--child-host"]);
        assert_eq!(Case::Agree.expected(Script::Original).frames, [3, 3]);
        for rounds in 1..=8 {
            for closer in ["host", "guest"] {
                let script = Script::Dialogue { rounds, closer };
                let count = usize::from(rounds) + 2;
                assert_eq!(Case::Agree.expected(script).frames, [count, count]);
                for role in ["host", "guest"] {
                    let flag = format!("--dialogue-{role}");
                    let expected = [flag, rounds.to_string(), closer.to_string()];
                    assert_eq!(script.arguments(role), expected);
                }
            }
        }
    }

    #[test]
    fn a_status_from_another_numbering_has_no_name() {
        for (numbering, codes) in [
            (Numbering::Host, [1, 2, 13]),
            (Numbering::SeparateGuest, [2, 13, 14]),
            (Numbering::OriginalGuest, [2, 11, 12]),
        ] {
            for code in codes {
                assert!(numbering.end(code).is_none(), "{code}");
            }
        }
    }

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

    /// Every role check, in each mode and script, goes through this one function.
    #[test]
    fn a_role_check_seen_after_its_limit_gives_no_status() {
        let late = Instant::now().checked_sub(QUICK_LIMIT).expect("clock");
        for (start, expected) in [(Instant::now(), Some(0)), (late, None)] {
            let program = std::env::current_exe().expect("self");
            let mut command = Command::new(program);
            command.arg("--list").stdout(Stdio::piped());
            let mut process = Process(command.spawn().expect("child"));
            let mut output = process.0.stdout.take().expect("output");
            io::copy(&mut output, &mut io::sink()).expect("drained");
            assert!(process.0.wait().expect("exit").success());
            assert_eq!(ends_silently(&mut process, output, start), expected);
        }
    }

    #[test]
    fn only_an_ordinary_run_or_dialogue_gets_the_long_limit() {
        for case in Case::ALL.into_iter().chain([Case::GuestTrailingByte]) {
            let seconds = if case == Case::Agree { 15 } else { 3 };
            assert_eq!(
                case.limit(),
                Duration::from_secs(seconds),
                "{}",
                case.name()
            );
        }
    }
}

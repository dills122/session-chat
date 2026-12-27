//! Trusted laboratory parent for two separately built programs. The README
//! defines the control boundary and what a pass does not show.
#![forbid(unsafe_code)]

mod run;
mod wire;

use std::{
    env,
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use run::{
    Case, Numbering, Script, accepts_host_role, attempt, refuses_guest_role, refuses_host_role,
};

const USAGE: &str = "\
usage: stream-interop pair HOST GUEST [RUN]
       stream-interop reverse HOST GUEST [RUN]
       stream-interop self-control HOST [RUN]
HOST and GUEST are absolute paths to trusted local executables.
RUN: --test CASE, --test all, or --dialogue N CLOSER
N: one digit from 1 to 8. CLOSER: host or guest.
CASE: agree, no-permission, damaged-invitation, truncated-invitation,
      damaged-request, wrong-comparison, damaged-welcome, truncated-welcome,
      trailing-byte, guest-trailing-byte (not part of all)";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Any host with a separate guest-only program.
    Pair,
    /// A separate host-only program with the original as the guest.
    Reverse,
    /// One executable in both roles. Tests the launcher only.
    SelfControl,
}

struct Plan {
    mode: Mode,
    host: PathBuf,
    /// The host file again in a self-control run.
    guest: PathBuf,
    cases: Vec<Case>,
    script: Script,
}

/// No search path. The caller names the exact file.
fn program(path: OsString) -> Option<PathBuf> {
    let path = PathBuf::from(path);
    (path.is_absolute() && path.is_file()).then_some(path)
}

fn plan(mut args: impl Iterator<Item = OsString>) -> Option<Plan> {
    let mode = match args.next()?.to_str()? {
        "pair" => Mode::Pair,
        "reverse" => Mode::Reverse,
        "self-control" => Mode::SelfControl,
        _ => return None,
    };
    let host = program(args.next()?)?;
    let guest = if mode == Mode::SelfControl {
        host.clone()
    } else {
        program(args.next()?)?
    };
    let mut script = Script::Original;
    let cases = match args.next() {
        None => vec![Case::Agree],
        Some(flag) if flag == "--test" => {
            let name = args.next()?;
            if name == "all" {
                Case::ALL.to_vec()
            } else {
                let mut known = Case::ALL.into_iter().chain([Case::GuestTrailingByte]);
                vec![known.find(|case| name == case.name())?]
            }
        }
        Some(flag) if flag == "--dialogue" => {
            script = dialogue(&args.next()?, &args.next()?)?;
            vec![Case::Agree]
        }
        Some(_) => return None,
    };
    args.next().is_none().then_some(Plan {
        mode,
        host,
        guest,
        cases,
        script,
    })
}

/// Only the exact published spelling of both values.
fn dialogue(rounds: &OsStr, closer: &OsStr) -> Option<Script> {
    let rounds = (1..=8).find(|value: &u8| rounds == value.to_string().as_str())?;
    let closer = ["host", "guest"].into_iter().find(|role| closer == *role)?;
    Some(Script::Dialogue { rounds, closer })
}

/// Also covers one path given twice, links and plain copies.
fn same_contents(left: &Path, right: &Path) -> io::Result<bool> {
    let (left, right) = (File::open(left)?, File::open(right)?);
    if left.metadata()?.len() != right.metadata()?.len() {
        return Ok(false);
    }
    let (mut left, mut right) = (BufReader::new(left), BufReader::new(right));
    loop {
        let (a, b) = (left.fill_buf()?, right.fill_buf()?);
        let size = a.len().min(b.len());
        if size == 0 {
            return Ok(a.len() == b.len());
        }
        if a[..size] != b[..size] {
            return Ok(false);
        }
        left.consume(size);
        right.consume(size);
    }
}

fn say(line: &str) -> bool {
    writeln!(io::stdout(), "{line}").is_ok()
}

/// Why these two files cannot give a result in this mode, if so.
fn refusal(mode: Mode, script: Script, host: &Path, guest: &Path) -> Option<&'static str> {
    if mode == Mode::SelfControl {
        return None;
    }
    if !matches!(same_contents(host, guest), Ok(false)) {
        return Some("the two files could not be told apart");
    }
    if mode == Mode::Pair {
        return (!refuses_host_role(guest, script))
            .then_some("the guest file did not refuse the host role");
    }
    if !refuses_guest_role(host, script) {
        return Some("the host file did not refuse the guest role");
    }
    (!accepts_host_role(guest, script)).then_some("the guest file did not accept the host role")
}

fn main() -> ExitCode {
    let Some(Plan {
        mode,
        host,
        guest,
        cases,
        script,
    }) = plan(env::args_os().skip(1))
    else {
        let _ = writeln!(io::stderr(), "{USAGE}");
        return ExitCode::from(2);
    };
    let (label, numbering, meaning) = match mode {
        Mode::Pair => (
            "pair",
            Numbering::SeparateGuest,
            "two different executables; separate authorship is not shown",
        ),
        Mode::Reverse => (
            "reverse",
            Numbering::OriginalGuest,
            "two different executables, host-only file as host; separate authorship is not shown",
        ),
        Mode::SelfControl => (
            "self-control",
            Numbering::OriginalGuest,
            "ONE executable in both roles; not a two-program result",
        ),
    };
    if let Some(reason) = refusal(mode, script, &host, &guest) {
        say(&format!("{label}: FAILED before launch | {reason}"));
        return ExitCode::FAILURE;
    }
    for case in &cases {
        let name = script.name(*case);
        match attempt(&host, &guest, *case, script, numbering) {
            Ok(()) if *case == Case::Agree => say(&format!("{label} {name}: completed")),
            Ok(()) => say(&format!("{label} {name}: refused as expected")),
            Err(failure) => {
                say(&format!("{label} {name}: FAILED, {failure}"));
                return ExitCode::FAILURE;
            }
        };
    }
    let passed = say(&format!(
        "{label}: passed {} of {} | {meaning} | peer identity unverified on both sides",
        cases.len(),
        cases.len(),
    ));
    if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

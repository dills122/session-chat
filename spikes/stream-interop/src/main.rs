//! Trusted laboratory parent for two separately built programs. The README
//! defines the control boundary and what a pass does not show.
#![forbid(unsafe_code)]

mod run;
mod wire;

use std::{
    env,
    ffi::OsString,
    fs::File,
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use run::{Case, Numbering, accepts_host_role, attempt, refuses_guest_role, refuses_host_role};

const USAGE: &str = "\
usage: stream-interop pair HOST GUEST [--test CASE|all]
       stream-interop reverse HOST GUEST [--test CASE|all]
       stream-interop self-control HOST [--test CASE|all]
HOST and GUEST are absolute paths to trusted local executables.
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
        Some(_) => return None,
    };
    args.next().is_none().then_some(Plan {
        mode,
        host,
        guest,
        cases,
    })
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
fn refusal(mode: Mode, host: &Path, guest: &Path) -> Option<&'static str> {
    if mode == Mode::SelfControl {
        return None;
    }
    if !matches!(same_contents(host, guest), Ok(false)) {
        return Some("the two files could not be told apart");
    }
    if mode == Mode::Pair {
        return (!refuses_host_role(guest))
            .then_some("the guest file did not refuse the host role");
    }
    if !refuses_guest_role(host) {
        return Some("the host file did not refuse the guest role");
    }
    (!accepts_host_role(guest)).then_some("the guest file did not accept the host role")
}

fn main() -> ExitCode {
    let Some(Plan {
        mode,
        host,
        guest,
        cases,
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
    if let Some(reason) = refusal(mode, &host, &guest) {
        say(&format!("{label}: FAILED before launch | {reason}"));
        return ExitCode::FAILURE;
    }
    for case in &cases {
        let name = case.name();
        match attempt(&host, &guest, *case, numbering) {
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

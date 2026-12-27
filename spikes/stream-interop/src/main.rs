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

use run::{Case, GuestCodes, attempt, rejects_host_role};

const USAGE: &str = "\
usage: stream-interop pair HOST GUEST [--test CASE|all]
       stream-interop self-control HOST [--test CASE|all]
HOST and GUEST are absolute paths to trusted local executables.
CASE: agree, no-permission, damaged-invitation, truncated-invitation,
      damaged-request, wrong-comparison, damaged-welcome, truncated-welcome,
      trailing-byte";

struct Plan {
    host: PathBuf,
    /// `None` runs the host executable in both roles.
    guest: Option<PathBuf>,
    cases: Vec<Case>,
}

/// No search path. The caller names the exact file.
fn program(path: OsString) -> Option<PathBuf> {
    let path = PathBuf::from(path);
    (path.is_absolute() && path.is_file()).then_some(path)
}

fn plan(mut args: impl Iterator<Item = OsString>) -> Option<Plan> {
    let pair = match args.next()?.to_str()? {
        "pair" => true,
        "self-control" => false,
        _ => return None,
    };
    let host = program(args.next()?)?;
    let guest = if pair {
        Some(program(args.next()?)?)
    } else {
        None
    };
    let cases = match args.next() {
        None => vec![Case::Agree],
        Some(flag) if flag == "--test" => {
            let name = args.next()?;
            if name == "all" {
                Case::ALL.to_vec()
            } else {
                vec![Case::ALL.into_iter().find(|case| name == case.name())?]
            }
        }
        Some(_) => return None,
    };
    args.next().is_none().then_some(Plan { host, guest, cases })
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

fn main() -> ExitCode {
    let Some(Plan { host, guest, cases }) = plan(env::args_os().skip(1)) else {
        let _ = writeln!(io::stderr(), "{USAGE}");
        return ExitCode::from(2);
    };
    let (label, codes, meaning) = match &guest {
        Some(guest) => {
            if !matches!(same_contents(&host, guest), Ok(false)) {
                say("pair: FAILED before launch | the two files could not be told apart");
                return ExitCode::FAILURE;
            }
            if !rejects_host_role(guest) {
                say(
                    "pair: FAILED before launch | the guest file did not reject the host role as a usage error",
                );
                return ExitCode::FAILURE;
            }
            (
                "pair",
                GuestCodes {
                    join_failed: 11,
                    ended: 12,
                },
                "two different executables; separate authorship is not shown",
            )
        }
        None => (
            "self-control",
            GuestCodes {
                join_failed: 13,
                ended: 14,
            },
            "ONE executable in both roles; not a two-program result",
        ),
    };
    let guest = guest.as_deref().unwrap_or(&host);
    for case in &cases {
        let name = case.name();
        match attempt(&host, guest, *case, codes) {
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

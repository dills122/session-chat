//! Runs the real launcher against children that misbehave. The stub picks its
//! behavior from its own file name, because a child gets no other input.
use std::{
    env,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio, exit},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const LAUNCHER: &str = env!("CARGO_BIN_EXE_stream-interop");

/// The control pipe, which a child inherits as its standard error.
fn control() -> io::Result<File> {
    #[cfg(unix)]
    let owned = std::os::fd::AsFd::as_fd(&io::stderr()).try_clone_to_owned()?;
    #[cfg(windows)]
    let owned = std::os::windows::io::AsHandle::as_handle(&io::stderr()).try_clone_to_owned()?;
    Ok(File::from(owned))
}

fn send(bytes: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(bytes)?;
    out.flush()
}

const STUB_FRAME: [u8; 5] = [0, 0, 0, 1, 7];

/// Both roles with one-byte objects. As a guest it accepts any invitation, and
/// stops only if its control pipe has already ended.
fn careless_guest(host: bool) -> io::Result<()> {
    let mut control = control()?;
    control.read_exact(&mut [0; 16])?;
    if host {
        send(&[0xf1, 0, 1, 7])?;
        io::stdin().read_to_end(&mut Vec::new())?;
        exit(11)
    }
    control.read_exact(&mut [0; 3])?;
    let (sender, more) = mpsc::channel();
    thread::spawn(move || sender.send(control.read(&mut [0])));
    if more.recv_timeout(Duration::from_millis(500)).is_ok() {
        exit(10)
    }
    send(&STUB_FRAME)?;
    exit(11)
}

/// Both roles with one-byte objects. As a host it commits, then sends no Welcome.
fn missing_welcome(host: bool) -> io::Result<()> {
    let mut control = control()?;
    control.read_exact(&mut [0; 16])?;
    if host {
        send(&[0xf1, 0, 1, 7])?;
        io::stdin().read_exact(&mut [0; STUB_FRAME.len()])?;
        send(&[&[0xf3][..], &[7; 32]].concat())?;
        control.read_to_end(&mut Vec::new())?;
        exit(12)
    }
    control.read_exact(&mut [0; 3])?;
    send(&STUB_FRAME)?;
    control.read_to_end(&mut Vec::new())?;
    send(&[&[0xf2][..], &[b'0'; 64]].concat())?;
    io::stdin().read_to_end(&mut Vec::new())?;
    exit(13)
}

const STUB_INVITATION: [u8; 3] = [0, 1, 7];

/// Both roles of the whole script with one-byte objects and correct refusals.
/// Gives the exit status, so that the caller can delay one side's exit.
fn whole_script(host: bool) -> io::Result<i32> {
    let mut control = control()?;
    let mut input = io::stdin();
    let mut opt_in = [0; 16];
    control.read_exact(&mut opt_in)?;
    if opt_in != *b"local-stream-2-2" {
        return Ok(10);
    }
    // A frame that is missing, cut or changed is refused.
    let mut frame_arrives = || {
        let mut frame = [0; STUB_FRAME.len()];
        input.read_exact(&mut frame).is_ok() && frame == STUB_FRAME
    };
    let closing = [&STUB_FRAME[..], &[0xf4]].concat();
    let answer = [b'0'; 64];
    if host {
        send(&[&[0xf1][..], &STUB_INVITATION].concat())?;
        if !frame_arrives() {
            return Ok(11);
        }
        send(&[&[0xf3][..], &[7; 32]].concat())?;
        let mut approval = Vec::new();
        control.read_to_end(&mut approval)?;
        if approval != [&[7; 32][..], &answer].concat() {
            return Ok(11);
        }
        send(&STUB_FRAME)?;
        if !frame_arrives() {
            return Ok(12);
        }
        send(&STUB_FRAME)?;
        let replied = frame_arrives();
        send(&closing)?;
        if !replied || !frame_arrives() {
            return Ok(14);
        }
    } else {
        let mut invitation = [0; STUB_INVITATION.len()];
        if control.read_exact(&mut invitation).is_err() || invitation != STUB_INVITATION {
            return Ok(10);
        }
        send(&STUB_FRAME)?;
        let mut question = Vec::new();
        control.read_to_end(&mut question)?;
        if question != [0xf2] {
            return Ok(13);
        }
        send(&[&[0xf2][..], &answer].concat())?;
        if !frame_arrives() {
            return Ok(13);
        }
        send(&STUB_FRAME)?;
        if !frame_arrives() {
            return Ok(14);
        }
        send(&STUB_FRAME)?;
        if !frame_arrives() {
            return Ok(14);
        }
        send(&closing)?;
    }
    let ended = input.read(&mut [0])? == 0;
    Ok(if ended { 0 } else { 14 })
}

/// Longer than a refusal may take, and no longer than the original host's wait
/// for approval, which is the shortest one that could end with a refusal status.
const LATE: Duration = Duration::from_secs(4);

fn stub() -> io::Result<()> {
    let host = env::args().any(|arg| arg == "--child-host");
    let program = env::current_exe()?;
    let mut out = io::stdout().lock();
    match program.file_stem().and_then(|name| name.to_str()) {
        Some("flood") => {
            out.write_all(&[0xf1, 0xff, 0xff])?;
            loop {
                out.write_all(&[0xff; 4096])?;
            }
        }
        Some("stall") => {
            // A growing file shows whether this process is still alive.
            let name = format!("beat-{}", std::process::id());
            let mut beat = fs::File::create(program.with_file_name(name))?;
            loop {
                beat.write_all(&[0])?;
                thread::sleep(Duration::from_millis(20));
            }
        }
        // The rest are guests that are asked for the host role.
        Some("usage") => exit(2),
        Some("silent-ten") => exit(10),
        Some("noisy-usage") => {
            out.write_all(&[0])?;
            out.flush()?;
            exit(2)
        }
        // A real host waits like this, then refuses when its pipes close.
        Some("waits-ten") => {
            io::stdin().read_to_end(&mut Vec::new())?;
            exit(10)
        }
        Some("waits-usage") => {
            io::stdin().read_to_end(&mut Vec::new())?;
            exit(2)
        }
        Some("careless-guest") => careless_guest(host),
        Some("missing-welcome") => missing_welcome(host),
        Some(name @ ("prompt" | "late-host" | "late-guest")) => {
            let code = whole_script(host)?;
            if name == if host { "late-host" } else { "late-guest" } {
                thread::sleep(LATE);
            }
            exit(code)
        }
        _ => Ok(()),
    }
}

fn launch(args: &[&Path], mode: &str) -> (Output, Duration) {
    launch_case(args, mode, "agree")
}

fn launch_case(args: &[&Path], mode: &str, case: &str) -> (Output, Duration) {
    let start = Instant::now();
    let output = Command::new(LAUNCHER)
        .arg(mode)
        .args(args)
        .args(["--test", case])
        .output();
    (output.expect("launcher starts"), start.elapsed())
}

fn refused(what: &str, (output, elapsed): (Output, Duration), text: &str, within: u64) {
    let shown = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "{what}: {shown}");
    assert!(shown.contains(text), "{what}: {shown}");
    assert!(!shown.contains("passed"), "{what}: {shown}");
    assert!(output.stderr.is_empty(), "{what}");
    assert!(elapsed < Duration::from_secs(within), "{what}: {elapsed:?}");
    println!("process {what} ... ok");
}

fn passed(what: &str, output: &Output) {
    let shown = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{what}: {shown}");
    println!("process {what} ... ok");
}

/// Every file name that `stub` knows, and `exits` for the default.
const STUBS: [&str; 13] = [
    "exits",
    "flood",
    "stall",
    "usage",
    "silent-ten",
    "noisy-usage",
    "waits-ten",
    "waits-usage",
    "careless-guest",
    "missing-welcome",
    "prompt",
    "late-host",
    "late-guest",
];

const REFUSALS: [&str; 8] = [
    "no-permission",
    "damaged-invitation",
    "truncated-invitation",
    "damaged-request",
    "wrong-comparison",
    "damaged-welcome",
    "truncated-welcome",
    "trailing-byte",
];

fn beats(folder: &Path) -> Vec<(PathBuf, u64)> {
    let mut found: Vec<_> = fs::read_dir(folder)
        .expect("folder")
        .map(|entry| entry.expect("entry"))
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("beat-"))
        .map(|entry| (entry.path(), entry.metadata().expect("metadata").len()))
        .collect();
    found.sort();
    found
}

fn stalled_children_are_ended(folder: &Path, stall: &Path) {
    let run = launch(&[stall], "self-control");
    let before = beats(folder);
    assert!(run.1 >= Duration::from_secs(14), "watchdog was early");
    refused("stall", run, "watchdog at invitation", 20);
    thread::sleep(Duration::from_millis(300));
    assert_eq!(before.len(), 2, "both children started");
    assert_eq!(before, beats(folder), "a child outlived the launcher");
    println!("process both stalled children ended ... ok");
}

fn main() {
    if env::args().any(|arg| arg.starts_with("--child-")) {
        let _ = stub();
        return;
    }
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{}", std::process::id()));
    fs::create_dir_all(&folder).expect("folder");
    // Copy every stub before any child starts. On Linux a child that is being
    // started briefly holds each open file, and a file that is still open for
    // writing cannot be run. That probably stopped some late guests in CI.
    let path = |name: &str| folder.join(format!("{name}{}", env::consts::EXE_SUFFIX));
    for name in STUBS {
        fs::copy(env::current_exe().expect("self"), path(name)).expect("copy");
    }
    let (exits, flood, stall) = (path("exits"), path("flood"), path("stall"));
    let launcher = Path::new(LAUNCHER);
    // The watchdog takes 15 seconds, so let the quick checks run beside it.
    let beside = folder.clone();
    let stalled = thread::spawn(move || stalled_children_are_ended(&beside, &stall));

    // The stub exits with 0 straight away. A clean status alone is no pass.
    let run = launch(&[&exits], "self-control");
    refused("early exit", run, "refused at", 5);
    let run = launch(&[&flood], "self-control");
    refused("oversized output", run, "refused at invitation", 5);

    let run = launch(&[&exits, &exits], "pair");
    refused("one path twice", run, "told apart", 5);
    let run = launch(&[&exits, &flood], "pair");
    refused("identical copies", run, "told apart", 5);
    let run = launch(&[launcher, &flood], "pair");
    refused("guest that acts as host", run, "host role", 10);
    let run = launch(&[launcher, &exits], "pair");
    refused("guest that accepts any role", run, "host role", 5);
    for name in ["silent-ten", "noisy-usage"] {
        let run = launch(&[launcher, &path(name)], "pair");
        refused(name, run, "host role", 5);
    }
    // These end only when their pipes close, which must not happen in time.
    for name in ["waits-ten", "waits-usage"] {
        let run = launch(&[launcher, &path(name)], "pair");
        assert!(run.1 >= Duration::from_secs(3), "{name}: closed early");
        refused(name, run, "host role", 8);
    }
    // Exactly 2 without output passes the check, so only the attempt fails.
    let run = launch(&[launcher, &path("usage")], "pair");
    refused("exact usage refusal", run, "pair agree: FAILED", 5);
    let run = launch(&[&exits, launcher], "pair");
    refused("guest that never starts", run, "pair agree: FAILED", 5);

    // Each fault must be delivered, and must be the only reason to stop.
    for (name, case, text) in [
        (
            "careless-guest",
            "damaged-invitation",
            "refused at invitation",
        ),
        (
            "missing-welcome",
            "truncated-welcome",
            "refused at messages",
        ),
    ] {
        let run = launch_case(&[&path(name)], "self-control", case);
        refused(name, run, text, 5);
    }
    // Prompt children pass every case. One late exit fails every refusal, and
    // an ordinary conversation keeps the full time.
    let run = launch_case(&[&path("prompt")], "self-control", "all");
    passed("prompt pair, all cases", &run.0);
    // The launcher hides why a child did not start, so first start both late
    // stubs directly. Without pipes they end at once.
    for name in ["late-host", "late-guest"] {
        let mut stub = Command::new(path(name));
        stub.arg("--child-host").stdin(Stdio::null());
        stub.stdout(Stdio::null()).stderr(Stdio::null());
        let status = stub
            .status()
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(status.code(), Some(0), "{name}");
        println!("process {name} starts ... ok");
    }
    thread::scope(|scope| {
        for name in ["late-host", "late-guest"] {
            let stub = path(name);
            for case in REFUSALS {
                let stub = stub.clone();
                scope.spawn(move || {
                    let run = launch_case(&[&stub], "self-control", case);
                    refused(&format!("{name}, {case}"), run, "FAILED, watchdog at", 8);
                });
            }
            scope.spawn(move || {
                let run = launch_case(&[&stub], "self-control", "agree");
                assert!(run.1 >= LATE, "{name}: not late");
                passed(&format!("{name}, agree"), &run.0);
            });
        }
    });

    let usage = Command::new(LAUNCHER)
        .args(["pair", "relative", "relative"])
        .output()
        .expect("launcher starts");
    assert_eq!(usage.status.code(), Some(2));
    assert!(usage.stdout.is_empty());
    println!("process usage ... ok");
    stalled.join().expect("stall check");
    fs::remove_dir_all(&folder).expect("cleanup");
}

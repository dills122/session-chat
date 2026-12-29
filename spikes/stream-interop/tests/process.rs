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

/// Every file name that `stub` knows, and `exits` for the default.
const STUBS: [&str; 27] = [
    "exits",
    "flood",
    "stall",
    "waits",
    "waits-two",
    "silent-ten",
    "silent-two",
    "noisy-two",
    "noisy-ten",
    "tells",
    "tells-pair",
    "talks",
    "talks-only-host",
    "talks-only-guest",
    "talks-strict",
    "talks-short-host",
    "talks-short-guest",
    "talks-long-host",
    "talks-long-guest",
    "talks-unfinished",
    "careless-guest",
    "missing-welcome",
    "missing-host-finish",
    "prompt",
    "late-host",
    "late-guest",
    "talks-late",
];

/// These also exist as the same program with other contents, as a rebuilt copy
/// would be.
const REBUILT: [&str; 4] = [
    "talks",
    "talks-only-host",
    "talks-only-guest",
    "talks-strict",
];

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
fn whole_script(host: bool, omit_host_finish: bool) -> io::Result<i32> {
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
        send(if omit_host_finish {
            &STUB_FRAME
        } else {
            &closing
        })?;
        if !replied || !frame_arrives() {
            return Ok(14);
        }
        if omit_host_finish {
            return Ok(0);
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
        // What the original does as a guest: silent until its pipes close. The
        // second would look like a usage refusal if they closed too early.
        Some(name @ ("waits" | "waits-two")) => {
            io::stdin().read_to_end(&mut Vec::new())?;
            exit(if name == "waits" { 10 } else { 2 })
        }
        Some("silent-ten") => exit(10),
        Some("silent-two") => exit(2),
        Some(name @ ("noisy-two" | "noisy-ten")) => {
            out.write_all(&[0])?;
            out.flush()?;
            exit(if name == "noisy-two" { 2 } else { 10 })
        }
        // Records whether its role check sent any permission, then fails that
        // check, so that no run with a real opt-in follows.
        Some("tells" | "tells-pair") => {
            let size = control()?.read(&mut [0])?;
            fs::File::create(program.with_file_name(format!("told-{size}")))?;
            exit(3)
        }
        // Knows only the dialogue. Any other argument is wrong for it.
        Some(name) if name.starts_with("talks") => {
            let args: Vec<_> = env::args().skip(1).collect();
            let [role, rounds @ ("1" | "8"), "host" | "guest"] =
                args.iter().map(String::as_str).collect::<Vec<_>>()[..]
            else {
                exit(2)
            };
            let host = role == "--dialogue-host";
            if name
                == if host {
                    "talks-only-guest"
                } else {
                    "talks-only-host"
                }
            {
                exit(2)
            }
            let frames = rounds.parse::<usize>().map_err(io::Error::other)? + 2;
            // Without permission, or without a peer, it has not started.
            let code = imitate(name, host, frames).map_or(10, |()| 0);
            if name == "talks-late" {
                thread::sleep(LATE);
            }
            exit(code)
        }
        Some("careless-guest") => careless_guest(host),
        Some("missing-welcome") => missing_welcome(host),
        Some(name @ ("prompt" | "late-host" | "late-guest" | "missing-host-finish")) => {
            let code = whole_script(host, name == "missing-host-finish")?;
            if name == if host { "late-host" } else { "late-guest" } {
                thread::sleep(LATE);
            }
            exit(code)
        }
        _ => Ok(()),
    }
}

/// Imitates every phase with one-byte frames. It proves nothing about clients.
/// Each variant claims a clean end whatever it left out.
fn imitate(name: &str, host: bool, frames: usize) -> io::Result<()> {
    const FRAME: [u8; 5] = [0, 0, 0, 1, 7];
    let (mut peer, mut out) = (io::stdin(), io::stdout().lock());
    let mut control = control()?;
    control.read_exact(&mut [0; 16])?;
    if host {
        let (sender, first) = mpsc::channel();
        thread::spawn(move || sender.send(io::stdin().read_exact(&mut [0; 1])));
        // Like a careful real host: a peer that is already gone means no start.
        let early = first.recv_timeout(Duration::from_millis(300));
        if name == "talks-strict" && early.is_ok() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        out.write_all(&[0xf1, 0, 1, 7])?;
        out.flush()?;
        first.recv().map_err(io::Error::other)??;
        peer.read_exact(&mut [0; 4])?;
        out.write_all(&[0xf3])?;
        out.write_all(&[0; 32])?;
        out.flush()?;
        control.read_exact(&mut [0; 96])?;
    } else {
        control.read_exact(&mut [0; 3])?;
        out.write_all(&FRAME)?;
        out.flush()?;
        control.read_exact(&mut [0; 1])?;
        out.write_all(&[0xf2])?;
        out.write_all(&[b'a'; 64])?;
    }
    let count = match (name, host) {
        ("talks-short-host", true) | ("talks-short-guest", false) => frames - 1,
        ("talks-long-host", true) | ("talks-long-guest", false) => frames + 1,
        _ => frames,
    };
    out.write_all(&FRAME.repeat(count))?;
    if name != "talks-unfinished" {
        out.write_all(&[0xf4])?;
    }
    out.flush()?;
    if name != "talks-unfinished" {
        peer.read_to_end(&mut Vec::new())?;
    }
    Ok(())
}

fn launch(args: &[&Path], mode: &str) -> (Output, Duration) {
    launch_with(args, mode, &[])
}

fn launch_case(args: &[&Path], mode: &str, case: &str) -> (Output, Duration) {
    launch_with(args, mode, &["--test", case])
}

fn launch_with(args: &[&Path], mode: &str, script: &[&str]) -> (Output, Duration) {
    let start = Instant::now();
    let mut launcher = Command::new(LAUNCHER);
    let output = launcher.arg(mode).args(args).args(script).output();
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

/// These end only when their pipes close, which must not happen in time.
fn waited(name: &str, run: &(Output, Duration)) {
    let held = !name.starts_with("waits") || run.1 >= Duration::from_secs(3);
    assert!(held, "{name}: closed early");
}

fn passed(what: &str, output: &Output) {
    let shown = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{what}: {shown}");
    println!("process {what} ... ok");
}

const REFUSALS: [&str; 9] = [
    "no-permission",
    "damaged-invitation",
    "truncated-invitation",
    "damaged-request",
    "wrong-comparison",
    "damaged-welcome",
    "truncated-welcome",
    "trailing-byte",
    "guest-trailing-byte",
];

/// One late exit fails every refusal. An ordinary conversation, in either
/// script, keeps the full time.
fn late_exits_fail_every_refusal(copy: &(impl Fn(&str) -> PathBuf + Sync)) {
    // The launcher hides why a child did not start, so first start both late
    // stubs directly. Without pipes they end at once.
    for name in ["late-host", "late-guest"] {
        let mut stub = Command::new(copy(name));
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
            let stub = copy(name);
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
        scope.spawn(|| {
            let script = ["--dialogue", "8", "guest"];
            let run = launch_with(&[&copy("talks-late")], "self-control", &script);
            assert!(run.1 >= LATE, "talks-late: not late");
            passed("late dialogue", &run.0);
        });
    });
}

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

/// The launcher file ends either role with 2 and no output, so it passes as a
/// host-only file until it has to act as the host.
fn reverse_checks_both_roles(
    folder: &Path,
    launcher: &Path,
    copy: &(impl Fn(&str) -> PathBuf + Sync),
) {
    let host_text = "host file did not refuse the guest role";
    for (name, within) in [
        ("waits", 10),
        ("waits-two", 10),
        ("silent-ten", 5),
        ("noisy-two", 5),
        ("exits", 5),
    ] {
        let run = launch(&[&copy(name), launcher], "reverse");
        waited(name, &run);
        refused(&format!("reverse host {name}"), run, host_text, within);
    }
    let guest_text = "guest file did not accept the host role";
    for name in ["exits", "flood", "silent-two", "noisy-ten"] {
        let run = launch(&[launcher, &copy(name)], "reverse");
        refused(&format!("reverse guest {name}"), run, guest_text, 5);
    }
    // Passing control for both role checks. Only the attempt itself fails. The
    // host program ends at once, so the stage depends on whether the launcher
    // gives the opt-in before or after that.
    let run = launch(&[launcher, &copy("waits")], "reverse");
    let text = "reverse agree: FAILED, refused at";
    refused("reverse roles accepted", run, text, 5);
    // A role check grants nothing, so it can create no invitation or key.
    let run = launch(&[&copy("tells"), launcher], "reverse");
    refused("reverse host check without opt-in", run, host_text, 10);
    let run = launch(&[launcher, &copy("tells")], "reverse");
    refused("reverse guest check without opt-in", run, guest_text, 5);
    assert!(
        folder.join("told-0").exists(),
        "the stub read its control pipe"
    );
    assert!(!folder.join("told-1").exists(), "a role check sent a byte");
    let run = launch(&[launcher, launcher], "reverse");
    refused("reverse one path twice", run, "told apart", 5);
}

fn pair_checks_the_guest(folder: &Path, launcher: &Path, copy: &(impl Fn(&str) -> PathBuf + Sync)) {
    let text = "guest file did not refuse the host role";
    for (name, within) in [
        ("waits", 10),
        ("waits-two", 10),
        ("silent-ten", 5),
        ("noisy-two", 5),
    ] {
        let run = launch(&[launcher, &copy(name)], "pair");
        waited(name, &run);
        refused(&format!("pair guest {name}"), run, text, within);
    }
    let run = launch(&[launcher, &copy("tells-pair")], "pair");
    refused("pair guest check without opt-in", run, text, 10);
    assert!(!folder.join("told-1").exists(), "a role check sent a byte");
    let run = launch(&[launcher, &copy("silent-two")], "pair");
    refused(
        "pair role accepted",
        run,
        "pair agree: FAILED, refused at",
        5,
    );
}

/// Children that complete every phase, so only the role checks can refuse.
fn labels_need_the_right_roles(
    rebuilt: &(impl Fn(&str) -> PathBuf + Sync),
    copy: &(impl Fn(&str) -> PathBuf + Sync),
) {
    let script = ["--dialogue", "1", "guest"];
    let guest_text = "guest file did not refuse the host role";
    let host_text = "host file did not refuse the guest role";
    for (mode, host, guest, refusal) in [
        ("pair", "talks", "talks-only-guest", None),
        ("pair", "talks-only-host", "talks-only-guest", None),
        ("reverse", "talks-only-host", "talks", None),
        ("pair", "talks", "talks-strict", Some(guest_text)),
        ("pair", "talks", "talks-only-host", Some(guest_text)),
        ("reverse", "talks-strict", "talks", Some(host_text)),
        ("reverse", "talks-only-guest", "talks", Some(host_text)),
    ] {
        let what = format!("{mode} {host} with {guest}");
        let run = launch_with(&[&rebuilt(host), &copy(guest)], mode, &script);
        if let Some(text) = refusal {
            refused(&what, run, text, 10);
        } else {
            let shown = String::from_utf8_lossy(&run.0.stdout);
            assert_eq!(run.0.status.code(), Some(0), "{what}: {shown}");
            assert!(
                shown.contains("passed 1 of 1 | two different"),
                "{what}: {shown}"
            );
            println!("process {what} completes ... ok");
        }
    }
}

/// Each fault must be delivered, and must be the only reason to stop.
fn faults_are_delivered(copy: &(impl Fn(&str) -> PathBuf + Sync)) {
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
        (
            "missing-host-finish",
            "guest-trailing-byte",
            "refused at messages",
        ),
    ] {
        let run = launch_case(&[&copy(name)], "self-control", case);
        refused(name, run, text, 5);
    }
}

fn dialogues_need_every_frame(launcher: &Path, copy: &(impl Fn(&str) -> PathBuf + Sync)) {
    let talks = copy("talks");
    // Passing controls, at both ends of the range and with both closers.
    for script in [["--dialogue", "1", "host"], ["--dialogue", "8", "guest"]] {
        let (output, _) = launch_with(&[&talks], "self-control", &script);
        let shown = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(0), "{shown}");
        let line = format!(
            "self-control dialogue {} {}: completed",
            script[1], script[2]
        );
        assert!(shown.starts_with(&line), "{shown}");
        assert!(shown.contains("passed 1 of 1 | ONE executable"), "{shown}");
    }
    println!("process dialogue completes ... ok");
    let script = ["--dialogue", "8", "guest"];
    // Every child here reports a clean end or a phase it never reached.
    for (name, text) in [
        (
            "talks-short-host",
            "unexpected result at messages | exit host 0 guest 0 | frames host 9 guest 10",
        ),
        (
            "talks-short-guest",
            "unexpected result at messages | exit host 0 guest 0 | frames host 10 guest 9",
        ),
        ("talks-long-host", "refused at messages"),
        ("talks-long-guest", "refused at messages"),
        ("talks-unfinished", "at messages"),
    ] {
        let run = launch_with(&[&copy(name)], "self-control", &script);
        refused(&format!("dialogue {name}"), run, text, 5);
    }
    // The role checks use the dialogue arguments, which are all that this knows.
    // The host program ends at once, so the stage can be opt-in or invitation.
    let run = launch_with(&[launcher, &talks], "reverse", &script);
    let text = "reverse dialogue 8 guest: FAILED, refused at";
    refused("dialogue role checks", run, text, 5);
    let run = launch(&[launcher, &talks], "reverse");
    refused(
        "no dialogue without its flag",
        run,
        "accept the host role",
        5,
    );
    let run = launch_with(&[launcher, &talks], "pair", &script);
    refused(
        "dialogue pair with a dual role guest",
        run,
        "did not refuse the host role",
        10,
    );

    for bad in [
        &["--dialogue"][..],
        &["--dialogue", "3"],
        &["--dialogue", "0", "host"],
        &["--dialogue", "9", "host"],
        &["--dialogue", "03", "host"],
        &["--dialogue", "+3", "host"],
        &["--dialogue", "3 ", "host"],
        &["--dialogue", "3", "Host"],
        &["--dialogue", "3", "both"],
        &["--dialogue", "host", "3"],
        &["--dialogue", "3", "host", "x"],
        &["--dialogue", "3", "host", "--test", "all"],
        &["--test", "agree", "--dialogue", "3", "host"],
        &["--dialogue=3", "host"],
        &["--test", "dialogue"],
    ] {
        let (output, _) = launch_with(&[&talks], "self-control", bad);
        assert_eq!(output.status.code(), Some(2), "{bad:?}");
        assert!(output.stdout.is_empty(), "{bad:?}");
    }
    println!("process dialogue usage ... ok");
}

fn main() {
    if env::args().any(|arg| arg.starts_with("--child-") || arg.starts_with("--dialogue-")) {
        let _ = stub();
        return;
    }
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{}", std::process::id()));
    fs::create_dir_all(&folder).expect("folder");
    // Copy every stub before any child starts. On Linux a child that is being
    // started briefly holds each open file, and a file that is still open for
    // writing cannot be run. That probably stopped some late guests in CI. macOS
    // may refuse to start a file that was rewritten after it ran.
    let file = |name: &str| format!("{name}{}", env::consts::EXE_SUFFIX);
    let copy = |name: &str| folder.join(file(name));
    let rebuilt = |name: &str| folder.join("rebuilt").join(file(name));
    for name in STUBS {
        fs::copy(env::current_exe().expect("self"), copy(name)).expect("copy");
    }
    fs::create_dir(folder.join("rebuilt")).expect("folder");
    for name in REBUILT {
        fs::copy(copy(name), rebuilt(name)).expect("copy");
        let file = fs::OpenOptions::new().append(true).open(rebuilt(name));
        file.expect("open").write_all(&[0]).expect("append");
    }
    let (exits, flood, stall) = (copy("exits"), copy("flood"), copy("stall"));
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
    // The launcher itself refuses both roles, so only the attempt fails.
    let run = launch(&[&exits, launcher], "pair");
    refused("guest that never starts", run, "pair agree: FAILED", 5);

    // Several of these wait for a time limit, so they run side by side.
    thread::scope(|scope| {
        scope.spawn(|| reverse_checks_both_roles(&folder, launcher, &copy));
        scope.spawn(|| pair_checks_the_guest(&folder, launcher, &copy));
        scope.spawn(|| labels_need_the_right_roles(&rebuilt, &copy));
        scope.spawn(|| faults_are_delivered(&copy));
        scope.spawn(|| dialogues_need_every_frame(launcher, &copy));
    });
    // Prompt children pass every case, before the late ones load the computer.
    let prompt = copy("prompt");
    for case in ["all", "guest-trailing-byte"] {
        let run = launch_case(&[&prompt], "self-control", case);
        passed(&format!("prompt pair, {case}"), &run.0);
    }
    late_exits_fail_every_refusal(&copy);

    let usage = Command::new(LAUNCHER)
        .args(["pair", "relative", "relative"])
        .output()
        .expect("launcher starts");
    assert_eq!(usage.status.code(), Some(2));
    assert!(usage.stdout.is_empty());
    let one_file = launch(&[launcher], "reverse").0;
    assert_eq!(one_file.status.code(), Some(2));
    let shown = String::from_utf8_lossy(&one_file.stderr);
    assert!(shown.contains("stream-interop reverse HOST GUEST"));
    println!("process usage ... ok");
    stalled.join().expect("stall check");
    fs::remove_dir_all(&folder).expect("cleanup");
}

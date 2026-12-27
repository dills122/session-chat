//! Runs the real launcher against children that misbehave. The stub picks its
//! behavior from its own file name, because a child gets no other input.
use std::{
    env, fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Output, exit},
    thread,
    time::{Duration, Instant},
};

const LAUNCHER: &str = env!("CARGO_BIN_EXE_stream-interop");

fn stub() -> io::Result<()> {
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
        // What the original does as a guest: silent until its pipes close.
        Some("waits") => {
            io::stdin().read_to_end(&mut Vec::new())?;
            exit(10)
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
        Some("tells") => {
            let size = control_pipe()?.read(&mut [0])?;
            fs::File::create(program.with_file_name(format!("told-{size}")))?;
            exit(3)
        }
        _ => Ok(()),
    }
}

/// Standard error is an input for a child.
fn control_pipe() -> io::Result<fs::File> {
    #[cfg(unix)]
    let owned = std::os::fd::AsFd::as_fd(&io::stderr()).try_clone_to_owned()?;
    #[cfg(windows)]
    let owned = std::os::windows::io::AsHandle::as_handle(&io::stderr()).try_clone_to_owned()?;
    Ok(fs::File::from(owned))
}

fn launch(args: &[&Path], mode: &str) -> (Output, Duration) {
    let start = Instant::now();
    let output = Command::new(LAUNCHER).arg(mode).args(args).output();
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
fn reverse_checks_both_roles(folder: &Path, launcher: &Path, copy: &impl Fn(&str) -> PathBuf) {
    let host_text = "host file did not refuse the guest role";
    for (name, within) in [
        ("waits", 10),
        ("silent-ten", 5),
        ("noisy-two", 5),
        ("exits", 5),
    ] {
        let run = launch(&[&copy(name), launcher], "reverse");
        refused(&format!("reverse host {name}"), run, host_text, within);
    }
    let guest_text = "guest file did not accept the host role";
    for name in ["exits", "flood", "silent-two", "noisy-ten"] {
        let run = launch(&[launcher, &copy(name)], "reverse");
        refused(&format!("reverse guest {name}"), run, guest_text, 5);
    }
    // Passing control for both role checks. Only the attempt itself fails.
    let run = launch(&[launcher, &copy("waits")], "reverse");
    let text = "reverse agree: FAILED, refused at invitation";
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

fn main() {
    if env::args().any(|arg| arg.starts_with("--child-")) {
        let _ = stub();
        return;
    }
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{}", std::process::id()));
    fs::create_dir_all(&folder).expect("folder");
    let copy = |name: &str| {
        let path = folder.join(format!("{name}{}", env::consts::EXE_SUFFIX));
        // Never rewrite a file that has run. macOS may then refuse to start it.
        if !path.exists() {
            fs::copy(env::current_exe().expect("self"), &path).expect("copy");
        }
        path
    };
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

    reverse_checks_both_roles(&folder, launcher, &copy);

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

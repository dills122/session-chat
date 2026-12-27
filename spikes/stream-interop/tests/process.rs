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
        _ => Ok(()),
    }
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

fn main() {
    if env::args().any(|arg| arg.starts_with("--child-")) {
        let _ = stub();
        return;
    }
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{}", std::process::id()));
    fs::create_dir_all(&folder).expect("folder");
    let copy = |name: &str| {
        let path = folder.join(format!("{name}{}", env::consts::EXE_SUFFIX));
        fs::copy(env::current_exe().expect("self"), &path).expect("copy");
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
    for name in ["silent-ten", "noisy-usage"] {
        let run = launch(&[launcher, &copy(name)], "pair");
        refused(name, run, "host role", 5);
    }
    // These end only when their pipes close, which must not happen in time.
    for name in ["waits-ten", "waits-usage"] {
        let run = launch(&[launcher, &copy(name)], "pair");
        assert!(run.1 >= Duration::from_secs(5), "{name}: closed early");
        refused(name, run, "host role", 8);
    }
    // Exactly 2 without output passes the check, so only the attempt fails.
    let run = launch(&[launcher, &copy("usage")], "pair");
    refused("exact usage refusal", run, "pair agree: FAILED", 5);
    let run = launch(&[&exits, launcher], "pair");
    refused("guest that never starts", run, "pair agree: FAILED", 5);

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

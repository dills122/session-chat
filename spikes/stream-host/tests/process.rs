//! The built program as a real child with three real pipes.

mod guest;

use guest::{Ask, CLOSE, Guest, Invitation, READY, TEXT, body};
#[cfg(unix)]
use std::fs::File;
use std::{
    io::{PipeReader, PipeWriter, Read, Write, pipe},
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime},
};

const HOST: &str = env!("CARGO_BIN_EXE_stream-host");

struct Parent {
    child: Child,
    control: Option<PipeWriter>,
    to_host: Option<PipeWriter>,
    from_host: PipeReader,
}

fn start(arguments: &[&str]) -> Parent {
    let (stdin, to_host) = pipe().unwrap();
    let (from_host, stdout) = pipe().unwrap();
    let (stderr, control) = pipe().unwrap();
    let child = Command::new(HOST)
        .args(arguments)
        .env_clear()
        .stdin(stdin)
        .stdout(stdout)
        .stderr(Stdio::from(stderr))
        .spawn()
        .unwrap();
    Parent {
        child,
        control: Some(control),
        to_host: Some(to_host),
        from_host,
    }
}

impl Parent {
    fn read<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        self.from_host.read_exact(&mut out).unwrap();
        out
    }

    fn take(&mut self, length: usize) -> Vec<u8> {
        let mut out = vec![0; length];
        self.from_host.read_exact(&mut out).unwrap();
        out
    }

    fn frame(&mut self) -> Vec<u8> {
        let length = u32::from_be_bytes(self.read()) as usize;
        self.take(length)
    }

    fn send(&mut self, object: &[u8]) {
        let pipe = self.to_host.as_mut().unwrap();
        pipe.write_all(&(object.len() as u32).to_be_bytes())
            .unwrap();
        pipe.write_all(object).unwrap();
    }

    /// The exit status, after checking that no other byte came out.
    fn status(mut self) -> i32 {
        let mut rest = Vec::new();
        self.from_host.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty(), "{} unexpected bytes", rest.len());
        self.child.wait().unwrap().code().expect("an exit status")
    }
}

#[test]
fn only_the_host_argument_is_accepted() {
    for arguments in [
        &[][..],
        &["--child-guest"],
        &["--child-host", "--child-host"],
        &["--child-host", "x"],
        &["--child-host="],
        &["--CHILD-HOST"],
        &["--help"],
        &[""],
    ] {
        let mut parent = start(arguments);
        // A correct opt-in must not help.
        let _ = parent
            .control
            .as_mut()
            .unwrap()
            .write_all(b"local-stream-2-2");
        assert_eq!(parent.status(), 2, "{arguments:?}");
    }
}

#[test]
fn a_real_process_completes_the_script() {
    let mut parent = start(&["--child-host"]);
    let control = parent.control.as_mut().unwrap();
    control.write_all(b"local-stream-2-2").unwrap();
    assert_eq!(parent.read(), [0xf1]);
    let length = u16::from_be_bytes(parent.read());
    let invitation = Invitation::read(&parent.take(length.into()));
    let now = SystemTime::UNIX_EPOCH.elapsed().unwrap().as_secs();
    assert!(now - invitation.issued <= 5);

    let guest = Guest::new(&invitation);
    parent.send(&Ask::new(&invitation, &guest, now).seal());
    assert_eq!(parent.read(), [0xf3]);
    let mut answer = parent.take(32);
    for byte in guest.reference {
        answer.extend(format!("{byte:02x}").bytes());
    }
    parent.control.take().unwrap().write_all(&answer).unwrap();

    let end = invitation.issued + 1800;
    let welcome = parent.frame();
    let mut member = guest.join(guest::open_envelope(&welcome).1, now);
    parent.send(&member.say(READY, b"", end));
    let greeting = parent.frame();
    assert_eq!(
        member.hear(&greeting, end),
        body(0, TEXT, b"synthetic greeting")
    );
    parent.send(&member.say(TEXT, b"synthetic reply", end));
    let close = parent.frame();
    assert_eq!(member.hear(&close, end), body(1, CLOSE, b""));
    assert_eq!(parent.read(), [0xf4]);
    parent.send(&member.say(CLOSE, b"", end));
    parent.to_host = None;
    assert_eq!(parent.status(), 0);
}

#[cfg(unix)]
#[test]
fn a_device_or_file_in_any_position_stops_the_start() {
    let null = || {
        Stdio::from(
            File::options()
                .read(true)
                .write(true)
                .open("/dev/null")
                .unwrap(),
        )
    };
    let file =
        || Stdio::from(File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap());
    for replacement in [null as fn() -> Stdio, file] {
        for position in 0..3 {
            assert_eq!(started_with(position, replacement()), (10, 0), "{position}");
        }
    }
}

#[cfg(unix)]
#[test]
fn a_named_pipe_stops_the_start() {
    let path = std::env::temp_dir().join(format!("stream-host-test-{}", std::process::id()));
    let made = Command::new("mkfifo").arg(&path).status().unwrap();
    assert!(made.success());
    for position in 0..3 {
        let named = File::options().read(true).write(true).open(&path).unwrap();
        assert_eq!(started_with(position, named.into()), (10, 0), "{position}");
    }
    std::fs::remove_file(path).unwrap();
}

#[cfg(unix)]
/// Replaces one of three good pipes. Returns the status and output size.
fn started_with(position: usize, replacement: Stdio) -> (i32, usize) {
    let (stdin, _to_host) = pipe().unwrap();
    let (mut from_host, stdout) = pipe().unwrap();
    let (stderr, mut control) = pipe().unwrap();
    control.write_all(b"local-stream-2-2").unwrap();
    let mut streams = [Stdio::from(stdin), Stdio::from(stdout), Stdio::from(stderr)];
    streams[position] = replacement;
    let [stdin, stdout, stderr] = streams;
    let mut command = Command::new(HOST);
    command.arg("--child-host").stdin(stdin).stdout(stdout);
    let status = command.stderr(stderr).status().unwrap();
    drop(command);
    let mut out = Vec::new();
    from_host.read_to_end(&mut out).unwrap();
    (status.code().unwrap(), out.len())
}

#[test]
fn a_silent_parent_is_not_waited_for_beyond_fifteen_seconds() {
    let begun = Instant::now();
    let parent = start(&["--child-host"]);
    assert_eq!(parent.status(), 10);
    let taken = begun.elapsed();
    assert!(taken > Duration::from_secs(13) && taken < Duration::from_secs(16));
}

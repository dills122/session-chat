use sessionctl::{ChatRole, SessionCtlError, run_terminal_chat};
use std::{
    io::{BufReader, PipeWriter, Write, pipe},
    path::PathBuf,
    process::Command,
    sync::mpsc as sync,
    time::Duration,
};

const BIN: &str = env!("CARGO_BIN_EXE_sessionctl-chat");

struct Driver {
    input: PipeWriter,
    output: sync::Receiver<String>,
}

impl Driver {
    fn start<'a>(
        scope: &'a std::thread::Scope<'a, '_>,
        role: ChatRole<'a>,
    ) -> (
        Self,
        std::thread::ScopedJoinHandle<'a, Result<(), SessionCtlError>>,
    ) {
        let (input, tx) = pipe().unwrap();
        let (show, output) = sync::sync_channel(8);
        let task = scope.spawn(move || {
            run_terminal_chat(role, BufReader::new(input), |line| {
                let _ = show.send(line.to_owned());
            })
        });
        (Self { input: tx, output }, task)
    }

    fn expect(&self, prefix: &str) -> String {
        let line = self
            .output
            .recv_timeout(Duration::from_secs(15))
            .expect("terminal output");
        assert!(line.starts_with(prefix), "expected {prefix}");
        line
    }

    fn type_line(&mut self, line: &str) {
        writeln!(self.input, "{line}").unwrap();
    }
}

fn loopback(allow: bool) {
    let dir = test_private_dir::PrivateDir::new().unwrap();
    let copy = dir.path().join("guest.v2");
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::scope(|scope| {
        let (mut alice, host_task) = Driver::start(scope, ChatRole::LoopbackHost(tx));
        let info = alice.expect("Host ID:");
        let invitation = PathBuf::from(
            info.lines()
                .nth(1)
                .unwrap()
                .strip_prefix("Invitation: ")
                .unwrap(),
        );
        let import = Command::new(BIN)
            .arg("import")
            .arg(&invitation)
            .arg(&copy)
            .output()
            .unwrap();
        assert!(import.status.success());
        assert_eq!(import.stdout, b"Invitation imported.\n");
        assert!(
            run_terminal_chat(ChatRole::Join("invalid", &copy), std::io::empty(), |_| {}).is_err()
        );
        let (mut bob, guest_task) = Driver::start(
            scope,
            ChatRole::LoopbackJoin(rx.blocking_recv().unwrap(), &copy),
        );
        let prompt = bob.expect("Compare ");
        let code = prompt.split_whitespace().nth(1).unwrap();
        assert!(
            alice
                .expect("Join request.")
                .contains(&format!("/approve {code} "))
        );
        if !allow {
            alice.type_line("/reject");
            assert!(matches!(
                host_task.join().unwrap(),
                Err(SessionCtlError::Stage("join declined"))
            ));
            assert!(guest_task.join().unwrap().is_err());
            assert!(bob.output.try_recv().is_err());
            assert!(!invitation.exists());
            return;
        }
        alice.type_line(&format!("/approve {code}"));
        alice.expect("Connected.");
        bob.expect("Connected.");
        alice.type_line("/status");
        alice.expect("Connected · 2 members");
        bob.type_line("/unknown");
        bob.expect("Use /status");
        alice.type_line("morning");
        bob.type_line("bonjour 🌎");
        alice.type_line("another message");
        assert_eq!(bob.expect("Peer:"), "Peer: morning");
        assert_eq!(alice.expect("Peer:"), "Peer: bonjour 🌎");
        assert_eq!(bob.expect("Peer:"), "Peer: another message");
        bob.type_line("/quit");
        alice.expect("Peer ended");
        host_task.join().unwrap().unwrap();
        guest_task.join().unwrap().unwrap();
        alice.expect("Session closed.");
        bob.expect("Session closed.");
        assert!(!invitation.exists());
        assert!(copy.exists());
    });
}

#[test]
fn approved_pair_can_chat_in_both_directions_and_close() {
    loopback(true);
}

#[test]
fn declined_request_never_receives_a_welcome() {
    loopback(false);
}

#[test]
fn cli_refuses_redirects_and_invalid_arguments_before_network_use() {
    for args in [
        vec![],
        vec!["host"],
        vec!["join", "invalid", "file"],
        vec!["import", "a", "b"],
    ] {
        let result = Command::new(BIN).args(args).output().unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
}

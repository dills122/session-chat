use sessionctl::{ChatRole, SessionCtlError, run_terminal_chat};
use std::{
    io::{BufReader, PipeWriter, Write, pipe},
    path::PathBuf,
    process::Command,
    sync::mpsc as sync,
    time::Duration,
};

const BIN: &str = env!("CARGO_BIN_EXE_sessionctl-chat");
const OUTPUT_CAPACITY: usize = 8;

struct Driver<'a> {
    role: &'static str,
    exit: sync::Receiver<&'static str>,
    task: std::thread::ScopedJoinHandle<'a, Result<(), SessionCtlError>>,
    input: PipeWriter,
    output: sync::Receiver<String>,
}

impl<'a> Driver<'a> {
    fn start(scope: &'a std::thread::Scope<'a, '_>, role: ChatRole<'a>) -> Self {
        let label = match role {
            ChatRole::LoopbackHost(_) => "host",
            ChatRole::LoopbackJoin(..) => "guest",
            _ => panic!("only loopback roles are allowed in the terminal driver"),
        };
        let (input, tx) = pipe().unwrap();
        let (show, output) = sync::sync_channel(OUTPUT_CAPACITY);
        let (finished, exit) = sync::sync_channel(1);
        let task = scope.spawn(move || {
            let result = run_terminal_chat(role, BufReader::new(input), |line| {
                let _ = show.send(line.to_owned());
            });
            // Publish the fixed stage before dropping the output sender. Never
            // include terminal contents, IDs or invitation paths in diagnostics.
            let _ = finished.send(match result {
                Ok(()) => "clean exit",
                Err(SessionCtlError::Stage(stage)) => stage,
            });
            result
        });
        Self {
            role: label,
            exit,
            input: tx,
            output,
            task,
        }
    }

    #[track_caller]
    fn expect(&self, prefix: &'static str) -> String {
        let line = self
            .output
            .recv_timeout(Duration::from_secs(15))
            .unwrap_or_else(|error| {
                let cause = match error {
                    sync::RecvTimeoutError::Disconnected => "disconnected",
                    sync::RecvTimeoutError::Timeout => "timed out",
                };
                let stage = self.exit.try_recv().unwrap_or("no exit reported");
                panic!("{} waiting for {prefix} ({cause}, {stage})", self.role);
            });
        assert!(line.starts_with(prefix), "{} expected {prefix}", self.role);
        line
    }

    fn type_line(&mut self, line: &str) {
        writeln!(self.input, "{line}").unwrap();
    }

    fn invitation(&self) -> PathBuf {
        let info = self.expect("Host ID:");
        assert!(info.contains("Waiting up to 5 minutes for a guest."));
        assert!(info.contains("/invite"));
        assert!(!info.contains("/new"));
        assert!(!info.contains("/show"));
        PathBuf::from(
            info.lines()
                .nth(1)
                .unwrap()
                .strip_prefix("Invitation: ")
                .unwrap(),
        )
    }
}

fn pending_guest(exercise: impl FnOnce(Driver<'_>, Driver<'_>, &str)) {
    after_import(|_, _| {}, exercise);
}

#[test]
fn menu_show_selects_only_the_current_file_and_always_reports_the_wait() {
    let (reader, mut keys) = pipe().unwrap();
    let (send, output) = sync::sync_channel(8);
    let (record, commands) = sync::sync_channel(1);
    let host = std::thread::spawn(move || {
        sessionctl::run_terminal_loopback_host_app(
            BufReader::new(reader),
            |line| send.send(line.to_owned()).unwrap(),
            move |command| record.try_send(command).unwrap(),
        )
    });
    let next = || output.recv_timeout(Duration::from_secs(15)).unwrap();
    assert!(next().starts_with("After each session"));
    assert!(next().starts_with("[H]"));
    writeln!(keys, "H").unwrap();
    let mut previous: Option<PathBuf> = None;
    for action in ["/new", "/quit"] {
        let prompt = next();
        assert!(prompt.starts_with("Host ID:") && prompt.contains("/show"));
        let path = PathBuf::from(
            prompt
                .lines()
                .nth(1)
                .unwrap()
                .strip_prefix("Invitation: ")
                .unwrap(),
        );
        assert!(path.is_file());
        if let Some(old) = previous.replace(path.clone()) {
            assert!(old != path && !old.exists());
            #[cfg(windows)]
            assert!(old.parent().unwrap().is_dir());
        }
        writeln!(keys, "/show other.v2").unwrap();
        let notice = next();
        assert!(notice.starts_with("Still waiting") && !notice.contains("other.v2"));
        let mut remaining = 300;
        for command in ["/invite", "/show", "/show"] {
            writeln!(keys, "{command}").unwrap();
            let info = next();
            let (file, time) = info.split_once('\n').unwrap();
            assert!(file == format!("Invitation: {}", path.display()));
            let seconds = time
                .strip_suffix("s left to request access.")
                .unwrap()
                .parse::<u64>()
                .unwrap();
            assert!((1..=remaining).contains(&seconds));
            remaining = seconds;
            if command == "/invite" {
                assert!(commands.try_recv().is_err());
                continue;
            }
            let selected = commands.try_recv().unwrap();
            assert!(std::path::Path::new(selected.get_program()).is_absolute());
            #[cfg(any(windows, target_os = "macos"))]
            assert!(selected.get_args().last() == Some(path.as_os_str()));
            #[cfg(target_os = "linux")]
            {
                let args: Vec<_> = selected.get_args().collect();
                assert_eq!(args[5], "org.freedesktop.FileManager1.ShowItems");
                let relative = path.strip_prefix(std::env::temp_dir()).unwrap();
                assert!(
                    args[6]
                        .to_string_lossy()
                        .ends_with(relative.to_str().unwrap())
                );
            }
        }
        writeln!(keys, "{action}").unwrap();
    }
    assert_eq!(next(), "Session ended (hosting cancelled).");
    assert!(next().starts_with("[H]"));
    assert!(!previous.unwrap().exists());
    writeln!(keys, "Q").unwrap();
    host.join().unwrap().unwrap();
}

fn after_import(
    transfer: impl FnOnce(&mut Driver<'_>, &std::path::Path),
    exercise: impl FnOnce(Driver<'_>, Driver<'_>, &str),
) {
    let dir = test_private_dir::PrivateDir::new().unwrap();
    let copy = dir.path().join("guest.v2");
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::scope(|scope| {
        let mut alice = Driver::start(scope, ChatRole::LoopbackHost(tx));
        let invitation = alice.invitation();
        let import = Command::new(BIN)
            .arg("import")
            .arg(&invitation)
            .arg(&copy)
            .output()
            .unwrap();
        assert!(import.status.success());
        assert_eq!(import.stdout, b"Invitation imported.\n");
        transfer(&mut alice, &invitation);
        assert!(
            run_terminal_chat(ChatRole::Join("invalid", &copy), std::io::empty(), |_| {}).is_err()
        );
        let bob = Driver::start(
            scope,
            ChatRole::LoopbackJoin(rx.blocking_recv().unwrap(), &copy),
        );
        let prompt = bob.expect("Compare ");
        assert!(prompt.contains("Waiting for the host to approve."));
        assert!(prompt.contains("/verify"));
        let code = prompt.split_whitespace().nth(1).unwrap();
        let prompt = alice.expect("Join request.");
        assert!(prompt.contains(&format!("Compare {code} ")));
        assert!(prompt.contains("Type /approve"));
        assert!(prompt.contains("/verify"));
        assert!(!prompt.contains(&format!("/approve {code}")));
        exercise(alice, bob, code);
        assert!(!invitation.exists());
        #[cfg(windows)]
        assert!(invitation.parent().unwrap().is_dir());
        assert!(copy.exists());
    });
}

#[test]
fn approved_pair_can_chat_in_both_directions_and_close() {
    pending_guest(|mut alice, mut bob, _| {
        alice.type_line("/approve\r");
        assert!(alice.expect("Connected.").contains("/help"));
        bob.expect("Connected.");
        alice.type_line("/help");
        let help = alice.expect("Type a message");
        assert!(help.contains("/status") && help.contains("/quit"));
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
        alice.task.join().unwrap().unwrap();
        bob.task.join().unwrap().unwrap();
        assert_eq!(alice.output.recv().unwrap(), "Session closed.");
        assert_eq!(bob.output.recv().unwrap(), "Session closed.");
    });
}

#[test]
fn oversized_pastes_stay_local_and_the_next_message_goes_through() {
    pending_guest(|mut host, mut guest, _| {
        host.type_line("/approve");
        host.expect("Connected.");
        guest.expect("Connected.");
        for paste in [
            format!("{}x", "🌎".repeat(256)),
            format!("{}/quit\r", "a".repeat(4091)),
        ] {
            guest.type_line(&paste);
            assert_eq!(
                guest.expect("Message too long"),
                "Message too long. Send up to 1024 UTF-8 bytes."
            );
        }
        guest.type_line("still here");
        assert_eq!(host.expect("Peer:"), "Peer: still here");
        guest.type_line("/quit");
        host.task.join().unwrap().unwrap();
        guest.task.join().unwrap().unwrap();
    });
}

#[test]
fn host_input_before_arrival_neither_approves_nor_becomes_chat() {
    after_import(
        |alice, original| {
            let mut remaining = 300;
            for _ in 0..2 {
                alice.type_line("/invite");
                let info = alice.expect("Invitation: ");
                let (path, seconds) = info.split_once('\n').unwrap();
                assert!(path == format!("Invitation: {}", original.display()));
                let seconds = seconds
                    .strip_suffix("s left to request access.")
                    .unwrap()
                    .parse::<u64>()
                    .unwrap();
                assert!((1..=remaining).contains(&seconds));
                remaining = seconds;
            }
            for line in ["", "/quitt", "/new", "/show", "private draft", "/approve"] {
                alice.type_line(line);
                assert_eq!(
                    alice.expect("Still waiting"),
                    "Still waiting for a guest. Input discarded. Type /quit to cancel."
                );
            }
        },
        |mut alice, mut bob, _| {
            alice.type_line("/aprove");
            alice.expect("Type /approve or /reject.");
            alice.type_line("/approve");
            alice.expect("Connected.");
            bob.expect("Connected.");
            alice.type_line("sent");
            assert_eq!(bob.expect("Peer:"), "Peer: sent");
            bob.type_line("/quit");
            alice.task.join().unwrap().unwrap();
            bob.task.join().unwrap().unwrap();
        },
    );
}

#[test]
fn verify_repeats_the_same_pending_code_locally_until_explicit_approval() {
    pending_guest(|mut host, mut guest, code| {
        let mut remaining = 60;
        for _ in 0..2 {
            guest.type_line("/verify");
            let guest_view = guest.expect("Compare ");
            assert!(guest_view.contains(&format!("Compare {code} ")));
            assert!(guest_view.contains("possession of the invitation"));
            assert!(guest_view.contains("identity is unverified"));
            assert!(host.output.try_recv().is_err());

            host.type_line("/verify");
            let host_view = host.expect("Compare ");
            assert!(host_view.starts_with(&guest_view));
            let seconds = host_view
                .lines()
                .nth(1)
                .unwrap()
                .split_once("s left")
                .unwrap()
                .0
                .parse::<u64>()
                .unwrap();
            assert!(seconds <= remaining);
            remaining = seconds;
            assert!(guest.output.try_recv().is_err());
        }
        host.type_line("/approve");
        host.expect("Connected.");
        guest.expect("Connected.");
        guest.type_line("/quit");
        host.task.join().unwrap().unwrap();
        guest.task.join().unwrap().unwrap();
    });
}

#[test]
fn guest_input_while_waiting_neither_cancels_nor_becomes_chat() {
    // Simulate a transfer that removed the host's file before the join.
    after_import(
        |_, original| std::fs::remove_file(original).unwrap(),
        |mut alice, mut bob, code| {
            bob.type_line("");
            bob.expect("Still waiting");
            bob.type_line("private draft");
            bob.expect("Still waiting");
            bob.type_line("/invite");
            bob.expect("Still waiting");
            alice.type_line(&format!("/approve {code}\r"));
            alice.expect("Connected.");
            bob.expect("Connected.");
            bob.type_line("sent");
            assert_eq!(alice.expect("Peer:"), "Peer: sent");
            bob.type_line("/quit");
            alice.task.join().unwrap().unwrap();
            bob.task.join().unwrap().unwrap();
        },
    );
}

#[test]
fn blank_and_mistyped_approval_keep_the_same_request_open() {
    pending_guest(|mut alice, mut bob, _| {
        for input in ["", "/aprove", "/invite", "/new", "/show", "private draft"] {
            alice.type_line(input);
            assert_eq!(alice.expect("Type /approve"), "Type /approve or /reject.");
            assert!(bob.output.try_recv().is_err());
        }
        alice.type_line("/approve");
        alice.expect("Connected.");
        bob.expect("Connected.");
        bob.type_line("/quit");
        alice.task.join().unwrap().unwrap();
        bob.task.join().unwrap().unwrap();
    });
}

#[test]
fn incorrect_host_input_explains_decline_without_echoing_it() {
    pending_guest(|mut alice, bob, _| {
        alice.type_line("/approve wrong-private-code");
        let reason = alice.expect("Approval code did not match");
        assert!(!reason.contains("wrong-private-code"));
        assert!(matches!(
            alice.task.join().unwrap(),
            Err(SessionCtlError::Stage("join declined"))
        ));
        assert!(matches!(
            bob.task.join().unwrap(),
            Err(SessionCtlError::Stage(
                "connection closed before approval completed. Check the host terminal"
            ))
        ));
    });
}

#[test]
fn declined_request_never_receives_a_welcome() {
    refuse_pending_request("/reject");
}

#[test]
fn host_cancellation_without_comparison_never_releases_a_welcome() {
    refuse_pending_request("/quit");
}

fn refuse_pending_request(command: &'static str) {
    pending_guest(|mut alice, bob, _| {
        alice.type_line(command);
        assert!(matches!(
            alice.task.join().unwrap(),
            Err(SessionCtlError::Stage("join declined"))
        ));
        assert!(bob.task.join().unwrap().is_err());
        assert!(bob.output.try_recv().is_err());
    });
}

#[test]
#[should_panic(expected = "host waiting for Join request. (disconnected, hosting cancelled)")]
fn early_exit_identifies_role_prompt_and_stage() {
    let (tx, _rx) = tokio::sync::oneshot::channel();
    std::thread::scope(|scope| {
        let mut host = Driver::start(scope, ChatRole::LoopbackHost(tx));
        host.invitation();
        host.type_line("/quit");
        host.expect("Join request.");
    });
}

#[test]
fn cancelling_before_a_guest_arrives_removes_the_invitation() {
    cancel_host_wait(Some("/quit"));
}

#[test]
fn losing_host_input_before_a_guest_arrives_removes_the_invitation() {
    cancel_host_wait(None);
}

fn cancel_host_wait(command: Option<&str>) {
    let (tx, _rx) = tokio::sync::oneshot::channel();
    std::thread::scope(|scope| {
        let mut alice = Driver::start(scope, ChatRole::LoopbackHost(tx));
        let invitation = alice.invitation();
        assert!(invitation.is_file());
        if let Some(line) = command {
            alice.type_line(line);
        } else {
            drop(alice.input);
        }
        assert!(matches!(
            alice.task.join().unwrap(),
            Err(SessionCtlError::Stage("hosting cancelled"))
        ));
        assert!(!invitation.exists());
        #[cfg(windows)]
        assert!(invitation.parent().unwrap().is_dir());
    });
}

#[test]
fn guest_can_withdraw_while_approval_is_pending() {
    pending_guest(|mut alice, mut bob, _| {
        bob.type_line("/quit");
        assert!(matches!(
            bob.task.join().unwrap(),
            Err(SessionCtlError::Stage("join cancelled"))
        ));
        alice.type_line("/reject");
        assert!(alice.task.join().unwrap().is_err());
        assert!(alice.output.try_recv().is_err());
    });
}

#[test]
fn host_input_loss_during_approval_declines_the_guest() {
    pending_guest(|alice, bob, _| {
        drop(alice.input);
        assert!(matches!(
            alice.task.join().unwrap(),
            Err(SessionCtlError::Stage("join declined"))
        ));
        assert!(bob.task.join().unwrap().is_err());
        assert!(bob.output.try_recv().is_err());
    });
}

#[test]
fn concurrent_quit_and_eof_drain_in_flight_text_in_order() {
    pending_guest(|mut alice, mut bob, code| {
        alice.type_line(&format!("/approve {code}"));
        alice.expect("Connected.");
        bob.expect("Connected.");
        // Fill the guest's display queue and leave at least one frame in
        // flight. The local status response confirms every send completed.
        let count = OUTPUT_CAPACITY + 2;
        for i in 0..count {
            alice.type_line(&format!("line {i}"));
        }
        alice.type_line("/status");
        alice.expect("Connected · 2 members");
        bob.type_line("/quit");
        drop(alice.input);
        for i in 0..count {
            assert_eq!(bob.expect("Peer:"), format!("Peer: line {i}"));
        }
        alice.task.join().unwrap().unwrap();
        bob.task.join().unwrap().unwrap();
        for output in [alice.output, bob.output] {
            // Either endpoint may receive the other's close before it reads local input.
            let lines: Vec<_> = output.try_iter().collect();
            assert!(
                lines == ["Session closed."]
                    || lines == ["Peer ended the session.", "Session closed."]
            );
        }
    });
}

#[test]
fn menu_and_open_review_a_download_without_connecting_on_cancellation() {
    let dir = test_private_dir::PrivateDir::new().unwrap();
    let download = dir.path().join("private download.v2");
    let (tx, _rx) = tokio::sync::oneshot::channel();
    std::thread::scope(|scope| {
        let mut host = Driver::start(scope, ChatRole::LoopbackHost(tx));
        std::fs::copy(host.invitation(), &download).unwrap();
        host.type_line("/quit");
        assert_eq!(
            host.task.join().unwrap(),
            Err(SessionCtlError::Stage("hosting cancelled"))
        );
    });

    let mut original = std::fs::read(&download).unwrap();
    let never = |_: ChatRole<'_>| panic!("cancelled review started a session");
    for answer in ["\n", "/quit\n", "/join extra\n", "no\n/join\n", "", "/join"] {
        let input = format!("J\n\"{}\"\n{answer}", download.display());
        let mut menu = Vec::new();
        let result = sessionctl::run_terminal_menu(input.as_bytes(), &mut menu, never);
        assert_eq!(result.is_ok(), answer.ends_with('\n'));
        let mut open = Vec::new();
        sessionctl::run_terminal_open(&download, answer.as_bytes(), &mut open, never).unwrap();
        for output in [menu, open] {
            let review = String::from_utf8(output).unwrap();
            assert!(review.contains("Invitation checked offline"));
            assert!(review.contains("sender is unverified"));
            assert!(review.contains("Fast can expose addresses and timing"));
            assert!(review.contains("type /join") && review.contains("Enter to cancel"));
            assert!(!review.contains("private download"));
        }
        assert!(std::fs::read(&download).unwrap() == original);
    }

    // A broken host binding cannot reach review, even with a queued confirmation.
    original[40] ^= 1;
    std::fs::write(&download, original).unwrap();
    let input = format!("J\n{}\n/quit\n", download.display());
    let mut output = Vec::new();
    sessionctl::run_terminal_menu(input.as_bytes(), &mut output, never).unwrap();
    assert!(!String::from_utf8(output).unwrap().contains("/join"));
    let mut output = Vec::new();
    assert!(sessionctl::run_terminal_open(&download, &b"/join\n"[..], &mut output, never).is_err());
    assert!(output.is_empty());
}

#[test]
fn menu_import_can_join_and_close_over_loopback() {
    join_and_close_over_loopback(false);
}

#[test]
fn confirmed_open_can_join_and_close_over_loopback() {
    join_and_close_over_loopback(true);
}

fn join_and_close_over_loopback(open: bool) {
    let dir = test_private_dir::PrivateDir::new().unwrap();
    let download = dir.path().join("chat download.v2");
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::scope(|scope| {
        let mut host = Driver::start(scope, ChatRole::LoopbackHost(tx));
        let info = host.expect("Host ID:");
        let mut lines = info.lines();
        let id = lines.next().unwrap().strip_prefix("Host ID: ").unwrap();
        let source = lines.next().unwrap().strip_prefix("Invitation: ").unwrap();
        std::fs::copy(source, &download).unwrap();
        let menu = format!("J\n\"{}\"\n/join\n", download.display());
        let mut imported = None;
        let join = |role: ChatRole<'_>| {
            let ChatRole::Join(parsed, path) = role else {
                panic!("expected join");
            };
            assert!(parsed == id && path != download);
            imported = Some(path.to_owned());
            std::thread::scope(|guest_scope| {
                let mut guest = Driver::start(
                    guest_scope,
                    ChatRole::LoopbackJoin(rx.blocking_recv().unwrap(), path),
                );
                let prompt = guest.expect("Compare ");
                let code = prompt.split_whitespace().nth(1).unwrap();
                assert!(host.expect("Join request.").contains(code));
                host.type_line("/approve");
                host.expect("Connected.");
                guest.expect("Connected.");
                guest.type_line("/quit");
                guest.task.join().unwrap()
            })
        };
        if open {
            sessionctl::run_terminal_open(&download, &b"/join\r\n"[..], std::io::sink(), join)
        } else {
            sessionctl::run_terminal_menu(menu.as_bytes(), std::io::sink(), join)
        }
        .unwrap();
        host.task.join().unwrap().unwrap();
        assert!(download.is_file() && !imported.unwrap().exists());
    });
}

#[test]
fn cli_refuses_redirects_and_invalid_arguments_before_network_use() {
    for args in [
        vec![],
        vec!["host"],
        vec!["open", "file"],
        vec!["open"],
        vec!["join", "invalid", "file"],
        vec!["import", "a", "b"],
    ] {
        let result = Command::new(BIN).args(args).output().unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
}

// SEC-003 and SEC-009. Leave an unrelated host waiting during each exit.
// The driver also checks that guest-owned imports survive host cleanup.
#[test]
fn ending_one_conversation_only_releases_its_own_handoff() {
    std::thread::scope(|scope| {
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let mut waiting = Driver::start(scope, ChatRole::LoopbackHost(tx));
        let live = waiting.invitation();
        let original = std::fs::read(&live).unwrap();
        let mut retired = Vec::new();

        for decision in ["/reject", "/quit", "/approve"] {
            after_import(
                |_, path| {
                    assert!(path != live && path.is_file());
                    assert!(
                        retired
                            .iter()
                            .all(|old: &PathBuf| old != path && !old.exists())
                    );
                    retired.push(path.to_owned());
                },
                |mut host, mut guest, _| {
                    host.type_line(decision);
                    if decision == "/approve" {
                        host.expect("Connected.");
                        guest.expect("Connected.");
                        guest.type_line("fresh conversation");
                        assert!(host.expect("Peer:") == "Peer: fresh conversation");
                        guest.type_line("/quit");
                        host.expect("Peer ended");
                        host.task.join().unwrap().unwrap();
                        guest.task.join().unwrap().unwrap();
                        for output in [host.output, guest.output] {
                            assert!(output.recv().unwrap() == "Session closed.");
                            assert!(output.try_recv().is_err());
                        }
                    } else {
                        assert!(matches!(
                            host.task.join().unwrap(),
                            Err(SessionCtlError::Stage("join declined"))
                        ));
                        assert!(guest.task.join().unwrap().is_err());
                        assert!(guest.output.try_recv().is_err());
                    }
                },
            );
            assert!(retired.iter().all(|path| !path.exists()));
            assert!(std::fs::read(&live).unwrap() == original);
            waiting.type_line("/invite");
            assert!(
                waiting.expect("Invitation: ").lines().next()
                    == Some(format!("Invitation: {}", live.display()).as_str())
            );
        }

        waiting.type_line("/quit");
        assert!(matches!(
            waiting.task.join().unwrap(),
            Err(SessionCtlError::Stage("hosting cancelled"))
        ));
        assert!(!live.exists());
    });
}

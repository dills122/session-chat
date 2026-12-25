use session_crypto_hpke::{AwsLcInvitationJoinProtector, InvitationJoinProtector};
use sessionctl::{ChatRole, SessionCtlError, run_terminal_menu};
use std::{fs, io, process::Command};

const BIN: &str = env!("CARGO_BIN_EXE_sessionctl-chat");
// Public Ed25519 base point for offline parsing only.
const HOST: &str = "5866666666666666666666666666666666666666666666666666666666666666";

#[test]
fn help_is_available_offline_with_redirected_input() {
    for flag in ["--help", "-h"] {
        let output = Command::new(BIN).arg(flag).output().unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let help = String::from_utf8(output.stdout).unwrap();
        for expected in [
            "sessionctl-chat host",
            "sessionctl-chat import",
            "sessionctl-chat open <file>",
            "/join",
            "sessionctl-chat join",
            "Import and join",
            "type /join to connect or press Enter to cancel",
            "N0",
            "/verify",
            "type /approve",
            "/help",
            "/status",
            "/quit",
        ] {
            assert!(help.contains(expected));
        }
        assert!(!help.contains("/approve CODE"));
    }
}

#[test]
fn invalid_arguments_are_never_echoed_in_usage_errors() {
    let output = Command::new(BIN)
        .args(["join", "private-input"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("--help") && !message.contains("private-input"));
}

#[test]
fn menu_dispatches_the_host_role() {
    for host in ["H\n", "host\r\n"] {
        let mut started = false;
        run_terminal_menu(host.as_bytes(), io::sink(), |role| {
            assert!(matches!(role, ChatRole::Host));
            started = true;
            Ok(())
        })
        .unwrap();
        assert!(started);
    }
}

#[test]
fn join_retries_offline_and_cleans_only_its_own_copy_after_dispatch() {
    let dir = test_private_dir::PrivateDir::new().unwrap();
    let download = dir.path().join("download (2).v2");
    let invalid = dir.path().join("not a chat invitation.v2");
    let bytes = AwsLcInvitationJoinProtector::new()
        .generate_capability_invitation(1_900_000_000, 1_900_000_300)
        .unwrap()
        .invitation()
        .encode_canonical()
        .unwrap();
    fs::write(&download, &bytes).unwrap();
    fs::write(&invalid, b"private garbage").unwrap();
    // A legacy descriptor alone cannot supply the host ID.
    let raw = format!("J\n{}\n/quit\n", download.display());
    run_terminal_menu(raw.as_bytes(), io::sink(), |_| panic!("unexpected start")).unwrap();
    let mut output = Vec::new();
    let input = format!(
        "Join\r\n\r\nbad-id\r\n{HOST}\r\n\r\n{}\r\n\"{}\"\r\n/join\r\n",
        invalid.display(),
        download.display()
    );
    let mut temporary = None;
    let result = run_terminal_menu(input.as_bytes(), &mut output, |role| {
        let ChatRole::Join(id, file) = role else {
            panic!("expected Join")
        };
        assert!(id == HOST && file != download);
        assert!(fs::read(file).unwrap() == bytes);
        // An invalid host ID must never reach a public endpoint.
        assert_eq!(
            sessionctl::run_terminal_chat(ChatRole::Join("invalid", file), io::empty(), |_| {}),
            Err(SessionCtlError::Stage("invalid host ID"))
        );
        temporary = Some(file.to_owned());
        Err(SessionCtlError::Stage("test connection failure"))
    });
    assert_eq!(
        result,
        Err(SessionCtlError::Stage("test connection failure"))
    );
    let prompts = String::from_utf8(output).unwrap();
    assert_eq!(prompts.matches("type /join to connect").count(), 1);
    assert!(
        prompts.contains("Invalid invitation or host ID") && prompts.contains("Could not import")
    );
    for private in [
        "bad-id",
        HOST,
        "download (2)",
        "not a chat",
        "private garbage",
    ] {
        assert!(!prompts.contains(private));
    }
    assert!(!temporary.unwrap().exists());
    assert!(fs::read(&download).unwrap() == bytes);
    assert!(fs::read(&invalid).unwrap() == b"private garbage");
}

#[test]
fn join_exhausts_its_import_attempts_without_dispatch() {
    let input = format!("j\n{HOST}\nmissing\nmissing\nmissing\n/quit\n");
    let result = run_terminal_menu(input.as_bytes(), io::sink(), |_| panic!("unexpected start"));
    assert_eq!(
        result,
        Err(SessionCtlError::Stage("unable to import chat invitation"))
    );
}

#[test]
fn join_cancels_at_either_prompt_without_connecting() {
    for input in [
        "j\n/quit\n".to_owned(),
        format!("j\n{HOST}\n/quit\n"),
        format!("j\n{HOST}\nrelative.v2\n/quit\n"),
    ] {
        run_terminal_menu(input.as_bytes(), io::sink(), |_| panic!("unexpected start")).unwrap();
    }
}

#[test]
fn menu_never_starts_a_session_on_quit_invalid_input_or_io_failure() {
    fn never_start(_: ChatRole<'_>) -> Result<(), SessionCtlError> {
        panic!("unexpected connection attempt")
    }
    for quit in ["quit\r\n", "Q\n"] {
        run_terminal_menu(quit.as_bytes(), io::sink(), never_start).unwrap();
    }
    for line in [
        "",
        "\n",
        "host",
        "unknown\n",
        "h\x1b\n",
        "j\n\n",
        "j\nid\nfile",
    ] {
        assert!(run_terminal_menu(line.as_bytes(), io::sink(), never_start).is_err());
    }
    for line in [
        format!("j\n{}\nfile\n", "a".repeat(129)),
        format!("j\nid\n{}\n", "x".repeat(4097)),
    ] {
        assert!(run_terminal_menu(line.as_bytes(), io::sink(), never_start).is_err());
    }
    assert!(run_terminal_menu(&b"\xff\n"[..], io::sink(), never_start).is_err());
    assert!(run_terminal_menu(&b"h\n"[..], &mut [0u8; 0][..], never_start).is_err());
}

#[test]
fn redirected_menu_refuses_to_prompt_or_start() {
    let output = Command::new(BIN).output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("interactive terminal required")
    );
}

#[test]
fn repeated_menu_retries_and_cancels_twice_before_quit() {
    use std::io::Write;
    let (reader, mut keys) = io::pipe().unwrap();
    let mut replies = ["?", "J", "/quit", "J", "invalid", "/quit", "Q"].into_iter();
    let mut menus = 0;
    sessionctl::run_terminal_app(io::BufReader::new(reader), |line| {
        if line.starts_with("[H]") {
            menus += 1;
        }
        if line.ends_with('>') {
            writeln!(keys, "{}", replies.next().unwrap()).unwrap();
        }
    })
    .unwrap();
    assert_eq!(menus, 4);
    assert!(replies.next().is_none());
}

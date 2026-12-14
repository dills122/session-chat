use sessionctl::{ChatRole, SessionCtlError, run_terminal_menu};
use std::{io, process::Command};

const BIN: &str = env!("CARGO_BIN_EXE_sessionctl-chat");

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
            "sessionctl-chat join",
            "N0",
            "type /approve",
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
fn menu_dispatches_only_the_selected_role_and_preserves_spaces() {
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
    let mut output = Vec::new();
    let input = b"Join\r\nexample-id\r\n/my files/guest.v2\r\n";
    let result = run_terminal_menu(&input[..], &mut output, |role| {
        let ChatRole::Join(id, file) = role else {
            panic!("expected Join")
        };
        assert_eq!(id, "example-id");
        assert_eq!(file.to_str(), Some("/my files/guest.v2"));
        Err(SessionCtlError::Stage("test connection failure"))
    });
    assert_eq!(
        result,
        Err(SessionCtlError::Stage("test connection failure"))
    );
    let prompts = String::from_utf8(output).unwrap();
    assert!(prompts.contains("Host ID") && prompts.contains("invitation file"));
    assert!(!prompts.contains("example-id") && !prompts.contains("guest.v2"));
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

use std::process::Command;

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
            "/approve",
            "/status",
            "/quit",
        ] {
            assert!(help.contains(expected));
        }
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

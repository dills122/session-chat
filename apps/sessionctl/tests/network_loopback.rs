use session_crypto_hpke::{AwsLcInvitationJoinProtector, InvitationJoinProtector};
use std::{fs, path::Path, process::Command};

fn import(source: &Path, destination: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_sessionctl-net"))
        .arg("import")
        .arg(source)
        .arg(destination)
        .output()
        .unwrap()
}

#[test]
fn offline_invitation_import_is_private_and_never_overwrites() {
    let dir = test_private_dir::PrivateDir::new().unwrap();
    let download = dir.path().join("download (2).v2");
    let dest = dir.path().join("invitation.v2");
    let bytes = AwsLcInvitationJoinProtector::new()
        .generate_capability_invitation(1_900_000_000, 1_900_000_300)
        .unwrap()
        .invitation()
        .encode_canonical()
        .unwrap();
    fs::write(&download, &bytes).unwrap();
    let output = import(&download, &dest);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"invitation_import=complete\n");
    assert!(output.stderr.is_empty());
    assert!(fs::read(&dest).unwrap() == bytes);
    assert!(fs::read(&download).unwrap() == bytes);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::os::unix::fs::symlink(&download, dir.path().join("link")).unwrap();
        assert!(
            !import(&dir.path().join("link"), &dir.path().join("copy"))
                .status
                .success()
        );
    }
    // An invalid endpoint stops immediately after file validation, without N0 access.
    let preflight = |path: &Path| {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(sessionctl::run_network_join(
                "not-an-endpoint",
                path.to_owned(),
                dir.path().join("unused"),
            ))
    };
    #[cfg(windows)]
    assert_eq!(
        preflight(&download),
        Err(sessionctl::SessionCtlError::Stage(
            "Fast adapter handoff read"
        ))
    );
    assert_eq!(
        preflight(&dest),
        Err(sessionctl::SessionCtlError::Stage("network host identity"))
    );
    assert!(!dir.path().join("unused").exists());
    assert!(!import(&download, &download).status.success());
    fs::write(&dest, b"keep this file").unwrap();
    assert!(!import(&download, &dest).status.success());
    assert_eq!(fs::read(&dest).unwrap(), b"keep this file");
    let wrong_kind = Command::new(env!("CARGO_BIN_EXE_sessionctl-fast-adapter"))
        .args(["import", "auto"])
        .arg(&download)
        .arg(dir.path().join("authority"))
        .output()
        .unwrap();
    assert!(!wrong_kind.status.success());
    assert!(!dir.path().join("authority").exists());
}

#[test]
fn offline_invitation_import_rejects_bad_input_before_publication() {
    let dir = test_private_dir::PrivateDir::new().unwrap();
    let source = dir.path().join("input.v2");
    let dest = dir.path().join("destination.v2");
    for path in [dir.path(), Path::new("relative"), &source] {
        assert!(!import(path, &dest).status.success());
    }
    let mut tampered = AwsLcInvitationJoinProtector::new()
        .generate_capability_invitation(1_900_000_000, 1_900_000_300)
        .unwrap()
        .invitation()
        .encode_canonical()
        .unwrap();
    *tampered.last_mut().unwrap() ^= 1;
    let expired = AwsLcInvitationJoinProtector::new()
        .generate_capability_invitation(1_899_999_700, 1_900_000_000)
        .unwrap()
        .invitation()
        .encode_canonical()
        .unwrap();
    for bytes in [
        vec![],
        tampered,
        expired,
        vec![0; session_protocol::MAX_WIRE_OBJECT_BYTES + 1],
    ] {
        fs::write(&source, bytes).unwrap();
        let output = import(&source, &dest);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(
            !String::from_utf8(output.stderr)
                .unwrap()
                .contains("input.v2")
        );
        assert!(!dest.exists());
        assert!(!dir.path().join("destination.v2.partial").exists());
    }
}

#[test]
fn full_phase_one_flow_crosses_the_bounded_iroh_loopback_link() {
    let runtime = tokio::runtime::Runtime::new().expect("Tokio runtime");
    runtime
        .block_on(sessionctl::run_network_loopback_demo())
        .expect("full network loopback proof");
}

#[test]
fn network_command_rejects_incomplete_or_unknown_invocations() {
    for arguments in [vec!["host"], vec!["unknown", "/tmp/session-chat-unused"]] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_sessionctl-net"))
            .args(arguments)
            .output()
            .expect("run rejected network invocation");
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert_eq!(
            String::from_utf8(output.stderr).expect("UTF-8 stderr"),
            concat!(
                "usage: sessionctl-net host <absolute-new-state-dir> | ",
                "join <host-endpoint-id> <absolute-invitation-file> ",
                "<absolute-new-state-dir> | import <absolute-download> ",
                "<absolute-new-invitation-file>\n"
            )
        );
    }
}

#[test]
fn network_commands_reject_invalid_state_paths_before_public_endpoint_setup() {
    for arguments in [
        vec!["host", "relative-state-dir"],
        vec![
            "join",
            "not-an-endpoint-id",
            "/tmp/nonexistent-session-chat-invitation",
            "relative-state-dir",
        ],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_sessionctl-net"))
            .args(arguments)
            .output()
            .expect("run rejected network command");
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            String::from_utf8(output.stderr).expect("UTF-8 stderr"),
            "sessionctl-net: Fast network proof failed\n"
        );
    }
}

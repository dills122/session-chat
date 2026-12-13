#![forbid(unsafe_code)]

use sessionctl::ChatRole;
use std::{io::IsTerminal, path::Path, process::ExitCode};

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let result = match arguments.as_slice() {
        [mode, source, destination] if mode == "import" => {
            sessionctl::import_network_invitation(Path::new(source), Path::new(destination))
                .map(|()| println!("Invitation imported."))
        }
        [mode] if mode == "host" => chat(ChatRole::Host),
        [mode, id, file] if mode == "join" => chat(ChatRole::Join(
            id.to_str().unwrap_or_default(),
            Path::new(file),
        )),
        _ => {
            eprintln!(
                "Usage: sessionctl-chat host | import <absolute-download> <new-absolute-file> | join <host-id> <absolute-invitation-file>"
            );
            return ExitCode::from(2);
        }
    };
    if let Err(sessionctl::SessionCtlError::Stage(reason)) = result {
        eprintln!("Session ended ({reason}).");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn chat(role: ChatRole<'_>) -> Result<(), sessionctl::SessionCtlError> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err(sessionctl::SessionCtlError::Stage(
            "interactive terminal required",
        ));
    }
    println!(
        "Fast online lab. Peers and N0 services may see addresses, timing and traffic volume. Chat is visible in terminal scrollback."
    );
    sessionctl::run_terminal_chat(role, std::io::BufReader::new(std::io::stdin()), |line| {
        println!("{line}")
    })
}

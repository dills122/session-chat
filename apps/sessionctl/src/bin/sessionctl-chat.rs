#![forbid(unsafe_code)]

use sessionctl::ChatRole;
use std::{
    io::{self, IsTerminal},
    path::Path,
    process::ExitCode,
};

const NOTICE: &str = "Fast online lab. Peers and N0 services may see addresses, timing and traffic volume. Chat is visible in terminal scrollback.";
const HELP: &str = "Session Chat

  sessionctl-chat                            Choose Host, Import and join or Quit
  sessionctl-chat host                       Wait up to 5 minutes for a guest
  sessionctl-chat import <download> <file>   Make a new private copy offline
  sessionctl-chat join <host-id> <file>      Request approval from the host

In the menu, choose J to import a downloaded invitation and join in one step.
The direct join command requires an imported file. Use absolute paths.
Send the invitation and host ID over a trusted, confidential channel.
Compare codes separately. If they match and you trust the guest, type /approve
on the host within 60 seconds. Otherwise type /reject.
In chat, type a message, /help for commands, /status for time remaining or /quit to leave.";

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let result = match arguments.as_slice() {
        [] => chat(None),
        [mode] if mode == "--help" || mode == "-h" => {
            println!("{HELP}\n\n{NOTICE}");
            return ExitCode::SUCCESS;
        }
        [mode, source, destination] if mode == "import" => {
            sessionctl::import_network_invitation(Path::new(source), Path::new(destination))
                .map(|()| println!("Invitation imported."))
        }
        [mode] if mode == "host" => chat(Some(ChatRole::Host)),
        [mode, id, file] if mode == "join" => chat(Some(ChatRole::Join(
            id.to_str().unwrap_or_default(),
            Path::new(file),
        ))),
        _ => {
            eprintln!("Run sessionctl-chat --help for usage.");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(sessionctl::SessionCtlError::Stage("join declined")) => {
            println!("Join declined.");
            ExitCode::SUCCESS
        }
        Err(sessionctl::SessionCtlError::Stage(reason)) => {
            eprintln!("Session ended ({reason}).");
            if matches!(
                reason,
                "host unavailable"
                    | "peer disconnected"
                    | "idle timeout or disconnect"
                    | "session expired"
                    | "connection closed before approval completed. Check the host terminal"
            ) {
                eprintln!("To chat again, start a new session with a fresh invitation.");
            }
            ExitCode::FAILURE
        }
    }
}

fn chat(role: Option<ChatRole<'_>>) -> Result<(), sessionctl::SessionCtlError> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(sessionctl::SessionCtlError::Stage(
            "interactive terminal required",
        ));
    }
    println!("Session Chat\n{NOTICE}");
    if let Some(role) = role {
        return start(role);
    }
    sessionctl::run_terminal_app(io::BufReader::new(io::stdin()), |line| println!("{line}"))
}

fn start(role: ChatRole<'_>) -> Result<(), sessionctl::SessionCtlError> {
    sessionctl::run_terminal_chat(role, io::BufReader::new(io::stdin()), |line| {
        println!("{line}")
    })
}

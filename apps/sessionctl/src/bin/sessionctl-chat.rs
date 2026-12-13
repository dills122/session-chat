#![forbid(unsafe_code)]

use sessionctl::ChatRole;
use std::{
    io::{self, BufRead, IsTerminal, Read, Write},
    path::Path,
    process::ExitCode,
};

const NOTICE: &str = "Fast online lab. Peers and N0 services may see addresses, timing and traffic volume. Chat is visible in terminal scrollback.";
const HELP: &str = "Session Chat

  sessionctl-chat                            Choose Host, Join or Quit
  sessionctl-chat host                       Wait up to 5 minutes for a guest
  sessionctl-chat import <download> <file>   Make a new private copy offline
  sessionctl-chat join <host-id> <file>      Request approval from the host

Use absolute paths. Send the invitation and host ID over a trusted, confidential channel.
Compare the code separately. The host has 60 seconds to /approve CODE or /reject.
In chat, type a message, /status for time remaining or /quit to leave.";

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
    if let Err(sessionctl::SessionCtlError::Stage(reason)) = result {
        eprintln!("Session ended ({reason}).");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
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
    let choice = menu(io::stdin().lock(), io::stdout().lock()).map_err(|_| {
        sessionctl::SessionCtlError::Stage(
            "invalid or incomplete selection. Run sessionctl-chat --help",
        )
    })?;
    match choice {
        Choice::Host => start(ChatRole::Host),
        Choice::Join(id, file) => start(ChatRole::Join(&id, Path::new(&file))),
        Choice::Quit => Ok(()),
    }
}

fn start(role: ChatRole<'_>) -> Result<(), sessionctl::SessionCtlError> {
    sessionctl::run_terminal_chat(role, io::BufReader::new(io::stdin()), |line| {
        println!("{line}")
    })
}

enum Choice {
    Host,
    Join(String, String),
    Quit,
}

fn menu(mut input: impl BufRead, mut output: impl Write) -> io::Result<Choice> {
    let mut prompt = |label: &str, limit: u64| -> io::Result<String> {
        write!(output, "{label} ")?;
        output.flush()?;
        let mut line = String::new();
        input.by_ref().take(limit + 2).read_line(&mut line)?;
        let line = line.strip_suffix('\n').ok_or(io::ErrorKind::InvalidInput)?;
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() || line.len() as u64 > limit || line.chars().any(char::is_control)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(line.to_owned())
    };
    match prompt("[H] Host   [J] Join   [Q] Quit  >", 8)?
        .to_ascii_lowercase()
        .as_str()
    {
        "h" | "host" => Ok(Choice::Host),
        "j" | "join" => {
            let host = prompt("Host ID >", 128)?;
            let file = prompt(
                "Absolute path to the imported invitation file (no quotes) >",
                4096,
            )?;
            Ok(Choice::Join(host, file))
        }
        "q" | "quit" => Ok(Choice::Quit),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_accepts_explicit_choices_and_preserves_spaces_without_echoing_answers() {
        assert!(matches!(menu(&b"H\n"[..], io::sink()), Ok(Choice::Host)));
        assert!(matches!(
            menu(&b"quit\r\n"[..], io::sink()),
            Ok(Choice::Quit)
        ));
        let mut output = Vec::new();
        let input = b"Join\r\nexample-id\r\n/my files/guest.v2\r\n";
        assert!(matches!(menu(&input[..], &mut output),
            Ok(Choice::Join(id, file)) if id == "example-id" && file == "/my files/guest.v2"));
        let prompts = String::from_utf8(output).unwrap();
        assert!(!prompts.contains("example-id") && !prompts.contains("guest.v2"));
    }

    #[test]
    fn menu_rejects_bad_or_unfinished_input_without_defaulting_to_host() {
        for line in [
            "",
            "\n",
            "host",
            "unknown\n",
            "h\x1b\n",
            "j\n\n",
            "j\nid\nfile",
        ] {
            assert!(menu(line.as_bytes(), io::sink()).is_err());
        }
        for line in [
            format!("j\n{}\nfile\n", "a".repeat(129)),
            format!("j\nid\n{}\n", "x".repeat(4097)),
        ] {
            assert!(menu(line.as_bytes(), io::sink()).is_err());
        }
    }
}

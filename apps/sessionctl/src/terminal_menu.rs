//! Offline startup prompts for the interactive terminal.

use crate::{ChatRole, SessionCtlError};
use std::io::{self, BufRead, Read, Write};
use std::path::Path;

/// Read one explicit role selection and dispatch it to the caller.
/// The caller must check for a trusted terminal before prompting. The menu
/// releases both streams before dispatch so chat can acquire the terminal.
/// Choosing Quit or entering invalid input never invokes the callback.
pub fn run_terminal_menu(
    input: impl BufRead,
    output: impl Write,
    start: impl FnOnce(ChatRole<'_>) -> Result<(), SessionCtlError>,
) -> Result<(), SessionCtlError> {
    let choice = menu(input, output).map_err(|_| {
        SessionCtlError::Stage("invalid or incomplete selection. Run sessionctl-chat --help")
    })?;
    match choice {
        Choice::Host => start(ChatRole::Host),
        Choice::Join(id, file) => start(ChatRole::Join(&id, Path::new(&file))),
        Choice::Quit => Ok(()),
    }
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

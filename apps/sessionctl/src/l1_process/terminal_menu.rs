//! Offline startup prompts for the interactive terminal.

use super::resources::{ProcessRoot, direct_invitation_path};
use crate::{ChatRole, SessionCtlError, StageResult, import_network_invitation, stage};
use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use transport_iroh::FastEndpointId;

const ATTEMPTS: usize = 3;
pub(super) const INVALID_SELECTION: &str =
    "invalid or incomplete selection. Run sessionctl-chat --help";

/// Read one explicit role selection and dispatch it to the caller.
/// The caller must check for a trusted terminal before prompting. The menu
/// releases both streams before dispatch so chat can acquire the terminal.
/// Choosing Quit or entering invalid input never invokes the callback.
pub fn run_terminal_menu(
    mut input: impl BufRead,
    mut output: impl Write,
    start: impl FnOnce(ChatRole<'_>) -> Result<(), SessionCtlError>,
) -> Result<(), SessionCtlError> {
    let choice = menu(|label, limit| {
        write!(output, "{label} ")?;
        output.flush()?;
        let mut line = String::new();
        input.by_ref().take(limit + 2).read_line(&mut line)?;
        let line = line.strip_suffix('\n').ok_or(io::ErrorKind::InvalidInput)?;
        let line = line.strip_suffix('\r').unwrap_or(line);
        Ok(line.to_owned())
    })?;
    drop((input, output));
    choice.dispatch(start)
}

pub(super) enum Choice {
    Host,
    Join(String, ProcessRoot),
    Cancel,
    Quit,
}

impl Choice {
    pub(super) fn dispatch(
        self,
        start: impl FnOnce(ChatRole<'_>) -> Result<(), SessionCtlError>,
    ) -> Result<(), SessionCtlError> {
        match self {
            Self::Host => start(ChatRole::Host),
            Self::Join(id, mut root) => {
                let path = direct_invitation_path(root.path());
                let result = start(ChatRole::Join(&id, &path));
                root.cleanup()?;
                result
            }
            Self::Cancel | Self::Quit => Ok(()),
        }
    }
}

pub(super) fn menu(
    mut read: impl FnMut(&str, u64) -> io::Result<String>,
) -> Result<Choice, SessionCtlError> {
    let mut prompt = |label: &str, limit: u64| -> io::Result<String> {
        let line = read(label, limit)?;
        if line.len() as u64 > limit || line.chars().any(char::is_control) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(line)
    };
    match prompt("[H] Host   [J] Import and join   [Q] Quit  >", 8)
        .at_stage(INVALID_SELECTION)?
        .to_ascii_lowercase()
        .as_str()
    {
        "h" | "host" => Ok(Choice::Host),
        "j" | "join" => {
            let mut host_prompt = "Host ID (or /quit) >";
            let mut host = None;
            for _ in 0..ATTEMPTS {
                let id = prompt(host_prompt, 128).at_stage(INVALID_SELECTION)?;
                if id == "/quit" {
                    return Ok(Choice::Cancel);
                }
                if FastEndpointId::parse(&id).is_ok() {
                    host = Some(id);
                    break;
                }
                host_prompt = "Invalid host ID. Try again or type /quit >";
            }
            let host = host.ok_or_else(|| stage("invalid host ID"))?;
            let mut file_prompt = "Full path to the downloaded invitation file (or /quit) >";
            for _ in 0..ATTEMPTS {
                let file = prompt(file_prompt, 4096).at_stage(INVALID_SELECTION)?;
                if file == "/quit" {
                    return Ok(Choice::Cancel);
                }
                // Windows Copy as path encloses the full path in quotes.
                let path = file
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(&file);
                let mut root = ProcessRoot::new()?;
                if import_network_invitation(Path::new(path), &direct_invitation_path(root.path()))
                    .is_ok()
                {
                    return Ok(Choice::Join(host, root));
                }
                root.cleanup()?;
                file_prompt =
                    "Could not import. Check the full chat invitation path or type /quit >";
            }
            Err(stage("unable to import chat invitation"))
        }
        "q" | "quit" => Ok(Choice::Quit),
        _ => Err(stage(INVALID_SELECTION)),
    }
}

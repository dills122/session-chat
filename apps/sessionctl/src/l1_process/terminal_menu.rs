//! Offline startup prompts for the interactive terminal.

use super::resources::{ProcessRoot, direct_invitation_path};
use crate::{ChatRole, SessionCtlError, StageResult, import_chat_invitation, stage};
use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use transport_iroh::FastEndpointId;

const ATTEMPTS: usize = 3;
const REVIEW: &str = "Invitation checked offline. The sender is unverified.
Fast can expose addresses and timing to peers and N0 services.
If you trust the sender, type /join to connect. Otherwise press Enter to cancel.";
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

/// Verify a signed single-file invitation offline and ask before connecting.
/// The caller must check for a trusted terminal and display the network notice.
/// A missing or unrecognized answer cancels the request.
pub fn run_terminal_open(
    source: &Path,
    input: impl BufRead,
    mut output: impl Write,
    start: impl FnOnce(ChatRole<'_>) -> Result<(), SessionCtlError>,
) -> Result<(), SessionCtlError> {
    let choice = import_choice(source, None)?.ok_or_else(|| {
        stage("cannot open invitation. Use the full path to an RC7 or newer chat file")
    })?;
    choice.dispatch(|role| {
        writeln!(output, "{REVIEW}")
            .and_then(|()| output.flush())
            .at_stage("terminal output")?;
        let mut answer = zeroize::Zeroizing::new(Vec::new());
        input
            .take(7)
            .read_until(b'\n', &mut answer)
            .at_stage("terminal input")?;
        if !matches!(answer.as_slice(), b"/join\n" | b"/join\r\n") {
            writeln!(output, "Cancelled.").at_stage("terminal output")?;
            return Ok(());
        }
        drop(output);
        start(role)
    })
}

fn import_choice(
    path: &Path,
    legacy_id: Option<FastEndpointId>,
) -> Result<Option<Choice>, SessionCtlError> {
    let mut root = ProcessRoot::new()?;
    if let Ok(bound) = import_chat_invitation(path, &direct_invitation_path(root.path()))
        && let Some(host) = bound.or(legacy_id)
        && legacy_id.is_none_or(|id| id == host)
    {
        return Ok(Some(Choice::Join(host.as_text(), root)));
    }
    root.cleanup()?;
    Ok(None)
}

pub(super) enum Choice {
    Host,
    Join(String, ProcessRoot),
    Cancel,
    Quit,
}

impl Choice {
    pub(super) fn cancel(self) -> Result<(), SessionCtlError> {
        if let Self::Join(_, mut root) = self {
            root.cleanup()?;
        }
        Ok(())
    }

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
            let mut label = "Invitation file path or RC6 host ID (or /quit) >";
            let mut legacy_id = None;
            let mut attempts = ATTEMPTS;
            while attempts > 0 {
                attempts -= 1;
                let file = prompt(label, 4096).at_stage(INVALID_SELECTION)?;
                if file == "/quit" {
                    return Ok(Choice::Cancel);
                }
                if legacy_id.is_none()
                    && let Ok(id) = FastEndpointId::parse(&file)
                {
                    legacy_id = Some(id);
                    attempts = ATTEMPTS;
                    label = "Full path to the downloaded invitation file (or /quit) >";
                    continue;
                }
                // Windows Copy as path encloses the full path in quotes.
                let path = file
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(&file);
                if let Some(choice) = import_choice(Path::new(path), legacy_id)? {
                    let answer = prompt(REVIEW, 4096);
                    if matches!(answer.as_deref(), Ok("/join")) {
                        return Ok(choice);
                    }
                    choice.cancel()?;
                    answer.at_stage(INVALID_SELECTION)?;
                    return Ok(Choice::Cancel);
                }
                label = if legacy_id.is_some() {
                    "Could not import. Check the full chat invitation path or type /quit >"
                } else {
                    "Invalid invitation or host ID. Try again or type /quit >"
                };
            }
            Err(stage("unable to import chat invitation"))
        }
        "q" | "quit" => Ok(Choice::Quit),
        _ => Err(stage(INVALID_SELECTION)),
    }
}

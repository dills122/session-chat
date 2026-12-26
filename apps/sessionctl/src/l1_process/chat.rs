//! Single-use two-party terminal session over the explicit Fast link.

// Test-only, so it stays outside `src` and out of production coverage.
#[cfg(test)]
#[path = "../../tests/unit/approval_history.rs"]
mod approval_history;
mod reveal;
mod route;

use super::chat_invitation::prepare_join;
use super::ipc::{IpcFrame, read_bounded_regular_file};
use super::resources::{ProcessRoot, direct_invitation_path, relay_in};
use super::roles::{init_host, join_guest, resume_host};
use super::terminal_menu::{Choice, INVALID_SELECTION, menu};
use super::{MAX_IPC_FRAME_BYTES, NETWORK_OPERATION_WAIT as IO_WAIT, OPERATOR_HANDOFF_WAIT};
use crate::{MAILBOX_EXPIRES_AT, SessionCtlError, StageResult, random_nonzero, stage};
use route::{N0, NO_ROUTE, PublicFast, Reach, RoutePolicy};
use session_admission::{ApprovalReview, ReviewedDecision};
use session_crypto::{MessageEvent, MessageSession, ProtectedMessage};
use session_protocol::OpaqueEnvelope;
use std::{
    io::{BufRead, Read},
    path::Path,
    time::Duration,
};
use tokio::{
    runtime::{Handle, Runtime},
    sync::mpsc,
    time::{Instant, timeout},
};
use transport_iroh::{
    FastEndpointAddress, FastEndpointId, IrohFastEndpoint, IrohFastError, IrohFastLink,
    MAX_FAST_OPERATION_DURATION,
};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"SCCHAT01";
const FRAME_LIMIT: usize = MAX_IPC_FRAME_BYTES + MAGIC.len();
const REPLACE_INVITATION: &str = "replace waiting invitation";
const APPROVAL_WAIT: Duration = Duration::from_secs(60);
const SESSION_LIMIT: Duration = Duration::from_secs(30 * 60);
const CLOSE_WAIT: Duration = Duration::from_secs(5);
const MAX_TEXT: usize = 1024;
const MAX_INPUT_LINE: usize = 4096;
const READY: &[u8] = b"ready";
const CLOSE: &[u8] = b"close";
const TEXT: &[u8] = b"text:";

type Result<T> = std::result::Result<T, SessionCtlError>;
type Reveal<'a> = Option<&'a mut dyn FnMut(&Path)>;

// Input is read on a separate thread. A line completed in one phase must
// never become approval or an outgoing message in the next phase.
struct InputLine {
    completed: Instant,
    text: Zeroizing<String>,
}

impl InputLine {
    fn since(&self, prompt: Instant) -> Option<&str> {
        (self.completed >= prompt).then_some(self.text.as_str())
    }
}

struct Terminal<'a> {
    input: mpsc::Receiver<InputLine>,
    show: &'a mut dyn FnMut(&str),
}

/// Explicit public Fast roles and relay-free in-process test counterparts.
pub enum ChatRole<'a> {
    /// Host over public N0.
    Host,
    /// Join a public host using its endpoint ID and a private invitation file.
    Join(&'a str, &'a Path),
    /// Host on loopback and return the address through a one-shot channel.
    LoopbackHost(tokio::sync::oneshot::Sender<FastEndpointAddress>),
    /// Connect over loopback with a separately transferred invitation.
    LoopbackJoin(FastEndpointAddress, &'a Path),
}

/// Runs one disposable terminal session on a blocking thread. The caller owns
/// the trusted terminal. Display output includes sensitive chat text.
pub fn run_terminal_chat(
    role: ChatRole<'_>,
    reader: impl BufRead + Send + 'static,
    mut show: impl FnMut(&str),
) -> Result<()> {
    let mut ui = Terminal {
        input: input_reader(reader, false)?,
        show: &mut show,
    };
    session(role, &mut ui, None)
}

/// Drive a trusted terminal until the user quits the menu. Each selection
/// owns a new endpoint, invitation, temporary root and chat state.
pub fn run_terminal_app(
    reader: impl BufRead + Send + 'static,
    mut show: impl FnMut(&str),
) -> Result<()> {
    let mut ui = Terminal {
        input: input_reader(reader, true)?,
        show: &mut show,
    };
    app(&mut ui, |role, ui| {
        session(role, ui, Some(&mut reveal::request))
    })
}

/// Exercise the host menu on loopback. Record file selections without
/// launching desktop programs. Guest connections to public hosts are disabled.
pub fn run_terminal_loopback_host_app(
    reader: impl BufRead + Send + 'static,
    mut show: impl FnMut(&str),
    record: impl FnOnce(std::process::Command) + Clone + Send + 'static,
) -> Result<()> {
    let mut ui = Terminal {
        input: input_reader(reader, true)?,
        show: &mut show,
    };
    app(&mut ui, |role, ui| {
        if !matches!(role, ChatRole::Host) {
            return Err(stage("loopback host only"));
        }
        let (address, _endpoint) = tokio::sync::oneshot::channel();
        let mut inspect = |path: &Path| {
            if let Some(worker) = reveal::spawn(path, record.clone()) {
                let _ = worker.join();
            }
        };
        session(ChatRole::LoopbackHost(address), ui, Some(&mut inspect))
    })
}

fn app(
    ui: &mut Terminal<'_>,
    mut start: impl FnMut(ChatRole<'_>, &mut Terminal<'_>) -> Result<()>,
) -> Result<()> {
    (ui.show)("After each session, you return to this menu. Q exits the app.");
    loop {
        let choice = menu(|label, _| {
            let prompt = Instant::now();
            (ui.show)(label);
            while let Some(line) = ui.input.blocking_recv() {
                if let Some(value) = line.since(prompt) {
                    return Ok(value.to_owned());
                }
            }
            Err(std::io::ErrorKind::UnexpectedEof.into())
        });
        let choice = match choice {
            Ok(Choice::Quit) => return Ok(()),
            Err(SessionCtlError::Stage(INVALID_SELECTION)) if ui.input.is_closed() => return Ok(()),
            Err(SessionCtlError::Stage(
                INVALID_SELECTION | "invalid host ID" | "unable to import chat invitation",
            )) => {
                (ui.show)("Could not start. Choose H, J or Q.");
                continue;
            }
            other => other?,
        };
        if ui.input.is_closed() {
            return choice.cancel();
        }
        // Only resume for known session outcomes. Cleanup failures are fatal.
        let mut outcome = choice.dispatch(|role| start(role, ui));
        while matches!(outcome, Err(SessionCtlError::Stage(REPLACE_INVITATION))) {
            if ui.input.is_closed() {
                return Ok(());
            }
            outcome = start(ChatRole::Host, ui);
        }
        match outcome {
            Ok(()) => {}
            Err(SessionCtlError::Stage("join declined")) => (ui.show)("Join declined."),
            Err(SessionCtlError::Stage(NO_ROUTE)) => {
                (ui.show)(
                    "No permitted route. This attempt made no connection. Earlier attempts may already have made contact.",
                );
            }
            Err(SessionCtlError::Stage(
                reason @ ("hosting cancelled"
                | "join cancelled"
                | "invitation timed out"
                | "no valid join request"
                | "timed out waiting for the host's response"
                | "connection closed before approval completed. Check the host terminal"
                | "idle timeout or disconnect"
                | "session expired"
                | "close timed out"
                | "disconnect during close"
                | "peer disconnected"
                | "Fast offline"
                | "host unavailable"),
            )) => {
                (ui.show)(&format!("Session ended ({reason})."));
                if !matches!(reason, "hosting cancelled" | "join cancelled") {
                    (ui.show)("To chat again, start a new session with a fresh invitation.");
                }
            }
            Err(error) => return Err(error),
        }
    }
}

fn session(role: ChatRole<'_>, ui: &mut Terminal<'_>, reveal: Reveal<'_>) -> Result<()> {
    session_on(&RoutePolicy::explicit_fast(), &N0, role, ui, reveal)
}

fn session_on(
    policy: &RoutePolicy,
    network: &impl PublicFast,
    role: ChatRole<'_>,
    ui: &mut Terminal<'_>,
    reveal: Reveal<'_>,
) -> Result<()> {
    let mut root = ProcessRoot::new()?;
    let result = run_role(policy, network, role, ui, root.path(), reveal);
    root.cleanup()?;
    result
}

fn run_role(
    policy: &RoutePolicy,
    network: &impl PublicFast,
    role: ChatRole<'_>,
    ui: &mut Terminal<'_>,
    root: &Path,
    reveal: Reveal<'_>,
) -> Result<()> {
    match &role {
        ChatRole::Join(id, path) => prepare_join(
            path,
            &direct_invitation_path(root),
            FastEndpointId::parse(id).at_stage("invalid host ID")?,
        )?,
        ChatRole::LoopbackJoin(address, path) => {
            prepare_join(path, &direct_invitation_path(root), address.id())?
        }
        _ => {}
    }
    // Local checks above make no contact. Nothing below runs without a permit.
    let permit = policy.permit(match role {
        ChatRole::Host | ChatRole::Join(..) => Reach::PublicN0,
        ChatRole::LoopbackHost(_) | ChatRole::LoopbackJoin(..) => Reach::Loopback,
    })?;
    let runtime = Runtime::new().at_stage("runtime")?;
    let rt = runtime.handle();
    let public = || {
        let endpoint = rt
            .block_on(network.bind(&permit))
            .at_stage("Fast endpoint")?;
        rt.block_on(network.online(&endpoint))
            .at_stage("Fast offline")?;
        Ok::<_, SessionCtlError>(endpoint)
    };
    let local = || {
        rt.block_on(IrohFastEndpoint::bind_loopback())
            .at_stage("loopback endpoint")
    };
    match role {
        ChatRole::Host => host_session(rt, root, public()?, ui, reveal),
        ChatRole::Join(id, _) => {
            let id = FastEndpointId::parse(id).at_stage("invalid host ID")?;
            let link = rt
                .block_on(network.connect(public()?, id))
                .at_stage("host unavailable")?;
            guest_session(rt, root, link, ui)
        }
        ChatRole::LoopbackHost(address) => {
            let endpoint = local()?;
            address
                .send(endpoint.address())
                .at_stage("loopback address")?;
            host_session(rt, root, endpoint, ui, reveal)
        }
        ChatRole::LoopbackJoin(address, _) => {
            let link = rt
                .block_on(local()?.connect_address(address, IO_WAIT, FRAME_LIMIT))
                .at_stage("loopback connection")?;
            guest_session(rt, root, link, ui)
        }
    }
}

fn input_reader(
    reader: impl BufRead + Send + 'static,
    repeat: bool,
) -> Result<mpsc::Receiver<InputLine>> {
    let (tx, input) = mpsc::channel(4);
    // One owner for the whole app. A blocked read must never hold a
    // session open or race another reader for the next menu command.
    std::thread::Builder::new()
        .spawn(move || read_lines(reader, tx, repeat))
        .at_stage("terminal input")?;
    Ok(input)
}

fn read_lines(mut reader: impl BufRead, tx: mpsc::Sender<InputLine>, repeat: bool) {
    loop {
        let mut line = Zeroizing::new(String::with_capacity(MAX_INPUT_LINE + 2));
        // Include room for CRLF. Never reinterpret a long line's tail as a command.
        if reader
            .by_ref()
            .take((MAX_INPUT_LINE + 2) as u64)
            .read_line(&mut line)
            .is_err()
            || !line.ends_with('\n')
        {
            return;
        }
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
        let input = InputLine {
            completed: Instant::now(),
            text: line,
        };
        // Never block with a backlog of un-timestamped input across
        // sessions. Stop on overflow rather than replaying pasted commands.
        if input.text.len() > MAX_INPUT_LINE {
            return;
        }
        let sent = if repeat {
            tx.try_send(input).is_ok()
        } else {
            tx.blocking_send(input).is_ok()
        };
        if !sent {
            return;
        }
    }
}

// Keep oversized input fail-closed during handoff and approval.
async fn session_line(input: &mut mpsc::Receiver<InputLine>) -> Option<InputLine> {
    input
        .recv()
        .await
        .filter(|line| line.text.len() <= MAX_TEXT)
}

fn code(reference: &[u8; 32]) -> String {
    reference[..6].iter().map(|b| format!("{b:02x}")).collect()
}

fn verification(code: &str) -> String {
    format!(
        "Compare {code} separately. This code identifies the request. The host checks possession of the invitation. Guest identity is unverified."
    )
}

// The prompt owns the one live review. It shows that request and answers it, so
// no caller can attach this decision to another request.
fn approve(
    rt: &Handle,
    ui: &mut Terminal<'_>,
    review: ApprovalReview,
    wait: Duration,
) -> ReviewedDecision {
    let code = code(review.context().key_package_reference());
    let mut prompt = Instant::now();
    let deadline = prompt + wait;
    (ui.show)(&format!(
        "Join request. Compare {code} with your guest separately. Identity is unverified. Type /verify to review this request.\nType /approve within 60s if the codes match and you trust the guest. No need to retype the code.\nOtherwise type /reject."
    ));
    let reason = loop {
        let response = rt.block_on(async {
            tokio::time::timeout_at(deadline, session_line(&mut ui.input)).await
        });
        let line = match response {
            Err(_) => break "Approval timed out.",
            Ok(None) => break "Terminal input ended during approval.",
            Ok(Some(_)) if Instant::now() >= deadline => break "Approval timed out.",
            Ok(Some(line)) => line,
        };
        let Some(text) = line.since(prompt) else {
            break "Input arrived before the approval prompt.";
        };
        match text {
            "/approve" => return review.approve(),
            "/reject" | "/quit" => return review.reject(),
            _ => {
                if let Some(supplied) = text.strip_prefix("/approve ")
                    && !supplied.trim().is_empty()
                {
                    if supplied == code {
                        return review.approve();
                    }
                    break "Approval code did not match.";
                }
                // Require fresh input on retry, but never restart the deadline.
                prompt = Instant::now();
                if text == "/verify" {
                    let seconds = deadline.saturating_duration_since(prompt).as_secs();
                    (ui.show)(&format!(
                        "{}\n{seconds}s left. Type /approve or /reject.",
                        verification(&code)
                    ));
                } else {
                    (ui.show)("Type /approve or /reject.");
                }
            }
        }
    };
    (ui.show)(reason);
    review.reject()
}

async fn accept(
    endpoint: &IrohFastEndpoint,
    validate: &dyn Fn(&[u8]) -> bool,
    deadline: Instant,
) -> Result<(IrohFastLink, Vec<u8>)> {
    let first = Duration::from_secs(2);
    for _ in 0..32 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let Ok(mut link) = endpoint
            .accept_candidate(None, remaining, first, FRAME_LIMIT)
            .await
        else {
            continue;
        };
        if let Ok(frame) = link.receive_frame(first).await
            && let Some(join) = frame.strip_prefix(MAGIC)
            && validate(join)
        {
            return Ok((link, join.to_vec()));
        }
        link.reject();
    }
    Err(stage("no valid join request"))
}

fn with_host_invitation<T>(
    root: &Path,
    bytes: &[u8],
    receive: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    #[cfg(windows)]
    {
        let temp = root.parent().ok_or_else(|| stage("invitation folder"))?;
        crate::handoff::with_chat_invitation(temp, bytes, receive)
    }
    #[cfg(not(windows))]
    {
        let path = direct_invitation_path(root);
        crate::handoff::publish_invitation(&path, bytes)?;
        receive(&path)
    }
}

fn host_session(
    rt: &Handle,
    root: &Path,
    endpoint: IrohFastEndpoint,
    ui: &mut Terminal<'_>,
    mut reveal: Reveal<'_>,
) -> Result<()> {
    let from_menu = reveal.is_some();
    let mut accepted = None;
    let state = init_host(
        root,
        Some(endpoint.id()),
        ui,
        |ui, invitation, validate| with_host_invitation(root, invitation, |path| {
            let commands = if from_menu { "\nType /new to replace this invitation. Type /show to find the file in your file manager." } else { "" };
            let prompt = Instant::now();
            (ui.show)(&format!(
                "Host ID: {}\nInvitation: {}\nShare only the file over an authenticated confidential channel. Waiting up to 5 minutes for a guest. Type /invite for the path and time left or /quit to cancel.{commands}",
                endpoint.id().as_text(),
                path.display()
            ));
            let (link, bytes) = rt.block_on(async {
                // Keep the same handoff deadline and candidate budget across keystrokes.
                let deadline = Instant::now() + OPERATOR_HANDOFF_WAIT;
                let guest = tokio::time::timeout_at(deadline, accept(&endpoint, validate, deadline));
                tokio::pin!(guest);
                loop {
                    tokio::select! {
                        biased;
                        result = &mut guest => break result.at_stage("invitation timed out")?,
                        line = session_line(&mut ui.input) => match line {
                            Some(line) if from_menu && line.since(prompt).is_none() => continue,
                            Some(line) if from_menu && line.text.as_str() == "/new" =>
                                return Err(stage(REPLACE_INVITATION)),
                            Some(line) if line.text.as_str() == "/invite"
                                || (from_menu && line.text.as_str() == "/show") => {
                                if line.text.as_str() == "/show" && let Some(reveal) = &mut reveal {
                                    reveal(path);
                                }
                                let seconds = deadline.saturating_duration_since(Instant::now()).as_secs();
                                (ui.show)(&format!("Invitation: {}\n{seconds}s left to request access.", path.display()));
                            }
                            Some(line) if line.text.as_str() != "/quit" =>
                                (ui.show)("Still waiting for a guest. Input discarded. Type /quit to cancel."),
                            _ => return Err(stage("hosting cancelled")),
                        }
                    }
                }
            })?;
            accepted = Some(link);
            Ok(bytes)
        }),
        |ui, review| approve(rt, ui, review, APPROVAL_WAIT),
    ).inspect_err(|_| {
        if let Some(link) = accepted.take() {
            let _ = rt.block_on(link.abort(CLOSE_WAIT));
        }
    })?;
    let mut link = accepted.ok_or_else(|| stage("missing peer"))?;
    let mut group = resume_host(root, state)?;
    let welcome = read_bounded_regular_file(&relay_in(root, 2), MAX_IPC_FRAME_BYTES)?;
    rt.block_on(async {
        link.send_frame(&[MAGIC, &welcome].concat(), IO_WAIT)
            .await
            .at_stage("sending welcome")?;
        if receive(&mut group, &mut link).await?.as_slice() != READY {
            return Err(stage("guest confirmation"));
        }
        chat(&mut group, link, ui).await
    })
}

fn guest_session(
    rt: &Handle,
    root: &Path,
    mut link: IrohFastLink,
    ui: &mut Terminal<'_>,
) -> Result<()> {
    let mut group = join_guest(root, &mut |request: IpcFrame, reference| {
        rt.block_on(async {
            link.send_frame(&[MAGIC, &request.encode()?].concat(), IO_WAIT)
                .await
                .at_stage("sending join request")?;
            let code = code(reference);
            (ui.show)(&format!("Compare {code} with your host separately. Waiting for the host to approve. Type /verify to review this request or /quit to cancel."));
            // Keep one receive and deadline alive. Restarting a partially read
            // frame after a keystroke would poison the ordered link.
            let welcome = link.receive_frame(APPROVAL_WAIT + IO_WAIT);
            tokio::pin!(welcome);
            let frame = loop {
                tokio::select! {
                    frame = &mut welcome => break frame.map_err(|error| match error {
                        IrohFastError::DeadlineExceeded => stage("timed out waiting for the host's response"),
                        IrohFastError::ConnectionUnavailable => stage("connection closed before approval completed. Check the host terminal"),
                        _ => stage("invalid or incomplete host response"),
                    })?,
                    line = session_line(&mut ui.input) => match line {
                        Some(line) if line.text.as_str() == "/verify" =>
                            (ui.show)(&verification(&code)),
                        Some(line) if line.text.as_str() != "/quit" =>
                            (ui.show)("Still waiting for the host. Input discarded. Type /quit to cancel."),
                        _ => return Err(stage("join cancelled")),
                    }
                }
            };
            Ok(frame.strip_prefix(MAGIC)
                .ok_or_else(|| stage("wrong client"))?
                .to_vec())
        })
    })?;
    rt.block_on(async {
        send(&mut group, &mut link, READY).await?;
        chat(&mut group, link, ui).await
    })
}

async fn send(
    group: &mut impl MessageSession,
    link: &mut IrohFastLink,
    payload: &[u8],
) -> Result<()> {
    let protected = group
        .protect_application_message(payload)
        .at_stage("message protection")?;
    let envelope = OpaqueEnvelope::new(
        random_nonzero()?,
        MAILBOX_EXPIRES_AT,
        protected.into_bytes(),
    )
    .at_stage("message envelope")?
    .encode_canonical()
    .at_stage("message encoding")?;
    link.send_frame(&envelope, IO_WAIT)
        .await
        .at_stage("peer disconnected")
}

async fn receive(
    group: &mut impl MessageSession,
    link: &mut IrohFastLink,
) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = link
        .receive_frame_bounded(IO_WAIT, session_protocol::MAX_WIRE_OBJECT_BYTES)
        .await
        .at_stage("peer disconnected")?;
    let envelope = OpaqueEnvelope::decode_canonical(&bytes).at_stage("invalid envelope")?;
    let message =
        ProtectedMessage::from_bytes(envelope.ciphertext()).at_stage("invalid message")?;
    match group
        .process_protected_message(message)
        .at_stage("invalid peer message")?
    {
        MessageEvent::Application(data) => Ok(Zeroizing::new(data.into_bytes())),
        _ => Err(stage("unexpected membership change")),
    }
}

fn valid_text(line: &str) -> bool {
    !line.trim().is_empty() && line.len() <= MAX_TEXT && !line.chars().any(|c| c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

fn peer_text(payload: &[u8]) -> Result<&str> {
    payload
        .strip_prefix(TEXT)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .filter(|s| valid_text(s))
        .ok_or_else(|| stage("invalid peer text"))
}

fn chat_input(line: Option<&InputLine>, connected: Instant) -> Option<&str> {
    match line {
        None => Some("/quit"),
        Some(line) if line.text.as_str() == "/quit" => Some("/quit"),
        Some(line) => line.since(connected),
    }
}

fn show_peer(ui: &mut Terminal<'_>, payload: &[u8]) -> Result<()> {
    let line = Zeroizing::new(format!("Peer: {}", peer_text(payload)?));
    (ui.show)(&line);
    Ok(())
}

enum ChatEvent<T> {
    Peer(T),
    Local(Option<InputLine>),
}

async fn next_chat_event<T>(
    ready: impl Future<Output = T>,
    idle_limit: Duration,
    session_end: Instant,
    ui: &mut Terminal<'_>,
) -> ChatEvent<T> {
    // A rejected paste must not restart the peer wait or idle warning.
    let mut warn = Instant::now() + idle_limit < session_end;
    let warning = tokio::time::sleep(idle_limit.saturating_sub(Duration::from_secs(60)));
    tokio::pin!(ready, warning);
    loop {
        tokio::select! {
            result = &mut ready => return ChatEvent::Peer(result),
            _ = &mut warning, if warn => {
                warn = false;
                (ui.show)("One minute until idle timeout. Send a message to keep chatting.");
            }
            line = ui.input.recv() => match line {
                Some(line) if line.text.len() > MAX_TEXT => {
                    (ui.show)("Message too long. Send up to 1024 UTF-8 bytes.");
                }
                _ => return ChatEvent::Local(line),
            }
        }
    }
}

async fn chat(
    group: &mut impl MessageSession,
    mut link: IrohFastLink,
    ui: &mut Terminal<'_>,
) -> Result<()> {
    let connected = Instant::now();
    (ui.show)("Connected. Type a message or /help for commands. 30 minutes max, 5 minutes idle.");
    let end = connected + SESSION_LIMIT;
    tokio::time::timeout_at(end, async {
        loop {
            match next_chat_event(
                link.wait_for_frame(MAX_FAST_OPERATION_DURATION),
                MAX_FAST_OPERATION_DURATION, end, ui,
            ).await {
                ChatEvent::Peer(ready) => {
                    ready.at_stage("idle timeout or disconnect")?;
                    let payload = receive(group, &mut link).await?;
                    if payload.as_slice() == CLOSE {
                        send(group, &mut link, CLOSE).await?;
                        (ui.show)("Peer ended the session.");
                        break;
                    }
                    show_peer(ui, &payload)?;
                }
                ChatEvent::Local(line) => {
                    let Some(text) = chat_input(line.as_ref(), connected) else {
                        (ui.show)("Ignored input received before chat opened.");
                        continue;
                    };
                    match text {
                        "/quit" => {
                            timeout(CLOSE_WAIT, async {
                                send(group, &mut link, CLOSE).await?;
                                // Drain text already in flight before the peer saw our close.
                                loop {
                                    let payload = receive(group, &mut link).await?;
                                    if payload.as_slice() == CLOSE { return Ok::<_, SessionCtlError>(()); }
                                    show_peer(ui, &payload)?;
                                }
                            }).await.at_stage("close timed out")??;
                            break;
                        }
                        "/help" => (ui.show)(
                            "Type a message (1024 bytes max) and press Enter.\n\
                             /status shows members and time left. /quit ends chat for both people.\n\
                             Help and status stay local.",
                        ),
                        "/status" => {
                            let seconds = end.saturating_duration_since(Instant::now()).as_secs();
                            (ui.show)(&format!("Connected · {} members · {seconds}s remaining", group.member_count()));
                        }
                        "" => (),
                        text if text.starts_with('/') || !valid_text(text) => (ui.show)("Use /status, /quit, /help or plain text up to 1024 bytes."),
                        text => {
                            let payload = Zeroizing::new([TEXT, text.as_bytes()].concat());
                            send(group, &mut link, &payload).await?;
                        }
                    }
                }
            }
        }
        link.close(CLOSE_WAIT).await.at_stage("disconnect during close")?;
        (ui.show)("Session closed.");
        Ok(())
    }).await.at_stage("session expired")?
}

#[cfg(test)]
mod approval_clock {
    //! A05 / E2E-JOIN-002. Only the prompt clock moves. Request validity stays
    //! fixed so a refusal cannot be explained by independent admission expiry.
    use super::*;
    use crate::NOW;
    use crate::l1_process::hostile::{HostileJoinCase, build_hostile_join_request};
    use admission_capability::{
        CapabilityAdmissionPolicy, CapabilityAdmissionVerifier, CapabilityApprovalOutcome,
    };
    use session_admission::PendingAdmission;
    use session_core::{InvitationLifecycle, InvitationPolicy, InvitationRegistry};
    use session_crypto_hpke::{AwsLcInvitationJoinProtector, InvitationJoinProtector};
    use session_crypto_mls::{SessionGroupId, create_client};
    use tokio::time::advance;

    #[derive(Clone, Copy, Debug)]
    enum Arrival {
        Queued,
        JustBefore,
        AtDeadline,
        After,
    }

    fn prompt(
        reference: &[u8; 32],
        review: ApprovalReview,
        arrival: Arrival,
        reviews: usize,
    ) -> ReviewedDecision {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let _guard = rt.enter();
        let start = Instant::now();
        let deadline = start + APPROVAL_WAIT;
        let tick = Duration::from_millis(1);
        let (tx, input) = mpsc::channel(1);
        let mut prompts = 0;
        let mut show = |line: &str| {
            if !line.contains("Type /approve") {
                return;
            }
            // Check the displayed request without emitting the comparison.
            assert!(line.contains(&code(reference)));
            let (when, command) = if prompts < reviews {
                (Instant::now() + Duration::from_secs(1), "/verify")
            } else {
                let when = match arrival {
                    Arrival::Queued => Instant::now() - tick,
                    Arrival::JustBefore => deadline - tick,
                    Arrival::AtDeadline => deadline,
                    Arrival::After => deadline + tick,
                };
                (when, "/approve")
            };
            prompts += 1;
            if when > Instant::now() {
                rt.block_on(advance(when - Instant::now()));
            }
            assert!(
                tx.try_send(InputLine {
                    completed: when,
                    text: Zeroizing::new(command.to_owned()),
                })
                .is_ok()
            );
        };
        let answer = approve(
            rt.handle(),
            &mut Terminal {
                input,
                show: &mut show,
            },
            review,
            APPROVAL_WAIT,
        );
        assert_eq!(prompts, reviews + 1);
        answer
    }

    fn exercise(arrival: Arrival, reviews: usize) {
        let protector = AwsLcInvitationJoinProtector::new();
        let mut registry = InvitationRegistry::new(InvitationPolicy::new(3600, 5, 8).unwrap());
        let issued = registry
            .issue_v2(
                protector
                    .generate_capability_invitation(NOW, NOW + 300)
                    .unwrap(),
                NOW,
            )
            .unwrap();
        let validated = registry
            .validate_descriptor_v2(&issued.encode_canonical().unwrap(), NOW)
            .unwrap();
        // The reorder fixture creates an ordinary valid request. No relay or
        // reordering is involved here.
        let protected =
            build_hostile_join_request(issued.invitation(), HostileJoinCase::Reordered).unwrap();
        let opened = protector
            .open_capability_request(issued.private_key(), issued.invitation(), &protected)
            .unwrap();
        let reference = *opened.request().key_package_reference();
        let mut admission =
            CapabilityAdmissionVerifier::new(CapabilityAdmissionPolicy::new(3600, 5, 8).unwrap());
        let verified = admission.verify_and_reserve(opened, NOW).unwrap();
        let mut pending = admission
            .reserve_v2_for_approval(&mut registry, &validated, verified, NOW)
            .unwrap();
        let context = pending.approval_context();
        assert!(context.key_package_reference() == &reference);
        let host = create_client().unwrap();
        let mut group = host
            .create_group(SessionGroupId::new([0x31; 32]).unwrap(), NOW)
            .unwrap();

        let review = pending.take_review().unwrap();
        let answer = prompt(&reference, review, arrival, reviews);
        let outcome = admission
            .decide_v2(&mut registry, pending, answer, NOW)
            .unwrap();
        let committed = match outcome {
            CapabilityApprovalOutcome::Rejected => None,
            CapabilityApprovalOutcome::Misdirected { .. } => {
                panic!("the prompt answered another review")
            }
            CapabilityApprovalOutcome::Approved(approved) => Some(
                admission
                    .prepare_approved_add(&mut registry, approved, &mut group, NOW)
                    .unwrap()
                    .apply(NOW)
                    .unwrap(),
            ),
        };
        let timely = matches!(arrival, Arrival::JustBefore);
        assert_eq!(
            committed.is_some(),
            timely,
            "{arrival:?} after {reviews} reviews"
        );
        if let Some(join) = committed {
            assert!(join.key_package_reference() == &reference);
            assert!(!join.welcome().as_bytes().is_empty());
        }
        let expected = if timely {
            InvitationLifecycle::Consumed
        } else {
            InvitationLifecycle::Available
        };
        assert_eq!(registry.lifecycle(issued.invitation_id()), Some(expected));
        assert_eq!(admission.pending_count(), usize::from(timely));
        assert_eq!(group.epoch(), u64::from(timely));
        assert_eq!(group.member_count(), 1 + usize::from(timely));
    }

    #[test]
    fn approval_deadline_controls_membership_even_after_repeated_review() {
        for reviews in [0, 2] {
            for arrival in [
                Arrival::Queued,
                Arrival::JustBefore,
                Arrival::AtDeadline,
                Arrival::After,
            ] {
                exercise(arrival, reviews);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use session_admission::ApprovalDecision;

    fn decide(rt: &Runtime, ui: &mut Terminal<'_>, wait: Duration) -> ApprovalDecision {
        let (binding, review) = approval_history::review_of([0xab; 32]);
        let answer = approve(rt.handle(), ui, review, wait);
        assert!(binding.accepts(&answer), "answered another review");
        answer.decision()
    }

    #[tokio::test]
    async fn long_paste_and_idle_warning_preserve_the_pending_wait() {
        let end = Instant::now() + SESSION_LIMIT;
        let minute = Duration::from_secs(60);
        let (tx, mut rx) = mpsc::channel(1);
        let (keys, input) = mpsc::channel(1);
        let mut notices = Vec::new();
        let mut show = |line: &str| {
            notices.push(line.to_owned());
            if line.starts_with("One minute") {
                type_line(&keys, &"a".repeat(MAX_TEXT + 1));
            } else {
                tx.try_send("peer message").unwrap();
            }
        };
        let mut ui = Terminal {
            input,
            show: &mut show,
        };
        // An active peer or an earlier session deadline needs no idle warning.
        next_chat_event(async {}, MAX_FAST_OPERATION_DURATION, end, &mut ui).await;
        next_chat_event(async {}, minute, Instant::now(), &mut ui).await;
        // Make the warning due immediately. Receiving still has to finish.
        let received = timeout(
            Duration::from_secs(1),
            next_chat_event(rx.recv(), minute, end, &mut ui),
        )
        .await
        .unwrap();
        assert!(matches!(received, ChatEvent::Peer(Some("peer message"))));
        assert_eq!(notices.len(), 2);
        assert!(notices[0].contains("One minute until idle timeout"));
        assert!(notices[1].starts_with("Message too long"));
    }

    fn type_line(input: &mpsc::Sender<InputLine>, text: &str) {
        assert!(
            input
                .try_send(InputLine {
                    completed: Instant::now(),
                    text: Zeroizing::new(text.to_owned()),
                })
                .is_ok()
        );
    }

    #[test]
    fn menu_replaces_only_the_waiting_invitation_after_cleanup() {
        let dir = test_private_dir::PrivateDir::new().unwrap();
        let copy = dir.path().join("copy.v2");
        let (tx, input) = mpsc::channel(4);
        let mut selections = ["H", "Q"].into_iter();
        let mut paths = Vec::new();
        let mut shown = Vec::new();
        let mut show = |line: &str| {
            if line.starts_with("[H]") {
                type_line(&tx, selections.next().unwrap());
            } else if line.starts_with("Host ID:") {
                assert!(line.contains("/new"));
                assert!(line.contains("/show"));
                let mut lines = line.lines();
                let id = lines.next().unwrap().strip_prefix("Host ID: ").unwrap();
                let path = Path::new(lines.next().unwrap().strip_prefix("Invitation: ").unwrap());
                assert!(path.is_file());
                paths.push(path.to_owned());
                type_line(&tx, "/show");
                match paths.len() {
                    1 => {
                        crate::import_chat_invitation(path, &copy).unwrap();
                        type_line(&tx, "/new");
                        type_line(&tx, "/new"); // Already queued before the next prompt.
                        type_line(&tx, "/show");
                    }
                    2 => {
                        assert!(!paths[0].exists());
                        let host = FastEndpointId::parse(id).unwrap();
                        assert_eq!(
                            prepare_join(&copy, &dir.path().join("join.v2"), host),
                            Err(stage("invitation host mismatch"))
                        );
                        type_line(&tx, "/quit");
                    }
                    _ => panic!("queued input replaced a second invitation"),
                }
            } else if let Some(info) = line.strip_prefix("Invitation: ") {
                let (path, wait) = info.split_once('\n').unwrap();
                assert!(wait.ends_with("s left to request access."));
                shown.push(Path::new(path).to_owned());
            } else {
                assert!(!line.starts_with("Still waiting"));
            }
        };
        app(
            &mut Terminal {
                input,
                show: &mut show,
            },
            |role, ui| {
                assert!(matches!(role, ChatRole::Host));
                let (address, _endpoint) = tokio::sync::oneshot::channel();
                session(ChatRole::LoopbackHost(address), ui, Some(&mut |_| {}))
            },
        )
        .unwrap();
        assert_eq!(paths.len(), 2);
        assert_eq!(shown, paths);
        assert!(!paths[1].exists());
    }

    #[test]
    fn menu_hosts_two_independent_loopback_chats() {
        let (tx, input) = mpsc::channel(4);
        let (send, mut paths) = std::sync::mpsc::channel();
        let mut previous = None;
        let mut closed = 0;
        let mut show = |line: &str| {
            if line.starts_with("[H]") {
                type_line(&tx, if closed == 2 { "Q" } else { "H" });
            } else if line.starts_with("Host ID:") {
                let mut lines = line.lines();
                let id = lines.next().unwrap();
                assert!(previous.replace(id.to_owned()).as_deref() != Some(id));
                let path = lines.next().unwrap().strip_prefix("Invitation: ").unwrap();
                send.send(path.to_owned()).unwrap();
            } else if line.starts_with("Join request.") {
                type_line(&tx, "/approve");
            } else if line == "Session closed." {
                closed += 1;
            }
        };
        let mut ui = Terminal {
            input,
            show: &mut show,
        };
        app(&mut ui, |role, ui| {
            assert!(matches!(role, ChatRole::Host));
            let (address, endpoint) = tokio::sync::oneshot::channel();
            let paths = &mut paths;
            std::thread::scope(|scope| {
                let guest = scope.spawn(move || {
                    let path = paths.recv_timeout(Duration::from_secs(15)).unwrap();
                    let (keys, input) = mpsc::channel(1);
                    let mut show = |line: &str| {
                        if line.starts_with("Connected.") {
                            type_line(&keys, "/quit");
                        }
                    };
                    session(
                        ChatRole::LoopbackJoin(endpoint.blocking_recv().unwrap(), Path::new(&path)),
                        &mut Terminal {
                            input,
                            show: &mut show,
                        },
                        None,
                    )
                    .unwrap();
                    path
                });
                session(ChatRole::LoopbackHost(address), ui, Some(&mut |_| {})).unwrap();
                assert!(!Path::new(&guest.join().unwrap()).exists());
            });
            Ok(())
        })
        .unwrap();
        assert_eq!(closed, 2);
    }

    #[test]
    fn menu_requires_fresh_confirmation_after_each_offline_check() {
        let dir = test_private_dir::PrivateDir::new().unwrap();
        let download = dir.path().join("private download.v2");
        let file = super::super::chat_invitation::tests::fixture(crate::NOW);
        std::fs::write(&download, file.as_slice()).unwrap();
        let (tx, input) = mpsc::channel(4);
        let mut answers = ["", "/quit", "/join ", "/join"].into_iter();
        let confirmed = std::cell::Cell::new(false);
        let mut show = |line: &str| {
            if line.starts_with("[H]") {
                type_line(&tx, if answers.len() == 0 { "Q" } else { "J" });
            } else if line.starts_with("Invitation file path") {
                type_line(&tx, download.to_str().unwrap());
                assert!(
                    tx.try_send(InputLine {
                        completed: Instant::now() - Duration::from_secs(1),
                        text: Zeroizing::new("/join".to_owned()),
                    })
                    .is_ok()
                );
            } else if line.starts_with("Invitation checked offline") {
                assert!(line.contains("sender is unverified"));
                assert!(line.contains("Fast can expose addresses and timing"));
                assert!(line.contains("type /join") && line.contains("Enter to cancel"));
                assert!(!line.contains("private download"));
                let answer = answers.next().unwrap();
                confirmed.set(answer == "/join");
                type_line(&tx, answer);
            } else {
                assert!(line.starts_with("After each session"));
            }
        };
        let mut copies = Vec::new();
        app(
            &mut Terminal {
                input,
                show: &mut show,
            },
            |role, _| {
                let ChatRole::Join(_, path) = role else {
                    panic!("expected join")
                };
                assert!(confirmed.replace(false));
                assert!(path != download && std::fs::read(path).unwrap() == *file);
                copies.push(path.to_owned());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(copies.len(), 1);
        assert!(!copies[0].exists());
        assert!(std::fs::read(download).unwrap() == *file);
    }

    #[test]
    fn menu_ignores_stale_commands_and_stops_on_cleanup_failure() {
        let (tx, input) = mpsc::channel(4);
        let mut selections = ["?", "J", "H", "H", "H", "H", "H"].into_iter();
        let mut refusals = 0;
        let mut show = |line: &str| {
            if line.starts_with("No permitted route.") {
                assert!(line.contains("Earlier attempts may already have made contact."));
                refusals += 1;
            }
            if line.starts_with("[H]") {
                type_line(&tx, selections.next().unwrap());
            } else if line.ends_with('>') {
                type_line(&tx, "/quit");
            }
        };
        let mut failures = [
            "join declined",
            "hosting cancelled",
            "invitation timed out",
            NO_ROUTE,
            "process root removal",
        ]
        .into_iter();
        let result = app(
            &mut Terminal {
                input,
                show: &mut show,
            },
            |role, _| {
                assert!(matches!(role, ChatRole::Host));
                assert!(
                    tx.try_send(InputLine {
                        completed: Instant::now() - Duration::from_secs(1),
                        text: Zeroizing::new("Q".to_owned()),
                    })
                    .is_ok()
                );
                Err(stage(failures.next().unwrap()))
            },
        );
        assert_eq!(result, Err(stage("process root removal")));
        assert_eq!(refusals, 1);
        assert!(selections.next().is_none());
        assert!(run_terminal_app(std::io::empty(), |_| {}).is_ok());
    }

    #[test]
    fn chat_v1_fixtures_and_terminal_boundaries() {
        assert_eq!(MAGIC, b"SCCHAT01");
        assert_eq!((READY, CLOSE), (b"ready".as_slice(), b"close".as_slice()));
        assert_eq!(peer_text(b"text:/quit").unwrap(), "/quit");
        assert_eq!(code(&[0xab; 32]), "abababababab");
        for bad in [
            b"close".as_slice(),
            b"ready",
            b"text:",
            b"text: ",
            b"text:\xff",
            b"text:\x1b[2J",
            b"text:a\r\n",
            "text:a\u{202e}".as_bytes(),
            "text:a\u{2028}".as_bytes(),
        ] {
            assert!(peer_text(bad).is_err());
        }
        let line = "a".repeat(MAX_TEXT);
        assert!(valid_text(&line));
        assert!(!valid_text(&format!("{line}a")));
        let (tx, mut rx) = mpsc::channel(4);
        read_lines(
            format!(
                "{line}\r\nok\n{}x\n/approve abc\n",
                "a".repeat(MAX_INPUT_LINE)
            )
            .as_bytes(),
            tx,
            false,
        );
        assert_eq!(rx.blocking_recv().unwrap().text.as_str(), line);
        assert_eq!(rx.blocking_recv().unwrap().text.as_str(), "ok");
        assert!(rx.blocking_recv().is_none());
    }

    #[test]
    fn long_menu_paths_never_become_messages_or_commands() {
        let (tx, mut input) = mpsc::channel(4);
        let line = "x".repeat(4096);
        read_lines(
            format!("{line}\n{line}\n{line}x\n/approve\n").as_bytes(),
            tx,
            true,
        );
        assert_eq!(input.blocking_recv().unwrap().text.len(), 4096);
        assert!(
            Runtime::new()
                .unwrap()
                .block_on(session_line(&mut input))
                .is_none()
        );
        assert!(input.blocking_recv().is_none());
    }

    #[test]
    fn queued_input_cannot_cross_a_prompt_boundary() {
        let rt = Runtime::new().unwrap();
        let (tx, input) = mpsc::channel(1);
        let queued = InputLine {
            completed: Instant::now() - Duration::from_secs(1),
            text: Zeroizing::new("/approve".to_owned()),
        };
        let mut message = InputLine {
            completed: queued.completed,
            text: Zeroizing::new("local draft".to_owned()),
        };
        let connected = Instant::now();
        assert!(chat_input(Some(&message), connected).is_none());
        assert_eq!(
            chat_input(Some(&message), message.completed),
            Some("local draft")
        );
        message.text = Zeroizing::new("/quit".to_owned());
        assert_eq!(chat_input(Some(&message), connected), Some("/quit"));
        assert_eq!(chat_input(None, connected), Some("/quit"));
        tx.blocking_send(queued).unwrap();
        let mut ui = Terminal {
            input,
            show: &mut |_| {},
        };
        assert_eq!(
            decide(&rt, &mut ui, APPROVAL_WAIT),
            ApprovalDecision::Reject
        );
    }

    #[test]
    fn invalid_peer_text_never_reaches_the_terminal_or_errors() {
        let (_tx, input) = mpsc::channel(1);
        let mut lines = Vec::new();
        let mut show = |line: &str| lines.push(line.to_owned());
        let mut ui = Terminal {
            input,
            show: &mut show,
        };
        for payload in [
            b"text:secret\x1b[2J".as_slice(),
            b"text:secret\n/approve",
            b"text:secret\xff",
        ] {
            assert!(matches!(
                show_peer(&mut ui, payload),
                Err(SessionCtlError::Stage("invalid peer text"))
            ));
        }
        show_peer(&mut ui, b"text:/quit").unwrap();
        assert_eq!(lines, ["Peer: /quit"]);
    }

    #[test]
    fn approval_is_explicit_and_bound_to_the_request() {
        let rt = Runtime::new().unwrap();
        let (_tx, input) = mpsc::channel(1);
        assert_eq!(
            decide(
                &rt,
                &mut Terminal {
                    input,
                    show: &mut |_| {}
                },
                Duration::ZERO
            ),
            ApprovalDecision::Reject
        );
        use ApprovalDecision::{Approve, Reject};
        let mismatch = Some("Approval code did not match.");
        let oversized = format!("{}\n/approve\n", "a".repeat(MAX_TEXT + 1));
        for (line, wait, expected, reason) in [
            (
                oversized.as_str(),
                APPROVAL_WAIT,
                Reject,
                Some("Terminal input ended during approval."),
            ),
            (
                "",
                APPROVAL_WAIT,
                Reject,
                Some("Terminal input ended during approval."),
            ),
            ("/approve\n", APPROVAL_WAIT, Approve, None),
            (
                "/approve\n",
                Duration::ZERO,
                Reject,
                Some("Approval timed out."),
            ),
            ("/quit\n", APPROVAL_WAIT, Reject, None),
            ("/approve aaaaaaaaaaaa\n", APPROVAL_WAIT, Reject, mismatch),
            (
                "/approve abababababab \r\n",
                APPROVAL_WAIT,
                Reject,
                mismatch,
            ),
            ("/reject\n", APPROVAL_WAIT, Reject, None),
            (
                "/approve abababababab\n",
                Duration::ZERO,
                Reject,
                Some("Approval timed out."),
            ),
            ("/approve abababababab\n", APPROVAL_WAIT, Approve, None),
        ] {
            let (tx, input) = mpsc::channel(2);
            let mut tx = Some(tx);
            let mut feedback = None;
            let mut show = |message: &str| {
                if let Some(sender) = tx.take() {
                    read_lines(line.as_bytes(), sender, false);
                } else {
                    feedback = Some(message.to_owned());
                }
            };
            let mut ui = Terminal {
                input,
                show: &mut show,
            };
            assert_eq!(decide(&rt, &mut ui, wait), expected);
            assert_eq!(feedback.as_deref(), reason);
        }
    }
}

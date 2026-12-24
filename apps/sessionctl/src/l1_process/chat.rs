//! Single-use two-party terminal session over the explicit Fast link.

use super::ipc::{IpcFrame, read_bounded_regular_file};
use super::network::read_network_invitation;
use super::resources::{ProcessRoot, direct_invitation_path, relay_in};
use super::roles::{init_host, join_guest, resume_host};
use super::{MAX_IPC_FRAME_BYTES, NETWORK_OPERATION_WAIT as IO_WAIT, OPERATOR_HANDOFF_WAIT};
use crate::{MAILBOX_EXPIRES_AT, SessionCtlError, StageResult, random_nonzero, stage};
use admission_capability::ManualApprovalDecision;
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
const APPROVAL_WAIT: Duration = Duration::from_secs(60);
const SESSION_LIMIT: Duration = Duration::from_secs(30 * 60);
const CLOSE_WAIT: Duration = Duration::from_secs(5);
const MAX_TEXT: usize = 1024;
const READY: &[u8] = b"ready";
const CLOSE: &[u8] = b"close";
const TEXT: &[u8] = b"text:";

type Result<T> = std::result::Result<T, SessionCtlError>;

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
    let mut root = ProcessRoot::new()?;
    if let ChatRole::Join(_, path) | ChatRole::LoopbackJoin(_, path) = &role {
        let invitation = read_network_invitation(path)?;
        crate::handoff::publish_invitation(&direct_invitation_path(root.path()), &invitation)?;
    }
    let runtime = Runtime::new().at_stage("runtime")?;
    let rt = runtime.handle();
    let public = || {
        let endpoint = rt
            .block_on(IrohFastEndpoint::bind_public())
            .at_stage("Fast endpoint")?;
        rt.block_on(endpoint.wait_online(IO_WAIT))
            .at_stage("Fast offline")?;
        Ok::<_, SessionCtlError>(endpoint)
    };
    let local = || {
        rt.block_on(IrohFastEndpoint::bind_loopback())
            .at_stage("loopback endpoint")
    };
    let (tx, input) = mpsc::channel(4);
    // A blocked terminal read must never hold runtime shutdown open.
    std::thread::Builder::new()
        .spawn(move || read_lines(reader, tx))
        .at_stage("terminal input")?;
    let mut ui = Terminal {
        input,
        show: &mut show,
    };
    let result = match role {
        ChatRole::Host => host_session(rt, root.path(), public()?, &mut ui),
        ChatRole::Join(id, _) => {
            let id = FastEndpointId::parse(id).at_stage("invalid host ID")?;
            let link = rt
                .block_on(public()?.connect_public(id, IO_WAIT, FRAME_LIMIT))
                .at_stage("host unavailable")?;
            guest_session(rt, root.path(), link, &mut ui)
        }
        ChatRole::LoopbackHost(address) => {
            let endpoint = local()?;
            address
                .send(endpoint.address())
                .at_stage("loopback address")?;
            host_session(rt, root.path(), endpoint, &mut ui)
        }
        ChatRole::LoopbackJoin(address, _) => {
            let link = rt
                .block_on(local()?.connect_address(address, IO_WAIT, FRAME_LIMIT))
                .at_stage("loopback connection")?;
            guest_session(rt, root.path(), link, &mut ui)
        }
    };
    root.cleanup()?;
    result
}

fn read_lines(mut reader: impl BufRead, tx: mpsc::Sender<InputLine>) {
    loop {
        let mut line = Zeroizing::new(String::with_capacity(MAX_TEXT + 2));
        // Include room for CRLF. Never reinterpret a long line's tail as a command.
        if reader
            .by_ref()
            .take((MAX_TEXT + 2) as u64)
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
        if input.text.len() > MAX_TEXT || tx.blocking_send(input).is_err() {
            return;
        }
    }
}

fn code(reference: &[u8; 32]) -> String {
    reference[..6].iter().map(|b| format!("{b:02x}")).collect()
}

fn approve(
    rt: &Handle,
    ui: &mut Terminal<'_>,
    reference: &[u8; 32],
    wait: Duration,
) -> ManualApprovalDecision {
    let code = code(reference);
    let mut prompt = Instant::now();
    let deadline = prompt + wait;
    (ui.show)(&format!(
        "Join request. Compare {code} with your guest separately. Identity is unverified.\nType /approve within 60s if the codes match and you trust the guest. No need to retype the code.\nOtherwise type /reject."
    ));
    let reason = loop {
        let response =
            rt.block_on(async { tokio::time::timeout_at(deadline, ui.input.recv()).await });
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
            "/approve" => return ManualApprovalDecision::Approve,
            "/reject" | "/quit" => return ManualApprovalDecision::Reject,
            _ => {
                if let Some(supplied) = text.strip_prefix("/approve ")
                    && !supplied.trim().is_empty()
                {
                    if supplied == code {
                        return ManualApprovalDecision::Approve;
                    }
                    break "Approval code did not match.";
                }
                // Require fresh input on retry, but never restart the deadline.
                prompt = Instant::now();
                (ui.show)("Type /approve or /reject.");
            }
        }
    };
    (ui.show)(reason);
    ManualApprovalDecision::Reject
}

async fn accept(
    endpoint: &IrohFastEndpoint,
    validate: &dyn Fn(&[u8]) -> bool,
) -> Result<(IrohFastLink, Vec<u8>)> {
    let deadline = Instant::now() + OPERATOR_HANDOFF_WAIT;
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
) -> Result<()> {
    let mut accepted = None;
    let state = init_host(
        root,
        ui,
        |ui, invitation, validate| with_host_invitation(root, invitation, |path| {
            (ui.show)(&format!(
                "Host ID: {}\nInvitation: {}\nShare both over an authenticated confidential channel. Waiting up to 5 minutes for a guest. /quit to cancel.",
                endpoint.id().as_text(),
                path.display()
            ));
            let (link, bytes) = rt.block_on(async {
                // Keep the same handoff deadline and candidate budget across keystrokes.
                let guest = timeout(OPERATOR_HANDOFF_WAIT, accept(&endpoint, validate));
                tokio::pin!(guest);
                loop {
                    tokio::select! {
                        result = &mut guest => break result.at_stage("invitation timed out")?,
                        line = ui.input.recv() => match line {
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
        |ui, reference| approve(rt, ui, reference, APPROVAL_WAIT),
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
            (ui.show)(&format!("Compare {} with your host separately. Waiting for the host to approve. Type /quit to cancel.", code(reference)));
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
                    line = ui.input.recv() => match line {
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

async fn with_idle_warning<T>(
    ready: impl Future<Output = T>,
    idle_limit: Duration,
    session_end: Instant,
    show: &mut dyn FnMut(&str),
) -> T {
    // Keep the original frame wait and deadline alive across the notice.
    tokio::pin!(ready);
    if Instant::now() + idle_limit < session_end {
        let warn_after = idle_limit.saturating_sub(Duration::from_secs(60));
        match timeout(warn_after, &mut ready).await {
            Ok(result) => return result,
            Err(_) => show("One minute until idle timeout. Send a message to keep chatting."),
        }
    }
    ready.await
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
            tokio::select! {
                ready = with_idle_warning(
                    link.wait_for_frame(MAX_FAST_OPERATION_DURATION),
                    MAX_FAST_OPERATION_DURATION, end, ui.show,
                ) => {
                    ready.at_stage("idle timeout or disconnect")?;
                    let payload = receive(group, &mut link).await?;
                    if payload.as_slice() == CLOSE {
                        send(group, &mut link, CLOSE).await?;
                        (ui.show)("Peer ended the session.");
                        break;
                    }
                    show_peer(ui, &payload)?;
                }
                line = ui.input.recv() => {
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
mod tests {
    use super::*;

    #[tokio::test]
    async fn idle_warning_is_local_and_preserves_the_pending_wait() {
        let end = Instant::now() + SESSION_LIMIT;
        let minute = Duration::from_secs(60);
        let (tx, mut rx) = mpsc::channel(1);
        let mut notices = Vec::new();
        let mut show = |line: &str| {
            notices.push(line.to_owned());
            tx.try_send("peer message").unwrap();
        };
        // An active peer or an earlier session deadline needs no idle warning.
        with_idle_warning(async {}, MAX_FAST_OPERATION_DURATION, end, &mut show).await;
        with_idle_warning(async {}, minute, Instant::now(), &mut show).await;
        // Make the warning due immediately. Receiving still has to finish.
        let received = timeout(
            Duration::from_secs(1),
            with_idle_warning(rx.recv(), minute, end, &mut show),
        )
        .await
        .unwrap();
        assert_eq!(received, Some("peer message"));
        assert_eq!(notices.len(), 1);
        assert!(notices[0].contains("One minute until idle timeout"));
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
            format!("{line}\r\nok\n{line}x\n/approve abc\n").as_bytes(),
            tx,
        );
        assert_eq!(rx.blocking_recv().unwrap().text.as_str(), line);
        assert_eq!(rx.blocking_recv().unwrap().text.as_str(), "ok");
        assert!(rx.blocking_recv().is_none());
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
            approve(rt.handle(), &mut ui, &[0xab; 32], APPROVAL_WAIT),
            ManualApprovalDecision::Reject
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
            approve(
                rt.handle(),
                &mut Terminal {
                    input,
                    show: &mut |_| {}
                },
                &[0xab; 32],
                Duration::ZERO
            ),
            ManualApprovalDecision::Reject
        );
        use ManualApprovalDecision::{Approve, Reject};
        let mismatch = Some("Approval code did not match.");
        for (line, wait, expected, reason) in [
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
            let (tx, input) = mpsc::channel(1);
            let mut tx = Some(tx);
            let mut feedback = None;
            let mut show = |message: &str| {
                if let Some(sender) = tx.take() {
                    read_lines(line.as_bytes(), sender);
                } else {
                    feedback = Some(message.to_owned());
                }
            };
            let mut ui = Terminal {
                input,
                show: &mut show,
            };
            assert_eq!(approve(rt.handle(), &mut ui, &[0xab; 32], wait), expected);
            assert_eq!(feedback.as_deref(), reason);
        }
    }
}

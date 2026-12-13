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
    FastEndpointAddress, FastEndpointId, IrohFastEndpoint, IrohFastLink,
    MAX_FAST_OPERATION_DURATION,
};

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

struct Terminal<'a> {
    input: mpsc::Receiver<String>,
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

fn read_lines(mut reader: impl BufRead, tx: mpsc::Sender<String>) {
    loop {
        let mut line = String::new();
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
        if line.len() > MAX_TEXT || tx.blocking_send(line).is_err() {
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
    (ui.show)(&format!(
        "Join request. Compare {code} with your guest separately. Identity is unverified.\nType /approve {code} within 60s or /reject."
    ));
    if matches!(rt.block_on(async { timeout(wait, ui.input.recv()).await }),
        Ok(Some(line)) if line == format!("/approve {code}"))
    {
        ManualApprovalDecision::Approve
    } else {
        ManualApprovalDecision::Reject
    }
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
        |ui, validate| {
            (ui.show)(&format!(
                "Host ID: {}\nInvitation: {}\nShare both over an authenticated confidential channel. Waiting up to 5 minutes. /quit to cancel.",
                endpoint.id().as_text(),
                direct_invitation_path(root).display()
            ));
            let (link, bytes) = rt.block_on(async {
                tokio::select! {
                    result = timeout(OPERATOR_HANDOFF_WAIT, accept(&endpoint, validate)) => result.at_stage("invitation timed out")?,
                    _ = ui.input.recv() => Err(stage("hosting cancelled")),
                }
            })?;
            accepted = Some(link);
            Ok(bytes)
        },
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
        if receive(&mut group, &mut link).await? != READY {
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
            (ui.show)(&format!("Compare {} with your host separately. Waiting for approval. /quit to cancel.", code(reference)));
            let frame = tokio::select! {
                frame = link.receive_frame(APPROVAL_WAIT + IO_WAIT) => frame.at_stage("declined or host unavailable")?,
                _ = ui.input.recv() => return Err(stage("join cancelled")),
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

async fn receive(group: &mut impl MessageSession, link: &mut IrohFastLink) -> Result<Vec<u8>> {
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
        MessageEvent::Application(data) => Ok(data.as_bytes().to_vec()),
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

async fn chat(
    group: &mut impl MessageSession,
    mut link: IrohFastLink,
    ui: &mut Terminal<'_>,
) -> Result<()> {
    (ui.show)(
        "Connected. Type a message (1024 bytes max), /status or /quit. 30 minutes max, 5 minutes idle.",
    );
    let end = Instant::now() + SESSION_LIMIT;
    tokio::time::timeout_at(end, async {
        loop {
            tokio::select! {
                ready = link.wait_for_frame(MAX_FAST_OPERATION_DURATION) => {
                    ready.at_stage("idle timeout or disconnect")?;
                    let payload = receive(group, &mut link).await?;
                    if payload == CLOSE {
                        send(group, &mut link, CLOSE).await?;
                        (ui.show)("Peer ended the session.");
                        break;
                    }
                    (ui.show)(&format!("Peer: {}", peer_text(&payload)?));
                }
                line = ui.input.recv() => {
                    match line.as_deref().unwrap_or("/quit") {
                        "/quit" => {
                            timeout(CLOSE_WAIT, async {
                                send(group, &mut link, CLOSE).await?;
                                // Drain text already in flight before the peer saw our close.
                                loop {
                                    let payload = receive(group, &mut link).await?;
                                    if payload == CLOSE { return Ok::<_, SessionCtlError>(()); }
                                    (ui.show)(&format!("Peer: {}", peer_text(&payload)?));
                                }
                            }).await.at_stage("close timed out")??;
                            break;
                        }
                        "/status" => {
                            let seconds = end.saturating_duration_since(Instant::now()).as_secs();
                            (ui.show)(&format!("Connected · {} members · {seconds}s remaining", group.member_count()));
                        }
                        "" => (),
                        text if text.starts_with('/') || !valid_text(text) => (ui.show)("Use /status, /quit or plain text up to 1024 bytes."),
                        text => send(group, &mut link, &[TEXT, text.as_bytes()].concat()).await?,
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
        assert_eq!(rx.blocking_recv().unwrap(), line);
        assert_eq!(rx.blocking_recv().unwrap(), "ok");
        assert_eq!(rx.blocking_recv(), None);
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
        for line in [
            None,
            Some("yes"),
            Some("/approve"),
            Some("/approve aaaaaaaaaaaa"),
            Some("/reject"),
        ] {
            let (tx, input) = mpsc::channel(1);
            if let Some(line) = line {
                tx.blocking_send(line.to_owned()).unwrap();
            }
            drop(tx);
            assert_eq!(
                approve(
                    rt.handle(),
                    &mut Terminal {
                        input,
                        show: &mut |_| {}
                    },
                    &[0xab; 32],
                    APPROVAL_WAIT
                ),
                ManualApprovalDecision::Reject
            );
        }
    }
}

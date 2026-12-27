use std::{
    fs::File,
    io::{self, Read, Write},
    process::ExitCode,
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use admission_capability::{
    CapabilityAdmissionPolicy, CapabilityAdmissionVerifier, CapabilityApprovalOutcome,
};
use session_admission::PendingAdmission;
use session_core::{InvitationPolicy, InvitationRegistry};
use session_crypto_hpke::AwsLcInvitationJoinProtector;
use session_crypto_mls::{
    LocalStreamGroup, SessionMlsConfig, WelcomeMessage, create_local_stream_guest,
    create_local_stream_host,
};
use session_protocol::{
    CapabilityJoinRequest, DepositCapability, InvitationJoinBinding, JoinRequestBinding,
    LocalWelcomeDepositEndpoint, MlsKeyPackageBinding, OpaqueEnvelope, ProtectedJoinRequest,
    local_stream::{Clock, Frame, Message, Messages, Reading, session_end},
};
use zeroize::Zeroizing;

use super::{LIMIT, Result, Status, pipes, random, require, script::Script};

fn unix() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

// One process-local policy. Only a private parent launch may opt in. The
// signed pair never changes the client's permission or selects a transport.
struct Lab {
    policy: [u8; 16],
    origin: Instant,
    clock: Clock,
    status: Status,
    script: Script,
}

pub fn run(host: bool, script: Script) -> ExitCode {
    let started = Instant::now();
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let status = launch(host, script).unwrap_or(Status::NotStarted);
        let _ = tx.send(status);
    });
    ExitCode::from(outcome(&rx, started) as u8)
}

/// The worker's own result, if it came in time.
fn outcome(worker: &Receiver<Status>, started: Instant) -> Status {
    match worker.recv_timeout(LIMIT) {
        Ok(status) if started.elapsed() < LIMIT => status,
        _ => Status::Broken,
    }
}

fn launch(host: bool, script: Script) -> Result<Status> {
    let mut control = pipes::control()?;
    let policy = pipes::exact(&mut control)?;
    require(&policy == pipes::OPT_IN)?;
    let mut lab = Lab {
        policy,
        origin: Instant::now(),
        clock: Clock::new(unix(), Duration::ZERO)?,
        status: Status::NotStarted,
        script,
    };
    let result = if host {
        lab.host(control)
    } else {
        lab.guest(control)
    };
    Ok(if result.is_ok() {
        Status::Closed
    } else {
        lab.status
    })
}

impl Lab {
    fn live(&mut self, end: u64) -> Result<Reading> {
        require(&self.policy == pipes::OPT_IN)?;
        let elapsed = Instant::now()
            .checked_duration_since(self.origin)
            .ok_or("clock")?;
        if elapsed >= LIMIT {
            self.status = Status::Broken;
            return Err("limit".into());
        }
        let reading = self.clock.read(unix(), elapsed)?;
        require(reading.now < end)?;
        Ok(reading)
    }

    fn wait<T>(&mut self, input: &Receiver<Result<T>>, end: u64) -> Result<T> {
        loop {
            self.live(end)?;
            match input.recv_timeout(Duration::from_millis(10)) {
                Ok(result) => {
                    self.live(end)?;
                    return result;
                }
                Err(RecvTimeoutError::Timeout) => (),
                Err(RecvTimeoutError::Disconnected) => {
                    // The worker died without a result, so nothing was refused.
                    self.status = Status::Broken;
                    return Err("input".into());
                }
            }
        }
    }

    fn approve(&mut self, mut control: File, reference: &[u8; 32], end: u64) -> Result<()> {
        let challenge = random::<32>()?;
        let start = self.live(end)?;
        // A shorter lab budget keeps a missing reviewer from stalling the demo.
        let deadline = end
            .min(start.approval_end()?)
            .min(start.unix.checked_add(4).ok_or("time")?);
        pipes::output(&[pipes::PROMPT])?;
        pipes::output(&challenge)?;
        let (tx, rx) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let mut read = || -> Result<_> {
                let bytes = Zeroizing::new(pipes::exact::<96>(&mut control)?);
                pipes::eof(&mut control)?;
                Ok(bytes)
            };
            let _ = tx.send(read());
        });
        let answer = self.wait(&rx, deadline)?;
        require(answer[..32] == challenge && answer[32..] == hex(reference))?;
        self.live(deadline)?;
        Ok(())
    }

    fn host(&mut self, control: File) -> Result<()> {
        let protector = AwsLcInvitationJoinProtector::new();
        let mut registry = registry()?;
        let issued_at = self.live(u64::MAX)?.unix;
        let end = issued_at.checked_add(600).ok_or("time")?;
        let generated = protector.generate_local_stream_invitation(issued_at, end)?;
        let issued = registry.issue_local_stream(generated, issued_at, self.live(end)?.now)?;
        let invitation = Zeroizing::new(issued.encode_canonical()?);
        let time = self.live(end)?;
        let validated =
            registry.validate_local_stream_descriptor(&invitation, time.unix, time.now)?;
        self.live(end)?;
        pipes::output(&[pipes::INVITE])?;
        pipes::handoff(&mut io::stdout(), &invitation)?;
        io::stdout().flush()?;
        drop(invitation);

        self.live(end)?;
        self.status = Status::Refused;
        let inbound = incoming(Frame::Request);
        let request = self.wait(&inbound, end)?.ok_or("request")?;
        let protected = ProtectedJoinRequest::decode_canonical(&request)?;
        require(
            protected.invitation_id() == issued.invitation_id()
                && protected.invitation_key_id() == issued.invitation().invitation_key_id(),
        )?;
        self.live(end)?;
        let opened = protector.open_local_stream_request(
            issued.private_key(),
            issued.invitation(),
            &protected,
        )?;
        let mut verifier =
            CapabilityAdmissionVerifier::new(CapabilityAdmissionPolicy::new(120, 5, 1)?);
        let time = self.live(end)?;
        let mut pending = verifier.reserve_local_stream_for_approval(
            &mut registry,
            &validated,
            opened,
            time.unix,
            time.now,
        )?;
        // Admission already checked the endpoint end against this request end.
        let request_end = pending.approval_context().expires_at_unix_seconds();
        require(request_end <= end)?;
        let review = pending.take_review().ok_or("review")?;
        if self
            .approve(control, pending.key_package_reference(), request_end)
            .is_err()
        {
            // If time itself is unknown, discard the entire transient owner.
            verifier.cancel_v2(&mut registry, pending, self.live(u64::MAX)?.now)?;
            return Err("refused".into());
        }
        let CapabilityApprovalOutcome::Approved(approved) = verifier.decide_v2(
            &mut registry,
            pending,
            review.approve(),
            self.live(request_end)?.now,
        )?
        else {
            return Err("review".into());
        };

        self.live(request_end)?;
        let host = create_local_stream_host(issued_at)?;
        let before_add = self.live(request_end)?;
        let ready_end = before_add.ready_end()?;
        let prepared =
            verifier.prepare_local_stream_add(&mut registry, approved, host, before_add.now)?;
        let (group, welcome) = prepared.commit(self.live(request_end)?.now)?;
        self.status = Status::CommittedWithoutReady;
        let frame = envelope(Frame::Welcome, welcome.as_bytes(), request_end)?;
        self.live(request_end.min(ready_end))?;
        pipes::output(&frame)?;
        let end = session_end(issued_at)?;
        self.chat(group, inbound, Messages::host(end, ready_end), end, true)
    }

    fn guest(&mut self, mut control: File) -> Result<()> {
        self.live(u64::MAX)?;
        let invitation = pipes::invitation(&mut control)?;
        let time = self.live(u64::MAX)?;
        let validated =
            registry()?.validate_local_stream_descriptor(&invitation, time.unix, time.now)?;
        drop(invitation);
        let signed = validated.invitation();
        let issued_at = signed.issued_at_unix_seconds();
        let end = signed.expires_at_unix_seconds();
        let time = self.live(end)?;
        let guest = create_local_stream_guest(issued_at, time.now)?;
        let package = guest.validated();
        let issued = self.live(end)?.unix.max(issued_at);
        let request_end = end.min(issued.checked_add(120).ok_or("time")?);
        let request = CapabilityJoinRequest::new_local_stream(
            InvitationJoinBinding::new(
                *signed.invitation_id(),
                *signed.join_challenge(),
                *signed.invitation_key_id(),
                *signed.inviter_verifying_key(),
            )?,
            JoinRequestBinding::new(random()?, issued, request_end, random()?)?,
            MlsKeyPackageBinding::new(
                *package.key_package_reference(),
                guest.key_package().as_bytes().to_vec(),
                *package.credential_identity(),
                *package.leaf_signature_key(),
            )?,
            LocalWelcomeDepositEndpoint::new_local_stream(
                random()?,
                random()?,
                DepositCapability::new(random()?)?,
                request_end,
            )?,
        )?;
        let protected =
            AwsLcInvitationJoinProtector::new().seal_local_stream_request(signed, &request)?;
        let bytes = Frame::Request.encode(&protected.encode_canonical()?)?;
        self.live(request_end)?;
        self.status = Status::JoinFailed;
        let inbound = incoming(Frame::Welcome);
        self.live(request_end)?;
        pipes::output(&bytes)?;
        // Only the parent can request the comparison, after the host prompt.
        require(pipes::exact::<1>(&mut control)? == [pipes::COMPARISON])?;
        pipes::eof(&mut control)?;
        self.live(request_end)?;
        pipes::output(&[pipes::COMPARISON])?;
        pipes::output(&hex(package.key_package_reference()))?;
        let bytes = self.wait(&inbound, request_end)?.ok_or("welcome")?;
        let envelope = Frame::Welcome.envelope(&bytes, request_end)?;
        let checked = guest.check_welcome(WelcomeMessage::from_bytes(envelope.ciphertext())?)?;
        let group = checked.join(self.live(request_end)?.now)?;
        let end = session_end(issued_at)?;
        self.chat(group, inbound, Messages::guest(end), end, false)
    }

    fn chat<C: SessionMlsConfig>(
        &mut self,
        group: LocalStreamGroup<C>,
        inbound: Inbound,
        messages: Messages,
        end: u64,
        host: bool,
    ) -> Result<()> {
        let script = self.script;
        let mut chat = Chat {
            lab: self,
            group,
            inbound,
            messages,
            end,
        };
        if host {
            chat.expect(Message::Ready)?;
        } else {
            chat.send(Message::Ready)?;
        }
        chat.lab.status = Status::Ended;
        for round in 1..=script.rounds() {
            let question = script.question(round);
            let answer = script.answer(round);
            if host {
                chat.send(Message::Text(&question))?;
                chat.expect(Message::Text(&answer))?;
            } else {
                chat.expect(Message::Text(&question))?;
                chat.send(Message::Text(&answer))?;
            }
        }
        if host == script.host_closes() {
            chat.send(Message::Close)?;
            chat.expect(Message::Close)?;
        } else {
            chat.expect(Message::Close)?;
            chat.send(Message::Close)?;
        }
        let deadline = chat.messages.deadline();
        require(chat.lab.wait(&chat.inbound, deadline)?.is_none())?;
        chat.messages.eof(chat.lab.live(deadline)?)?;
        Ok(())
    }
}

fn registry() -> Result<InvitationRegistry> {
    Ok(InvitationRegistry::new(InvitationPolicy::new(600, 5, 1)?))
}

fn hex(reference: &[u8; 32]) -> [u8; 64] {
    let digits = b"0123456789abcdef";
    let mut result = [0; 64];
    for (pair, &byte) in result.chunks_exact_mut(2).zip(reference) {
        pair[0] = digits[usize::from(byte >> 4)];
        pair[1] = digits[usize::from(byte & 15)];
    }
    result
}

fn envelope(frame: Frame, ciphertext: &[u8], end: u64) -> Result<Vec<u8>> {
    let value = OpaqueEnvelope::new(random()?, end, ciphertext.to_vec())?;
    Ok(frame.encode(&value.encode_canonical()?)?)
}

type Inbound = Receiver<Result<Option<Vec<u8>>>>;

// Keep reading while writing. A single queued frame bounds read-ahead.
// EOF is distinct from a truncated length or body and from a dead reader.
fn incoming(mut frame: Frame) -> Inbound {
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let mut reader = io::stdin().lock();
        loop {
            let result = (|| -> Result<_> {
                let mut first = [0];
                if reader.read(&mut first)? == 0 {
                    return Ok(None);
                }
                Ok(Some(pipes::payload(&mut reader, frame, first[0])?))
            })();
            let stop = !matches!(result, Ok(Some(_)));
            if tx.send(result).is_err() || stop {
                return;
            }
            frame = Frame::Message;
        }
    });
    rx
}

struct Chat<'a, C: SessionMlsConfig> {
    lab: &'a mut Lab,
    group: LocalStreamGroup<C>,
    inbound: Inbound,
    messages: Messages,
    end: u64,
}

impl<C: SessionMlsConfig> Chat<'_, C> {
    fn send(&mut self, message: Message<'_>) -> Result<()> {
        let close = matches!(message, Message::Close);
        let time = self.lab.live(self.messages.deadline())?;
        let body = self.messages.send(message, time)?;
        let ciphertext = self.group.encrypt(&body)?;
        let frame = envelope(Frame::Message, ciphertext.as_bytes(), self.end)?;
        self.lab.live(self.messages.deadline())?;
        pipes::output(&frame)?;
        if close {
            pipes::output(&[pipes::FINISH])?;
        }
        Ok(())
    }

    fn expect(&mut self, expected: Message<'_>) -> Result<()> {
        let deadline = self.messages.deadline();
        let bytes = self.lab.wait(&self.inbound, deadline)?.ok_or("EOF")?;
        let envelope = Frame::Message.envelope(&bytes, self.end)?;
        let body = Zeroizing::new(self.group.decrypt(envelope.ciphertext())?);
        let message = self.messages.receive(&body, self.lab.live(deadline)?)?;
        require(message == expected)
    }
}

/// A dead worker or the time limit is never the refusal of the current phase.
#[cfg(test)]
pub fn broken_is_not_refused() -> Result<()> {
    for status in [
        Status::NotStarted,
        Status::Refused,
        Status::CommittedWithoutReady,
        Status::JoinFailed,
        Status::Ended,
    ] {
        let lab = |origin| -> Result<_> {
            Ok(Lab {
                policy: *pipes::OPT_IN,
                origin,
                clock: Clock::new(unix(), Duration::ZERO)?,
                status,
                script: Script::Original,
            })
        };
        let (tx, dead) = mpsc::sync_channel::<Result<()>>(1);
        let worker = thread::spawn(move || {
            let _tx = tx;
            panic!("synthetic")
        });
        require(worker.join().is_err())?;
        let mut stopped = lab(Instant::now())?;
        require(stopped.wait(&dead, u64::MAX).is_err() && stopped.status == Status::Broken)?;

        let past = Instant::now().checked_sub(LIMIT).ok_or("clock")?;
        let mut late = lab(past)?;
        require(late.live(u64::MAX).is_err() && late.status == Status::Broken)?;

        // A worker that reports a bad pipe, and an end in the profile, still refuse.
        let (tx, bad) = mpsc::sync_channel::<Result<()>>(1);
        tx.send(Err("synthetic".into()))?;
        let mut refused = lab(Instant::now())?;
        require(refused.wait(&bad, u64::MAX).is_err() && refused.status == status)?;
        require(refused.live(0).is_err() && refused.status == status)?;

        // A result counts only if it came before the time limit.
        for (started, expected) in [(Instant::now(), status), (past, Status::Broken)] {
            let (tx, result) = mpsc::sync_channel(1);
            tx.send(status).map_err(|_| "result")?;
            require(outcome(&result, started) == expected)?;
        }
    }
    Ok(())
}

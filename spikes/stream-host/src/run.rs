//! One run, in the order of the README's phase table.

use crate::{
    Result,
    admission::Issued,
    clock::{Clock, Now, Source},
    group::{Candidate, nonzero},
    io::{Input, Output},
    quiet, require,
    script::{Closer, Script},
    talk::Talk,
    wire::{Envelope, MAX_MESSAGE, MAX_REQUEST, MAX_WELCOME, Message},
};
use std::{
    io::{Read, Write},
    sync::atomic::{AtomicI32, Ordering},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// Exit statuses, set just before the effect that makes them true.
pub const CLOSED: i32 = 0;
/// The program failed or ran out of laboratory time. It is never a refusal,
/// and the group may already be committed.
pub const BROKEN: i32 = 1;
pub const USAGE: i32 = 2;
pub const NOT_STARTED: i32 = 10;
pub const REFUSED: i32 = 11;
pub const COMMITTED: i32 = 12;
pub const ENDED: i32 = 14;

const OPT_IN: &[u8] = b"local-stream-2-2";
const APPROVAL_SECONDS: u64 = 60;
const READY_SECONDS: u64 = 30;
const CLOSE_SECONDS: u64 = 5;
const CONTROL_LIMIT: usize = 4096;
/// One request, then every message that one sender may number.
const PEER_LIMIT: usize = 4 + MAX_REQUEST + 1024 * (4 + MAX_MESSAGE);

/// An effect that local policy is asked about just before it happens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Issue,
    Prompt,
    Add,
    Commit,
    Welcome,
}

/// Local permission for the (2,2) profile. There is no other profile to allow.
pub trait Policy {
    fn allows(&mut self, step: Step) -> bool;
}

pub struct Streams<P, O, C> {
    pub peer: P,
    pub output: O,
    pub control: C,
}

/// Profile time plus the shorter laboratory limit.
struct Time<S> {
    clock: Clock<S>,
    started: Instant,
    limit: Duration,
}

impl<S: Source> Time<S> {
    fn before(&mut self, ends: &[u64]) -> Result<Now> {
        require(self.started.elapsed() < self.limit)?;
        let now = self.clock.read()?;
        require(ends.iter().all(|&end| now.before(end)))?;
        Ok(now)
    }

    fn live<'a>(&'a mut self, ends: &'a [u64]) -> impl FnMut() -> Result<()> + 'a {
        move || self.before(ends).map(drop)
    }
}

fn framed(object: &[u8], most: usize) -> Result<Zeroizing<Vec<u8>>> {
    require((1..=most).contains(&object.len()))?;
    let length = quiet(u32::try_from(object.len()))?;
    Ok(tagged(&length.to_be_bytes(), object))
}

fn tagged(prefix: &[u8], rest: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([prefix, rest].concat())
}

/// Runs one session and leaves the status for a failure in `phase`. A failure
/// after the laboratory limit is broken, whatever caused it.
pub fn run(
    streams: Streams<
        impl Read + Send + 'static,
        impl Write + Send + 'static,
        impl Read + Send + 'static,
    >,
    source: impl Source,
    script: Script,
    policy: &mut dyn Policy,
    phase: &AtomicI32,
    limit: Duration,
) -> Result<()> {
    let started = Instant::now();
    let result = session(streams, source, script, policy, phase, (started, limit));
    if result.is_err() && started.elapsed() >= limit {
        phase.store(BROKEN, Ordering::SeqCst);
    }
    result
}

/// `phase` always holds the status for a refusal right now.
fn session(
    streams: Streams<
        impl Read + Send + 'static,
        impl Write + Send + 'static,
        impl Read + Send + 'static,
    >,
    source: impl Source,
    script: Script,
    policy: &mut dyn Policy,
    phase: &AtomicI32,
    (started, limit): (Instant, Duration),
) -> Result<()> {
    let mut time = Time {
        started,
        clock: Clock::start(source)?,
        limit,
    };

    // Local permission, then time, then keys. No peer stream is touched yet.
    let control = Input::start(streams.control, CONTROL_LIMIT);
    let opt_in = control.exact(OPT_IN.len(), &mut time.live(&[]))?;
    require(opt_in.as_slice() == OPT_IN && control.is_silent())?;
    require(policy.allows(Step::Issue))?;
    let invitation = Issued::new(time.before(&[])?)?;
    let expires = invitation.expires();
    let session_end = invitation.session_end();

    let output = Output::start(streams.output);
    let length = quiet(u16::try_from(invitation.bytes().len()))?.to_be_bytes();
    let handoff = tagged(&[0xf1, length[0], length[1]], invitation.bytes());
    phase.store(REFUSED, Ordering::SeqCst);
    output.send(handoff, &mut time.live(&[expires]))?;

    // One request.
    let peer = Input::start(streams.peer, PEER_LIMIT);
    let frame = peer.frame(MAX_REQUEST, &mut time.live(&[expires]))?;
    let request = invitation.verify(&frame, time.before(&[expires])?)?;
    let end = request.end();

    // One prompt and one answer, tied together by a fresh challenge.
    let challenge: [u8; 32] = nonzero()?;
    require(policy.allows(Step::Prompt))?;
    require(control.is_silent() && peer.is_silent())?;
    let approval_end = time.before(&[expires, end])?.wait(APPROVAL_SECONDS)?;
    let ends = [expires, end, approval_end];
    output.send(tagged(&[0xf3], &challenge), &mut time.live(&ends))?;
    let answer = control.exact(32 + 64, &mut time.live(&ends))?;
    control.ended(&mut time.live(&ends))?;
    let (echo, digits) = answer.split_at(32);
    require(echo == challenge && request.is_approved_by(digits))?;

    // One Add on a private candidate. Everything that can fail comes first.
    require(policy.allows(Step::Add) && peer.is_silent())?;
    let now = time.before(&[expires, end])?;
    let ready_end = now.wait(READY_SECONDS)?;
    let candidate = Candidate::stage(request, now)?;
    let envelope = Envelope {
        id: nonzero()?,
        expires: end,
        ciphertext: candidate.welcome().to_vec(),
    };
    let welcome = framed(&envelope.encode()?, MAX_WELCOME)?;
    require(policy.allows(Step::Commit) && peer.is_silent())?;
    time.before(&[expires, end, ready_end])?;
    phase.store(COMMITTED, Ordering::SeqCst);
    let member = candidate.commit(invitation);

    // Committed. From here a failure changes the report, never the membership.
    require(policy.allows(Step::Welcome))?;
    output.send(welcome, &mut time.live(&[end, ready_end]))?;
    let mut talk = Talk::new(member, session_end);
    let ends = [ready_end, session_end];
    let frame = peer.frame(MAX_MESSAGE, &mut time.live(&ends))?;
    require(talk.receive(&frame)? == Message::Ready)?;
    time.before(&ends)?;
    phase.store(ENDED, Ordering::SeqCst);

    // The fixed synthetic script. The guest answers each text before the next.
    let ends = [session_end];
    for (text, answer) in script.exchanges() {
        let text = framed(&talk.text(&text)?, MAX_MESSAGE)?;
        output.send(text, &mut time.live(&ends))?;
        let frame = peer.frame(MAX_MESSAGE, &mut time.live(&ends))?;
        require(talk.receive(&frame)? == Message::Text(answer))?;
    }
    if script.closer() == Closer::Guest {
        let frame = peer.frame(MAX_MESSAGE, &mut time.live(&ends))?;
        require(talk.receive(&frame)? == Message::Close)?;
    }

    // Protecting the close and framing it count against the same five seconds.
    let close_end = time.before(&ends)?.wait(CLOSE_SECONDS)?;
    let mut close = framed(&talk.close()?, MAX_MESSAGE)?;
    close.push(0xf4);
    let ends = [session_end, close_end];
    output.send(close, &mut time.live(&ends))?;
    drop(output);
    if script.closer() == Closer::Host {
        let frame = peer.frame(MAX_MESSAGE, &mut time.live(&ends))?;
        require(talk.receive(&frame)? == Message::Close)?;
    }
    peer.ended(&mut time.live(&ends))
}

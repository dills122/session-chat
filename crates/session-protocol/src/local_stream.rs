//! Explicit (2,2) in-memory laboratory profile proposed in ADR 0040.
//!
//! The caller owns policy, fresh paired clock samples, I/O and MLS. Abort the
//! run on *any* failure, including one after a successful state transition.

use crate::{MAX_PROTECTED_JOIN_REQUEST_BYTES, MAX_WIRE_OBJECT_BYTES, OpaqueEnvelope};
use minicbor::{Decoder, Encoder};
use std::{fmt, mem, time::Duration};
use zeroize::Zeroizing;

/// No input bytes, timing details or underlying decoder errors in diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("local stream refused")]
pub struct StreamError;

/// One client's clock history. All elapsed samples must share an origin.
pub struct Clock {
    anchor_unix: u64,
    anchor_elapsed: Duration,
    previous: Option<Duration>,
}

/// Paired whole Unix seconds. Obtain a fresh reading before each effect.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct Reading {
    /// Raw Unix clock for issuance, future checks and the start of waits.
    pub unix: u64,
    /// Guarded time for all exclusive deadlines.
    pub now: u64,
}

impl Clock {
    pub fn new(unix: Option<u64>, elapsed: Duration) -> Result<Self, StreamError> {
        Ok(Self {
            anchor_unix: unix.ok_or(StreamError)?,
            anchor_elapsed: elapsed,
            previous: Some(elapsed),
        })
    }

    pub fn read(&mut self, unix: Option<u64>, elapsed: Duration) -> Result<Reading, StreamError> {
        // A failed observation permanently invalidates this history.
        if elapsed < self.previous.take().ok_or(StreamError)? {
            return Err(StreamError);
        }
        let unix = unix.ok_or(StreamError)?;
        let delta = elapsed
            .checked_sub(self.anchor_elapsed)
            .ok_or(StreamError)?;
        let least = self
            .anchor_unix
            .checked_add(delta.as_secs())
            .and_then(|s| s.checked_add(u64::from(delta.subsec_nanos() != 0)))
            .ok_or(StreamError)?;
        if unix.checked_add(2).ok_or(StreamError)? < least {
            return Err(StreamError);
        }
        if unix > least {
            self.anchor_unix = unix;
            self.anchor_elapsed = elapsed;
        }
        self.previous = Some(elapsed);
        Ok(Reading {
            unix,
            now: unix.max(least),
        })
    }
}

impl Reading {
    pub fn approval_end(self) -> Result<u64, StreamError> {
        self.unix.checked_add(60).ok_or(StreamError)
    }

    pub fn ready_end(self) -> Result<u64, StreamError> {
        self.unix.checked_add(30).ok_or(StreamError)
    }

    pub fn close_end(self) -> Result<u64, StreamError> {
        self.unix.checked_add(5).ok_or(StreamError)
    }
}

/// Fixed by the signed invitation's issue time, independent of join time.
pub fn session_end(issued: u64) -> Result<u64, StreamError> {
    issued.checked_add(1800).ok_or(StreamError)
}

/// Expected object for this step, supplied locally. No type byte on the stream.
#[derive(Clone, Copy)]
pub enum Frame {
    Request,
    Welcome,
    Message,
}

impl Frame {
    fn check(self, len: usize) -> Result<(), StreamError> {
        let limit = match self {
            Self::Request => MAX_PROTECTED_JOIN_REQUEST_BYTES,
            Self::Welcome => MAX_WIRE_OBJECT_BYTES,
            Self::Message => 4096,
        };
        if !(1..=limit).contains(&len) {
            return Err(StreamError);
        }
        Ok(())
    }

    /// Validate the prefix before allocating or reading any payload.
    pub fn length(self, prefix: [u8; 4]) -> Result<usize, StreamError> {
        let len = usize::try_from(u32::from_be_bytes(prefix)).map_err(|_| StreamError)?;
        self.check(len)?;
        Ok(len)
    }

    /// Frame exactly one already encoded object.
    pub fn encode(self, object: &[u8]) -> Result<Vec<u8>, StreamError> {
        self.check(object.len())?;
        let len = u32::try_from(object.len()).map_err(|_| StreamError)?;
        Ok([&len.to_be_bytes()[..], object].concat())
    }

    /// Check an entire single frame. Validate the returned object separately.
    pub fn decode(self, frame: &[u8]) -> Result<&[u8], StreamError> {
        let (prefix, object) = frame.split_first_chunk().ok_or(StreamError)?;
        if self.length(*prefix)? != object.len() {
            return Err(StreamError);
        }
        Ok(object)
    }

    /// Validate an unframed Welcome or message before MLS. Use the endpoint
    /// end for Welcome and the session end for messages. IDs grant no rights
    /// and are deliberately not tracked for replay.
    pub fn envelope(self, object: &[u8], expected_end: u64) -> Result<OpaqueEnvelope, StreamError> {
        if matches!(self, Self::Request) {
            return Err(StreamError);
        }
        self.check(object.len())?;
        let envelope = OpaqueEnvelope::decode_canonical(object).map_err(|_| StreamError)?;
        if *envelope.envelope_id() == [0; 16] || envelope.expires_at_unix_seconds() != expected_end
        {
            return Err(StreamError);
        }
        Ok(envelope)
    }
}

const LAST: u16 = 1023;
const MAX_TEXT: usize = 1024;
// Seven-item array, four fixed fields, sequence (3), kind, bstr head (3).
const MAX_BODY: usize = 12 + MAX_TEXT;

/// Borrowed plaintext. Only [`Messages`] checks the sender and message order.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Message<'a> {
    Ready,
    Text(&'a str),
    Close,
}

impl fmt::Debug for Message<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Message([REDACTED])")
    }
}

fn valid_text(text: &str) -> bool {
    (1..=MAX_TEXT).contains(&text.len())
        && !text.chars().any(|c| c.is_control() || matches!(c,
            '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        && !text.chars().all(|c| matches!(c, ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}'
            | '\u{202f}' | '\u{205f}' | '\u{3000}'))
}

impl<'a> Message<'a> {
    /// Encode the nested plaintext for protection inside MLS only.
    pub fn encode(self, sequence: u16) -> Result<Vec<u8>, StreamError> {
        let (kind, content) = match self {
            Self::Ready if sequence == 0 => (1, ""),
            Self::Text(text) if sequence < LAST && valid_text(text) => (2, text),
            Self::Close if sequence <= LAST => (3, ""),
            _ => return Err(StreamError),
        };
        let mut e = Encoder::new(Vec::with_capacity(12 + content.len()));
        e.array(7)
            .and_then(|e| e.u8(1))
            .and_then(|e| e.u8(6))
            .and_then(|e| e.u8(2))
            .and_then(|e| e.u8(2))
            .and_then(|e| e.u16(sequence))
            .and_then(|e| e.u8(kind))
            .and_then(|e| e.bytes(content.as_bytes()))
            .map_err(|_| StreamError)?;
        Ok(e.into_writer())
    }

    /// Parse one canonical seven-field body, without granting permission to display it.
    pub fn decode(body: &'a [u8]) -> Result<(u16, Self), StreamError> {
        if body.len() > MAX_BODY {
            return Err(StreamError);
        }
        let mut d = Decoder::new(body);
        if d.array().map_err(|_| StreamError)? != Some(7) {
            return Err(StreamError);
        }
        for expected in [1, 6, 2, 2] {
            if d.u8().map_err(|_| StreamError)? != expected {
                return Err(StreamError);
            }
        }
        let sequence = d.u16().map_err(|_| StreamError)?;
        let kind = d.u8().map_err(|_| StreamError)?;
        let content = d.bytes().map_err(|_| StreamError)?;
        let message = match (kind, content) {
            (1, []) => Self::Ready,
            (2, bytes) => Self::Text(str::from_utf8(bytes).map_err(|_| StreamError)?),
            (3, []) => Self::Close,
            _ => return Err(StreamError),
        };
        // Reuse all content and sequence bounds and require shortest encodings.
        if d.position() != body.len()
            || Zeroizing::new(message.encode(sequence)?).as_slice() != body
        {
            return Err(StreamError);
        }
        Ok((sequence, message))
    }
}

enum Phase {
    SendReady,
    AwaitReady(u64),
    Open,
    PeerClosed,
    SentClose(u64),
    AwaitEof(u64),
    Ended,
}

/// One role's state after the exact group has been verified. Each operation
/// either makes a single transition or ends the run. Never retry a failed send.
pub struct Messages {
    session_end: u64,
    phase: Phase,
    outbound: u16,
    inbound: u16,
}

impl Messages {
    /// Supply the original ready end fixed immediately before the Add.
    pub fn host(session_end: u64, ready_end: u64) -> Self {
        Self {
            phase: Phase::AwaitReady(ready_end),
            ..Self::guest(session_end)
        }
    }

    pub fn guest(session_end: u64) -> Self {
        Self {
            session_end,
            phase: Phase::SendReady,
            outbound: 0,
            inbound: 0,
        }
    }

    /// Exclusive Unix end for the next operation. An ended run has no time left.
    pub fn deadline(&self) -> u64 {
        match self.phase {
            Phase::AwaitReady(end) | Phase::SentClose(end) | Phase::AwaitEof(end) => {
                end.min(self.session_end)
            }
            Phase::Ended => 0,
            _ => self.session_end,
        }
    }

    fn begin(&mut self, reading: Reading) -> Result<Phase, StreamError> {
        let deadline = self.deadline();
        let phase = mem::replace(&mut self.phase, Phase::Ended);
        if reading.now >= deadline {
            return Err(StreamError);
        }
        Ok(phase)
    }

    /// Return the next body for MLS. After Close flush and half-close the writer.
    pub fn send(&mut self, message: Message<'_>, reading: Reading) -> Result<Vec<u8>, StreamError> {
        let next = match (self.begin(reading)?, message) {
            (Phase::SendReady, Message::Ready) | (Phase::Open, Message::Text(_)) => Phase::Open,
            (Phase::Open, Message::Close) => Phase::SentClose(reading.close_end()?),
            (Phase::PeerClosed, Message::Close) => Phase::AwaitEof(reading.close_end()?),
            _ => return Err(StreamError),
        };
        let body = message.encode(self.outbound)?;
        self.outbound = self.outbound.checked_add(1).ok_or(StreamError)?;
        self.phase = next;
        Ok(body)
    }

    /// Only pass authenticated plaintext from the other member's verified leaf.
    /// Recheck time before display. Answer a peer Close once if still writing.
    pub fn receive<'a>(
        &mut self,
        body: &'a [u8],
        reading: Reading,
    ) -> Result<Message<'a>, StreamError> {
        let phase = self.begin(reading)?;
        let (sequence, message) = Message::decode(body)?;
        if sequence != self.inbound {
            return Err(StreamError);
        }
        let next = match (phase, message) {
            (Phase::AwaitReady(_), Message::Ready) | (Phase::Open, Message::Text(_)) => Phase::Open,
            (Phase::Open, Message::Close) => Phase::PeerClosed,
            (Phase::SentClose(end), Message::Text(_)) => Phase::SentClose(end),
            (Phase::SentClose(end), Message::Close) => Phase::AwaitEof(end),
            _ => return Err(StreamError),
        };
        self.inbound = self.inbound.checked_add(1).ok_or(StreamError)?;
        self.phase = next;
        Ok(message)
    }

    /// Report clean closure only on actual EOF, with no trailing byte.
    pub fn eof(&mut self, reading: Reading) -> Result<(), StreamError> {
        match self.begin(reading)? {
            Phase::AwaitEof(_) => Ok(()),
            _ => Err(StreamError),
        }
    }
}

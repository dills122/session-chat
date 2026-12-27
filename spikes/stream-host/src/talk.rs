//! Message order, numbers and closing, after the commit.

use crate::{
    Refused, Result,
    group::{Member, nonzero},
    require,
    wire::{Body, Envelope, MAX_MESSAGE, Message},
};

pub struct Talk {
    member: Member,
    session_end: u64,
    sent: u64,
    heard: u64,
    ready: bool,
    closed: bool,
    peer_closed: bool,
    failed: bool,
}

impl Talk {
    pub fn new(member: Member, session_end: u64) -> Self {
        Self {
            member,
            session_end,
            sent: 0,
            heard: 0,
            ready: false,
            closed: false,
            peer_closed: false,
            failed: false,
        }
    }

    /// After the guest's `close`, only our own `close` is left to send.
    pub fn text(&mut self, text: &str) -> Result<Vec<u8>> {
        require(!self.peer_closed)?;
        self.send(Message::Text(text.into()))
    }

    pub fn close(&mut self) -> Result<Vec<u8>> {
        let frame = self.send(Message::Close)?;
        self.closed = true;
        Ok(frame)
    }

    fn send(&mut self, message: Message) -> Result<Vec<u8>> {
        require(self.ready && !self.closed && !self.failed)?;
        let body = Body {
            sequence: self.sent,
            message,
        }
        .encode()?;
        let envelope = Envelope {
            id: nonzero()?,
            expires: self.session_end,
            ciphertext: self.member.protect(&body)?,
        };
        self.sent = self.sent.checked_add(1).ok_or(Refused)?;
        let frame = envelope.encode()?;
        require(frame.len() <= MAX_MESSAGE)?;
        Ok(frame)
    }

    /// Accepts the guest's next message. The first refusal is final.
    pub fn receive(&mut self, frame: &[u8]) -> Result<Message> {
        require(!self.failed)?;
        let message = self.open(frame);
        self.failed = message.is_err();
        message
    }

    fn open(&mut self, frame: &[u8]) -> Result<Message> {
        require(frame.len() <= MAX_MESSAGE && !self.peer_closed)?;
        let envelope = Envelope::decode(frame)?;
        require(envelope.expires == self.session_end)?;
        let body = Body::decode(&self.member.unprotect(&envelope.ciphertext)?)?;
        require(body.sequence == self.heard)?;
        // `ready` is the first message and only the first.
        require((body.message == Message::Ready) != self.ready)?;
        self.heard = self.heard.checked_add(1).ok_or(Refused)?;
        self.ready = true;
        self.peer_closed = body.message == Message::Close;
        Ok(body.message)
    }
}

//! Canonical CBOR objects of the profile.

use crate::{Refused, Result, require};
use minicbor::{Decoder, Encoder};
use zeroize::Zeroizing;

pub const PAIR: (u64, u64) = (2, 2);
pub const MAX_REQUEST: usize = 32 * 1024;
pub const MAX_INNER: usize = 24 * 1024;
pub const MAX_KEY_PACKAGE: usize = 16 * 1024;
pub const MAX_WELCOME: usize = 64 * 1024;
pub const MAX_CIPHERTEXT: usize = 60 * 1024;
pub const MAX_MESSAGE: usize = 4096;
pub const MAX_TEXT: usize = 1024;
pub const LAST_SEQUENCE: u64 = 1023;

/// Everything the invitation signature covers, apart from fixed values.
pub struct Terms {
    pub id: [u8; 16],
    pub issued: u64,
    pub expires: u64,
    pub challenge: [u8; 32],
    pub capability: Zeroizing<[u8; 32]>,
    pub verifier: [u8; 32],
    pub key_id: [u8; 16],
    pub hpke_key: [u8; 32],
}

impl Terms {
    /// Array positions 0 to 16, under a caller-chosen array length.
    fn write(&self, items: u64, pair: (u64, u64)) -> Writer {
        let mut w = Writer::array(items);
        for value in [2, 2, 1, 1, 1, pair.0, pair.1] {
            w.int(value);
        }
        w.bytes(&self.id).int(self.issued).int(self.expires);
        w.int(1).int(1);
        w.bytes(&self.challenge).bytes(self.capability.as_slice());
        w.bytes(&self.verifier)
            .bytes(&self.key_id)
            .bytes(&self.hpke_key);
        w
    }

    /// Domain-separated bytes that the invitation key signs.
    pub fn signature_input(&self, pair: (u64, u64)) -> Zeroizing<Vec<u8>> {
        let fields = self.write(17, pair).finish();
        let mut input = Zeroizing::new(Vec::with_capacity(512));
        input.extend_from_slice(b"session-chat/signed-invitation/v2\0");
        input.extend_from_slice(&fields);
        input
    }

    /// The complete invitation. It holds the capability, so treat it as secret.
    pub fn signed(&self, pair: (u64, u64), signature: &[u8; 64]) -> Zeroizing<Vec<u8>> {
        let mut w = self.write(18, pair);
        w.bytes(signature);
        w.finish()
    }

    pub fn psk_id(&self) -> Vec<u8> {
        let domain = b"session-chat/invitation-capability-psk/v1\0";
        [&domain[..], &self.id, &self.challenge, &self.key_id].concat()
    }

    pub fn hpke_info(&self, pair: (u64, u64)) -> Result<Vec<u8>> {
        let mut info = b"session-chat/join-request-hpke/v1\0".to_vec();
        for value in [2, 1, 1, pair.0, pair.1] {
            let value = u16::try_from(value).map_err(|_| Refused)?;
            info.extend_from_slice(&value.to_be_bytes());
        }
        info.extend_from_slice(&self.id);
        info.extend_from_slice(&self.challenge);
        info.extend_from_slice(&self.key_id);
        info.extend_from_slice(&self.hpke_key);
        info.extend_from_slice(&self.verifier);
        Ok(info)
    }
}

/// The protected outer request.
pub struct Sealed {
    pub invitation: [u8; 16],
    pub key_id: [u8; 16],
    pub encapsulated: [u8; 32],
    pub ciphertext: Vec<u8>,
}

impl Sealed {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::array(bytes, MAX_REQUEST, 7)?;
        r.ints(&[1, 3, 1])?;
        let sealed = Self {
            invitation: r.nonzero()?,
            key_id: r.nonzero()?,
            encapsulated: r.fixed()?,
            ciphertext: r.variable(1, MAX_REQUEST)?.to_vec(),
        };
        r.finish()?;
        Ok(sealed)
    }

    fn write(&self, items: u64) -> Writer {
        let mut w = Writer::array(items);
        w.int(1).int(3).int(1);
        w.bytes(&self.invitation)
            .bytes(&self.key_id)
            .bytes(&self.encapsulated);
        w
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = self.write(7);
        w.bytes(&self.ciphertext);
        w.finish().to_vec()
    }

    /// Positions 0 to 5 as their own six-item array.
    pub fn aad(&self) -> Vec<u8> {
        self.write(6).finish().to_vec()
    }
}

/// The decrypted request. The endpoint's random fields are checked and dropped.
pub struct Inner {
    pub invitation: [u8; 16],
    pub challenge: [u8; 32],
    pub key_id: [u8; 16],
    pub verifier: [u8; 32],
    pub issued: u64,
    pub expires: u64,
    pub reference: [u8; 32],
    pub key_package: Vec<u8>,
    pub identity: [u8; 32],
    pub leaf_key: [u8; 32],
    pub endpoint_expires: u64,
}

impl Inner {
    /// Reads the fields in position order.
    pub fn decode(bytes: &[u8], pair: (u64, u64)) -> Result<Self> {
        let mut r = Reader::array(bytes, MAX_INNER, 21)?;
        r.ints(&[1, 4, 1])?;
        let invitation = r.nonzero()?;
        let challenge = r.nonzero()?;
        let key_id = r.nonzero()?;
        let verifier = r.fixed()?;
        let _request_id: [u8; 16] = r.nonzero()?;
        let issued = r.int()?;
        let expires = r.int()?;
        require(expires > issued)?;
        let _nonce: [u8; 32] = r.nonzero()?;
        r.ints(&[1, 1])?;
        let reference = r.fixed()?;
        let key_package = r.variable(1, MAX_KEY_PACKAGE)?.to_vec();
        r.ints(&[1])?;
        let identity = r.nonzero()?;
        let leaf_key = r.fixed()?;
        r.ints(&[pair.0, pair.1])?;
        r.nested(7)?;
        r.ints(&[1, 5, pair.1])?;
        let _instance: [u8; 16] = r.nonzero()?;
        let _mailbox: [u8; 16] = r.nonzero()?;
        let _deposit: Zeroizing<[u8; 32]> = Zeroizing::new(r.nonzero()?);
        let endpoint_expires = r.int()?;
        r.finish()?;
        Ok(Self {
            invitation,
            challenge,
            key_id,
            verifier,
            issued,
            expires,
            reference,
            key_package,
            identity,
            leaf_key,
            endpoint_expires,
        })
    }
}

/// The opaque envelope v1.
pub struct Envelope {
    pub id: [u8; 16],
    pub expires: u64,
    pub ciphertext: Vec<u8>,
}

impl Envelope {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::array(bytes, MAX_WELCOME, 5)?;
        r.ints(&[1, 1])?;
        let envelope = Self {
            id: r.nonzero()?,
            expires: r.int()?,
            ciphertext: r.variable(1, MAX_CIPHERTEXT)?.to_vec(),
        };
        r.finish()?;
        Ok(envelope)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        require(self.id != [0; 16])?;
        require((1..=MAX_CIPHERTEXT).contains(&self.ciphertext.len()))?;
        let mut w = Writer::array(5);
        w.int(1).int(1).bytes(&self.id).int(self.expires);
        w.bytes(&self.ciphertext);
        Ok(w.finish().to_vec())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum Message {
    Ready,
    Text(String),
    Close,
}

/// One application message with its sender's own count.
pub struct Body {
    pub sequence: u64,
    pub message: Message,
}

impl Body {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::array(bytes, MAX_MESSAGE, 7)?;
        r.ints(&[1, 6, PAIR.0, PAIR.1])?;
        let sequence = r.int()?;
        let kind = r.int()?;
        let content = r.variable(0, MAX_TEXT)?;
        let message = match (kind, content) {
            (1, []) => Message::Ready,
            (2, text) => Message::Text(core::str::from_utf8(text).map_err(|_| Refused)?.into()),
            (3, []) => Message::Close,
            _ => return Err(Refused),
        };
        r.finish()?;
        let body = Self { sequence, message };
        body.check()?;
        Ok(body)
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.check()?;
        let (kind, content) = match &self.message {
            Message::Ready => (1, ""),
            Message::Text(text) => (2, text.as_str()),
            Message::Close => (3, ""),
        };
        let mut w = Writer::array(7);
        w.int(1).int(6).int(PAIR.0).int(PAIR.1);
        w.int(self.sequence).int(kind).bytes(content.as_bytes());
        Ok(w.finish())
    }

    fn check(&self) -> Result<()> {
        require(self.sequence <= LAST_SEQUENCE)?;
        require(self.sequence < LAST_SEQUENCE || self.message == Message::Close)?;
        match &self.message {
            Message::Text(text) => check_text(text),
            Message::Ready | Message::Close => Ok(()),
        }
    }
}

fn check_text(text: &str) -> Result<()> {
    require((1..=MAX_TEXT).contains(&text.len()))?;
    require(!text.chars().any(|c| {
        matches!(c,
            '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}' | '\u{61c}' | '\u{200e}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }))?;
    require(!text.chars().all(|c| {
        matches!(
            c,
            ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
                ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
        )
    }))
}

const VEC: &str = "writing to a vector cannot fail";

/// Writes shortest-form integers, definite byte strings and arrays.
struct Writer(Encoder<Vec<u8>>);

impl Writer {
    fn array(items: u64) -> Self {
        let mut writer = Self(Encoder::new(Vec::with_capacity(512)));
        writer.header(items);
        writer
    }
    fn header(&mut self, items: u64) -> &mut Self {
        self.0.array(items).expect(VEC);
        self
    }
    fn int(&mut self, value: u64) -> &mut Self {
        self.0.u64(value).expect(VEC);
        self
    }
    fn bytes(&mut self, value: &[u8]) -> &mut Self {
        self.0.bytes(value).expect(VEC);
        self
    }
    fn finish(self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.into_writer())
    }
}

/// Reads one array and writes the same values again. Only equal bytes pass, so
/// long integers, indefinite items and trailing bytes all refuse.
struct Reader<'b> {
    input: &'b [u8],
    decoder: Decoder<'b>,
    again: Writer,
}

impl<'b> Reader<'b> {
    fn array(input: &'b [u8], limit: usize, items: u64) -> Result<Self> {
        require(input.len() <= limit)?;
        let mut decoder = Decoder::new(input);
        require(decoder.array().map_err(|_| Refused)? == Some(items))?;
        Ok(Self {
            input,
            decoder,
            again: Writer::array(items),
        })
    }
    fn nested(&mut self, items: u64) -> Result<()> {
        require(self.decoder.array().map_err(|_| Refused)? == Some(items))?;
        self.again.header(items);
        Ok(())
    }
    fn int(&mut self) -> Result<u64> {
        let value = self.decoder.u64().map_err(|_| Refused)?;
        self.again.int(value);
        Ok(value)
    }
    fn ints(&mut self, expected: &[u64]) -> Result<()> {
        for &value in expected {
            require(self.int()? == value)?;
        }
        Ok(())
    }
    fn variable(&mut self, least: usize, most: usize) -> Result<&'b [u8]> {
        let value = self.decoder.bytes().map_err(|_| Refused)?;
        require((least..=most).contains(&value.len()))?;
        self.again.bytes(value);
        Ok(value)
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.variable(N, N)?.try_into().map_err(|_| Refused)
    }
    fn nonzero<const N: usize>(&mut self) -> Result<[u8; N]> {
        let value = self.fixed()?;
        require(value != [0; N])?;
        Ok(value)
    }
    fn finish(self) -> Result<()> {
        require(self.again.finish().as_slice() == self.input)
    }
}

#[cfg(test)]
mod tests;

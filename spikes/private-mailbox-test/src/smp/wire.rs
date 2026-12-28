//! The bytes of the protocol. Nothing here uses the network.

use super::SMP_VERSION;
use crate::{
    TestError,
    object::{LockedObject, OBJECT_BYTES},
};
use crypto_box::{
    PublicKey, SalsaBox, SecretKey,
    aead::{Aead, AeadCore, OsRng},
};
use ed25519_dalek::{Signer, SigningKey};

/// Everything travels in blocks of this size, in both directions.
pub const BLOCK_BYTES: usize = 16_384;
/// The largest message that a server takes.
pub const LARGEST_MESSAGE: usize = 16_048;
/// Our message: the version, "1", the sender's key, a nonce, then the locked part.
pub const DROP_OFF_BYTES: usize = 2 + 1 + 1 + KEY_BYTES + ID_BYTES + LOCKED_BYTES;

const _: () = assert!(DROP_OFF_BYTES <= LARGEST_MESSAGE);

/// How large a locked message could be in a body of `size` bytes. The rest is our form:
/// what `DROP_OFF_BYTES` counts beside the padded content, two bytes of length and the
/// header. A body that is not `DROP_OFF_BYTES` long pads to another size than the
/// specification does.
pub fn room_in(size: usize) -> usize {
    size.saturating_sub(DROP_OFF_BYTES - PADDED_BYTES + 2 + 1)
}

/// Also the size of a correlation ID, a message ID and a nonce.
pub const ID_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const LOCKED_BYTES: usize = PADDED_BYTES + TAG_BYTES;
/// The "confirmation" form is padded to this size before it is locked.
const PADDED_BYTES: usize = 15_904;
/// A delivery to the owner is padded to this size before the server encrypts it.
/// Measured. The specification gives two other sizes.
const DELIVERY_BYTES: usize = 16_066;
const PAD: u8 = b'#';
const TIME_BYTES: usize = 8;
/// A visitor cannot fake this note: every message starts with the server's time.
const NOTE: &[u8] = b"QUOTA ";

/// A public key travels as X.509 "SubjectPublicKeyInfo": 12 fixed bytes that name
/// the kind of key, then the key.
const KEY_BYTES: usize = PREFIX_BYTES + 32;
const PREFIX_BYTES: usize = 12;
const ED25519: &[u8; PREFIX_BYTES] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
const X25519: &[u8; PREFIX_BYTES] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x6e\x03\x21\x00";

/// For the format of our own drop-offs. The server does not look at it, and the
/// specification does not list the versions.
const DROP_OFF_VERSION: u16 = 1;
/// "Empty header": the message has no key in it for the owner to register.
const HEADER: u8 = b'_';

const BROKEN: TestError = TestError::Protocol("these bytes are damaged or in another format");
pub(super) const NOT_OURS: TestError =
    TestError::Protocol("a message in the mailbox is not one of ours");

/// Reads from the front. It never goes past the end.
pub(super) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, size: usize) -> Result<&'a [u8], TestError> {
        let (taken, rest) = self.0.split_at_checked(size).ok_or(BROKEN)?;
        self.0 = rest;
        Ok(taken)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], TestError> {
        self.take(N)?.try_into().map_err(|_| BROKEN)
    }

    pub fn word16(&mut self) -> Result<u16, TestError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// One byte of length, then that many bytes.
    pub fn short(&mut self) -> Result<&'a [u8], TestError> {
        let [size] = self.array()?;
        self.take(size.into())
    }

    pub fn exactly(&mut self, expected: &[u8]) -> Result<(), TestError> {
        let found = self.take(expected.len())?;
        (found == expected).then_some(()).ok_or(BROKEN)
    }

    pub fn end(self) -> Result<(), TestError> {
        self.0.is_empty().then_some(()).ok_or(BROKEN)
    }
}

pub(super) fn push_short(to: &mut Vec<u8>, bytes: &[u8]) -> Result<(), TestError> {
    let size = u8::try_from(bytes.len())
        .map_err(|_| TestError::Protocol("this does not fit in 255 bytes"))?;
    to.push(size);
    to.extend(bytes);
    Ok(())
}

/// Two bytes of length, the content, then `#` up to `size`.
pub fn pad(content: &[u8], size: usize) -> Result<Vec<u8>, TestError> {
    let length = u16::try_from(content.len())
        .ok()
        .filter(|_| content.len() + 2 <= size)
        .ok_or(TestError::Protocol("this does not fit in its block"))?;
    let mut padded = Vec::with_capacity(size);
    padded.extend(length.to_be_bytes());
    padded.extend(content);
    padded.resize(size, PAD);
    Ok(padded)
}

pub fn unpad(padded: &[u8]) -> Result<&[u8], TestError> {
    let mut reader = Reader(padded);
    let length = reader.word16()?;
    let content = reader.take(length.into())?;
    let rest = reader.0;
    rest.iter()
        .all(|byte| *byte == PAD)
        .then_some(content)
        .ok_or(BROKEN)
}

/// The first block from a server: its versions and the session ID. What follows is
/// a certificate chain and a key for a kind of signature that we do not use.
pub fn read_hello(block: &[u8]) -> Result<Vec<u8>, TestError> {
    let mut reader = Reader(unpad(block)?);
    let (oldest, newest) = (reader.word16()?, reader.word16()?);
    if !(oldest..=newest).contains(&SMP_VERSION) {
        return Err(TestError::Version { oldest, newest });
    }
    let session = reader.short()?;
    // An empty one would make a signature good on every connection.
    if session.len() != 32 {
        return Err(TestError::Protocol("a session ID has another size"));
    }
    Ok(session.to_vec())
}

/// Our one answer to that. It has no key, because only a proxy needs one.
pub(super) fn client_hello(identity: &[u8; 32]) -> Result<Vec<u8>, TestError> {
    let mut hello = SMP_VERSION.to_be_bytes().to_vec();
    push_short(&mut hello, identity)?;
    hello.extend(b"F"); // not a proxy
    hello.extend(b"0"); // no service certificate
    pad(&hello, BLOCK_BYTES)
}

/// One block with one command. The signature covers the session ID, which the block
/// itself leaves out.
pub fn command_block(
    session: &[u8],
    correlation: &[u8; ID_BYTES],
    queue: &[u8],
    command: &[u8],
    key: Option<&SigningKey>,
) -> Result<Vec<u8>, TestError> {
    let mut authorized = Vec::new();
    push_short(&mut authorized, correlation)?;
    push_short(&mut authorized, queue)?;
    authorized.extend(command);

    let mut transmission = Vec::new();
    match key {
        Some(key) => {
            let mut signed = Vec::new();
            push_short(&mut signed, session)?;
            signed.extend(&authorized);
            push_short(&mut transmission, &key.sign(&signed).to_bytes())?;
            // No second signature by a service. The specification lets a client leave
            // this out, but our server then answers "ERR BLOCK".
            transmission.push(b'0');
        }
        None => transmission.push(0),
    }
    transmission.extend(authorized);

    let length = u16::try_from(transmission.len())
        .map_err(|_| TestError::Protocol("this does not fit in its block"))?;
    let mut block = vec![1];
    block.extend(length.to_be_bytes());
    block.extend(transmission);
    pad(&block, BLOCK_BYTES)
}

/// One answer or notice from the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The ID of the command that it answers. Empty for a notice.
    pub correlation: Vec<u8>,
    pub queue: Vec<u8>,
    pub body: Vec<u8>,
}

/// A block holds one or more.
pub fn answers(block: &[u8]) -> Result<Vec<Answer>, TestError> {
    let mut reader = Reader(unpad(block)?);
    let [count] = reader.array()?;
    if count == 0 {
        return Err(BROKEN);
    }
    let mut answers = Vec::new();
    for _ in 0..count {
        let size = reader.word16()?;
        let mut part = Reader(reader.take(size.into())?);
        part.exactly(b"\x00")?; // a server does not sign
        let correlation = part.short()?;
        if ![0, ID_BYTES].contains(&correlation.len()) {
            return Err(BROKEN);
        }
        answers.push(Answer {
            correlation: correlation.to_vec(),
            queue: part.short()?.to_vec(),
            body: part.0.to_vec(),
        });
    }
    reader.end()?;
    Ok(answers)
}

/// What a new mailbox is for.
#[derive(Clone, Copy)]
pub(super) enum Kind {
    /// Anyone may write to it, and nobody can lock it.
    Contact,
    /// The first visitor may lock it. Only a test uses this.
    #[cfg_attr(not(feature = "test-commands"), allow(dead_code))]
    Messaging,
}

/// Creates a "contact" mailbox. `sign` is Ed25519 and `delivery` is X25519.
pub fn new_command(sign: &[u8; 32], delivery: &[u8; 32]) -> Vec<u8> {
    new_command_for(sign, delivery, Kind::Contact)
}

pub(super) fn new_command_for(sign: &[u8; 32], delivery: &[u8; 32], kind: Kind) -> Vec<u8> {
    let mut command = b"NEW ".to_vec();
    push_key(&mut command, ED25519, sign);
    push_key(&mut command, X25519, delivery);
    command.extend(b"0"); // no password
    command.extend(b"C"); // create it, and do not subscribe
    command.extend(b"1"); // it has a kind
    command.extend(match kind {
        Kind::Contact => b"C",
        Kind::Messaging => b"M",
    });
    command.extend(b"0"); // no short link
    command.extend(b"0"); // no notifications
    command
}

/// The answer to `NEW`: the owner's ID, the visitors' ID and the server's key.
pub(super) struct NewIds {
    pub recipient: Vec<u8>,
    pub sender: Vec<u8>,
    pub delivery: [u8; 32],
}

pub(super) fn read_ids(body: &[u8], kind: Kind) -> Result<NewIds, TestError> {
    let mut reader = Reader(body);
    reader.exactly(b"IDS ")?;
    let mut id = || {
        let id = reader.short()?;
        // The range is from the specification. Our server gives 24.
        (16..=24)
            .contains(&id.len())
            .then(|| id.to_vec())
            .ok_or(TestError::Protocol("a mailbox ID has another size"))
    };
    let (recipient, sender) = (id()?, id()?);
    let delivery = read_key(&mut reader, X25519)?;
    // The kind that we asked for, then no link, no service and no notifications.
    let expected = match kind {
        Kind::Contact => b"1C000",
        Kind::Messaging => b"1M000",
    };
    reader.exactly(expected)?;
    reader.end()?;
    Ok(NewIds {
        recipient,
        sender,
        delivery,
    })
}

/// One message as the server hands it to the owner.
#[derive(Debug)]
pub struct Delivery {
    pub id: [u8; ID_BYTES],
    pub content: Content,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Content {
    /// What a visitor sent, with the size of a drop-off. Nothing else is checked yet.
    Message(Vec<u8>),
    /// A visitor sent something that cannot be a drop-off.
    NotOurs,
    /// The server's own note, after the last message that fit. The mailbox stays
    /// full until this is confirmed too.
    WasFull,
}

/// `delivery` is the owner's key and `server` is the server's. An error is the
/// server's fault. What a visitor did wrong is `NotOurs`, so that it can be skipped.
pub fn open_delivery(
    delivery: &SecretKey,
    server: &[u8; 32],
    answer: &[u8],
) -> Result<Delivery, TestError> {
    let mut reader = Reader(answer);
    reader.exactly(b"MSG ")?;
    reader.exactly(&[ID_BYTES as u8])?;
    let id: [u8; ID_BYTES] = reader.array()?;
    let sealed = reader.0;
    if sealed.len() != DELIVERY_BYTES + TAG_BYTES {
        return Err(BROKEN);
    }
    // The message ID is also the nonce.
    let padded = SalsaBox::new(&PublicKey::from_bytes(*server), delivery)
        .decrypt(&id.into(), sealed)
        .map_err(|_| BROKEN)?;
    let content = unpad(&padded)?;

    let content = if content.len() == NOTE.len() + TIME_BYTES && content.starts_with(NOTE) {
        Content::WasFull
    } else {
        let mut parts = Reader(content);
        parts.take(TIME_BYTES)?; // the server's clock, which we do not use
        match parts.0.strip_prefix(b"F ") {
            Some(body) if body.len() == DROP_OFF_BYTES => Content::Message(body.to_vec()),
            _ => Content::NotOurs,
        }
    };
    Ok(Delivery { id, content })
}

/// "F" asks the server not to notify anyone.
pub fn send_command(body: &[u8]) -> Vec<u8> {
    [b"SEND F ", body].concat()
}

/// Locks `object` once more, to the mailbox's own key, with a new sender key. The
/// library does not clear all of the sender's secret key, so it can stay in memory for
/// a while.
pub fn lock_drop_off(queue_key: &[u8; 32], object: &LockedObject) -> Result<Vec<u8>, TestError> {
    let sender = SecretKey::generate(&mut OsRng);
    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let content = [&[HEADER], object.as_bytes().as_slice()].concat();
    let locked = SalsaBox::new(&PublicKey::from_bytes(*queue_key), &sender)
        .encrypt(&nonce, pad(&content, PADDED_BYTES)?.as_slice())
        .map_err(|_| TestError::Protocol("a drop-off cannot be locked"))?;

    let mut body = Vec::with_capacity(DROP_OFF_BYTES);
    body.extend(DROP_OFF_VERSION.to_be_bytes());
    body.extend(b"1"); // a sender key follows
    push_key(&mut body, X25519, sender.public_key().as_bytes());
    body.extend(nonce);
    body.extend(locked);
    Ok(body)
}

/// Opens what `lock_drop_off` made, and refuses everything else.
pub fn unlock_drop_off(reader: &SecretKey, body: &[u8]) -> Result<LockedObject, TestError> {
    let open = || {
        if body.len() != DROP_OFF_BYTES {
            return Err(NOT_OURS);
        }
        let mut parts = Reader(body);
        parts.exactly(&DROP_OFF_VERSION.to_be_bytes())?;
        parts.exactly(b"1")?;
        let sender = PublicKey::from_bytes(read_key(&mut parts, X25519)?);
        let nonce: [u8; ID_BYTES] = parts.array()?;
        let padded = SalsaBox::new(&sender, reader)
            .decrypt(&nonce.into(), parts.0)
            .map_err(|_| NOT_OURS)?;
        let content = unpad(&padded)?;
        if content.len() != 1 + OBJECT_BYTES || content[0] != HEADER {
            return Err(NOT_OURS);
        }
        LockedObject::from_bytes(&content[1..])
    };
    open().map_err(|_| NOT_OURS)
}

fn push_key(to: &mut Vec<u8>, prefix: &[u8; PREFIX_BYTES], key: &[u8; 32]) {
    to.push(KEY_BYTES as u8);
    to.extend(prefix);
    to.extend(key);
}

fn read_key(reader: &mut Reader<'_>, prefix: &[u8; PREFIX_BYTES]) -> Result<[u8; 32], TestError> {
    let mut key = Reader(reader.short()?);
    key.exactly(prefix)?;
    let bytes = key.array()?;
    key.end()?;
    Ok(bytes)
}

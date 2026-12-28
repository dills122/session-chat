//! A small SimpleX client: one mailbox, one locked message at a time.
//!
//! Written from the published specification and from what our own server answers.

mod client;
mod tls;
pub mod wire;

pub use client::{ANSWER_LIMIT, SmpConnection};

use crate::{TestError, object::LockedObject, path::Address};
use crypto_box::SecretKey;
use ed25519_dalek::SigningKey;
use std::fmt;
use wire::Reader;
use zeroize::Zeroizing;

/// The only version of the protocol that we speak.
pub const SMP_VERSION: u16 = 19;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmpServer {
    pub address: Address,
    /// SHA-256 of the server's offline certificate, all of its bytes.
    pub identity: [u8; 32],
}

impl SmpServer {
    pub fn to_bytes(&self) -> Result<Vec<u8>, TestError> {
        let mut bytes = self.identity.to_vec();
        bytes.extend(self.address.port.to_be_bytes());
        wire::push_short(&mut bytes, self.address.host.as_bytes())?;
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TestError> {
        let mut reader = Reader(bytes);
        let server = Self::read(&mut reader)?;
        reader.end()?;
        Ok(server)
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self, TestError> {
        let identity = reader.array()?;
        let port = reader.word16()?;
        let host = str::from_utf8(reader.short()?)
            .map_err(|_| TestError::Protocol("a server name is not text"))?;
        Ok(Self {
            address: Address {
                host: host.to_owned(),
                port,
            },
            identity,
        })
    }
}

/// What the owner of a mailbox keeps. Everything secret in it is cleared from
/// memory on drop by the libraries.
pub struct SmpMailbox {
    pub server: SmpServer,
    recipient_id: Vec<u8>,
    /// Signs every command of the owner.
    sign: SigningKey,
    /// The server encrypts each message once more on the way to the owner, with a
    /// secret from these two keys.
    delivery: SecretKey,
    server_delivery: [u8; 32],
    /// Opens what a visitor dropped off. Its public half is `SmpDropOff::queue_key`.
    reader: SecretKey,
}

impl SmpMailbox {
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, TestError> {
        let server = self.server.to_bytes()?;
        // Room for everything, so that no copy is left behind by growing.
        let size = server.len() + 1 + self.recipient_id.len() + 4 * 32;
        let mut bytes = Zeroizing::new(Vec::with_capacity(size));
        bytes.extend(server);
        wire::push_short(&mut bytes, &self.recipient_id)?;
        bytes.extend(&*Zeroizing::new(self.sign.to_bytes()));
        bytes.extend(&*Zeroizing::new(self.delivery.to_bytes()));
        bytes.extend(&self.server_delivery);
        bytes.extend(&*Zeroizing::new(self.reader.to_bytes()));
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TestError> {
        let mut reader = Reader(bytes);
        let mailbox = Self {
            server: SmpServer::read(&mut reader)?,
            recipient_id: reader.short()?.to_vec(),
            sign: SigningKey::from_bytes(&Zeroizing::new(reader.array()?)),
            delivery: SecretKey::from_bytes(reader.array()?),
            server_delivery: reader.array()?,
            reader: SecretKey::from_bytes(reader.array()?),
        };
        reader.end()?;
        Ok(mailbox)
    }

    fn open_delivery(&self, answer: &[u8]) -> Result<wire::Delivery, TestError> {
        wire::open_delivery(&self.delivery, &self.server_delivery, answer)
    }
}

impl fmt::Debug for SmpMailbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SmpMailbox(hidden)")
    }
}

/// What a visitor needs to leave a message. All of it is public.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmpDropOff {
    pub server: SmpServer,
    pub sender_id: Vec<u8>,
    pub queue_key: [u8; 32],
}

impl SmpDropOff {
    pub fn to_bytes(&self) -> Result<Vec<u8>, TestError> {
        let mut bytes = self.server.to_bytes()?;
        wire::push_short(&mut bytes, &self.sender_id)?;
        bytes.extend(self.queue_key);
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TestError> {
        let mut reader = Reader(bytes);
        let drop_off = Self {
            server: SmpServer::read(&mut reader)?,
            sender_id: reader.short()?.to_vec(),
            queue_key: reader.array()?,
        };
        reader.end()?;
        Ok(drop_off)
    }
}

/// One message from a mailbox. The server keeps it until `id` is confirmed.
pub struct Received {
    pub id: Vec<u8>,
    pub object: LockedObject,
}

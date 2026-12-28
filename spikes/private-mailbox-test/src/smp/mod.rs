//! A small SimpleX client: one mailbox, one locked message at a time.
//!
//! Written from the published specification and from what our own server answers.

mod client;
mod tls;
pub mod wire;

pub use client::{ANSWER_LIMIT, SmpConnection};

use crate::{TestError, object::LockedObject, path::Address};
use crypto_box::{
    SecretKey,
    aead::{OsRng, rand_core::RngCore},
};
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

/// A secret key of 32 random bytes, cleared from memory on drop. X25519 keys stay in
/// this form, because `crypto_box::SecretKey` clears only one of its two copies.
type Secret = Zeroizing<[u8; 32]>;

fn new_secret() -> Secret {
    let mut secret = Secret::default();
    OsRng.fill_bytes(secret.as_mut_slice());
    secret
}

/// For one use only. The library does not clear all of this copy, so its bytes can
/// stay in memory for a while after the drop.
fn x25519(secret: &Secret) -> SecretKey {
    SecretKey::from_bytes(**secret)
}

/// What the owner of a mailbox keeps. Its three secret keys, `sign`, `delivery` and
/// `reader`, are cleared from memory on drop, where they lie at that moment.
///
/// Copies elsewhere are not. `x25519` makes one for each use. `create` and `from_bytes`
/// move all three keys, `sign` too, and each move can leave a copy on the stack. We
/// measured such copies. They stay until something else overwrites them.
pub struct SmpMailbox {
    pub server: SmpServer,
    recipient_id: Vec<u8>,
    /// Signs every command of the owner.
    sign: SigningKey,
    /// The server encrypts each message once more on the way to the owner, with a
    /// secret from these two keys.
    delivery: Secret,
    server_delivery: [u8; 32],
    /// Opens what a visitor dropped off. Its public half is `SmpDropOff::queue_key`.
    reader: Secret,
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
        bytes.extend(self.delivery.as_slice());
        bytes.extend(&self.server_delivery);
        bytes.extend(self.reader.as_slice());
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TestError> {
        let mut reader = Reader(bytes);
        let mailbox = Self {
            server: SmpServer::read(&mut reader)?,
            recipient_id: reader.short()?.to_vec(),
            sign: SigningKey::from_bytes(&Zeroizing::new(reader.array()?)),
            delivery: Zeroizing::new(reader.array()?),
            server_delivery: reader.array()?,
            reader: Zeroizing::new(reader.array()?),
        };
        reader.end()?;
        Ok(mailbox)
    }

    fn open_delivery(&self, answer: &[u8]) -> Result<wire::Delivery, TestError> {
        wire::open_delivery(&x25519(&self.delivery), &self.server_delivery, answer)
    }

    fn unlock_drop_off(&self, body: &[u8]) -> Result<LockedObject, TestError> {
        wire::unlock_drop_off(&x25519(&self.reader), body)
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

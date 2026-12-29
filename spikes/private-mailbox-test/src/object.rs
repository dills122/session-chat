//! The fixed-size locked message: a 32-byte HPKE key, then the ciphertext.
//!
//! HPKE base mode with X25519, HKDF-SHA256 and AES-128-GCM. The plaintext is a
//! 2-byte big-endian length, the text, then zeros. Every message has the same
//! size and no header. It does not say who locked it.

use crate::TestError;
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::AesGcm128, kdf::HkdfSha256,
    kem::X25519HkdfSha256, setup_receiver, setup_sender,
};
use std::fmt;
use zeroize::Zeroizing;

pub const OBJECT_BYTES: usize = 15_000;
pub const LARGEST_TEXT: usize = PLAINTEXT_BYTES - LENGTH_BYTES;

const KEY_BYTES: usize = 32;
const TAG_BYTES: usize = 16;
const LENGTH_BYTES: usize = 2;
const PLAINTEXT_BYTES: usize = OBJECT_BYTES - KEY_BYTES - TAG_BYTES;
const INFO: &[u8] = b"session-chat/private-mailbox-test/v1";

pub struct LockedObject([u8; OBJECT_BYTES]);

impl LockedObject {
    pub fn as_bytes(&self) -> &[u8; OBJECT_BYTES] {
        &self.0
    }

    /// Checks only the size. `unlock` checks everything else.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TestError> {
        bytes
            .try_into()
            .map(Self)
            .map_err(|_| TestError::Protocol("a locked message has another size"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReaderPublicKey(<X25519HkdfSha256 as Kem>::PublicKey);

impl ReaderPublicKey {
    pub fn to_bytes(&self) -> [u8; KEY_BYTES] {
        self.0.to_bytes().into()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TestError> {
        Deserializable::from_bytes(bytes)
            .map(Self)
            .map_err(|_| TestError::Protocol("a public key has another size"))
    }
}

/// Cleared from memory on drop by the library.
pub struct ReaderSecretKey(<X25519HkdfSha256 as Kem>::PrivateKey);

impl ReaderSecretKey {
    pub fn generate() -> Self {
        Self(X25519HkdfSha256::gen_keypair().0)
    }

    pub fn public(&self) -> ReaderPublicKey {
        ReaderPublicKey(X25519HkdfSha256::sk_to_pk(&self.0))
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; KEY_BYTES]> {
        let mut bytes = Zeroizing::new([0; KEY_BYTES]);
        self.0.write_exact(bytes.as_mut_slice());
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TestError> {
        Deserializable::from_bytes(bytes)
            .map(Self)
            .map_err(|_| TestError::Protocol("a secret key has another size"))
    }
}

impl fmt::Debug for ReaderSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReaderSecretKey(hidden)")
    }
}

pub fn lock(reader: &ReaderPublicKey, text: &[u8]) -> Result<LockedObject, TestError> {
    let length = u16::try_from(text.len())
        .ok()
        .filter(|_| text.len() <= LARGEST_TEXT)
        .ok_or(TestError::Protocol("the text is too long"))?;
    let mut plaintext = Zeroizing::new([0; PLAINTEXT_BYTES]);
    let (head, space) = plaintext.split_at_mut(LENGTH_BYTES);
    head.copy_from_slice(&length.to_be_bytes());
    space[..text.len()].copy_from_slice(text);

    let failed = |_| TestError::Protocol("this public key cannot lock a message");
    let (key, mut context) =
        setup_sender::<AesGcm128, HkdfSha256, X25519HkdfSha256>(&OpModeS::Base, &reader.0, INFO)
            .map_err(failed)?;
    let sealed = context.seal(plaintext.as_slice(), b"").map_err(failed)?;
    let mut object = [0; OBJECT_BYTES];
    let (start, rest) = object.split_at_mut(KEY_BYTES);
    key.write_exact(start);
    rest.copy_from_slice(&sealed);
    Ok(LockedObject(object))
}

pub fn unlock(reader: &ReaderSecretKey, object: &LockedObject) -> Result<Vec<u8>, TestError> {
    let failed = |_| TestError::Protocol("the locked message does not open");
    let (key, sealed) = object.0.split_at(KEY_BYTES);
    let key = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(key).map_err(failed)?;
    let mut context = setup_receiver::<AesGcm128, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &reader.0,
        &key,
        INFO,
    )
    .map_err(failed)?;
    let plaintext = Zeroizing::new(context.open(sealed, b"").map_err(failed)?);

    let wrong = TestError::Protocol("the locked message has a wrong length or padding");
    let (length, space) = plaintext
        .split_first_chunk::<LENGTH_BYTES>()
        .ok_or(wrong.clone())?;
    let (text, padding) = space
        .split_at_checked(usize::from(u16::from_be_bytes(*length)))
        .ok_or(wrong.clone())?;
    if padding.iter().any(|byte| *byte != 0) {
        return Err(wrong);
    }
    Ok(text.to_vec())
}

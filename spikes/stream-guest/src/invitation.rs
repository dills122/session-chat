//! Signed capability invitation v2 with the (2,2) pair, and its time limits.

use crate::{Refused, Result, cbor::Reader, clock::Reading};
use ed25519_dalek::{Signature, VerifyingKey};
use zeroize::Zeroizing;

pub const LARGEST: usize = 512;
/// Array of 18, schema 2, type 2, both suites 1, join schema 1, the pair, and
/// the header of a 16-byte ID.
const PREFIX: [u8; 9] = [0x92, 2, 2, 1, 1, 1, 2, 2, 0x50];
const DOMAIN: &[u8] = b"session-chat/signed-invitation/v2\0";
/// Header and value of the last item.
const SIGNATURE_ITEM: usize = 66;

pub struct Invitation {
    pub id: [u8; 16],
    pub issued: u64,
    pub expires: u64,
    pub challenge: [u8; 32],
    pub capability: Zeroizing<[u8; 32]>,
    pub inviter: [u8; 32],
    pub key_id: [u8; 16],
    pub recipient: [u8; 32],
}

/// Every end that follows from the signed issue time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub leaf_from: u64,
    pub leaf_to: u64,
    pub session_end: u64,
}

impl Invitation {
    /// Structure first, then the strict signature.
    pub fn open(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > LARGEST || !bytes.starts_with(&PREFIX) {
            return Err(Refused);
        }
        let mut reader = Reader::array(bytes, 18)?;
        for value in [2, 2, 1, 1, 1, 2, 2] {
            reader.expect(value)?;
        }
        let id = *reader.nonzero()?;
        let issued = reader.uint()?;
        let expires = reader.uint()?;
        reader.expect(1)?;
        reader.expect(1)?;
        let invitation = Self {
            id,
            issued,
            expires,
            challenge: *reader.nonzero()?,
            capability: Zeroizing::new(*reader.nonzero()?),
            inviter: *reader.fixed()?,
            key_id: *reader.nonzero()?,
            recipient: *reader.nonzero()?,
        };
        let signature = Signature::from_bytes(reader.fixed()?);
        reader.end()?;
        if expires <= issued {
            return Err(Refused);
        }

        // Positions 0 to 16 as their own array are the same bytes under a
        // 17-item header, because every accepted item is canonical.
        let signed = &bytes[1..bytes.len() - SIGNATURE_ITEM];
        let mut input = Zeroizing::new(Vec::with_capacity(DOMAIN.len() + 1 + signed.len()));
        input.extend_from_slice(DOMAIN);
        input.push(0x91);
        input.extend_from_slice(signed);
        VerifyingKey::from_bytes(&invitation.inviter)
            .and_then(|key| key.verify_strict(&input, &signature))
            .map_err(|_| Refused)?;
        Ok(invitation)
    }

    pub fn check_time(&self, time: Reading) -> Result<Limits> {
        let leaf_from = self.issued.checked_sub(5).ok_or(Refused)?;
        let life = self.expires.checked_sub(self.issued).ok_or(Refused)?;
        if time.unix < leaf_from || time.now >= self.expires || life > 600 {
            return Err(Refused);
        }
        Ok(Limits {
            leaf_from,
            leaf_to: self.issued.checked_add(3_595).ok_or(Refused)?,
            session_end: self.issued.checked_add(1_800).ok_or(Refused)?,
        })
    }

    pub fn psk_id(&self) -> Vec<u8> {
        [
            b"session-chat/invitation-capability-psk/v1\0".as_slice(),
            &self.id,
            &self.challenge,
            &self.key_id,
        ]
        .concat()
    }

    pub fn hpke_info(&self) -> Vec<u8> {
        [
            b"session-chat/join-request-hpke/v1\0".as_slice(),
            // Invitation schema, encryption suite, join schema and the pair.
            &[0, 2, 0, 1, 0, 1, 0, 2, 0, 2],
            &self.id,
            &self.challenge,
            &self.key_id,
            &self.recipient,
            &self.inviter,
        ]
        .concat()
    }
}

/// Positions 0 to 16, for tests that sign their own invitations.
#[cfg(test)]
pub fn sign(fields: &Invitation, pair: (u64, u64), key: &ed25519_dalek::SigningKey) -> Vec<u8> {
    use crate::cbor::Writer;
    use ed25519_dalek::Signer;
    let write = |items| {
        Writer::array(items, LARGEST)
            .uint(2)
            .uint(2)
            .uint(1)
            .uint(1)
            .uint(1)
            .uint(pair.0)
            .uint(pair.1)
            .bytes(&fields.id)
            .uint(fields.issued)
            .uint(fields.expires)
            .uint(1)
            .uint(1)
            .bytes(&fields.challenge)
            .bytes(fields.capability.as_slice())
            .bytes(&fields.inviter)
            .bytes(&fields.key_id)
            .bytes(&fields.recipient)
    };
    let signature = key.sign(&[DOMAIN, &write(17).finish()].concat());
    write(18).bytes(&signature.to_bytes()).finish().to_vec()
}

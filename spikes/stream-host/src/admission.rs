//! One invitation, and the checks that turn one request into one review.

use crate::{
    Refused, Result,
    clock::Now,
    group::{Package, nonzero, suite},
    quiet, require,
    wire::{Inner, MAX_INNER, PAIR, Sealed, Terms},
};
use ed25519_dalek::{Signature, VerifyingKey};
use mls_rs::{
    CipherSuiteProvider,
    crypto::{HpkeCiphertext, HpkePsk, HpkePublicKey, HpkeSecretKey},
};
use zeroize::Zeroizing;

const INVITATION_SECONDS: u64 = 600;
const REQUEST_SECONDS: u64 = 120;
const SESSION_SECONDS: u64 = 1800;
const SKEW: u64 = 5;

/// The live invitation. It cannot be copied, and a commit consumes it.
pub struct Issued {
    terms: Terms,
    session_end: u64,
    bytes: Zeroizing<Vec<u8>>,
    opening_key: HpkeSecretKey,
}

impl Issued {
    /// Creates fresh keys and a signed (2,2) invitation.
    pub fn new(now: Now) -> Result<Self> {
        let suite = suite()?;
        let issued = now.unix;
        issued.checked_sub(SKEW).ok_or(Refused)?;
        let session_end = issued.checked_add(SESSION_SECONDS).ok_or(Refused)?;
        let (signing_key, verifier) = quiet(suite.signature_key_generate())?;
        let (opening_key, hpke_key) = quiet(suite.kem_generate())?;
        let terms = Terms {
            id: nonzero()?,
            issued,
            expires: issued.checked_add(INVITATION_SECONDS).ok_or(Refused)?,
            challenge: nonzero()?,
            capability: Zeroizing::new(nonzero()?),
            verifier: quiet(verifier.as_bytes().try_into())?,
            key_id: nonzero()?,
            hpke_key: quiet(hpke_key.as_ref().try_into())?,
        };
        let input = terms.signature_input(PAIR);
        let signature = quiet(suite.sign(&signing_key, &input))?;
        let signature: [u8; 64] = quiet(signature.as_slice().try_into())?;
        // A second library must accept it under the guest's strict rule.
        let key = quiet(VerifyingKey::from_bytes(&terms.verifier))?;
        quiet(key.verify_strict(&input, &Signature::from_bytes(&signature)))?;
        let bytes = terms.signed(PAIR, &signature);
        require(bytes.len() <= 512)?;
        Ok(Self {
            terms,
            session_end,
            bytes,
            opening_key,
        })
    }

    /// The bytes to hand over privately. They hold the capability.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn expires(&self) -> u64 {
        self.terms.expires
    }

    pub fn session_end(&self) -> u64 {
        self.session_end
    }

    /// The profile's host checks, in its order. This changes nothing.
    pub fn verify(&self, frame: &[u8], now: Now) -> Result<Request> {
        let terms = &self.terms;
        let sealed = Sealed::decode(frame)?;
        require(sealed.invitation == terms.id && sealed.key_id == terms.key_id)?;
        require(now.before(terms.expires))?;

        let aad = sealed.aad();
        let ciphertext = HpkeCiphertext {
            kem_output: sealed.encapsulated.to_vec(),
            ciphertext: sealed.ciphertext,
        };
        let psk_id = terms.psk_id();
        let plaintext = quiet(suite()?.hpke_open_psk(
            &ciphertext,
            &self.opening_key,
            &HpkePublicKey::from(terms.hpke_key.to_vec()),
            &terms.hpke_info(PAIR)?,
            Some(&aad),
            HpkePsk::new(&psk_id, terms.capability.as_slice()),
        ))?;
        require(plaintext.len() <= MAX_INNER)?;
        let inner = Inner::decode(&plaintext, PAIR)?;

        require(inner.invitation == terms.id)?;
        require(inner.challenge == terms.challenge)?;
        require(inner.key_id == terms.key_id)?;
        require(inner.verifier == terms.verifier)?;

        require(inner.issued >= terms.issued)?;
        require(inner.issued <= now.wait(SKEW)?)?;
        let length = inner.expires.checked_sub(inner.issued).ok_or(Refused)?;
        require((1..=REQUEST_SECONDS).contains(&length))?;
        require(inner.expires <= terms.expires)?;
        require(now.before(inner.expires))?;
        require(inner.endpoint_expires == inner.expires)?;

        Ok(Request {
            package: Package::verify(&inner, terms.issued, now)?,
            start: terms.issued,
            end: inner.expires,
        })
    }
}

/// One verified request waiting for one answer.
pub struct Request {
    pub(crate) package: Package,
    pub(crate) start: u64,
    end: u64,
}

impl Request {
    /// The request end, which is also the Welcome envelope's expiry.
    pub fn end(&self) -> u64 {
        self.end
    }

    /// Whether these are the exact 64 lowercase digits of this package.
    pub fn is_approved_by(&self, digits: &[u8]) -> bool {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let expected = self
            .package
            .reference
            .iter()
            .flat_map(|byte| [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 15)]]);
        digits.len() == 64 && digits.iter().copied().eq(expected)
    }
}

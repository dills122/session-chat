//! Synthetic signed proofs shared by the offline preview and the admission lab.
//!
//! Compiled only into the `github_preview` example and tests. The issuer key is
//! generated in memory. Nothing here is a wire format or contacts a service.

use ed25519_dalek::{Signature, Signer, SigningKey};
use session_crypto_mls::{
    KeyPackageMessage, MlsAdapterError, create_client, create_key_package_validator,
};
use zeroize::Zeroizing;

pub const NOW: u64 = 1_800_000_000; // Simulated clock.
pub const LIFETIME: u64 = 60;
pub const TARGET: u64 = u64::MAX;
pub const OTHER: u64 = TARGET - 1;
pub const EXPECTED_HOST: [u8; 32] = [4; 32]; // Guest's independent fixture for Demo Host.

pub fn synthetic_issuer() -> SigningKey {
    let mut seed = Zeroizing::new([0; 32]);
    aws_lc_rs::rand::fill(seed.as_mut()).expect("randomness for the offline issuer");
    SigningKey::from_bytes(&seed)
}

#[derive(Clone)]
pub struct Request {
    pub invitation: [u8; 16],
    pub challenge: [u8; 32],
    pub request_id: [u8; 16],
    pub verifier: [u8; 32],
    pub reference: [u8; 32],
    pub identity: [u8; 32],
    pub leaf: [u8; 32],
}

impl Request {
    /// Creates a fresh device and returns the KeyPackage its request describes.
    pub fn generate() -> Result<(Self, KeyPackageMessage), MlsAdapterError> {
        let bytes = create_client()?.generate_key_package(NOW)?;
        let package = create_key_package_validator().validate_key_package(bytes.as_bytes(), NOW)?;
        let request = Self {
            invitation: [1; 16],
            challenge: [2; 32],
            request_id: [3; 16],
            verifier: EXPECTED_HOST,
            reference: *package.key_package_reference(),
            identity: *package.credential_identity(),
            leaf: *package.leaf_signature_key(),
        };
        Ok((request, bytes))
    }

    // Fixed-width, example-only signature input. The host reconstructs the
    // ADR 0009 binding from its expected request and the pinned MLS profile.
    pub fn payload(&self, subject: u64, issued: u64, expires: u64) -> Vec<u8> {
        [
            b"session-chat/offline-github-preview/v1\0".as_slice(),
            &subject.to_be_bytes(),
            &self.invitation,
            &self.challenge,
            &self.request_id,
            &self.reference,
            &[0, 1, 0, 1, 0, 1], // MLS 1.0, CURVE25519_AES128, BasicCredential.
            &self.identity,
            &self.leaf,
            &self.verifier,
            &issued.to_be_bytes(),
            &expires.to_be_bytes(),
        ]
        .concat()
    }

    pub fn sign(&self, issuer: &SigningKey, subject: u64) -> Evidence {
        let expires = NOW + LIFETIME;
        Evidence {
            subject,
            issued: NOW,
            expires,
            signature: issuer.sign(&self.payload(subject, NOW, expires)),
        }
    }
}

pub struct Evidence {
    pub subject: u64,
    pub issued: u64,
    pub expires: u64,
    pub signature: Signature,
}

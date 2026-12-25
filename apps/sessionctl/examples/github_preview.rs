//! Offline GitHub invitation preview. No external accounts or membership decisions.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use session_crypto_mls::{MlsAdapterError, create_client, create_key_package_validator};
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000; // Simulated clock.
const LIFETIME: u64 = 60;
const TARGET: u64 = u64::MAX;
const OTHER: u64 = TARGET - 1;

fn synthetic_issuer() -> SigningKey {
    let mut seed = Zeroizing::new([0; 32]);
    aws_lc_rs::rand::fill(seed.as_mut()).expect("randomness for the offline issuer");
    SigningKey::from_bytes(&seed)
}

#[derive(Clone)]
struct Request {
    invitation: [u8; 16],
    challenge: [u8; 32],
    request_id: [u8; 16],
    verifier: [u8; 32],
    reference: [u8; 32],
    identity: [u8; 32],
    leaf: [u8; 32],
}

impl Request {
    fn fixture() -> Result<Self, MlsAdapterError> {
        let bytes = create_client()?.generate_key_package(NOW)?;
        let package = create_key_package_validator().validate_key_package(bytes.as_bytes(), NOW)?;
        Ok(Self {
            invitation: [1; 16],
            challenge: [2; 32],
            request_id: [3; 16],
            verifier: [4; 32],
            reference: *package.key_package_reference(),
            identity: *package.credential_identity(),
            leaf: *package.leaf_signature_key(),
        })
    }

    // Fixed-width, example-only signature input. The host reconstructs the
    // ADR 0009 binding from its expected request and the pinned MLS profile.
    fn payload(&self, subject: u64, issued: u64, expires: u64) -> Vec<u8> {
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

    fn sign(&self, issuer: &SigningKey, subject: u64) -> Evidence {
        let expires = NOW + LIFETIME;
        Evidence {
            subject,
            issued: NOW,
            expires,
            signature: issuer.sign(&self.payload(subject, NOW, expires)),
        }
    }
}

struct Evidence {
    subject: u64,
    issued: u64,
    expires: u64,
    signature: Signature,
}

struct Host {
    issuer: VerifyingKey,
    pending: Option<Request>,
}

impl Host {
    fn review(&mut self, proof: &Evidence, now: u64) -> Result<(), &'static str> {
        let request = self.pending.as_ref().ok_or("request already reviewed")?;
        let payload = request.payload(proof.subject, proof.issued, proof.expires);
        self.issuer
            .verify_strict(&payload, &proof.signature)
            .map_err(|_| "invalid signature or request binding")?;
        if proof.subject != TARGET {
            return Err("different account");
        }
        if !(proof.issued..proof.expires).contains(&now)
            || proof.expires.saturating_sub(proof.issued) > LIFETIME
        {
            return Err("outside proof lifetime");
        }
        self.pending = None;
        Ok(())
    }
}

fn main() -> Result<(), MlsAdapterError> {
    println!("Offline GitHub invitation preview (synthetic accounts only)");
    let issuer = synthetic_issuer();
    let request = Request::fixture()?;
    let other = request.sign(&issuer, OTHER);
    let target = request.sign(&issuer, TARGET);
    let mut host = Host {
        issuer: issuer.verifying_key(),
        pending: Some(request),
    };
    for proof in [&other, &target, &target] {
        match host.review(proof, NOW) {
            Ok(()) => {
                println!("Host review for Demo Guest");
                println!("  Numeric account ID matches the invitation.");
                println!("  Proof matches this request and device key.");
                println!("  Host approval still required.");
            }
            Err(reason) => println!("Demo Guest declined before review ({reason})."),
        }
    }
    println!("Preview ended. No membership granted.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (SigningKey, Request, Host) {
        let issuer = synthetic_issuer();
        let request = Request::fixture().unwrap();
        let host = Host {
            issuer: issuer.verifying_key(),
            pending: Some(request.clone()),
        };
        (issuer, request, host)
    }

    #[test]
    fn github_preview_only_reviews_the_target_once() {
        let (issuer, request, mut host) = fixture();
        let other = request.sign(&issuer, OTHER);
        let target = request.sign(&issuer, TARGET);
        assert_eq!(host.review(&other, NOW), Err("different account"));
        assert_eq!(host.review(&target, NOW), Ok(()));
        assert_eq!(host.review(&target, NOW), Err("request already reviewed"));
    }

    #[test]
    fn github_preview_rejects_wrong_issuer_and_modified_claims() {
        let (issuer, request, mut host) = fixture();
        let mut changed = request.sign(&issuer, OTHER);
        changed.subject = TARGET;
        assert!(host.review(&changed, NOW).is_err());
        let mut altered_time = request.sign(&issuer, TARGET);
        altered_time.expires -= 1;
        assert!(host.review(&altered_time, NOW).is_err());
        assert!(
            host.review(&request.sign(&synthetic_issuer(), TARGET), NOW)
                .is_err()
        );
        assert!(host.review(&request.sign(&issuer, TARGET), NOW).is_ok());
    }

    #[test]
    fn github_preview_rejects_early_and_expired_proofs() {
        let (issuer, request, mut host) = fixture();
        let proof = request.sign(&issuer, TARGET);
        assert_eq!(host.review(&proof, NOW - 1), Err("outside proof lifetime"));
        assert_eq!(
            host.review(&proof, NOW + LIFETIME),
            Err("outside proof lifetime")
        );
        assert!(host.review(&proof, NOW + LIFETIME - 1).is_ok());
    }

    #[test]
    fn github_preview_binds_each_request_and_device_field() {
        let (issuer, request, mut host) = fixture();
        let changes: &[fn(&mut Request)] = &[
            |r| r.invitation[0] ^= 1,
            |r| r.challenge[0] ^= 1,
            |r| r.request_id[0] ^= 1,
            |r| r.verifier[0] ^= 1,
            |r| r.reference[0] ^= 1,
            |r| r.identity[0] ^= 1,
            |r| r.leaf[0] ^= 1,
            |r| *r = Request::fixture().unwrap(),
        ];
        for change in changes {
            let mut changed = request.clone();
            change(&mut changed);
            let proof = changed.sign(&issuer, TARGET);
            assert_eq!(
                host.review(&proof, NOW),
                Err("invalid signature or request binding")
            );
        }
        assert!(host.review(&request.sign(&issuer, TARGET), NOW).is_ok());
    }
}

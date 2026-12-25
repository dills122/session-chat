//! Offline GitHub invitation preview. No external accounts or membership decisions.

use std::io::{self, BufRead, Write};

use ed25519_dalek::{SigningKey, VerifyingKey};

#[path = "support/offline_proof.rs"]
mod offline_proof;

use offline_proof::{
    EXPECTED_HOST, Evidence, LIFETIME, NOW, OTHER, Request, TARGET, synthetic_issuer,
};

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

fn preview(
    request: Request,
    input: impl BufRead,
    mut output: impl Write,
    make_issuer: impl FnOnce() -> SigningKey,
) -> io::Result<()> {
    writeln!(
        output,
        "Offline GitHub invitation preview (synthetic accounts only)"
    )?;
    if request.verifier != EXPECTED_HOST {
        return writeln!(
            output,
            "Destination differs from Demo Host. No proof created."
        );
    }
    writeln!(
        output,
        "Guest review for Demo Guest\n\
         Destination matches Demo Host in this simulation.\n\
         The inviter's real identity is unverified.\n\
         Demo Host would see your numeric account ID and three details\n\
         this device generates for the session.\n\
         - Session credential identity\n\
         - Public signing key\n\
         - MLS KeyPackage reference\n\
         Nothing leaves this computer.\n\
         Type /share to simulate sharing or press Enter to cancel."
    )?;
    output.flush()?;
    let mut answer = Vec::new();
    input.take(8).read_until(b'\n', &mut answer)?; // Longest valid reply includes CRLF.
    if !matches!(answer.as_slice(), b"/share\n" | b"/share\r\n") {
        return writeln!(output, "Cancelled. No proof created.");
    }

    let issuer = make_issuer();
    let other = request.sign(&issuer, OTHER);
    let target = request.sign(&issuer, TARGET);
    let mut host = Host {
        issuer: issuer.verifying_key(),
        pending: Some(request),
    };
    for proof in [&other, &target, &target] {
        match host.review(proof, NOW) {
            Ok(()) => {
                writeln!(output, "Host review for Demo Guest")?;
                writeln!(output, "  Numeric account ID matches the invitation.")?;
                writeln!(output, "  Proof matches this request and device key.")?;
                writeln!(output, "  Host approval still required.")?;
            }
            Err(reason) => writeln!(output, "Host rejected Demo Guest before review ({reason}).")?,
        }
    }
    writeln!(output, "Preview ended. No membership granted.")
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    preview(
        Request::generate()?.0,
        io::stdin().lock(),
        io::stdout().lock(),
        synthetic_issuer,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (SigningKey, Request, Host) {
        let issuer = synthetic_issuer();
        let request = Request::generate().unwrap().0;
        let host = Host {
            issuer: issuer.verifying_key(),
            pending: Some(request.clone()),
        };
        (issuer, request, host)
    }

    fn transcript(request: Request, answer: &str, issuer: fn() -> SigningKey) -> String {
        let mut output = Vec::new();
        preview(request, answer.as_bytes(), &mut output, issuer).unwrap();
        String::from_utf8(output).unwrap()
    }

    fn unexpected_issuer() -> SigningKey {
        panic!("must stop before creating the issuer")
    }

    #[test]
    fn github_preview_stops_before_signing_without_explicit_consent() {
        let request = Request::generate().unwrap().0;
        for answer in ["", "\n", "no\n/share\n", "/share", "/share \r\n"] {
            let text = transcript(request.clone(), answer, unexpected_issuer);
            assert!(text.contains("Cancelled. No proof created."));
            assert!(!text.contains("Host review"));
        }
    }

    #[test]
    fn github_preview_stops_before_signing_for_a_substituted_host() {
        let mut request = Request::generate().unwrap().0;
        request.verifier[0] ^= 1;
        let text = transcript(request, "/share\n", unexpected_issuer);
        assert!(text.contains("Destination differs from Demo Host. No proof created."));
        assert!(!text.contains("/share"));
        assert!(!text.contains("Host review"));
    }

    #[test]
    fn github_preview_discloses_facts_before_consent_and_reviews_once() {
        for answer in ["/share\n", "/share\r\n"] {
            let text = transcript(Request::generate().unwrap().0, answer, synthetic_issuer);
            let (guest, host) = text.split_once("Type /share").unwrap();
            assert!(guest.contains("Demo Host"));
            assert!(guest.contains("inviter's real identity is unverified"));
            assert!(guest.contains("numeric account ID"));
            assert!(guest.contains("credential identity"));
            assert!(guest.contains("Public signing key"));
            assert!(guest.contains("MLS KeyPackage reference"));
            assert!(host.contains("different account"));
            assert_eq!(host.matches("Host review for Demo Guest").count(), 1);
            assert!(host.contains("Host approval still required"));
            assert!(host.contains("request already reviewed"));
            assert!(host.contains("No membership granted"));
        }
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
            |r| *r = Request::generate().unwrap().0,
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

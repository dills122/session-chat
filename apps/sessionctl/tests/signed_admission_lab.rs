//! Test-only targeted admission laboratory (#483). See SEC-002, SEC-005,
//! SEC-006 and SEC-009. Synthetic accounts and an in-memory issuer only.

#[path = "../examples/support/offline_proof.rs"]
mod offline_proof;
#[path = "support/signed_admission.rs"]
mod signed_admission;

use std::sync::{Arc, Barrier, Mutex};

use ed25519_dalek::{Signer, SigningKey};
use offline_proof::{Evidence, LIFETIME, NOW, OTHER, Request, TARGET, synthetic_issuer};
use session_admission::PendingAdmission;
use session_crypto_mls::ValidatedKeyPackage;
use session_protocol::DepositCapability;
use signed_admission::{
    Choice, Disclosure, Guest, LAB_METHOD, MAXIMUM_REQUESTS, OTHER_ACCOUNT, OfflineLab, Outcome,
    Refusal, Stopped, TARGET_ACCOUNT, TargetedReview,
};

type RequestChange = fn(&mut Request);

fn target(marker: u8) -> Guest {
    Guest::new(marker, TARGET_ACCOUNT)
}

/// Opens one request and returns it with its otherwise valid proof.
fn opened(lab: &mut OfflineLab, marker: u8) -> (Guest, Evidence) {
    let guest = target(marker);
    lab.open(&guest, NOW).expect("request opens");
    let proof = lab.prove(&guest, Choice::Share).expect("consented proof");
    (guest, proof)
}

fn refusal(result: Result<TargetedReview, Refusal>) -> Refusal {
    result.expect_err("must not reach review")
}

fn signed_with(
    key: &SigningKey,
    request: &Request,
    subject: u64,
    issued: u64,
    expires: u64,
) -> Evidence {
    Evidence {
        subject,
        issued,
        expires,
        signature: key.sign(&request.payload(subject, issued, expires)),
    }
}

#[test]
fn matching_proof_reaches_review_once_with_its_exact_request() {
    let mut lab = OfflineLab::new();
    let (guest, proof) = opened(&mut lab, 0x31);
    let id = guest.request.request_id;

    let review = lab.host.review(id, &proof, NOW).expect("one review");
    let context = review.context();
    assert_eq!(context.method, LAB_METHOD);
    assert_eq!(context.invitation_id, lab.invitation.id);
    assert_eq!(context.request_id, id);
    assert_eq!(context.key_package_reference, guest.request.reference);
    assert_eq!(context.expires_at, NOW + LIFETIME);
    assert!(review.owns_described_device());

    assert_eq!(
        refusal(lab.host.review(id, &proof, NOW)),
        Refusal::NotPending
    );
    assert_eq!(lab.open(&guest, NOW), Err(Refusal::InvitationInReview));
    drop(review);
    // Losing the review does not make its proof usable again.
    assert_eq!(
        refusal(lab.host.review(id, &proof, NOW)),
        Refusal::NotPending
    );
}

#[test]
fn same_display_name_with_another_subject_is_refused() {
    assert_eq!(TARGET_ACCOUNT.display_name, OTHER_ACCOUNT.display_name);
    let mut lab = OfflineLab::new();
    let other = Guest::new(0x31, OTHER_ACCOUNT);
    assert_eq!(
        lab.attempt(&other, Choice::Share, NOW).expect_err("other"),
        Outcome::HostRefused(Refusal::DifferentAccount)
    );
    // The real target can still use the invitation.
    lab.attempt(&target(0x32), Choice::Share, NOW)
        .expect("target review");
}

#[test]
fn changed_issuer_audience_device_or_claims_leave_the_request_pending() {
    let mut lab = OfflineLab::new();
    let issuer = synthetic_issuer();
    lab.host = signed_admission::TargetedProvider::start(
        issuer.verifying_key(),
        lab.invitation,
        signed_admission::SeenRequests::default(),
    );
    let guest = target(0x31);
    lab.open(&guest, NOW).expect("request opens");
    let id = guest.request.request_id;

    let mut refused = vec![("issuer", guest.request.sign(&synthetic_issuer(), TARGET))];
    let changes: [(&str, RequestChange); 7] = [
        ("invitation", |request| request.invitation[0] ^= 1),
        ("challenge", |request| request.challenge[0] ^= 1),
        ("request", |request| request.request_id[0] ^= 1),
        ("audience", |request| request.verifier[0] ^= 1),
        ("KeyPackage", |request| request.reference[0] ^= 1),
        ("credential", |request| request.identity[0] ^= 1),
        ("signing key", |request| request.leaf[0] ^= 1),
    ];
    for (field, change) in changes {
        let mut changed = guest.request.clone();
        change(&mut changed);
        refused.push((field, changed.sign(&issuer, TARGET)));
    }
    let mut subject = guest.request.sign(&issuer, OTHER);
    subject.subject = TARGET;
    refused.push(("subject", subject));
    let mut expires = guest.request.sign(&issuer, TARGET);
    expires.expires += 1;
    refused.push(("expiry", expires));
    let mut other_method = guest.request.payload(TARGET, NOW, NOW + LIFETIME);
    other_method[0] ^= 1; // Same issuer and claims under another proof domain.
    refused.push((
        "method",
        Evidence {
            subject: TARGET,
            issued: NOW,
            expires: NOW + LIFETIME,
            signature: issuer.sign(&other_method),
        },
    ));

    for (field, proof) in &refused {
        assert_eq!(
            refusal(lab.host.review(id, proof, NOW)),
            Refusal::InvalidProof,
            "{field}"
        );
        assert_eq!(lab.host.pending_count(), 1, "{field}");
    }
    lab.host
        .review(id, &guest.request.sign(&issuer, TARGET), NOW)
        .expect("matching proof still reaches review");
}

#[test]
fn proof_for_one_device_cannot_review_a_substituted_valid_device() {
    let mut lab = OfflineLab::new();
    let guest = target(0x31);
    let proof = lab.prove(&guest, Choice::Share).expect("consented proof");
    lab.open(&target(0x31), NOW).expect("valid other device");
    assert_eq!(
        refusal(lab.host.review([0x31; 16], &proof, NOW)),
        Refusal::InvalidProof
    );

    let mut lab = OfflineLab::new();
    let mut malformed = guest.key_package.as_bytes().to_vec();
    malformed.push(0);
    assert_eq!(
        lab.host.open([0x31; 16], &malformed, NOW + LIFETIME, NOW),
        Err(Refusal::InvalidDevice)
    );
    // A refused device does not spend the request.
    lab.open(&guest, NOW).expect("exact device opens");
}

#[test]
fn proof_and_request_lifetimes_are_independent_and_exclusive() {
    let mut lab = OfflineLab::new();
    let issuer = synthetic_issuer();
    let start = |request_expires_at| {
        let mut host = signed_admission::TargetedProvider::start(
            issuer.verifying_key(),
            OfflineLab::new().invitation,
            signed_admission::SeenRequests::default(),
        );
        let guest = target(0x31);
        host.open(
            guest.request.request_id,
            guest.key_package.as_bytes(),
            request_expires_at,
            NOW,
        )
        .expect("request opens");
        (host, guest)
    };

    let (mut host, guest) = start(NOW + 2 * LIFETIME);
    let id = guest.request.request_id;
    let proof = guest.request.sign(&issuer, TARGET);
    for now in [NOW - 1, NOW + LIFETIME, NOW + LIFETIME + 1] {
        assert_eq!(
            refusal(host.review(id, &proof, now)),
            Refusal::OutsideLifetime,
            "{now}"
        );
    }
    let long = signed_with(&issuer, &guest.request, TARGET, NOW, NOW + LIFETIME + 1);
    assert_eq!(
        refusal(host.review(id, &long, NOW)),
        Refusal::OutsideLifetime
    );
    let reversed = signed_with(&issuer, &guest.request, TARGET, NOW + 1, NOW);
    assert_eq!(
        refusal(host.review(id, &reversed, NOW)),
        Refusal::OutsideLifetime
    );
    host.review(id, &proof, NOW + LIFETIME - 1)
        .expect("last valid second");

    // The request can end before its proof does.
    let (mut host, guest) = start(NOW + 5);
    let proof = guest.request.sign(&issuer, TARGET);
    assert_eq!(
        refusal(host.review(id, &proof, NOW + 5)),
        Refusal::OutsideLifetime
    );
    let review = host.review(id, &proof, NOW + 4).expect("still live");
    assert_eq!(review.context().expires_at, NOW + 5);

    let late = target(0x32);
    assert_eq!(
        lab.host
            .open([0x32; 16], late.key_package.as_bytes(), NOW, NOW),
        Err(Refusal::OutsideLifetime)
    );
}

#[test]
fn simultaneous_submissions_produce_one_review() {
    const SUBMITTERS: usize = 8;
    for _ in 0..8 {
        let mut lab = OfflineLab::new();
        let (guest, proof) = opened(&mut lab, 0x31);
        let host = Arc::new(Mutex::new(lab.host));
        let proof = Arc::new(proof);
        let start = Arc::new(Barrier::new(SUBMITTERS));
        let submitters: Vec<_> = (0..SUBMITTERS)
            .map(|_| {
                let (host, proof, start) = (host.clone(), proof.clone(), start.clone());
                let id = guest.request.request_id;
                std::thread::spawn(move || {
                    start.wait();
                    host.lock()
                        .expect("host owner")
                        .review(id, &proof, NOW)
                        .map(|review| review.context())
                })
            })
            .collect();
        let results: Vec<_> = submitters
            .into_iter()
            .map(|submitter| submitter.join().expect("submitter finished"))
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert!(
            results
                .iter()
                .all(|result| !matches!(result, Err(refusal) if *refusal != Refusal::NotPending))
        );
    }
}

#[test]
fn competing_requests_cannot_swap_proofs_or_share_an_invitation() {
    let mut lab = OfflineLab::new();
    let (first, first_proof) = opened(&mut lab, 0x31);
    let (second, second_proof) = opened(&mut lab, 0x32);
    for (id, proof) in [
        (first.request.request_id, &second_proof),
        (second.request.request_id, &first_proof),
    ] {
        assert_eq!(
            refusal(lab.host.review(id, proof, NOW)),
            Refusal::InvalidProof
        );
    }
    assert_eq!(lab.host.pending_count(), 2);

    let review = lab
        .host
        .review(second.request.request_id, &second_proof, NOW)
        .expect("second device wins");
    assert_eq!(
        review.context().key_package_reference,
        second.request.reference
    );
    assert_eq!(
        refusal(lab.host.review(first.request.request_id, &first_proof, NOW)),
        Refusal::NotPending
    );
    assert_eq!(
        lab.open(&target(0x33), NOW),
        Err(Refusal::InvitationInReview)
    );
}

#[test]
fn restart_never_turns_an_earlier_request_into_a_new_review() {
    for reviewed_before_restart in [false, true] {
        let mut lab = OfflineLab::new();
        let (guest, proof) = opened(&mut lab, 0x31);
        let id = guest.request.request_id;
        if reviewed_before_restart {
            lab.host.review(id, &proof, NOW).expect("one review");
        }

        let mut lab = lab.restart_host();
        assert_eq!(
            refusal(lab.host.review(id, &proof, NOW)),
            Refusal::NotPending
        );
        // The proof is still valid and unexpired. Replaying the whole request
        // must not rebuild the lost context.
        assert_eq!(lab.open(&guest, NOW), Err(Refusal::RequestAlreadySeen));
        assert_eq!(
            refusal(lab.host.review(id, &proof, NOW)),
            Refusal::NotPending
        );

        // Starting over needs a new request and new consent.
        let contacts = lab.issuer.contacts();
        lab.attempt(&target(0x32), Choice::Share, NOW)
            .expect("fresh request");
        assert_eq!(lab.issuer.contacts(), contacts + 1);
    }
}

#[test]
fn evidence_needs_consent_for_the_exact_destination_and_device() {
    assert_eq!(Disclosure::FACTS.len(), 4);
    let mut lab = OfflineLab::new();
    let guest = target(0x31);
    assert_eq!(
        lab.attempt(&guest, Choice::Decline, NOW)
            .expect_err("declined"),
        Outcome::GuestStopped(Stopped::Declined)
    );

    let mut redirected = target(0x31);
    redirected.request.verifier[0] ^= 1;
    for choice in [Choice::Share, Choice::Decline] {
        assert_eq!(
            lab.attempt(&redirected, choice, NOW)
                .expect_err("other host"),
            Outcome::GuestStopped(Stopped::DestinationChanged)
        );
    }

    // Consent does not survive a change made after the prompt.
    let changes: [fn(&mut Guest); 4] = [
        |guest| guest.request.verifier[0] ^= 1,
        |guest| guest.request.request_id[0] ^= 1,
        |guest| guest.request.leaf[0] ^= 1,
        |guest| guest.account = OTHER_ACCOUNT,
    ];
    for change in changes {
        let mut guest = target(0x31);
        let consent = Disclosure::prepare(&guest.request, guest.account)
            .and_then(|disclosure| disclosure.decide(Choice::Share))
            .expect("consent");
        change(&mut guest);
        assert_eq!(
            lab.issuer
                .attest(consent, &guest.request, guest.account)
                .err(),
            Some(Stopped::ChangedAfterConsent)
        );
    }
    assert_eq!(lab.issuer.contacts(), 0);
    assert_eq!(lab.host.pending_count(), 0);

    // Positive control: the same path contacts the issuer once with consent.
    lab.attempt(&guest, Choice::Share, NOW)
        .expect("consented review");
    assert_eq!(lab.issuer.contacts(), 1);
}

/// Fails to compile if a review gains a route to authority. It cannot be
/// copied, enter the shared approval contract, or become a KeyPackage for an
/// MLS Add or a mailbox right.
macro_rules! review_is_never {
    ($($bound:path),+) => {$(
        const _: () = {
            trait AmbiguousIf<Marker> {
                const CHECK: () = ();
            }
            impl<T> AmbiguousIf<()> for T {}
            impl<T: $bound> AmbiguousIf<u8> for T {}
            <TargetedReview as AmbiguousIf<_>>::CHECK
        };
    )+};
}
review_is_never!(
    Clone,
    PendingAdmission,
    Into<ValidatedKeyPackage>,
    Into<DepositCapability>
);

#[test]
fn unmatched_requests_stay_bounded_without_eviction() {
    let mut lab = OfflineLab::new();
    let (first, proof) = opened(&mut lab, 1);
    for marker in 2..=MAXIMUM_REQUESTS as u8 {
        lab.open(&target(marker), NOW).expect("within bound");
    }
    assert_eq!(lab.open(&target(0x7f), NOW), Err(Refusal::CapacityExceeded));
    lab.host
        .review(first.request.request_id, &proof, NOW)
        .expect("earliest request was not evicted");
}

#[test]
fn review_diagnostics_omit_identifiers() {
    let mut lab = OfflineLab::new();
    let guest = target(0x31);
    let review = lab.attempt(&guest, Choice::Share, NOW).expect("review");
    let rendered = format!("{review:?} {:?}", review.context());
    let hidden = [
        TARGET.to_string(),
        format!("{:?}", guest.request.request_id),
        format!("{:?}", guest.request.reference),
        format!("{:?}", guest.request.identity),
        format!("{:?}", guest.request.leaf),
        format!("{:?}", lab.invitation.id),
    ];
    for value in &hidden {
        assert!(!rendered.contains(value), "identifier in diagnostics");
    }
    assert!(rendered.contains(LAB_METHOD));
}

#[test]
fn shipped_binaries_do_not_contain_the_synthetic_proof_domain() {
    let domain = b"session-chat/offline-github-preview/v1\0";
    let contains = |path: &std::path::Path| {
        std::fs::read(path)
            .expect("readable binary")
            .windows(domain.len())
            .any(|window| window == domain)
    };
    assert!(
        contains(&std::env::current_exe().expect("test binary")),
        "detector must find the domain in this test"
    );
    for binary in [
        env!("CARGO_BIN_EXE_sessionctl"),
        env!("CARGO_BIN_EXE_sessionctl-chat"),
        env!("CARGO_BIN_EXE_sessionctl-fast-adapter"),
        env!("CARGO_BIN_EXE_sessionctl-l1"),
        env!("CARGO_BIN_EXE_sessionctl-l2"),
        env!("CARGO_BIN_EXE_sessionctl-net"),
        env!("CARGO_BIN_EXE_sessionctl-pair"),
    ] {
        assert!(!contains(binary.as_ref()), "{binary}");
    }
}

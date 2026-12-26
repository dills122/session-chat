//! Capability and targeted admission in consecutive runs (#484). See SEC-001,
//! SEC-002, SEC-003 and SEC-005. The targeted path is a test-only laboratory
//! that ends at review. Synthetic accounts and local delivery only.

#[allow(dead_code, reason = "the #511 model uses the restart steps")]
#[path = "support/mixed_admission.rs"]
mod mixed_admission;
#[path = "../examples/support/offline_proof.rs"]
mod offline_proof;
#[allow(
    dead_code,
    reason = "the #483 laboratory tests use the rest of this module"
)]
#[path = "support/signed_admission.rs"]
mod signed_admission;

use std::collections::HashSet;

use admission_capability::ManualApprovalDecision::{Approve, Reject};
use ed25519_dalek::Signature;
use mixed_admission::{
    Calls, End, Fresh, Membership, Method, MixedLab, Report, Stop, capability_run, targeted_run,
};
use offline_proof::{Evidence, LIFETIME, NOW, OTHER, TARGET};
use session_protocol::ProtectedJoinRequest;
use signed_admission::{Choice, Refusal, Stopped, TARGET_ACCOUNT};

const NO_CALLS: Calls = Calls {
    lookup: 0,
    bridge: 0,
    evidence: 0,
    review: 0,
};
const JOINED: Report = Report {
    method: Method::Capability,
    end: End::Joined,
    calls: NO_CALLS,
    membership: Membership {
        members: 2,
        epoch: 1,
        welcome_waiting: false,
    },
};

const fn stopped(stop: Stop, calls: Calls) -> Report {
    Report {
        method: Method::TargetedAccount,
        end: End::Stopped(stop),
        calls,
        membership: Membership::HOST_ONLY,
    }
}

const DECLINED: Report = stopped(
    Stop::Guest(Stopped::Declined),
    Calls {
        lookup: 1,
        ..NO_CALLS
    },
);
const REVIEWED: Report = Report {
    method: Method::TargetedAccount,
    end: End::ReviewedWithoutMembership,
    calls: Calls {
        lookup: 1,
        bridge: 1,
        evidence: 1,
        review: 1,
    },
    membership: Membership::HOST_ONLY,
};

fn assert_every_run_was_fresh(lab: &MixedLab) {
    let distinct =
        |field: fn(&Fresh) -> &[u8]| lab.used.iter().map(field).collect::<HashSet<_>>().len();
    let fields: [fn(&Fresh) -> &[u8]; 4] = [
        |run| &run.invitation,
        |run| &run.request,
        |run| &run.device,
        |run| &run.group,
    ];
    for field in fields {
        assert_eq!(distinct(field), lab.used.len());
    }
}

#[test]
fn capability_works_before_and_after_a_targeted_refusal_and_review() {
    let mut lab = MixedLab::new();
    let reports = [
        lab.capability(Approve),
        lab.targeted(Choice::Decline),
        lab.targeted(Choice::Share),
        lab.capability(Approve),
    ];
    assert_eq!(reports, [JOINED, DECLINED, REVIEWED, JOINED]);
    assert_every_run_was_fresh(&lab);
    // Redacted counts for review. Run with `--nocapture`.
    for (run, report) in reports.iter().enumerate() {
        println!("run {}: {report:?}", run + 1);
    }
}

#[test]
fn issuer_outage_stops_only_the_targeted_run() {
    let mut lab = MixedLab::new();
    lab.accounts.available = false;
    let outage = stopped(
        Stop::IssuerUnavailable,
        Calls {
            lookup: 1,
            bridge: 1,
            ..NO_CALLS
        },
    );
    assert_eq!(
        [
            lab.capability(Approve),
            lab.targeted(Choice::Decline),
            lab.targeted(Choice::Share),
            lab.capability(Approve),
        ],
        [JOINED, DECLINED, outage, JOINED]
    );
    // The outage left no state that a recovered issuer would act on.
    lab.accounts.available = true;
    assert_eq!(lab.targeted(Choice::Share), REVIEWED);
    assert_every_run_was_fresh(&lab);
}

#[test]
fn stale_account_selection_stops_only_the_targeted_run() {
    let mut lab = MixedLab::new();
    lab.make_selection_stale();
    let stale = stopped(
        Stop::StaleSelection,
        Calls {
            lookup: 1,
            ..NO_CALLS
        },
    );
    assert_eq!(
        [
            lab.capability(Approve),
            lab.targeted(Choice::Share),
            lab.capability(Approve),
        ],
        [JOINED, stale, JOINED]
    );
    // Only an explicit new selection helps. The lookup never rebinds the old one.
    assert_eq!(lab.targeted(Choice::Share), stale);
    lab.selection = TARGET_ACCOUNT;
    assert_eq!(lab.targeted(Choice::Share), REVIEWED);
}

#[test]
fn declining_a_capability_request_adds_nobody() {
    let mut lab = MixedLab::new();
    assert_eq!(
        lab.capability(Reject),
        Report {
            end: End::Declined,
            membership: Membership::HOST_ONLY,
            ..JOINED
        }
    );
    assert_eq!(lab.capability(Approve), JOINED);
}

/// Two capability runs wait at once and get each other's answers. Neither is
/// decided, and nothing falls back to the account service to sort it out.
#[test]
fn a_swapped_capability_answer_decides_nothing_and_calls_no_account_service() {
    for available in [true, false] {
        let mut lab = MixedLab::new();
        lab.accounts.available = available;
        let (mut first, mut second) = (capability_run(), capability_run());
        assert!(first.present() && second.present());
        let approve = second
            .offer(first.answer(Approve))
            .err()
            .expect("another run's approval was used");
        let decline = first
            .offer(second.answer(Reject))
            .err()
            .expect("another run's decline was used");
        assert!(first.awaits_decision() && second.awaits_decision());
        assert_eq!(first.membership(), Membership::HOST_ONLY);
        assert_eq!(second.membership(), Membership::HOST_ONLY);

        let approved = first.offer(approve).expect("own approval");
        assert!(second.offer(decline).expect("own decline").is_none());
        assert!(first.add(approved.expect("approval to add")));
        first.join();
        assert_eq!(first.membership(), JOINED.membership);
        assert_eq!(second.membership(), Membership::HOST_ONLY);
        assert_eq!(lab.accounts.calls(), NO_CALLS);
    }
}

#[test]
fn the_durable_headless_flow_needs_no_account_service() {
    let mut lab = MixedLab::new();
    lab.accounts.available = false;
    let before = lab.accounts.calls();
    let first = sessionctl::run_phase_one_demo().expect("flow before targeted runs");
    assert_eq!(lab.accounts.calls(), before);
    lab.targeted(Choice::Share);
    let before = lab.accounts.calls();
    assert_ne!(before, NO_CALLS, "the counter is active");
    let second = sessionctl::run_phase_one_demo().expect("flow after an outage");
    assert_eq!(lab.accounts.calls(), before);
    assert!(first == second && second.welcome_delivered());
}

#[test]
fn a_targeted_proof_cannot_enter_capability_admission() {
    let mut lab = MixedLab::new();
    let mut targeted = targeted_run(&lab.accounts, TARGET);
    let proof = lab
        .accounts
        .prove(&targeted.guest, Choice::Share)
        .expect("proof");
    targeted.open().expect("fresh request opens");
    let request = &targeted.guest.0.request;
    let mut bytes = request.payload(proof.subject, proof.issued, proof.expires);
    bytes.extend_from_slice(&proof.signature.to_bytes());

    let mut capability = capability_run();
    assert!(ProtectedJoinRequest::decode_canonical(&bytes).is_err());
    // Even inside a well-formed request for the live invitation.
    let wrapped = ProtectedJoinRequest::new(
        *capability.issued.invitation_id(),
        *capability.issued.invitation().invitation_key_id(),
        [7; 32],
        bytes,
    )
    .expect("well-formed envelope");
    assert!(!capability.opens(&wrapped));
    assert_eq!(capability.verifier.pending_count(), 0);
    assert_eq!(capability.membership(), Membership::HOST_ONLY);

    // Both genuine inputs still work with their own method.
    assert!(capability.opens(&capability.request));
    targeted
        .review(&mut lab.accounts, &proof)
        .expect("own review");
    assert_eq!(targeted.membership(), Membership::HOST_ONLY);
}

#[test]
fn a_capability_request_cannot_enter_targeted_review() {
    let mut lab = MixedLab::new();
    let capability = capability_run();
    let mut targeted = targeted_run(&lab.accounts, TARGET);
    targeted.open().expect("fresh request opens");
    // The host's real invitation signature is valid Ed25519 for another purpose.
    let replayed = Evidence {
        subject: TARGET,
        issued: NOW,
        expires: NOW + LIFETIME,
        signature: Signature::from_bytes(capability.issued.invitation().signature()),
    };
    assert_eq!(
        targeted.review(&mut lab.accounts, &replayed).err(),
        Some(Refusal::InvalidProof)
    );
    assert_eq!(
        targeted.provider.open(
            [9; 16],
            &capability.wire[0], // Sealed request bytes are not a device.
            NOW + LIFETIME,
            NOW
        ),
        Err(Refusal::InvalidDevice)
    );
    let proof = lab
        .accounts
        .prove(&targeted.guest, Choice::Share)
        .expect("proof");
    // The capability guest's real device cannot borrow the account proof.
    targeted
        .provider
        .open(
            [9; 16],
            capability.key_package.as_bytes(),
            NOW + LIFETIME,
            NOW,
        )
        .expect("a valid device can ask");
    assert_eq!(
        targeted.provider.review([9; 16], &proof, NOW).err(),
        Some(Refusal::InvalidProof)
    );
    targeted
        .review(&mut lab.accounts, &proof)
        .expect("genuine proof");
}

#[test]
fn an_earlier_decision_or_request_cannot_admit_anyone_later() {
    let mut earlier = capability_run();
    assert!(earlier.present());
    let approved = earlier.decide(Approve).expect("explicit approval");

    let mut later = capability_run();
    assert!(!later.opens(&earlier.request));
    assert!(later.present());
    assert!(!later.add(approved), "approval belongs to another run");
    assert_eq!(later.membership(), Membership::HOST_ONLY);
    assert_eq!(earlier.membership(), Membership::HOST_ONLY);

    // The later request still waits for its own decision.
    let approved = later.decide(Approve).expect("own approval");
    assert!(later.add(approved));
    later.join();
    assert_eq!(later.membership(), JOINED.membership);
}

#[test]
fn an_earlier_proof_or_subject_cannot_satisfy_a_later_targeted_run() {
    let mut lab = MixedLab::new();
    let mut earlier = targeted_run(&lab.accounts, TARGET);
    let old_proof = lab
        .accounts
        .prove(&earlier.guest, Choice::Share)
        .expect("proof");
    earlier.open().expect("fresh request opens");
    earlier
        .review(&mut lab.accounts, &old_proof)
        .expect("earlier review");

    // The earlier subject was right. Its proof names another invitation.
    let mut later = targeted_run(&lab.accounts, TARGET);
    later.open().expect("fresh request opens");
    assert_eq!(
        later.review(&mut lab.accounts, &old_proof).err(),
        Some(Refusal::InvalidProof)
    );

    // A fresh proof for the earlier subject fails when the host now expects another.
    let mut other = targeted_run(&lab.accounts, OTHER);
    let proof = lab
        .accounts
        .prove(&other.guest, Choice::Share)
        .expect("proof");
    other.open().expect("fresh request opens");
    assert_eq!(
        other.review(&mut lab.accounts, &proof).err(),
        Some(Refusal::DifferentAccount)
    );
    for run in [&mut earlier, &mut later, &mut other] {
        assert_eq!(run.membership(), Membership::HOST_ONLY);
    }
}

#[test]
fn account_identity_stays_out_of_logs_and_transport() {
    let subject = TARGET.to_be_bytes();
    let decimal = TARGET.to_string();
    let markers = [
        subject.as_slice(),
        decimal.as_bytes(),
        TARGET_ACCOUNT.display_name.as_bytes(),
    ];
    let found = |bytes: &[u8]| {
        markers
            .iter()
            .any(|marker| bytes.windows(marker.len()).any(|window| window == *marker))
    };
    for marker in markers {
        assert!(found(&[b"before".as_slice(), marker, b"after"].concat()));
    }

    let mut lab = MixedLab::new();
    lab.targeted(Choice::Share);
    assert!(lab.wire.is_empty(), "targeted runs send nothing");
    lab.capability(Approve);
    lab.targeted(Choice::Decline);
    assert_eq!(lab.wire.len(), 3, "request, Welcome and one message");
    assert_eq!(lab.log.len(), 4, "three reports and one review");
    assert!(!lab.wire.iter().any(|bytes| found(bytes)), "transport");
    assert!(!lab.log.iter().any(|line| found(line.as_bytes())), "log");
}

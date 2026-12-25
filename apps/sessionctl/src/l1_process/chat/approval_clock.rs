//! A05 / E2E-JOIN-002. Only the prompt clock moves. Request validity stays
//! fixed so a refusal cannot be explained by independent admission expiry.
use super::*;
use crate::NOW;
use crate::l1_process::hostile::{HostileJoinCase, build_hostile_join_request};
use admission_capability::{
    CapabilityAdmissionPolicy, CapabilityAdmissionVerifier, CapabilityApprovalOutcome,
};
use session_admission::PendingAdmission;
use session_core::{InvitationLifecycle, InvitationPolicy, InvitationRegistry};
use session_crypto_hpke::{AwsLcInvitationJoinProtector, InvitationJoinProtector};
use session_crypto_mls::{SessionGroupId, create_client};
use tokio::time::advance;

#[derive(Clone, Copy, Debug)]
enum Arrival {
    Queued,
    JustBefore,
    AtDeadline,
    After,
}

fn prompt(reference: &[u8; 32], arrival: Arrival, reviews: usize) -> ManualApprovalDecision {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    let _guard = rt.enter();
    let start = Instant::now();
    let deadline = start + APPROVAL_WAIT;
    let tick = Duration::from_millis(1);
    let (tx, input) = mpsc::channel(1);
    let mut prompts = 0;
    let mut show = |line: &str| {
        if !line.contains("Type /approve") {
            return;
        }
        // Check the displayed request without emitting the comparison.
        assert!(line.contains(&code(reference)));
        let (when, command) = if prompts < reviews {
            (Instant::now() + Duration::from_secs(1), "/verify")
        } else {
            let when = match arrival {
                Arrival::Queued => Instant::now() - tick,
                Arrival::JustBefore => deadline - tick,
                Arrival::AtDeadline => deadline,
                Arrival::After => deadline + tick,
            };
            (when, "/approve")
        };
        prompts += 1;
        if when > Instant::now() {
            rt.block_on(advance(when - Instant::now()));
        }
        assert!(
            tx.try_send(InputLine {
                completed: when,
                text: Zeroizing::new(command.to_owned()),
            })
            .is_ok()
        );
    };
    let decision = approve(
        rt.handle(),
        &mut Terminal {
            input,
            show: &mut show,
        },
        reference,
        APPROVAL_WAIT,
    );
    assert_eq!(prompts, reviews + 1);
    decision
}

fn exercise(arrival: Arrival, reviews: usize) {
    let protector = AwsLcInvitationJoinProtector::new();
    let mut registry = InvitationRegistry::new(InvitationPolicy::new(3600, 5, 8).unwrap());
    let issued = registry
        .issue_v2(
            protector
                .generate_capability_invitation(NOW, NOW + 300)
                .unwrap(),
            NOW,
        )
        .unwrap();
    let validated = registry
        .validate_descriptor_v2(&issued.encode_canonical().unwrap(), NOW)
        .unwrap();
    // The reorder fixture creates an ordinary valid request. No relay or
    // reordering is involved here.
    let protected =
        build_hostile_join_request(issued.invitation(), HostileJoinCase::Reordered).unwrap();
    let opened = protector
        .open_capability_request(issued.private_key(), issued.invitation(), &protected)
        .unwrap();
    let reference = *opened.request().key_package_reference();
    let mut admission =
        CapabilityAdmissionVerifier::new(CapabilityAdmissionPolicy::new(3600, 5, 8).unwrap());
    let verified = admission.verify_and_reserve(opened, NOW).unwrap();
    let pending = admission
        .reserve_v2_for_approval(&mut registry, &validated, verified, NOW)
        .unwrap();
    let context = pending.approval_context();
    assert!(context.key_package_reference() == &reference);
    let host = create_client().unwrap();
    let mut group = host
        .create_group(SessionGroupId::new([0x31; 32]).unwrap(), NOW)
        .unwrap();

    let decision = prompt(context.key_package_reference(), arrival, reviews);
    let outcome = admission
        .decide_v2(&mut registry, pending, decision, NOW)
        .unwrap();
    let committed = match outcome {
        CapabilityApprovalOutcome::Rejected => None,
        CapabilityApprovalOutcome::Approved(approved) => Some(
            admission
                .prepare_approved_add(&mut registry, approved, &mut group, NOW)
                .unwrap()
                .apply(NOW)
                .unwrap(),
        ),
    };
    let timely = matches!(arrival, Arrival::JustBefore);
    assert_eq!(
        committed.is_some(),
        timely,
        "{arrival:?} after {reviews} reviews"
    );
    if let Some(join) = committed {
        assert!(join.key_package_reference() == &reference);
        assert!(!join.welcome().as_bytes().is_empty());
    }
    let expected = if timely {
        InvitationLifecycle::Consumed
    } else {
        InvitationLifecycle::Available
    };
    assert_eq!(registry.lifecycle(issued.invitation_id()), Some(expected));
    assert_eq!(admission.pending_count(), usize::from(timely));
    assert_eq!(group.epoch(), u64::from(timely));
    assert_eq!(group.member_count(), 1 + usize::from(timely));
}

#[test]
fn approval_deadline_controls_membership_even_after_repeated_review() {
    for reviews in [0, 2] {
        for arrival in [
            Arrival::Queued,
            Arrival::JustBefore,
            Arrival::AtDeadline,
            Arrival::After,
        ] {
            exercise(arrival, reviews);
        }
    }
}

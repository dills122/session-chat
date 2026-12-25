//! A01/A03/A04. Only the driver knows which device was intended.
//! The verifier sees two holders of the same invitation, never human identity.

use super::*;
use admission_capability::{CommittedCapabilityJoin, PendingCapabilityApproval};
use session_crypto_mls::{
    SessionMlsClient, SessionMlsConfig, SessionMlsGroup, TransientStorage, ValidatedKeyPackage,
    WelcomeMessage,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Guest {
    Intended,
    Other,
}

use Guest::{Intended, Other};

impl Guest {
    fn request_id(self) -> [u8; 16] {
        match self {
            Intended => REQUEST_ID,
            Other => [0x42; 16],
        }
    }

    fn endpoint(self) -> LocalWelcomeDepositEndpoint {
        let tag = self as u8 + 1;
        LocalWelcomeDepositEndpoint::new(
            [0x61; 16],
            [tag; 16],
            DepositCapability::new([tag; 32]).expect("synthetic deposit capability"),
            NOW + 120,
        )
        .expect("guest endpoint")
    }
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Submit(Guest),
    CopiedBinding,
    Approve,
    Decline,
    Cancel,
}

use Action::{Approve, Cancel, CopiedBinding, Decline, Submit};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Available,
    Reviewing(Guest),
    Joined(Guest),
}

#[derive(Debug, PartialEq, Eq)]
enum Effect {
    InvalidBinding,
    Replay,
    Unavailable,
    Review,
    Refused,
    Add(Guest),
}

impl State {
    // Independent model of the two separate owners. The invitation is exclusive,
    // while the winning request's replay entry survives a successful Add.
    fn step(&mut self, action: Action) -> Effect {
        match (*self, action) {
            (_, CopiedBinding) => Effect::InvalidBinding,
            (Self::Available, Submit(guest)) => {
                *self = Self::Reviewing(guest);
                Effect::Review
            }
            (Self::Reviewing(owner) | Self::Joined(owner), Submit(guest)) => {
                if guest == owner {
                    Effect::Replay
                } else {
                    Effect::Unavailable
                }
            }
            (Self::Reviewing(owner), Approve) => {
                *self = Self::Joined(owner);
                Effect::Add(owner)
            }
            (Self::Reviewing(_), Decline | Cancel) => {
                *self = Self::Available;
                Effect::Refused
            }
            _ => panic!("decision requires a pending request"),
        }
    }
}

struct Host {
    registry: InvitationRegistry,
    validated: ValidatedCapabilityInvitationV2,
    verifier: CapabilityAdmissionVerifier,
    pending: Option<PendingCapabilityApproval>,
}

impl Host {
    fn submit(&mut self, opened: session_crypto_hpke::OpenedCapabilityJoinRequest) -> Effect {
        let verified = match self.verifier.verify_and_reserve(opened, NOW) {
            Err(CapabilityAdmissionError::Rejected) => return Effect::InvalidBinding,
            Err(CapabilityAdmissionError::Replay) => return Effect::Replay,
            result => result.expect("verify holder request"),
        };
        match self.verifier.reserve_v2_for_approval(
            &mut self.registry,
            &self.validated,
            verified,
            NOW,
        ) {
            Ok(review) => {
                assert!(self.pending.replace(review).is_none(), "displaced review");
                Effect::Review
            }
            Err(CapabilityAdmissionError::Rejected) => Effect::Unavailable,
            Err(_) => panic!("unexpected reservation failure"),
        }
    }

    fn decide(
        &mut self,
        decision: ManualApprovalDecision,
        group: &mut SessionMlsGroup<impl SessionMlsConfig, TransientStorage>,
    ) -> Option<CommittedCapabilityJoin> {
        let pending = self.pending.take().expect("pending review");
        let reference = *pending.approval_context().key_package_reference();
        let outcome = self
            .verifier
            .decide_v2(&mut self.registry, pending, decision, NOW)
            .expect("decide pending request");
        let CapabilityApprovalOutcome::Approved(approved) = outcome else {
            return None;
        };
        assert!(
            matches!(decision, ManualApprovalDecision::Approve),
            "refusal returned Add authority"
        );
        assert!(approved.key_package_reference() == &reference);
        let prepared = self
            .verifier
            .prepare_approved_add(&mut self.registry, approved, group, NOW)
            .expect("prepare Add");
        assert!(prepared.key_package_reference() == &reference);
        let committed = prepared.apply(NOW).expect("commit Add");
        assert!(committed.key_package_reference() == &reference);
        Some(committed)
    }
}

fn check_recipient(
    committed: &CommittedCapabilityJoin,
    guests: &[SessionMlsClient<impl SessionMlsConfig, TransientStorage>; 2],
    exact: &[ValidatedKeyPackage; 2],
    actions: &[Action],
) -> Guest {
    let owner = [Intended, Other]
        .into_iter()
        .find(|guest| {
            exact[*guest as usize].key_package_reference() == committed.key_package_reference()
        })
        .expect("approved a known package");
    assert!(committed.response_endpoint() == &owner.endpoint());

    for guest in [Intended, Other] {
        let welcome =
            WelcomeMessage::from_bytes(committed.welcome().as_bytes()).expect("bounded Welcome");
        let joined = guests[guest as usize].join_group(welcome, NOW);
        assert_eq!(
            joined.is_ok(),
            guest == owner,
            "recipient {guest:?} in {actions:?}"
        );
        if let Ok(joined) = joined {
            assert!(joined.group_id() == group_id().as_bytes());
            assert_eq!((joined.member_count(), joined.epoch()), (2, 1));
        }
    }

    owner
}

fn run(actions: &[Action]) {
    let (registry, issued, validated) = issue_invitation(NOW);
    let mut host = Host {
        registry,
        validated,
        verifier: verifier(),
        pending: None,
    };
    let inviter = create_client().expect("host");
    let mut group = inviter.create_group(group_id(), NOW).expect("host group");
    let guests = [Intended, Other].map(|_| create_client().expect("guest"));
    let packages = guests
        .each_ref()
        .map(|client| client.generate_key_package(NOW).expect("package"));
    let exact = packages.each_ref().map(|package| {
        create_key_package_validator()
            .validate_key_package(package.as_bytes(), NOW)
            .expect("validate package")
    });
    assert!(exact[0].key_package_reference() != exact[1].key_package_reference());
    let seal = |holder: Guest, package: Guest| {
        let binding = &exact[holder as usize];
        let nonce = match holder {
            Intended => NONCE,
            Other => [0x52; 32],
        };
        seal_request(
            &issued,
            JoinRequestBinding::new(holder.request_id(), NOW, NOW + 120, nonce).expect("request"),
            MlsKeyPackageBinding::new(
                *binding.key_package_reference(),
                packages[package as usize].as_bytes().to_vec(),
                *binding.credential_identity(),
                *binding.leaf_signature_key(),
            )
            .expect("package binding"),
            holder.endpoint(),
        )
    };
    let requests = [Intended, Other].map(|guest| seal(guest, guest));
    // Keep the intended request's evidence and change only the package bytes.
    let copied = seal(Intended, Other);
    let protector = AwsLcInvitationJoinProtector::new();
    let mut state = State::Available;
    let mut welcomes = 0;

    for &action in actions {
        let expected = state.step(action);
        let actual = match action {
            Submit(_) | CopiedBinding => {
                let request = match action {
                    Submit(guest) => &requests[guest as usize],
                    _ => &copied,
                };
                let opened = protector
                    .open_capability_request(issued.private_key(), issued.invitation(), request)
                    .expect("open request");
                host.submit(opened)
            }
            Approve | Decline | Cancel => {
                // The terminal maps both /reject and /quit to Reject.
                let decision = if matches!(action, Approve) {
                    ManualApprovalDecision::Approve
                } else {
                    ManualApprovalDecision::Reject
                };
                match host.decide(decision, &mut group) {
                    None => Effect::Refused,
                    Some(committed) => {
                        let owner = check_recipient(&committed, &guests, &exact, actions);
                        welcomes += 1;
                        Effect::Add(owner)
                    }
                }
            }
        };
        assert_eq!(actual, expected, "{action:?} in {actions:?}");
        let lifecycle = match state {
            State::Available => InvitationLifecycle::Available,
            State::Reviewing(owner) => {
                let review = host
                    .pending
                    .as_ref()
                    .unwrap_or_else(|| panic!("lost review in {actions:?}"));
                let context = review.approval_context();
                assert!(context.invitation_id() == issued.invitation_id());
                assert!(context.join_request_id() == &owner.request_id());
                assert!(
                    context.key_package_reference()
                        == exact[owner as usize].key_package_reference()
                );
                InvitationLifecycle::Reserved
            }
            State::Joined(_) => InvitationLifecycle::Consumed,
        };
        assert_eq!(host.pending.is_some(), matches!(state, State::Reviewing(_)));
        assert_eq!(
            host.registry.lifecycle(issued.invitation_id()),
            Some(lifecycle),
            "{actions:?}"
        );
        assert_eq!(
            host.verifier.pending_count(),
            usize::from(state != State::Available),
            "{actions:?}"
        );
        let added = matches!(state, State::Joined(_));
        assert_eq!(group.member_count(), 1 + usize::from(added));
        assert_eq!(group.epoch(), u64::from(added));
        assert_eq!(welcomes, usize::from(added));
    }
}

#[test]
fn intended_holder_joins_once_on_explicit_approval() {
    run(&[Submit(Intended), Approve]);
}

#[test]
fn copied_binding_fails_before_review_without_blocking_the_original() {
    run(&[CopiedBinding, Submit(Intended), Approve]);
}

#[test]
fn fresh_other_holder_can_be_declined_or_cancelled_without_comparison() {
    run(&[Submit(Other), Decline]);
    run(&[Submit(Other), Cancel]);
}

#[test]
fn mistaken_approval_admits_the_other_device_without_establishing_identity() {
    run(&[Submit(Other), Approve]);
}

#[test]
fn competing_holders_cannot_displace_the_review_or_repeat_membership() {
    for (first, rival) in [(Intended, Other), (Other, Intended)] {
        for (a, b) in [(first, rival), (rival, first)] {
            for decision in [Approve, Decline, Cancel] {
                let mut history = vec![Submit(first), Submit(a), Submit(b), decision];
                if matches!(decision, Approve) {
                    history.extend([Submit(a), Submit(b)]);
                }
                run(&history);
            }
        }
    }
}

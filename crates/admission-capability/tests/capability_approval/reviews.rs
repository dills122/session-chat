//! SEC-002, SEC-003, SEC-006 and SEC-009. The review model against the real
//! provider, invitation registry and MLS groups.
//!
//! One verifier and one registry hold both reservations, so a mixed-up answer
//! really has another live request to reach. Time is supplied, restart is
//! simulated and nothing is stored. `sessionctl` tests the durable row.

#[path = "replay_owner.rs"]
mod replay_owner;

use super::review_model::{
    ACTIONS, Action, Answer, Guest, Host, Invitation, Outcome, Pick, Reached, Seen, Snapshot,
    replay,
};
use super::*;
use Action::{Add, Cancel, Deliver, Lose, Restart, Submit, Tick};
use Answer::{Approve, Decline};
use Guest::{A, B, Rival};
use Pick::{Newest, Oldest};
use admission_capability::{ApprovedCapabilityAdmission, CommittedCapabilityJoin};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, RngSeed, TestError, TestRunner};
use session_admission::{ApprovalContext, ApprovalReview, ReviewedDecision};
use session_crypto_hpke::OpenedCapabilityJoinRequest;
use session_crypto_mls::{
    SessionMlsClient, SessionMlsConfig, SessionMlsGroup, TransientStorage, ValidatedKeyPackage,
    WelcomeMessage,
};
use std::cell::RefCell;

const DEADLINE: u64 = NOW + 120;

struct Device<C: SessionMlsConfig> {
    client: SessionMlsClient<C, TransientStorage>,
    package: Vec<u8>,
    exact: ValidatedKeyPackage,
}

struct Slot<G: SessionMlsConfig> {
    issued: IssuedCapabilityInvitationV2,
    validated: ValidatedCapabilityInvitationV2,
    group: SessionMlsGroup<G, TransientStorage>,
    pending: Option<PendingCapabilityApproval>,
    approved: Option<Box<ApprovedCapabilityAdmission>>,
    joined: Option<CommittedCapabilityJoin>,
}

struct RealHost<C: SessionMlsConfig, G: SessionMlsConfig> {
    now: u64,
    registry: InvitationRegistry,
    verifier: CapabilityAdmissionVerifier,
    slots: [Slot<G>; 2],
    devices: [Device<C>; 3],
    requests: [ProtectedJoinRequest; 3],
}

fn registry() -> InvitationRegistry {
    InvitationRegistry::new(InvitationPolicy::new(3_600, 5, 8).expect("invitation policy"))
}

fn issue(
    registry: &mut InvitationRegistry,
    now: u64,
) -> (
    IssuedCapabilityInvitationV2,
    ValidatedCapabilityInvitationV2,
) {
    let generated = AwsLcInvitationJoinProtector::new()
        // Guests keep one request time, which may not precede the invitation.
        .generate_capability_invitation(NOW, NOW + 300)
        .expect("invitation");
    let issued = registry.issue_v2(generated, now).expect("issue");
    let encoded = issued.encode_canonical().expect("encode");
    let validated = registry
        .validate_descriptor_v2(&encoded, now)
        .expect("own descriptor");
    (issued, validated)
}

/// Seals a request with values fixed by the guest and `attempt`, so the same
/// attempt is the same request.
fn seal<C: SessionMlsConfig>(
    issued: &IssuedCapabilityInvitationV2,
    device: &Device<C>,
    guest: Guest,
    attempt: u8,
    expires_at: u64,
) -> ProtectedJoinRequest {
    let tag = 0x10 * (attempt + 1) + guest as u8;
    seal_request(
        issued,
        JoinRequestBinding::new([tag; 16], NOW, expires_at, [tag; 32]).expect("request"),
        MlsKeyPackageBinding::new(
            *device.exact.key_package_reference(),
            device.package.clone(),
            *device.exact.credential_identity(),
            *device.exact.leaf_signature_key(),
        )
        .expect("package binding"),
        // An endpoint may not outlive its request. Here both end together, and
        // `endpoint_expiry_at_approval_decision` covers an earlier endpoint.
        LocalWelcomeDepositEndpoint::new(
            [0x61; 16],
            [tag; 16],
            DepositCapability::new([tag; 32]).expect("synthetic deposit capability"),
            expires_at,
        )
        .expect("endpoint"),
    )
}

fn real_host() -> RealHost<impl SessionMlsConfig, impl SessionMlsConfig> {
    let mut registry = registry();
    let inviter = [0x91, 0x92].map(|tag| {
        let id = SessionGroupId::new([tag; 32]).expect("group ID");
        let client = create_client().expect("host");
        client.create_group(id, NOW).expect("host group")
    });
    let slots = inviter.map(|group| {
        let (issued, validated) = issue(&mut registry, NOW);
        Slot {
            issued,
            validated,
            group,
            pending: None,
            approved: None,
            joined: None,
        }
    });
    let devices = Guest::ALL.map(|_| {
        let client = create_client().expect("guest");
        let package = client.generate_key_package(NOW).expect("package");
        let exact = create_key_package_validator()
            .validate_key_package(package.as_bytes(), NOW)
            .expect("validate package");
        Device {
            client,
            package: package.as_bytes().to_vec(),
            exact,
        }
    });
    let requests = Guest::ALL.map(|guest| {
        seal(
            &slots[guest.slot()].issued,
            &devices[guest as usize],
            guest,
            0,
            DEADLINE,
        )
    });
    RealHost {
        now: NOW,
        registry,
        verifier: verifier(),
        slots,
        devices,
        requests,
    }
}

impl<C: SessionMlsConfig, G: SessionMlsConfig> RealHost<C, G> {
    fn guest_of(&self, reference: &KeyPackageReference) -> Option<Guest> {
        Guest::ALL
            .into_iter()
            .find(|guest| self.devices[*guest as usize].exact.key_package_reference() == reference)
    }

    /// Opens the guest's exact request again, as any copy of it would open.
    fn open(&self, guest: Guest) -> OpenedCapabilityJoinRequest {
        let slot = &self.slots[guest.slot()];
        AwsLcInvitationJoinProtector::new()
            .open_capability_request(
                slot.issued.private_key(),
                slot.issued.invitation(),
                &self.requests[guest as usize],
            )
            .expect("the guest's own request opens")
    }

    /// Replaces a guest's request with a fresh one that expires later.
    fn renew(&mut self, guest: Guest, expires_at: u64) {
        self.requests[guest as usize] = seal(
            &self.slots[guest.slot()].issued,
            &self.devices[guest as usize],
            guest,
            1,
            expires_at,
        );
    }

    /// Every guest tries one Welcome: its own, or the one it might have stolen.
    /// A client works once, so nobody gets a second try.
    fn check_welcomes(self) -> [Option<Guest>; 2] {
        let owners = self.slots.each_ref().map(|slot| {
            slot.joined
                .as_ref()
                .and_then(|joined| self.guest_of(joined.key_package_reference()))
        });
        for guest in Guest::ALL {
            let added = owners[guest.slot()] == Some(guest);
            let target = if owners[guest.slot()].is_some() {
                guest.slot()
            } else {
                1 - guest.slot()
            };
            let Some(joined) = &self.slots[target].joined else {
                continue;
            };
            let welcome =
                WelcomeMessage::from_bytes(joined.welcome().as_bytes()).expect("bounded Welcome");
            let group = self.devices[guest as usize]
                .client
                .join_group(welcome, self.now);
            assert_eq!(group.is_ok(), added, "{guest:?} opened Welcome {target}");
            if let Ok(group) = group {
                assert!(group.group_id() == self.slots[target].group.group_id());
                assert_eq!((group.member_count(), group.epoch()), (2, 1));
            }
        }
        owners
    }
}

impl<C: SessionMlsConfig, G: SessionMlsConfig> Host for RealHost<C, G> {
    fn submit(&mut self, guest: Guest) -> (Outcome, Option<ApprovalReview>) {
        let opened = self.open(guest);
        let slot = &mut self.slots[guest.slot()];
        let verified = match self.verifier.verify_and_reserve(opened, self.now) {
            Err(CapabilityAdmissionError::Replay) => return (Outcome::Replay, None),
            Err(CapabilityAdmissionError::Rejected) => return (Outcome::Refused, None),
            result => result.expect("verify request"),
        };
        match self.verifier.reserve_v2_for_approval(
            &mut self.registry,
            &slot.validated,
            verified,
            self.now,
        ) {
            Ok(mut pending) => {
                let review = pending.take_review().expect("first review");
                assert!(slot.pending.replace(pending).is_none(), "displaced review");
                (Outcome::Review, Some(review))
            }
            Err(CapabilityAdmissionError::Rejected) => (Outcome::Refused, None),
            Err(_) => panic!("unexpected reservation failure"),
        }
    }

    fn shown(&self, context: &ApprovalContext) -> Option<Guest> {
        let guest = self.guest_of(context.key_package_reference())?;
        let issued = &self.slots[guest.slot()].issued;
        (context.invitation_id() == issued.invitation_id()
            && context.expires_at_unix_seconds() == DEADLINE)
            .then_some(guest)
    }

    fn deliver(
        &mut self,
        slot: usize,
        answer: ReviewedDecision,
        _about: Guest,
    ) -> (Outcome, Option<ReviewedDecision>) {
        let slot = &mut self.slots[slot];
        let pending = slot.pending.take().expect("a waiting request");
        let reference = *pending.key_package_reference();
        match self
            .verifier
            .decide_v2(&mut self.registry, pending, answer, self.now)
        {
            Ok(CapabilityApprovalOutcome::Approved(approved)) => {
                assert!(approved.key_package_reference() == &reference);
                assert!(approved.approval_context().key_package_reference() == &reference);
                slot.approved = Some(approved);
                (Outcome::Approved, None)
            }
            Ok(CapabilityApprovalOutcome::Rejected) => (Outcome::Declined, None),
            Ok(CapabilityApprovalOutcome::Misdirected { pending, answer }) => {
                slot.pending = Some(*pending);
                (Outcome::Misdirected, Some(answer))
            }
            Err(CapabilityAdmissionError::Rejected) => (Outcome::Refused, None),
            Err(_) => panic!("unexpected decision failure"),
        }
    }

    fn cancel(&mut self, slot: usize) -> Outcome {
        let pending = self.slots[slot].pending.take().expect("a waiting request");
        self.verifier
            .cancel_v2(&mut self.registry, pending, self.now)
            .expect("cancel own request");
        Outcome::Cancelled
    }

    fn add(&mut self, slot: usize) -> Outcome {
        let approved = self.slots[slot].approved.take().expect("an approval");
        let guest = self.guest_of(approved.key_package_reference());
        let slot = &mut self.slots[slot];
        let Ok(prepared) = self.verifier.prepare_approved_add(
            &mut self.registry,
            approved,
            &mut slot.group,
            self.now,
        ) else {
            return Outcome::Refused;
        };
        slot.joined = Some(prepared.apply(self.now).expect("commit Add"));
        Outcome::Added(guest.expect("a known device"))
    }

    fn tick(&mut self) {
        self.now = if self.now == NOW {
            DEADLINE - 1
        } else {
            DEADLINE
        };
    }

    fn restart(&mut self) {
        self.registry = registry();
        self.verifier = verifier();
        for slot in &mut self.slots {
            slot.pending = None;
            slot.approved = None;
            if slot.joined.is_none() {
                (slot.issued, slot.validated) = issue(&mut self.registry, self.now);
            }
        }
        self.requests = Guest::ALL.map(|guest| {
            seal(
                &self.slots[guest.slot()].issued,
                &self.devices[guest as usize],
                guest,
                0,
                DEADLINE,
            )
        });
    }

    fn look(&mut self) -> Snapshot {
        let mut reissued = false;
        for slot in &mut self.slots {
            if let Some(pending) = &mut slot.pending {
                reissued |= pending.take_review().is_some();
            }
        }
        let slots = self.slots.each_ref().map(|slot| Seen {
            invitation: match self.registry.lifecycle(slot.issued.invitation_id()) {
                Some(InvitationLifecycle::Available) => Invitation::Available,
                Some(InvitationLifecycle::Reserved) => Invitation::Reserved,
                Some(InvitationLifecycle::Consumed) => Invitation::Consumed,
                None => Invitation::Gone,
            },
            waiting: slot
                .pending
                .as_ref()
                .and_then(|pending| self.guest_of(pending.key_package_reference())),
            approved: slot
                .approved
                .as_ref()
                .and_then(|approved| self.guest_of(approved.key_package_reference())),
            added: slot
                .joined
                .as_ref()
                .and_then(|joined| self.guest_of(joined.key_package_reference())),
            members: slot.group.member_count(),
            epoch: slot.group.epoch(),
        });
        Snapshot {
            slots,
            replay_entries: self.verifier.pending_count(),
            reissued,
        }
    }
}

fn exercise(actions: &[Action], reached: &mut Reached) -> Result<[Option<Guest>; 2], String> {
    let mut host = real_host();
    replay(&mut host, actions, reached)?;
    Ok(host.check_welcomes())
}

/// Runs a named history and returns who holds a working membership.
fn run(actions: &[Action]) -> [Option<Guest>; 2] {
    exercise(actions, &mut Reached::default()).unwrap_or_else(|error| panic!("{error}"))
}

#[test]
fn two_open_reviews_can_be_answered_in_either_order() {
    let both = [Submit(A), Submit(B)];
    let first = [Deliver(Oldest, Approve, 0), Deliver(Oldest, Approve, 1)];
    let second = [Deliver(Newest, Approve, 1), Deliver(Oldest, Approve, 0)];
    for answers in [first, second] {
        for adds in [[Add(0), Add(1)], [Add(1), Add(0)]] {
            let history = [both, answers, adds].concat();
            assert_eq!(run(&history), [Some(A), Some(B)]);
        }
    }
}

/// The regression this change exists for. Both answers go to the wrong request
/// first. Neither may decide it, and each still decides its own.
#[test]
fn swapped_answers_change_nothing_and_still_reach_their_own_requests() {
    let start = [Submit(A), Submit(B)];
    for (a, b, joined) in [
        (Approve, Approve, [Some(A), Some(B)]),
        (Approve, Decline, [Some(A), None]),
        (Decline, Approve, [None, Some(B)]),
        (Decline, Decline, [None, None]),
    ] {
        // Adds after a decline have nothing to act on.
        let history = [
            &start[..],
            &[Deliver(Oldest, a, 1), Deliver(Newest, b, 0)],
            &[Deliver(Oldest, a, 0), Deliver(Oldest, b, 1)],
            &[Add(0), Add(1)],
        ]
        .concat();
        assert_eq!(run(&history), joined, "{a:?} {b:?}");
        // Stopping after the swap leaves both waiting and nobody added.
        assert_eq!(run(&history[..4]), [None, None]);
    }
}

/// The request, its bytes and everything on screen are equal. Only the review
/// is new, so the old answer must not count and the new one must.
#[test]
fn an_answer_from_a_cancelled_review_cannot_decide_an_identical_request() {
    for old in [Approve, Decline] {
        let history = [
            Submit(A),
            Cancel(0),
            Submit(A),
            Deliver(Oldest, old, 0),
            Deliver(Newest, Approve, 0),
            Add(0),
        ];
        assert_eq!(run(&history), [Some(A), None], "{old:?}");
        assert_eq!(run(&history[..4]), [None, None], "{old:?}");
    }
}

#[test]
fn a_lost_review_can_only_be_cancelled_and_then_replaced() {
    let lost = [Submit(A), Lose(Oldest), Submit(A), Submit(Rival), Cancel(0)];
    assert_eq!(run(&lost), [None, None]);
    for next in [A, Rival] {
        let recovery = [Submit(next), Deliver(Oldest, Approve, 0), Add(0)];
        assert_eq!(run(&[&lost[..], &recovery].concat()), [Some(next), None]);
    }
}

#[test]
fn a_rival_cannot_displace_or_answer_the_open_review() {
    let history = [
        Submit(A),
        Submit(Rival),
        Deliver(Oldest, Approve, 0),
        Submit(Rival),
        Add(0),
        Submit(Rival),
        Submit(A),
    ];
    assert_eq!(run(&history), [Some(A), None]);
}

#[test]
fn approval_counts_one_second_before_the_deadline_and_not_at_it() {
    let approve = Deliver(Oldest, Approve, 0);
    assert_eq!(run(&[Submit(A), Tick, approve, Add(0)]), [Some(A), None]);
    assert_eq!(run(&[Submit(A), Tick, Tick, approve]), [None, None]);
    // Approved in time, but the Add itself is late.
    assert_eq!(run(&[Submit(A), Tick, approve, Tick, Add(0)]), [None, None]);
    // A decline and a cancel still release at the deadline.
    assert_eq!(
        run(&[Submit(A), Tick, Tick, Deliver(Oldest, Decline, 0)]),
        [None, None]
    );
    assert_eq!(run(&[Submit(A), Tick, Tick, Cancel(0)]), [None, None]);
}

#[test]
fn nothing_approved_or_answered_before_a_restart_counts_after_it() {
    let stale = [
        Submit(A),
        Submit(B),
        Deliver(Oldest, Approve, 0),
        Restart,
        Submit(A),
        Submit(B),
        // B's surviving review meets A's request, then B's own new one.
        Deliver(Oldest, Approve, 0),
        Deliver(Oldest, Approve, 1),
    ];
    assert_eq!(run(&stale), [None, None]);
    let fresh = [Lose(Oldest), Deliver(Oldest, Approve, 0), Add(0)];
    assert_eq!(run(&[&stale[..], &fresh].concat()), [Some(A), None]);
}

#[test]
fn a_fresh_request_joins_after_the_first_one_expired_under_review() {
    let mut host = real_host();
    let late = [Submit(A), Tick, Tick, Deliver(Oldest, Approve, 0)];
    replay(&mut host, &late, &mut Reached::default()).expect("late approval is refused");
    host.renew(A, DEADLINE + 60);
    let (outcome, review) = host.submit(A);
    assert_eq!(outcome, Outcome::Review);
    let answer = review.expect("a new review").approve();
    assert_eq!(host.deliver(0, answer, A).0, Outcome::Approved);
    assert_eq!(host.add(0), Outcome::Added(A));
    assert_eq!(host.check_welcomes(), [Some(A), None]);
}

/// A wrong answer is refused before the verifier looks for its own entry, so it
/// cannot trigger the release that a foreign verifier owes a matching answer.
#[test]
fn a_wrong_answer_through_a_foreign_verifier_changes_nothing() {
    let mut host = real_host();
    let (_, review_a) = host.submit(A);
    let (_, review_b) = host.submit(B);
    let before = host.look();
    let pending = host.slots[0].pending.take().expect("A waits");
    let mut foreign = verifier();
    let answer_b = review_b.expect("B's review").approve();
    let Ok(CapabilityApprovalOutcome::Misdirected { pending, answer }) =
        foreign.decide_v2(&mut host.registry, pending, answer_b, NOW)
    else {
        panic!("another review's answer was used");
    };
    host.slots[0].pending = Some(*pending);
    assert_eq!(host.look(), before);
    assert_eq!(foreign.pending_count(), 0);

    assert_eq!(host.deliver(1, answer, B).0, Outcome::Approved);
    let answer_a = review_a.expect("A's review").approve();
    assert_eq!(host.deliver(0, answer_a, A).0, Outcome::Approved);
    assert_eq!(
        (host.add(0), host.add(1)),
        (Outcome::Added(A), Outcome::Added(B))
    );
    assert_eq!(host.check_welcomes(), [Some(A), Some(B)]);
}

/// The right answer does not replace the reservation check.
#[test]
fn a_matching_approval_needs_the_registry_that_holds_the_reservation() {
    let mut host = real_host();
    let (_, review) = host.submit(A);
    let pending = host.slots[0].pending.take().expect("A waits");
    let answer = review.expect("A's review").approve();
    assert!(matches!(
        host.verifier
            .decide_v2(&mut registry(), pending, answer, NOW),
        Err(CapabilityAdmissionError::Rejected)
    ));
    // The owner's reservation was not released by a registry that lacks it.
    let after = host.look();
    assert_eq!(after.slots[0].invitation, Invitation::Reserved);
    assert_eq!((after.slots[0].members, after.replay_entries), (1, 0));
}

/// #277. Cancelling must free the invitation even when the replay entry is held
/// elsewhere or was already pruned.
#[test]
fn cancelling_without_the_replay_entry_still_frees_the_invitation() {
    for pruned in [false, true] {
        let mut fixture = approval_fixture();
        let mut owner = verifier();
        let verified = owner
            .verify_and_reserve(fixture.opened, NOW)
            .expect("verify");
        let pending = owner
            .reserve_v2_for_approval(&mut fixture.registry, &fixture.validated, verified, NOW)
            .expect("reserve");
        let mut foreign = verifier();
        let (canceller, now) = if pruned {
            owner
                .verify_and_reserve(approval_fixture_at(DEADLINE).opened, DEADLINE)
                .expect("an unrelated request prunes the expired entry");
            (&mut owner, DEADLINE)
        } else {
            (&mut foreign, NOW)
        };
        assert!(matches!(
            canceller.cancel_v2(&mut fixture.registry, pending, now),
            Err(CapabilityAdmissionError::ReservationMismatch)
        ));
        assert_eq!(
            fixture.registry.lifecycle(&fixture.invitation_id),
            Some(InvitationLifecycle::Available),
            "pruned={pruned}"
        );
        assert_eq!(owner.pending_count(), 1, "pruned={pruned}");
    }
}

fn generate(seed: u64, cases: u32, steps: usize) -> Reached {
    let config = Config {
        cases,
        rng_seed: RngSeed::Fixed(seed),
        rng_algorithm: RngAlgorithm::ChaCha,
        failure_persistence: None,
        max_shrink_iters: 128,
        max_shrink_time: 0,
        fork: false,
        timeout: 0,
        verbose: 0,
        ..Config::default()
    };
    // Weights keep both requests live long enough to mix their answers up.
    let action = prop::sample::select(ACTIONS.to_vec());
    let action = prop_oneof![
        6 => prop::sample::select(vec![Submit(A), Submit(B), Submit(Rival)]),
        8 => action.clone().prop_filter("answer", |action| matches!(action, Deliver(..))),
        4 => prop::sample::select(vec![Add(0), Add(1)]),
        2 => action.prop_filter("other", |action| matches!(action, Lose(_) | Cancel(_))),
        1 => prop::sample::select(vec![Tick, Tick, Restart]),
    ];
    let reached = RefCell::new(Reached::default());
    let result =
        TestRunner::new(config).run(&prop::collection::vec(action, 1..=steps), |actions| {
            exercise(&actions, &mut reached.borrow_mut())
                .map(|_| ())
                .map_err(TestCaseError::fail)
        });
    match result {
        Err(TestError::Fail(reason, history)) => {
            panic!("seed={seed} cases={cases} steps={steps} history={history:?}\n{reason}")
        }
        Err(TestError::Abort(reason)) => panic!("seed={seed} generation aborted: {reason}"),
        Ok(()) => {}
    }
    let reached = reached.into_inner();
    println!("seed={seed} cases={cases} steps={steps} {reached:?}");
    reached
}

#[test]
fn generated_histories() {
    let reached = generate(0x5eed, 256, 24);
    for (event, count) in [
        ("misdirected approval", reached.misdirected_approvals),
        ("misdirected decline", reached.misdirected_declines),
        ("misdirected, then correct", reached.corrected),
        ("approved at last second", reached.approved_at_last_second),
        (
            "stale after identical",
            reached.stale_after_identical_request,
        ),
        ("approved too late", reached.approved_too_late),
        ("rival refused", reached.rivals_refused),
        ("replay", reached.replays),
        ("lost, then cancelled", reached.lost_then_cancelled),
        ("after restart", reached.after_restart),
        ("both added", reached.both_added),
    ] {
        assert!(count > 0, "never reached: {event}");
    }
}

#[test]
#[ignore = "extended exploration for explicit runs"]
fn extended_histories() {
    let seed = std::env::var("REVIEW_MODEL_SEED")
        .map(|value| value.parse().expect("expected a decimal u64 seed"))
        .unwrap_or(123_456);
    generate(seed, 512, 48);
}

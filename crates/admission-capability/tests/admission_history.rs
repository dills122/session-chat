//! Portable replay of the `admission_history` fuzz target. Each seed in
//! `fuzz/seeds/admission_history.hex` is one named history below.

#[path = "../../../fuzz/replay.rs"]
mod replay;
#[path = "support/admission_history.rs"]
mod scenario;

use admission_capability::VerifiedCapabilityAdmission;
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, RngSeed, TestRunner};
use scenario::{
    Action::{self, *},
    Call, Difference,
    Event::{self, *},
    Finish, Flaw,
    Guest::{self, A, B, Rival},
    Host, LIMIT, Pick, Reply, Request, Reuse, Scene, Shown, Snapshot, decode, real_host,
};
use session_admission::{ApprovalContext, ApprovalReview, ReviewedDecision};
use std::cell::RefCell;
use std::collections::HashSet;

const SEEDS: &str = include_str!("../../../fuzz/seeds/admission_history.hex");

/// Every request lives for 120 seconds and each verifier may hold eight.
const PLAIN: u8 = 0;
/// A's response endpoint ends at 60, its request at 120.
const SHORT_ENDPOINT: u8 = 1;
/// A's request ends at 60, the others at 120.
const SHORT_A: u8 = 2;
/// The rival's request ends at 60, the others at 120.
const SHORT_RIVAL: u8 = 2 << 4;
/// A's request ends at 180, and a renewed one at the 240-second policy limit.
const LONG_A: u8 = 3;
/// Each verifier may hold only two live requests.
const SMALL: u8 = 1 << 6;

const fn answer(approve: bool, pick: Pick, slot: usize, stray: bool) -> Action {
    Answer {
        approve,
        pick,
        slot,
        stray,
    }
}

const fn approve(slot: usize) -> Action {
    answer(true, Pick::Own, slot, false)
}

const fn decline(slot: usize) -> Action {
    answer(false, Pick::Own, slot, false)
}

const fn add(slot: usize) -> Action {
    finish(slot, Finish::Apply)
}

const fn finish(slot: usize, finish: Finish) -> Action {
    Add {
        slot,
        stray: false,
        finish,
    }
}

const fn stray_add(slot: usize) -> Action {
    Add {
        slot,
        stray: true,
        finish: Finish::Apply,
    }
}

const fn cancel(slot: usize, stray: bool) -> Action {
    Cancel { slot, stray }
}

const fn reserve(guest: Guest, holder: usize, stray: bool) -> Action {
    Reserve {
        guest,
        holder,
        stray,
    }
}

const fn release(guest: Guest, holder: usize, stray: bool) -> Action {
    Release {
        guest,
        holder,
        stray,
    }
}

const LATE: &str = "a request reserved after its deadline cannot be approved";
/// Without a review there is nothing to approve.
const LATE_REFUSED: [Event; 2] = [Verified, LateReserve];

struct Case {
    name: &'static str,
    scene: u8,
    actions: Vec<Action>,
    events: Vec<Event>,
    /// The other exact outcome, where the contract allows two.
    or: Option<Vec<Event>>,
}

impl Case {
    /// The first byte with each meaning, so a case has one encoding.
    fn encode(&self) -> Vec<u8> {
        let byte = |action: &Action| {
            (0..=u8::MAX)
                .find(|byte| decode(*byte) == *action)
                .unwrap_or_else(|| panic!("{action:?} has no byte"))
        };
        [self.scene]
            .into_iter()
            .chain(self.actions.iter().map(byte))
            .collect()
    }
}

/// The checked-in corpus, in file order. Together the cases reach every event.
fn cases() -> Vec<Case> {
    let case = |name, scene, actions: &[Action], events: &[Event]| Case {
        name,
        scene,
        actions: actions.to_vec(),
        events: events.to_vec(),
        or: None,
    };
    vec![
        case(
            "two requests are approved and both guests join",
            PLAIN,
            &[
                Submit(A, 0),
                Submit(B, 0),
                approve(0),
                approve(1),
                add(0),
                add(1),
            ],
            &[
                Verified, Review, Verified, Review, TwoReviews, Approved, Approved, Added, Added,
                BothAdded,
            ],
        ),
        // #523. Each answer reaches the other request first and changes nothing.
        case(
            "swapped answers still decide only their own requests",
            PLAIN,
            &[
                Submit(A, 0),
                Submit(B, 0),
                answer(true, Pick::Oldest, 1, false),
                answer(false, Pick::Newest, 0, true),
                approve(0),
                decline(1),
                add(0),
            ],
            &[
                Verified,
                Review,
                Verified,
                Review,
                TwoReviews,
                MisdirectedApproval,
                MisdirectedDecline,
                MisdirectedStray,
                Approved,
                Corrected,
                Declined,
                Corrected,
                Added,
            ],
        ),
        // #523. The second request is the same in every byte and on screen.
        case(
            "an answer from a cancelled review cannot decide an identical request",
            PLAIN,
            &[
                Submit(A, 0),
                cancel(0, false),
                Submit(A, 0),
                answer(true, Pick::Oldest, 0, false),
                answer(true, Pick::Newest, 0, false),
                add(0),
            ],
            &[
                Verified,
                Review,
                Cancelled,
                Verified,
                Review,
                MisdirectedApproval,
                StaleAnswer,
                Approved,
                Added,
            ],
        ),
        // #523. Two verifiers held entries that looked identical, and either
        // could use the other's reservation.
        case(
            "a verifier with a copy cannot cancel the owner's review",
            PLAIN,
            &[
                Submit(A, 0),
                Verify(A, 1),
                cancel(0, true),
                Submit(A, 0),
                release(A, 1, false),
            ],
            &[
                Verified,
                Review,
                Verified,
                ForeignCopy(Call::Cancel),
                ReplayedRequest,
                Released,
            ],
        ),
        case(
            "a verifier with a copy cannot answer the owner's review",
            PLAIN,
            &[
                Submit(A, 0),
                Verify(A, 1),
                answer(false, Pick::Own, 0, true),
                reserve(A, 1, false),
                answer(true, Pick::Own, 0, true),
            ],
            &[
                Verified,
                Review,
                Verified,
                ForeignCopy(Call::Decline),
                Review,
                ForeignCopy(Call::Approve),
            ],
        ),
        case(
            "a verifier with a copy cannot add the owner's guest",
            PLAIN,
            &[Submit(A, 0), Verify(A, 1), approve(0), stray_add(0)],
            &[Verified, Review, Verified, Approved, ForeignCopy(Call::Add)],
        ),
        case(
            "a verifier with a copy cannot use the owner's verified request",
            PLAIN,
            &[
                Verify(A, 0),
                Verify(A, 1),
                reserve(A, 0, true),
                release(A, 1, true),
            ],
            &[
                Verified,
                Verified,
                ForeignCopy(Call::Reserve),
                ForeignCopy(Call::Release),
            ],
        ),
        // Found by an empty discovery run. Here the copy protects a live review.
        case(
            "releasing a copy does not disturb the other verifier's review",
            PLAIN,
            &[
                Submit(A, 1),
                Verify(A, 0),
                release(A, 0, true),
                approve(0),
                add(0),
            ],
            &[
                Verified,
                Review,
                Verified,
                ForeignCopy(Call::Release),
                Approved,
                Added,
            ],
        ),
        // #277. The invitation is freed and the owner's replay entry stays.
        case(
            "a foreign verifier only frees the invitation",
            PLAIN,
            &[
                Submit(A, 0),
                cancel(0, true),
                Submit(Rival, 0),
                answer(false, Pick::Own, 0, true),
                Submit(B, 0),
                answer(true, Pick::Own, 1, true),
                Renew(B, Reuse::Neither),
                Submit(B, 0),
                approve(1),
                stray_add(1),
                Submit(B, 0),
            ],
            &[
                Verified,
                Review,
                Foreign(Call::Cancel),
                Verified,
                Review,
                Foreign(Call::Decline),
                Verified,
                Review,
                Foreign(Call::Approve),
                Verified,
                Review,
                Approved,
                Foreign(Call::Add),
                ReplayedRequest,
            ],
        ),
        case(
            "a foreign verifier cannot use a verified request",
            PLAIN,
            &[
                Verify(A, 0),
                reserve(A, 0, true),
                Verify(B, 0),
                release(B, 0, true),
            ],
            &[
                Verified,
                Foreign(Call::Reserve),
                Verified,
                Foreign(Call::Release),
            ],
        ),
        // #277. Another request makes the verifier drop A's expired entry while
        // A is still under review.
        case(
            "declining after the entry was dropped still frees the invitation",
            SHORT_A,
            &[
                Submit(A, 0),
                Deadline,
                Submit(B, 0),
                decline(0),
                Submit(Rival, 0),
                approve(0),
                add(0),
            ],
            &[
                Verified,
                Review,
                Verified,
                Review,
                TwoReviews,
                Pruned(Call::Decline),
                Verified,
                Review,
                TwoReviews,
                Approved,
                Added,
            ],
        ),
        case(
            "approving after the entry was dropped grants nothing",
            SHORT_A,
            &[Submit(A, 0), Deadline, Submit(B, 0), approve(0)],
            &[
                Verified,
                Review,
                Verified,
                Review,
                TwoReviews,
                Pruned(Call::Approve),
            ],
        ),
        case(
            "cancelling after the entry was dropped still frees the invitation",
            SHORT_A,
            &[
                Submit(A, 0),
                Deadline,
                Verify(B, 0),
                cancel(0, false),
                Submit(Rival, 0),
            ],
            &[
                Verified,
                Review,
                Verified,
                Pruned(Call::Cancel),
                Verified,
                Review,
            ],
        ),
        case(
            "an approval whose entry was dropped adds nobody",
            SHORT_A,
            &[Submit(A, 0), approve(0), Deadline, Verify(B, 0), add(0)],
            &[Verified, Review, Approved, Verified, Pruned(Call::Add)],
        ),
        case(
            "verified requests whose entries were dropped reserve nothing",
            SHORT_A | SHORT_RIVAL,
            &[
                Verify(A, 0),
                Verify(Rival, 0),
                Deadline,
                Verify(B, 0),
                reserve(A, 0, false),
                release(Rival, 0, false),
            ],
            &[
                Verified,
                Verified,
                Verified,
                Pruned(Call::Reserve),
                Pruned(Call::Release),
            ],
        ),
        case(
            "approval and the Add still count one second before the deadline",
            PLAIN,
            &[Submit(A, 0), JustBefore, approve(0), add(0)],
            &[Verified, Review, ApprovedLastSecond, AddedLastSecond],
        ),
        case(
            "approval at the deadline is refused and a fresh request can join",
            PLAIN,
            &[
                Submit(A, 0),
                Deadline,
                approve(0),
                Submit(A, 0),
                Renew(A, Reuse::Neither),
                Submit(A, 0),
                approve(0),
                add(0),
            ],
            &[
                Verified,
                Review,
                ApprovedTooLate,
                RequestEnded,
                Verified,
                Review,
                Approved,
                Added,
            ],
        ),
        case(
            "declining at the deadline still releases",
            PLAIN,
            &[Submit(A, 0), Deadline, decline(0)],
            &[Verified, Review, DeclinedLate],
        ),
        case(
            "an approval in time does not carry the Add past the deadline",
            PLAIN,
            &[Submit(A, 0), JustBefore, approve(0), Deadline, add(0)],
            &[Verified, Review, ApprovedLastSecond, AddTooLate],
        ),
        case(
            "an Add prepared in time and applied at the deadline adds nobody",
            PLAIN,
            &[
                Submit(A, 0),
                approve(0),
                finish(0, Finish::ApplyLater),
                Renew(A, Reuse::Neither),
                Submit(A, 0),
                approve(0),
                add(0),
            ],
            &[
                Verified,
                Review,
                Approved,
                ApplyTooLate,
                Verified,
                Review,
                Approved,
                Added,
                AddedAfterAbandon,
            ],
        ),
        case(
            "another request's deadline does not stop this Add",
            SHORT_RIVAL,
            &[Submit(A, 0), approve(0), finish(0, Finish::ApplyLater)],
            &[Verified, Review, Approved, AddedAfterAnotherDeadline],
        ),
        case(
            "an abandoned Add leaves the invitation usable",
            PLAIN,
            &[
                Submit(A, 0),
                approve(0),
                finish(0, Finish::Abandon),
                Submit(A, 0),
                approve(0),
                add(0),
            ],
            &[
                Verified,
                Review,
                Approved,
                Abandoned,
                Verified,
                Review,
                Approved,
                Added,
                AddedAfterAbandon,
            ],
        ),
        case(
            "the response endpoint's deadline also stops approval",
            SHORT_ENDPOINT,
            &[Submit(A, 0), Deadline, approve(0), Submit(A, 0)],
            &[Verified, Review, ApprovedAfterEndpoint, EndpointEnded],
        ),
        case(
            "the response endpoint's deadline also stops preparing the Add",
            SHORT_ENDPOINT,
            &[Submit(A, 0), approve(0), Deadline, add(0)],
            &[Verified, Review, Approved, AddAfterEndpoint],
        ),
        case(
            "the response endpoint's deadline also stops a prepared Add",
            SHORT_ENDPOINT,
            &[Submit(A, 0), approve(0), finish(0, Finish::ApplyLater)],
            &[Verified, Review, Approved, ApplyAfterEndpoint],
        ),
        // A verifier may open a review here or refuse and free the entry.
        Case {
            or: Some(LATE_REFUSED.to_vec()),
            ..case(
                LATE,
                PLAIN,
                &[Verify(A, 0), Deadline, reserve(A, 0, false), approve(0)],
                &[Verified, LateReserve, ApprovedTooLate],
            )
        },
        case(
            "a lost review can only be cancelled",
            PLAIN,
            &[
                Submit(A, 0),
                Lose(Pick::Oldest),
                Submit(Rival, 0),
                cancel(0, false),
                Submit(Rival, 0),
                approve(0),
                add(0),
                Submit(A, 0),
            ],
            &[
                Verified,
                Review,
                Lost,
                Verified,
                InvitationTaken,
                CancelledLost,
                Verified,
                Review,
                Approved,
                Added,
                Verified,
                InvitationUsed,
            ],
        ),
        case(
            "nothing approved or answered before a restart counts after it",
            PLAIN,
            &[
                Submit(A, 0),
                Submit(B, 0),
                approve(0),
                Restart,
                Submit(A, 0),
                answer(true, Pick::Oldest, 0, false),
                approve(0),
                add(0),
                Restart,
                Submit(Rival, 0),
            ],
            &[
                Verified,
                Review,
                Verified,
                Review,
                TwoReviews,
                Approved,
                Restarted,
                Verified,
                Review,
                MisdirectedApproval,
                AnswerAfterRestart,
                Approved,
                Added,
                Restarted,
                Verified,
                InvitationForgotten,
            ],
        ),
        case(
            "a request reusing only an identifier or only a nonce is a replay",
            PLAIN,
            &[
                Submit(A, 0),
                Renew(A, Reuse::Id),
                Submit(A, 0),
                Submit(B, 0),
                Renew(B, Reuse::Nonce),
                Submit(B, 0),
            ],
            &[
                Verified,
                Review,
                ReusedId,
                Verified,
                Review,
                TwoReviews,
                ReusedNonce,
            ],
        ),
        case(
            "a full verifier refuses one more until one is released",
            SMALL,
            &[
                Submit(A, 0),
                Submit(B, 0),
                Submit(Rival, 0),
                cancel(0, false),
                Submit(Rival, 0),
            ],
            &[
                Verified, Review, Verified, Review, TwoReviews, Full, Cancelled, Verified, Review,
                TwoReviews,
            ],
        ),
        case(
            "a request that ended no longer fills the verifier",
            SMALL | SHORT_A,
            &[
                Submit(A, 0),
                Submit(B, 0),
                Verify(Rival, 0),
                Deadline,
                Verify(Rival, 0),
            ],
            &[
                Verified,
                Review,
                Verified,
                Review,
                TwoReviews,
                Full,
                RoomAfterDeadline,
                Verified,
            ],
        ),
        case(
            "an identifier is free again exactly when its request ends",
            SHORT_A,
            &[
                Verify(A, 0),
                Renew(A, Reuse::Id),
                JustBefore,
                Verify(A, 0),
                Deadline,
                Verify(A, 0),
            ],
            &[Verified, ReusedId, ReusedAfterDeadline, Verified],
        ),
        case(
            "each altered request is refused and reserves nothing",
            PLAIN,
            &[
                Altered(A, Flaw::Reference),
                Altered(A, Flaw::Identity),
                Altered(B, Flaw::LeafKey),
                Altered(B, Flaw::Package),
                Altered(Rival, Flaw::PackageBytes),
                Altered(Rival, Flaw::Future),
                Altered(A, Flaw::Invitation),
                Altered(B, Flaw::Ciphertext),
                Submit(A, 0),
            ],
            &[
                Refused(Flaw::Reference),
                Refused(Flaw::Identity),
                Refused(Flaw::LeafKey),
                Refused(Flaw::Package),
                Refused(Flaw::PackageBytes),
                Refused(Flaw::Future),
                Refused(Flaw::Invitation),
                Refused(Flaw::Ciphertext),
                Verified,
                Review,
            ],
        ),
        case(
            "the longest allowed request counts and one second more does not",
            LONG_A,
            &[
                Renew(A, Reuse::Neither),
                Verify(A, 0),
                Altered(B, Flaw::TooLong),
            ],
            &[Verified, Refused(Flaw::TooLong)],
        ),
        case(
            "a verified request cannot take the other invitation",
            PLAIN,
            &[
                Verify(A, 0),
                ReserveElsewhere {
                    guest: A,
                    holder: 0,
                },
                Submit(A, 0),
            ],
            &[Verified, WrongInvitation, Verified, Review],
        ),
    ]
}

/// Everything a run must reach. `fuzz/targets.mjs` requires this many.
fn required() -> HashSet<Event> {
    let calls = [
        Call::Reserve,
        Call::Release,
        Call::Decline,
        Call::Approve,
        Call::Cancel,
        Call::Add,
    ];
    let flaws = [
        Flaw::Reference,
        Flaw::Identity,
        Flaw::LeafKey,
        Flaw::Package,
        Flaw::PackageBytes,
        Flaw::Future,
        Flaw::TooLong,
        Flaw::Invitation,
        Flaw::Ciphertext,
    ];
    let mut events = HashSet::from([
        Verified,
        RoomAfterDeadline,
        ReusedAfterDeadline,
        ReplayedRequest,
        ReusedId,
        ReusedNonce,
        RequestEnded,
        EndpointEnded,
        Full,
        Review,
        TwoReviews,
        LateReserve,
        InvitationTaken,
        InvitationUsed,
        InvitationForgotten,
        WrongInvitation,
        Released,
        MisdirectedApproval,
        MisdirectedDecline,
        MisdirectedStray,
        StaleAnswer,
        AnswerAfterRestart,
        Corrected,
        Approved,
        ApprovedLastSecond,
        ApprovedTooLate,
        ApprovedAfterEndpoint,
        Declined,
        DeclinedLate,
        Lost,
        Cancelled,
        CancelledLost,
        Added,
        AddedLastSecond,
        AddedAfterAnotherDeadline,
        AddedAfterAbandon,
        BothAdded,
        AddTooLate,
        AddAfterEndpoint,
        ApplyTooLate,
        ApplyAfterEndpoint,
        Abandoned,
        Restarted,
    ]);
    events.extend(calls.map(Foreign));
    events.extend(calls.map(ForeignCopy));
    events.extend(calls.map(Pruned));
    events.extend(flaws.map(Refused));
    events
}

#[test]
fn every_named_history_gives_exactly_its_events() {
    for case in cases() {
        let events = scenario::check(&case.encode());
        if case.or.as_ref() != Some(&events) {
            assert_eq!(events, case.events, "{}", case.name);
        }
    }
}

/// Only one case allows two outcomes. The other one passes every state check,
/// and the corpus still reaches every event without the review it never opens.
#[test]
fn refusing_a_late_reservation_also_conforms() {
    let cases = cases();
    let either: Vec<_> = cases.iter().filter(|case| case.or.is_some()).collect();
    assert_eq!(either.len(), 1);
    assert_eq!(either[0].name, LATE);
    let history = &either[0].actions;
    let events = run(Fault::RefusesLateReserve, history).expect("a conforming host");
    assert_eq!(events, LATE_REFUSED);
    let outcomes = cases
        .iter()
        .map(|case| case.or.as_ref().unwrap_or(&case.events));
    let reached: HashSet<_> = outcomes.flatten().copied().collect();
    assert_eq!(reached, required());

    // Neither outcome excuses a kept entry or an approval after the deadline.
    for (fault, at, what) in [
        (Fault::LateRefusalKeepsEntry, 3, "state"),
        (Fault::InclusiveDeadline, 4, "result"),
    ] {
        let found = run(fault, history).expect_err("the fault was not noticed");
        assert_eq!((found.at, found.what), (at, what), "{fault:?}: {found:#?}");
    }
}

#[test]
fn seed_file_is_exactly_the_named_histories() {
    let encoded: Vec<_> = cases().iter().map(Case::encode).collect();
    let lines: String = encoded
        .iter()
        .map(|bytes| {
            let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            hex + "\n"
        })
        .collect();
    assert!(encoded.iter().all(|bytes| bytes.len() <= LIMIT));
    assert!(replay::seeds(SEEDS) == encoded, "expected seeds\n{lines}");
}

#[test]
fn seeds_reach_every_event_the_discovery_job_requires() {
    let seeds = replay::seeds(SEEDS);
    let reached: HashSet<_> = seeds
        .iter()
        .flat_map(|seed| scenario::check(seed))
        .collect();
    assert_eq!(reached, required());
    // A lower number there would let discovery pass with events missing.
    let selector = include_str!("../../../fuzz/targets.mjs");
    let entry = format!(
        "test: 'admission_history', limit: {LIMIT}, baseline: {}",
        required().len()
    );
    assert!(selector.contains(&entry), "selector must say {entry}");
}

/// Exploration needs no luck to be safe to replay: any byte string is a valid
/// history, and only the first 32 bytes count.
#[test]
fn every_byte_and_length_replays_and_extra_bytes_are_ignored() {
    assert_eq!(scenario::check(&[]), []);
    for byte in 0..=u8::MAX {
        // As a scene, as a first action and after two requests are waiting.
        scenario::check(&[byte]);
        scenario::check(&[PLAIN, byte]);
        scenario::check(&[byte, 0x00, 0x01, byte]);
    }
    // Clock steps only, so no event can hide a difference in length.
    let longest = [&[PLAIN][..], &[0x00], &[0xa1; LIMIT - 2]].concat();
    assert_eq!(longest.len(), LIMIT);
    let last = [&longest[..LIMIT - 1], &[0xb0]].concat();
    assert_eq!(scenario::check(&last), [Verified, Review, Restarted]);
    let beyond = [&longest[..], &[0xb0]].concat();
    assert_eq!(scenario::check(&beyond), scenario::check(&longest));
    assert_eq!(scenario::check(&[0xb0; 4096]).len(), LIMIT - 1);
}

#[test]
fn replaying_an_input_starts_from_nothing_and_gives_the_same_events() {
    for case in cases() {
        let input = case.encode();
        assert_eq!(scenario::check(&input), scenario::check(&input));
    }
}

/// How a host can be wrong. Each wraps the real host, so every other call still
/// runs the real provider.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    Sound,
    /// Not wrong. The contract allows this answer to a late reservation.
    RefusesLateReserve,
    /// Refuses it too, but the replay entry stays.
    LateRefusalKeepsEntry,
    RefusesEverything,
    /// Uses the owner's verifier whoever was asked, as when two verifiers could
    /// not tell their entries apart before #523.
    AnyVerifierWorks,
    /// Counts a deadline as the last valid second.
    InclusiveDeadline,
    RestartForgetsNothing,
    MismatchSpendsAnswer,
    MismatchCancelsRequest,
    /// Verifies the request with the other verifier as well.
    LeavesExtraEntry,
    /// Reports an Add that it dropped.
    AddsNobody,
    ShowsAnotherRequest,
    SwapsWelcomes,
}

struct Broken {
    host: Box<dyn Host>,
    fault: Fault,
    now: u64,
}

impl Broken {
    fn owner(&self, verifier: usize) -> usize {
        // The cases below always start with the first verifier.
        match self.fault {
            Fault::AnyVerifierWorks => 0,
            _ => verifier,
        }
    }
}

impl Host for Broken {
    fn verify(
        &mut self,
        verifier: usize,
        request: Request,
        flaw: Option<Flaw>,
    ) -> (Reply, Option<VerifiedCapabilityAdmission>) {
        match self.fault {
            Fault::RefusesEverything => return (Reply::Rejected, None),
            Fault::LeavesExtraEntry => drop(self.host.verify(1 - verifier, request, flaw)),
            _ => {}
        }
        self.host.verify(verifier, request, flaw)
    }

    fn reserve(
        &mut self,
        verifier: usize,
        invitation: usize,
        verified: VerifiedCapabilityAdmission,
    ) -> (Reply, Option<ApprovalReview>) {
        let verifier = self.owner(verifier);
        // Every request in a plain scene ends at 120.
        if self.now >= 120 {
            match self.fault {
                Fault::RefusesLateReserve => {
                    let reply = self.host.release(verifier, verified);
                    assert_eq!(reply, Reply::Released);
                    return (Reply::Rejected, None);
                }
                Fault::LateRefusalKeepsEntry => return (Reply::Rejected, None),
                _ => {}
            }
        }
        self.host.reserve(verifier, invitation, verified)
    }

    fn release(&mut self, verifier: usize, verified: VerifiedCapabilityAdmission) -> Reply {
        let verifier = self.owner(verifier);
        self.host.release(verifier, verified)
    }

    fn decide(
        &mut self,
        verifier: usize,
        slot: usize,
        answer: ReviewedDecision,
    ) -> (Reply, Option<ReviewedDecision>) {
        let owner = self.owner(verifier);
        let (reply, returned) = self.host.decide(owner, slot, answer);
        if reply == Reply::Misdirected {
            match self.fault {
                Fault::MismatchSpendsAnswer => return (reply, None),
                Fault::MismatchCancelsRequest => {
                    self.host.cancel(verifier, slot);
                }
                _ => {}
            }
        }
        (reply, returned)
    }

    fn cancel(&mut self, verifier: usize, slot: usize) -> Reply {
        let verifier = self.owner(verifier);
        self.host.cancel(verifier, slot)
    }

    fn add(&mut self, verifier: usize, slot: usize, apply_at: Option<u64>) -> Reply {
        let verifier = self.owner(verifier);
        if self.fault == Fault::AddsNobody {
            self.host.add(verifier, slot, None);
            return Reply::Added;
        }
        self.host.add(verifier, slot, apply_at)
    }

    fn set_time(&mut self, now: u64) {
        self.now = now;
        let early = u64::from(self.fault == Fault::InclusiveDeadline);
        self.host.set_time(now.saturating_sub(early));
    }

    fn restart(&mut self) {
        if self.fault != Fault::RestartForgetsNothing {
            self.host.restart();
        }
    }

    fn shown(&self, context: &ApprovalContext) -> Option<Shown> {
        let shown = self.host.shown(context)?;
        Some(if self.fault == Fault::ShowsAnotherRequest {
            Shown {
                id: shown.id + 1,
                ..shown
            }
        } else {
            shown
        })
    }

    fn look(&mut self) -> Snapshot {
        self.host.look()
    }

    fn join(&mut self, guest: Guest, slot: usize) -> Option<(usize, u64)> {
        let swapped = usize::from(self.fault == Fault::SwapsWelcomes);
        self.host.join(guest, slot ^ swapped)
    }
}

fn run(fault: Fault, actions: &[Action]) -> Result<Vec<Event>, Difference> {
    let case = Case {
        name: "broken host",
        scene: PLAIN,
        actions: actions.to_vec(),
        events: Vec::new(),
        or: None,
    };
    let mut host = Broken {
        host: real_host(Scene::decode(PLAIN)),
        fault,
        now: 0,
    };
    scenario::replay(&mut host, &case.encode())
}

/// Each fault must be noticed at the action that shows it and for that reason.
/// The same history must pass on a sound host.
#[test]
fn each_broken_host_is_caught_where_it_first_shows() {
    let both = [
        Submit(A, 0),
        Submit(B, 0),
        approve(0),
        approve(1),
        add(0),
        add(1),
    ];
    let swap = [
        Submit(A, 0),
        Submit(B, 0),
        answer(true, Pick::Newest, 0, false),
    ];
    let copy = [Submit(A, 0), Verify(A, 1), cancel(0, true)];
    for (fault, history, at, what) in [
        (Fault::RefusesEverything, &both[..], 1, "result"),
        (Fault::LeavesExtraEntry, &both, 1, "state"),
        (Fault::ShowsAnotherRequest, &both, 1, "review shows"),
        (Fault::AddsNobody, &both, 5, "state"),
        (Fault::SwapsWelcomes, &both, 6, "membership"),
        (Fault::MismatchSpendsAnswer, &swap, 3, "answer returned"),
        (Fault::MismatchCancelsRequest, &swap, 3, "state"),
        (Fault::AnyVerifierWorks, &copy, 3, "result"),
        (
            Fault::InclusiveDeadline,
            &[Submit(A, 0), Deadline, approve(0)],
            3,
            "result",
        ),
        (
            Fault::RestartForgetsNothing,
            &[Submit(A, 0), Restart],
            2,
            "state",
        ),
    ] {
        run(Fault::Sound, history).unwrap_or_else(|error| panic!("{fault:?}: {error:#?}"));
        let found = run(fault, history).expect_err("the fault was not noticed");
        assert_eq!((found.at, found.what), (at, what), "{fault:?}: {found:#?}");
    }
}

/// The same small sweep on every platform. Discovery runs on Linux only. Each
/// input is the start of one seed followed by arbitrary bytes.
#[test]
fn fixed_sweep_around_the_seeds() {
    let config = Config {
        cases: 128,
        rng_seed: RngSeed::Fixed(0x5eed),
        rng_algorithm: RngAlgorithm::ChaCha,
        failure_persistence: None,
        max_shrink_iters: 256,
        ..Config::default()
    };
    let reached = RefCell::new(HashSet::new());
    let seed = prop::sample::select(replay::seeds(SEEDS));
    let tail = prop::collection::vec(any::<u8>(), 0..=LIMIT);
    let input = (seed, 0..=LIMIT, tail)
        .prop_map(|(seed, kept, tail)| [&seed[..kept.min(seed.len())], &tail].concat());
    let result = TestRunner::new(config).run(&input, |input| {
        let scene = Scene::decode(input.first().copied().unwrap_or(0));
        match scenario::replay(real_host(scene).as_mut(), &input) {
            Ok(events) => reached.borrow_mut().extend(events),
            Err(difference) => return Err(TestCaseError::fail(format!("{difference:#?}"))),
        }
        Ok(())
    });
    result.unwrap_or_else(|error| panic!("{error}"));
    let reached = reached.into_inner();
    println!("reached {} of {}", reached.len(), required().len());
    for event in [
        MisdirectedApproval,
        MisdirectedDecline,
        StaleAnswer,
        ApprovedLastSecond,
        ApprovedTooLate,
        AddTooLate,
        Added,
        AddedAfterAbandon,
        ForeignCopy(Call::Cancel),
        Pruned(Call::Decline),
        AnswerAfterRestart,
    ] {
        assert!(reached.contains(&event), "never reached {event:?}");
    }
}

#[test]
#[ignore = "private local discovery corpus"]
fn replay_local_fuzz_corpus() {
    replay::compare(LIMIT, scenario::check);
}

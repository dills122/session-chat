//! SEC-002, SEC-003 and SEC-009. One answer from one live review.
//!
//! Two invitations are open at once. Guest A holds the first and guest B the
//! second. A rival also holds the first. The model below knows only labels,
//! review numbers and a three-step clock. It never compares production values.
//!
//! The fake host is small enough to try every useful short history. Each broken
//! version of it must fail. The real host in `reviews.rs` runs the same model
//! against the provider and MLS.

use session_admission::{
    AdmissionMethod, ApprovalContext, ApprovalReview, ReviewBinding, ReviewedDecision,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Guest {
    A,
    B,
    Rival,
}
use Guest::{A, B, Rival};

impl Guest {
    pub const ALL: [Self; 3] = [A, B, Rival];

    /// The invitation this guest holds.
    pub const fn slot(self) -> usize {
        match self {
            A | Rival => 0,
            B => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pick {
    Oldest,
    Newest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Answer {
    Approve,
    Decline,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// A guest sends its one request. Sending again is an identical copy.
    Submit(Guest),
    /// The reviewer answers one outstanding review, if it has not yet, and the
    /// answer reaches the request waiting on the given invitation.
    Deliver(Pick, Answer, usize),
    Lose(Pick),
    Cancel(usize),
    Add(usize),
    /// One second before the deadline, then the deadline itself.
    Tick,
    /// Live host state is lost. Added members remain. Reviews and answers that
    /// somehow survive must be worthless. Unused invitations are replaced.
    Restart,
}
use Action::{Add, Cancel, Deliver, Lose, Restart, Submit, Tick};

pub const ACTIONS: [Action; 19] = [
    Submit(A),
    Submit(B),
    Submit(Rival),
    Deliver(Pick::Oldest, Answer::Approve, 0),
    Deliver(Pick::Oldest, Answer::Approve, 1),
    Deliver(Pick::Oldest, Answer::Decline, 0),
    Deliver(Pick::Oldest, Answer::Decline, 1),
    Deliver(Pick::Newest, Answer::Approve, 0),
    Deliver(Pick::Newest, Answer::Approve, 1),
    Deliver(Pick::Newest, Answer::Decline, 0),
    Deliver(Pick::Newest, Answer::Decline, 1),
    Lose(Pick::Oldest),
    Lose(Pick::Newest),
    Cancel(0),
    Cancel(1),
    Add(0),
    Add(1),
    Tick,
    Restart,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// One new review was handed out.
    Review,
    Replay,
    Refused,
    Approved,
    Declined,
    Misdirected,
    Cancelled,
    Added(Guest),
    /// The action had nothing to act on. No host was called.
    Nothing,
    Done,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Invitation {
    Available,
    Reserved,
    Consumed,
    /// Used before a restart. Only the added member remains.
    Gone,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Seen {
    pub invitation: Invitation,
    /// Whose request waits for an answer.
    pub waiting: Option<Guest>,
    /// Whose approval waits for its Add.
    pub approved: Option<Guest>,
    pub added: Option<Guest>,
    pub members: usize,
    pub epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub slots: [Seen; 2],
    pub replay_entries: usize,
    /// Any waiting request offered a second review.
    pub reissued: bool,
}

/// What a host must offer. Every method maps to one public provider call.
pub trait Host {
    fn submit(&mut self, guest: Guest) -> (Outcome, Option<ApprovalReview>);
    /// Whose request this review shows.
    fn shown(&self, context: &ApprovalContext) -> Option<Guest>;
    /// Called only while a request waits on this invitation. A misdirected
    /// answer comes back. `about` is the guest its review showed. Only a broken
    /// host uses it, because a real answer does not say.
    fn deliver(
        &mut self,
        slot: usize,
        answer: ReviewedDecision,
        about: Guest,
    ) -> (Outcome, Option<ReviewedDecision>);
    fn cancel(&mut self, slot: usize) -> Outcome;
    fn add(&mut self, slot: usize) -> Outcome;
    fn tick(&mut self);
    fn restart(&mut self);
    fn look(&mut self) -> Snapshot;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Available,
    Reviewing(Guest, u32),
    Approved(Guest),
    Added(Guest),
    AddedBeforeRestart(Guest),
}

#[derive(Clone, Copy, Debug)]
struct Handle {
    review: u32,
    answered: Option<Answer>,
}

/// The oracle. Its rules come from the ADR 0022 amendment, ADR 0008 and ADR 0009.
#[derive(Clone, Debug)]
pub struct Model {
    slots: [Phase; 2],
    handles: Vec<Handle>,
    next_review: u32,
    ticks: u8,
}

impl Model {
    pub const fn new() -> Self {
        Self {
            slots: [Phase::Available; 2],
            handles: Vec::new(),
            next_review: 0,
            ticks: 0,
        }
    }

    const fn expired(&self) -> bool {
        self.ticks >= 2
    }

    fn pick(&self, pick: Pick) -> Option<usize> {
        match pick {
            Pick::Oldest => (!self.handles.is_empty()).then_some(0),
            Pick::Newest => self.handles.len().checked_sub(1),
        }
    }

    /// Skips actions with no effect and the second name for a single handle.
    fn useful(&self, action: Action) -> bool {
        match action {
            Submit(_) => true,
            Deliver(pick, answer, slot) => {
                let Some(index) = self.pick(pick) else {
                    return false;
                };
                matches!(self.slots[slot], Phase::Reviewing(..))
                    && self.handles[index].answered.is_none_or(|was| was == answer)
                    && (pick == Pick::Oldest || self.handles.len() > 1)
            }
            Lose(pick) => match pick {
                Pick::Oldest => !self.handles.is_empty(),
                Pick::Newest => self.handles.len() > 1,
            },
            Cancel(slot) => matches!(self.slots[slot], Phase::Reviewing(..)),
            Add(slot) => matches!(self.slots[slot], Phase::Approved(_)),
            Tick => !self.expired(),
            Restart => true,
        }
    }

    pub fn step(&mut self, action: Action) -> Outcome {
        match action {
            Submit(guest) => match self.slots[guest.slot()] {
                _ if self.expired() => Outcome::Refused,
                Phase::Available => {
                    let review = self.next_review;
                    self.next_review += 1;
                    self.slots[guest.slot()] = Phase::Reviewing(guest, review);
                    self.handles.push(Handle {
                        review,
                        answered: None,
                    });
                    Outcome::Review
                }
                Phase::Reviewing(owner, _) | Phase::Approved(owner) | Phase::Added(owner)
                    if owner == guest =>
                {
                    Outcome::Replay
                }
                _ => Outcome::Refused,
            },
            Deliver(pick, answer, slot) => {
                let (Some(index), Phase::Reviewing(guest, review)) =
                    (self.pick(pick), self.slots[slot])
                else {
                    return Outcome::Nothing;
                };
                let answer = *self.handles[index].answered.get_or_insert(answer);
                if self.handles[index].review != review {
                    return Outcome::Misdirected;
                }
                self.handles.remove(index);
                self.slots[slot] = Phase::Available;
                match answer {
                    Answer::Decline => Outcome::Declined,
                    Answer::Approve if self.expired() => Outcome::Refused,
                    Answer::Approve => {
                        self.slots[slot] = Phase::Approved(guest);
                        Outcome::Approved
                    }
                }
            }
            Lose(pick) => {
                let Some(index) = self.pick(pick) else {
                    return Outcome::Nothing;
                };
                self.handles.remove(index);
                Outcome::Done
            }
            Cancel(slot) => {
                if !matches!(self.slots[slot], Phase::Reviewing(..)) {
                    return Outcome::Nothing;
                }
                self.slots[slot] = Phase::Available;
                Outcome::Cancelled
            }
            Add(slot) => {
                let Phase::Approved(guest) = self.slots[slot] else {
                    return Outcome::Nothing;
                };
                if self.expired() {
                    self.slots[slot] = Phase::Available;
                    return Outcome::Refused;
                }
                self.slots[slot] = Phase::Added(guest);
                Outcome::Added(guest)
            }
            Tick => {
                self.ticks = (self.ticks + 1).min(2);
                Outcome::Done
            }
            Restart => {
                self.slots = self.slots.map(|phase| match phase {
                    Phase::Added(guest) | Phase::AddedBeforeRestart(guest) => {
                        Phase::AddedBeforeRestart(guest)
                    }
                    _ => Phase::Available,
                });
                Outcome::Done
            }
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            slots: self.slots.map(|phase| {
                let added = match phase {
                    Phase::Added(guest) | Phase::AddedBeforeRestart(guest) => Some(guest),
                    _ => None,
                };
                Seen {
                    invitation: match phase {
                        Phase::Available => Invitation::Available,
                        Phase::Reviewing(..) | Phase::Approved(_) => Invitation::Reserved,
                        Phase::Added(_) => Invitation::Consumed,
                        Phase::AddedBeforeRestart(_) => Invitation::Gone,
                    },
                    waiting: match phase {
                        Phase::Reviewing(guest, _) => Some(guest),
                        _ => None,
                    },
                    approved: match phase {
                        Phase::Approved(guest) => Some(guest),
                        _ => None,
                    },
                    added,
                    members: 1 + usize::from(added.is_some()),
                    epoch: u64::from(added.is_some()),
                }
            }),
            // An added guest's request stays remembered until it expires.
            replay_entries: self
                .slots
                .iter()
                .filter(|phase| {
                    matches!(
                        phase,
                        Phase::Reviewing(..) | Phase::Approved(_) | Phase::Added(_)
                    )
                })
                .count(),
            reissued: false,
        }
    }
}

/// Meaningful events reached, so a short run cannot pass by missing them.
#[derive(Clone, Copy, Debug, Default)]
pub struct Reached {
    pub actions: usize,
    pub misdirected_approvals: usize,
    pub misdirected_declines: usize,
    /// A misdirected answer later decided its own request.
    pub corrected: usize,
    /// An answer from a cancelled review met a new review of the same request.
    pub stale_after_identical_request: usize,
    pub approved_at_last_second: usize,
    pub approved_too_late: usize,
    pub rivals_refused: usize,
    pub replays: usize,
    pub lost_then_cancelled: usize,
    pub after_restart: usize,
    pub both_added: usize,
}

enum Held {
    Review(ApprovalReview),
    Answer(ReviewedDecision),
}

struct Outstanding {
    held: Held,
    guest: Guest,
    misdirected: bool,
    restarted: bool,
}

/// Runs one history and compares the result and all visible state after every
/// action. The error names the first difference with labels only.
pub fn replay(
    host: &mut dyn Host,
    actions: &[Action],
    reached: &mut Reached,
) -> Result<(), String> {
    let mut model = Model::new();
    let mut outstanding: Vec<Outstanding> = Vec::new();
    let mut lost = [false; 2];
    let check = |at: usize, seen: String, wanted: String| {
        if seen == wanted {
            Ok(())
        } else {
            Err(format!(
                "after {:?}\n  saw    {seen}\n  wanted {wanted}",
                &actions[..at]
            ))
        }
    };
    check(
        0,
        format!("{:?}", host.look()),
        format!("{:?}", model.snapshot()),
    )?;
    for (index, &action) in actions.iter().enumerate() {
        let at = index + 1;
        let before = model.clone();
        let wanted = model.step(action);
        let seen = match action {
            Submit(guest) => {
                let (outcome, review) = host.submit(guest);
                if let Some(review) = review {
                    let shown = host.shown(review.context());
                    check(at, format!("{shown:?}"), format!("{:?}", Some(guest)))?;
                    lost[guest.slot()] = false;
                    outstanding.push(Outstanding {
                        held: Held::Review(review),
                        guest,
                        misdirected: false,
                        restarted: false,
                    });
                }
                outcome
            }
            Deliver(..) | Lose(_) | Cancel(_) | Add(_) if wanted == Outcome::Nothing => {
                Outcome::Nothing
            }
            Deliver(pick, answer, slot) => {
                let position = before.pick(pick).expect("the model holds this review");
                let mut entry = outstanding.remove(position);
                let given = match entry.held {
                    Held::Answer(given) => given,
                    Held::Review(review) => match answer {
                        Answer::Approve => review.approve(),
                        Answer::Decline => review.reject(),
                    },
                };
                let approves = given.decision() == session_admission::ApprovalDecision::Approve;
                let (outcome, returned) = host.deliver(slot, given, entry.guest);
                match outcome {
                    Outcome::Misdirected => {
                        *if approves {
                            &mut reached.misdirected_approvals
                        } else {
                            &mut reached.misdirected_declines
                        } += 1;
                        reached.after_restart += usize::from(entry.restarted);
                        reached.stale_after_identical_request += usize::from(
                            !entry.restarted
                                && matches!(before.slots[slot],
                                    Phase::Reviewing(guest, _) if guest == entry.guest),
                        );
                    }
                    Outcome::Approved | Outcome::Declined => {
                        reached.corrected += usize::from(entry.misdirected);
                        reached.approved_at_last_second +=
                            usize::from(approves && before.ticks == 1);
                    }
                    Outcome::Refused => reached.approved_too_late += 1,
                    _ => {}
                }
                check(
                    at,
                    format!("answer returned: {}", returned.is_some()),
                    format!("answer returned: {}", wanted == Outcome::Misdirected),
                )?;
                if let Some(returned) = returned {
                    entry.held = Held::Answer(returned);
                    entry.misdirected = true;
                    outstanding.insert(position, entry);
                }
                outcome
            }
            Lose(pick) => {
                let position = before.pick(pick).expect("the model holds this review");
                let entry = outstanding.remove(position);
                if let Phase::Reviewing(_, review) = before.slots[entry.guest.slot()] {
                    lost[entry.guest.slot()] |= review == before.handles[position].review;
                }
                Outcome::Done
            }
            Cancel(slot) => {
                reached.lost_then_cancelled += usize::from(lost[slot]);
                lost[slot] = false;
                host.cancel(slot)
            }
            Add(slot) => host.add(slot),
            Tick => {
                host.tick();
                Outcome::Done
            }
            Restart => {
                host.restart();
                for entry in &mut outstanding {
                    entry.restarted = true;
                }
                lost = [false; 2];
                Outcome::Done
            }
        };
        check(at, format!("{seen:?}"), format!("{wanted:?}"))?;
        check(
            at,
            format!("{:?}", host.look()),
            format!("{:?}", model.snapshot()),
        )?;
        reached.actions += 1;
        if let Submit(guest) = action {
            reached.replays += usize::from(seen == Outcome::Replay);
            reached.rivals_refused += usize::from(
                seen == Outcome::Refused
                    && !before.expired()
                    && matches!(before.slots[guest.slot()], Phase::Reviewing(..)),
            );
        }
        if let Add(_) = action {
            reached.both_added += usize::from(
                model
                    .snapshot()
                    .slots
                    .iter()
                    .all(|slot| slot.added.is_some())
                    && matches!(seen, Outcome::Added(_)),
            );
        }
    }
    Ok(())
}

/// How a host can be wrong. `Sound` is the control that must pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    Sound,
    /// Any answer decides whatever request is waiting, as before ADR 0022's
    /// amendment.
    IgnoresReview,
    /// A half fix that checks approvals only.
    DeclineIgnoresReview,
    /// Compares what the review showed instead of which review it was.
    MatchesContext,
    MismatchCancelsRequest,
    MismatchSpendsAnswer,
    ReissuesReview,
    CancelNeedsReview,
    InclusiveDeadline,
    RivalDisplacesReview,
    RestartKeepsRequest,
    AlwaysRefuses,
}

struct Waiting {
    guest: Guest,
    binding: ReviewBinding,
}

struct FakeHost {
    fault: Fault,
    ticks: u8,
    waiting: [Option<Waiting>; 2],
    approved: [Option<Guest>; 2],
    added: [Option<Guest>; 2],
    restarted: [bool; 2],
}

fn fake_context(guest: Guest) -> ApprovalContext {
    let tag = guest as u8 + 1;
    ApprovalContext::new(
        AdmissionMethod::SecretCapability,
        [guest.slot() as u8 + 1; 16],
        [tag; 16],
        [tag; 32],
        1,
    )
    .expect("synthetic context")
}

impl FakeHost {
    const fn new(fault: Fault) -> Self {
        Self {
            fault,
            ticks: 0,
            waiting: [None, None],
            approved: [None; 2],
            added: [None; 2],
            restarted: [false; 2],
        }
    }

    fn expired(&self) -> bool {
        self.ticks >= 2
    }
}

impl Host for FakeHost {
    fn submit(&mut self, guest: Guest) -> (Outcome, Option<ApprovalReview>) {
        let slot = guest.slot();
        if self.expired() {
            return (Outcome::Refused, None);
        }
        let owner = self.waiting[slot]
            .as_ref()
            .map(|waiting| waiting.guest)
            .or(self.approved[slot])
            .or(self.added[slot]);
        if owner == Some(guest) && !self.restarted[slot] {
            return (Outcome::Replay, None);
        }
        let displaces = self.fault == Fault::RivalDisplacesReview && self.waiting[slot].is_some();
        if owner.is_some() && !displaces {
            return (Outcome::Refused, None);
        }
        let mut binding = ReviewBinding::open(fake_context(guest));
        let review = binding.take_review();
        self.waiting[slot] = Some(Waiting { guest, binding });
        (Outcome::Review, review)
    }

    fn shown(&self, context: &ApprovalContext) -> Option<Guest> {
        Guest::ALL
            .into_iter()
            .find(|guest| &fake_context(*guest) == context)
    }

    fn deliver(
        &mut self,
        slot: usize,
        answer: ReviewedDecision,
        about: Guest,
    ) -> (Outcome, Option<ReviewedDecision>) {
        let approves = answer.decision() == session_admission::ApprovalDecision::Approve;
        let waiting = self.waiting[slot].take().expect("a waiting request");
        let matches = match self.fault {
            Fault::IgnoresReview => true,
            Fault::DeclineIgnoresReview if !approves => true,
            Fault::MatchesContext => waiting.guest == about,
            _ => waiting.binding.accepts(&answer),
        };
        if !matches {
            if self.fault != Fault::MismatchCancelsRequest {
                self.waiting[slot] = Some(waiting);
            }
            let returned = (self.fault != Fault::MismatchSpendsAnswer).then_some(answer);
            return (Outcome::Misdirected, returned);
        }
        if !approves || self.fault == Fault::AlwaysRefuses {
            return (Outcome::Declined, None);
        }
        if self.expired() && self.fault != Fault::InclusiveDeadline {
            return (Outcome::Refused, None);
        }
        self.approved[slot] = Some(waiting.guest);
        (Outcome::Approved, None)
    }

    fn cancel(&mut self, slot: usize) -> Outcome {
        // The double asks for an answer that a lost review cannot give.
        if self.fault == Fault::CancelNeedsReview {
            return Outcome::Refused;
        }
        self.waiting[slot] = None;
        Outcome::Cancelled
    }

    fn add(&mut self, slot: usize) -> Outcome {
        let guest = self.approved[slot].take().expect("an approved request");
        if self.expired() {
            return Outcome::Refused;
        }
        self.added[slot] = Some(guest);
        Outcome::Added(guest)
    }

    fn tick(&mut self) {
        self.ticks = (self.ticks + 1).min(2);
    }

    fn restart(&mut self) {
        for slot in 0..2 {
            if self.fault != Fault::RestartKeepsRequest {
                self.waiting[slot] = None;
            }
            self.approved[slot] = None;
            self.restarted[slot] = self.added[slot].is_some();
        }
    }

    fn look(&mut self) -> Snapshot {
        let mut reissued = false;
        for waiting in self.waiting.iter_mut().flatten() {
            if self.fault == Fault::ReissuesReview {
                waiting.binding = ReviewBinding::open(*waiting.binding.context());
            }
            reissued |= waiting.binding.take_review().is_some();
        }
        let slots = [0, 1].map(|slot| {
            let waiting = self.waiting[slot].as_ref().map(|waiting| waiting.guest);
            let (approved, added) = (self.approved[slot], self.added[slot]);
            Seen {
                invitation: match (added, waiting.or(approved)) {
                    (Some(_), _) if self.restarted[slot] => Invitation::Gone,
                    (Some(_), _) => Invitation::Consumed,
                    (None, Some(_)) => Invitation::Reserved,
                    (None, None) => Invitation::Available,
                },
                waiting,
                approved,
                added,
                members: 1 + usize::from(added.is_some()),
                epoch: u64::from(added.is_some()),
            }
        });
        let replay_entries = slots
            .iter()
            .filter(|seen| matches!(seen.invitation, Invitation::Reserved | Invitation::Consumed))
            .count();
        Snapshot {
            slots,
            replay_entries,
            reissued,
        }
    }
}

const LONGEST: usize = 5;

/// Every useful history up to `LONGEST` actions, shortest first.
pub fn short_histories() -> Vec<Vec<Action>> {
    let mut all = Vec::new();
    let mut frontier = vec![(Vec::new(), Model::new())];
    for _ in 0..LONGEST {
        let mut next = Vec::new();
        for (history, model) in &frontier {
            for action in ACTIONS {
                if !model.useful(action) {
                    continue;
                }
                let mut model = model.clone();
                model.step(action);
                let history = [history.as_slice(), &[action]].concat();
                all.push(history.clone());
                next.push((history, model));
            }
        }
        frontier = next;
    }
    all
}

/// The shortest history this version of the host gets wrong.
fn first_failure(fault: Fault, histories: &[Vec<Action>], reached: &mut Reached) -> Option<String> {
    histories
        .iter()
        .find_map(|history| replay(&mut FakeHost::new(fault), history, reached).err())
}

#[test]
fn every_short_history_keeps_one_answer_with_one_review() {
    let histories = short_histories();
    let mut reached = Reached::default();
    assert_eq!(first_failure(Fault::Sound, &histories, &mut reached), None);
    println!("histories={} {reached:?}", histories.len());
    for (event, count) in [
        ("misdirected approval", reached.misdirected_approvals),
        ("misdirected decline", reached.misdirected_declines),
        ("misdirected, then correct", reached.corrected),
        (
            "stale after identical",
            reached.stale_after_identical_request,
        ),
        ("approved at last second", reached.approved_at_last_second),
        ("approved too late", reached.approved_too_late),
        ("rival refused", reached.rivals_refused),
        ("replay", reached.replays),
        ("lost, then cancelled", reached.lost_then_cancelled),
        ("after restart", reached.after_restart),
    ] {
        assert!(count > 0, "never reached: {event}");
    }
}

/// The number is the length of the shortest history that exposes the fault. A
/// longer one would mean the model stopped noticing it early.
#[test]
fn each_broken_host_fails_at_its_shortest_history() {
    let histories = short_histories();
    for (fault, actions) in [
        (Fault::ReissuesReview, 1),
        (Fault::RivalDisplacesReview, 2),
        (Fault::AlwaysRefuses, 2),
        (Fault::CancelNeedsReview, 2),
        (Fault::RestartKeepsRequest, 2),
        (Fault::IgnoresReview, 3),
        (Fault::DeclineIgnoresReview, 3),
        (Fault::MismatchCancelsRequest, 3),
        (Fault::MismatchSpendsAnswer, 3),
        (Fault::MatchesContext, 4),
        (Fault::InclusiveDeadline, 4),
    ] {
        let failing = histories
            .iter()
            .find(|history| {
                replay(&mut FakeHost::new(fault), history, &mut Reached::default()).is_err()
            })
            .unwrap_or_else(|| panic!("{fault:?} was not noticed"));
        println!("{fault:?}: {failing:?}");
        assert_eq!(failing.len(), actions, "{fault:?}: {failing:?}");
    }
}

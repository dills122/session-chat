//! SEC-002, SEC-003, SEC-006 and SEC-009. Capability admission and approval as
//! one history, driven by a few synthetic bytes.
//!
//! The first byte is the scene. Every later byte is one action, so no input is
//! malformed. Bytes never reach a decoder, a key or a clock. Two invitations
//! are open. Guests A and the rival hold the first, guest B the second. Two
//! verifiers share one invitation registry.
//!
//! The model knows only labels, serial numbers and small integers. The host is
//! the real HPKE opening, verifier, registry, reviews and MLS. After every
//! action the model's result, reservations, rights and members must match.

#[path = "admission_history/host.rs"]
mod host;
#[path = "admission_history/model.rs"]
mod model;

use admission_capability::VerifiedCapabilityAdmission;
use session_admission::{ApprovalContext, ApprovalReview, ReviewedDecision};
use session_core::InvitationLifecycle;

pub use host::real_host;
pub use model::{Call, Event, Model, Phase};

/// One scene byte and 31 actions. Anything after that is ignored.
pub const LIMIT: usize = 32;

/// Times below are seconds after this instant.
const START: u64 = 1_700_000_000;
const INVITATION_END: u64 = 300;
/// Also the longest request the verifiers' policy allows. Guests' requests are
/// issued at zero, so one that ends here meets the limit exactly.
const LAST_REQUEST_END: u64 = 240;
/// Allowed clock skew.
const SKEW: u64 = 5;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Guest {
    A,
    B,
    Rival,
}

impl Guest {
    const ALL: [Self; 3] = [Self::A, Self::B, Self::Rival];

    const fn from_bits(bits: u8) -> Self {
        match bits & 3 {
            1 => Self::B,
            2 => Self::Rival,
            _ => Self::A,
        }
    }

    /// The invitation this guest holds.
    pub const fn slot(self) -> usize {
        match self {
            Self::A | Self::Rival => 0,
            Self::B => 1,
        }
    }
}

/// Which outstanding review or answer an action uses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pick {
    /// The one opened for the request waiting there, if it was not lost.
    Own,
    Oldest,
    Newest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finish {
    Apply,
    /// Prepare the Add, then drop it.
    Abandon,
    /// Prepare the Add, wait for the next deadline, then apply it.
    ApplyLater,
}

/// What a guest's next request takes from its previous one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reuse {
    Neither,
    Id,
    Nonce,
}

/// One thing wrong with an otherwise valid request.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Flaw {
    /// Another guest's KeyPackage reference.
    Reference,
    /// Another guest's credential identity.
    Identity,
    /// Another guest's leaf signature key.
    LeafKey,
    /// Another guest's KeyPackage under this guest's claims.
    Package,
    /// The last byte of the KeyPackage changed.
    PackageBytes,
    /// Issued one second beyond the allowed clock skew.
    Future,
    /// Lives one second longer than the policy allows.
    TooLong,
    /// Sealed for the other invitation.
    Invitation,
    /// One byte of the ciphertext changed.
    Ciphertext,
}

impl Flaw {
    const COMMON: [Self; 8] = [
        Self::Reference,
        Self::Identity,
        Self::LeafKey,
        Self::Package,
        Self::PackageBytes,
        Self::Future,
        Self::Invitation,
        Self::Ciphertext,
    ];
}

/// `stray` sends a value through the verifier that did not make it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Verify the guest's current request and reserve its invitation at once.
    Submit(Guest, usize),
    /// Only verify it and keep the verified value.
    Verify(Guest, usize),
    Reserve {
        guest: Guest,
        holder: usize,
        stray: bool,
    },
    /// Offer the verified value the other invitation.
    ReserveElsewhere {
        guest: Guest,
        holder: usize,
    },
    Release {
        guest: Guest,
        holder: usize,
        stray: bool,
    },
    Answer {
        approve: bool,
        pick: Pick,
        slot: usize,
        stray: bool,
    },
    Cancel {
        slot: usize,
        stray: bool,
    },
    Add {
        slot: usize,
        stray: bool,
        finish: Finish,
    },
    Lose(Pick),
    /// Move to the last second before the next deadline.
    JustBefore,
    /// Move to exactly the next deadline.
    Deadline,
    Restart,
    Renew(Guest, Reuse),
    Altered(Guest, Flaw),
}
use Action::{
    Add, Altered, Answer, Cancel, Deadline, JustBefore, Lose, Release, Renew, Reserve,
    ReserveElsewhere, Restart, Submit, Verify,
};

/// The high four bits choose the action and the low four its operands. Every
/// byte has exactly one meaning. Unused operand bits are ignored.
pub fn decode(byte: u8) -> Action {
    let bit = |index: u8| byte >> index & 1 == 1;
    let guest = Guest::from_bits(byte);
    let holder = usize::from(bit(2));
    let slot = usize::from(bit(0));
    match byte >> 4 {
        1 => Verify(guest, holder),
        2 => Reserve {
            guest,
            holder,
            stray: bit(3),
        },
        3 => ReserveElsewhere { guest, holder },
        4 => Release {
            guest,
            holder,
            stray: bit(3),
        },
        group @ (5 | 6) => Answer {
            approve: group == 5,
            pick: match byte >> 2 & 3 {
                1 => Pick::Oldest,
                2 => Pick::Newest,
                _ => Pick::Own,
            },
            slot,
            stray: bit(1),
        },
        7 => Cancel {
            slot,
            stray: bit(1),
        },
        8 => Add {
            slot,
            stray: bit(1),
            finish: match byte >> 2 & 3 {
                1 => Finish::Abandon,
                2 => Finish::ApplyLater,
                _ => Finish::Apply,
            },
        },
        9 => Lose(if bit(0) { Pick::Newest } else { Pick::Oldest }),
        10 if bit(0) => Deadline,
        10 => JustBefore,
        11 => Restart,
        12 => Renew(
            guest,
            match byte >> 2 & 3 {
                1 => Reuse::Id,
                2 => Reuse::Nonce,
                _ => Reuse::Neither,
            },
        ),
        group @ (13 | 14) => {
            let flaw = usize::from(group - 13) * 4 + usize::from(byte >> 2 & 3);
            Altered(guest, Flaw::COMMON[flaw])
        }
        15 => Altered(guest, Flaw::TooLong),
        _ => Submit(guest, holder),
    }
}

/// What the guest wrote, by label. Times are seconds after [`START`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub guest: Guest,
    id: u8,
    nonce: u8,
    issued: u64,
    end: u64,
    endpoint_end: u64,
}

impl Request {
    const fn live(&self, now: u64) -> bool {
        now < self.end && now < self.endpoint_end
    }

    const fn shown(&self) -> Shown {
        Shown {
            guest: self.guest,
            id: self.id,
            end: self.end,
        }
    }
}

/// The initial requests and the replay capacity of each verifier.
#[derive(Clone, Copy, Debug)]
pub struct Scene {
    requests: [Request; 3],
    capacity: usize,
}

impl Scene {
    pub fn decode(byte: u8) -> Self {
        Self {
            requests: Guest::ALL.map(|guest| {
                let (end, endpoint_end) = match byte >> (2 * guest as u8) & 3 {
                    0 => (120, 120),
                    1 => (120, 60),
                    2 => (60, 60),
                    _ => (180, 180),
                };
                // A and B use equal identifiers for different invitations.
                let tag = if guest == Guest::Rival { 2 } else { 1 };
                Request {
                    guest,
                    id: tag,
                    nonce: tag,
                    issued: 0,
                    end,
                    endpoint_end,
                }
            }),
            capacity: if byte >> 6 & 1 == 1 { 2 } else { 8 },
        }
    }
}

/// What one provider call returned, without its value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply {
    /// HPKE opening refused the request, so no verifier saw it.
    Unopened,
    Verified,
    Review,
    Released,
    Approved,
    Declined,
    Misdirected,
    Cancelled,
    Added,
    Abandoned,
    /// The Add was prepared, then refused when applied.
    Unapplied,
    Rejected,
    Replay,
    Full,
    Mismatch,
}

/// Which request a real value names, read back from its public accessors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Shown {
    pub guest: Guest,
    pub id: u8,
    pub end: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Seen {
    /// `None` once a restart has forgotten an invitation that was used.
    pub invitation: Option<InvitationLifecycle>,
    pub waiting: Option<Shown>,
    pub approved: Option<Shown>,
    pub added: Option<Shown>,
    pub members: usize,
    pub epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub slots: [Seen; 2],
    /// Replay entries each verifier still holds.
    pub entries: [usize; 2],
    pub invitations: usize,
    /// A waiting request offered a second review.
    pub reissued: bool,
}

/// The provider calls a history makes. Tests wrap the real host to break it.
pub trait Host {
    fn verify(
        &mut self,
        verifier: usize,
        request: Request,
        flaw: Option<Flaw>,
    ) -> (Reply, Option<VerifiedCapabilityAdmission>);
    fn reserve(
        &mut self,
        verifier: usize,
        invitation: usize,
        verified: VerifiedCapabilityAdmission,
    ) -> (Reply, Option<ApprovalReview>);
    fn release(&mut self, verifier: usize, verified: VerifiedCapabilityAdmission) -> Reply;
    /// A misdirected answer comes back.
    fn decide(
        &mut self,
        verifier: usize,
        slot: usize,
        answer: ReviewedDecision,
    ) -> (Reply, Option<ReviewedDecision>);
    fn cancel(&mut self, verifier: usize, slot: usize) -> Reply;
    /// Prepares the approved Add now and applies it at the given time, or never.
    fn add(&mut self, verifier: usize, slot: usize, apply_at: Option<u64>) -> Reply;
    fn set_time(&mut self, now: u64);
    fn restart(&mut self);
    fn shown(&self, context: &ApprovalContext) -> Option<Shown>;
    fn look(&mut self) -> Snapshot;
    /// The guest's single Welcome attempt. Returns its member count and epoch
    /// if it joined the group behind that invitation.
    fn join(&mut self, guest: Guest, slot: usize) -> Option<(usize, u64)>;
}
/// The first difference between the host and the model. Labels only.
#[derive(Debug)]
pub struct Difference {
    /// Actions run so far, including this one.
    pub at: usize,
    pub action: Option<Action>,
    pub what: &'static str,
    pub seen: String,
    pub wanted: String,
}

/// Runs one history. Owns the live values a caller would hold.
struct Run<'host> {
    host: &'host mut dyn Host,
    model: Model,
    held: [[Option<VerifiedCapabilityAdmission>; 3]; 2],
    outstanding: Vec<Outstanding>,
    events: Vec<Event>,
    at: usize,
    action: Option<Action>,
}

enum Outstanding {
    Review(ApprovalReview),
    Answer(ReviewedDecision),
}

impl Run<'_> {
    fn same<T: std::fmt::Debug + PartialEq>(
        &self,
        what: &'static str,
        seen: T,
        wanted: T,
    ) -> Result<(), Difference> {
        if seen == wanted {
            return Ok(());
        }
        Err(Difference {
            at: self.at,
            action: self.action,
            what,
            seen: format!("{seen:?}"),
            wanted: format!("{wanted:?}"),
        })
    }

    /// Checks everything visible, then moves the host to the model's time.
    fn settle(&mut self, seen: Reply, wanted: Reply) -> Result<(), Difference> {
        self.same("result", seen, wanted)?;
        let snapshot = self.host.look();
        self.same("state", snapshot, self.model.snapshot())?;
        self.host.set_time(self.model.now);
        Ok(())
    }

    /// Reports whether the request was verified.
    fn verify(&mut self, verifier: usize, request: Request) -> Result<bool, Difference> {
        let (seen, value) = self.host.verify(verifier, request, None);
        let wanted = self.model.verify(verifier, request, seen, &mut self.events);
        self.same("result", seen, wanted)?;
        self.same("verified value", value.is_some(), wanted == Reply::Verified)?;
        if value.is_some() {
            // An unused earlier value is lost here. Its entry must remain.
            self.held[verifier][request.guest as usize] = value;
        }
        self.settle(seen, wanted)?;
        Ok(wanted == Reply::Verified)
    }

    fn reserve(
        &mut self,
        guest: Guest,
        holder: usize,
        verifier: usize,
        invitation: usize,
    ) -> Result<(), Difference> {
        let Some(value) = self.model.held[holder][guest as usize].take() else {
            return Ok(());
        };
        let verified = self.held[holder][guest as usize].take();
        let verified = verified.expect("the model holds this value");
        let (seen, review) = self.host.reserve(verifier, invitation, verified);
        let wanted = self
            .model
            .reserve(value, verifier, invitation, seen, &mut self.events);
        self.same("result", seen, wanted)?;
        self.same("review opened", review.is_some(), wanted == Reply::Review)?;
        if let Some(review) = review {
            let shown = self.host.shown(review.context());
            self.same("review shows", shown, Some(value.request.shown()))?;
            self.outstanding.push(Outstanding::Review(review));
        }
        self.settle(seen, wanted)
    }

    fn answer(
        &mut self,
        approve: bool,
        pick: Pick,
        slot: usize,
        stray: bool,
    ) -> Result<(), Difference> {
        let (Phase::Waiting { value, .. }, Some(index)) =
            (self.model.slots[slot], self.model.position(pick, slot))
        else {
            return Ok(());
        };
        let verifier = value.owner ^ usize::from(stray);
        self.model.handles[index].approve.get_or_insert(approve);
        let answer = match self.outstanding.remove(index) {
            Outstanding::Answer(answer) => answer,
            Outstanding::Review(review) if approve => review.approve(),
            Outstanding::Review(review) => review.reject(),
        };
        let (seen, returned) = self.host.decide(verifier, slot, answer);
        let wanted = self.model.answer(verifier, index, slot, &mut self.events);
        self.same("result", seen, wanted)?;
        self.same(
            "answer returned",
            returned.is_some(),
            wanted == Reply::Misdirected,
        )?;
        if let Some(answer) = returned {
            self.outstanding.insert(index, Outstanding::Answer(answer));
        }
        self.settle(seen, wanted)
    }

    fn step(&mut self, action: Action) -> Result<(), Difference> {
        match action {
            Submit(guest, verifier) => {
                if self.verify(verifier, self.model.requests[guest as usize])? {
                    self.reserve(guest, verifier, verifier, guest.slot())?;
                }
            }
            Verify(guest, verifier) => {
                self.verify(verifier, self.model.requests[guest as usize])?;
            }
            Reserve {
                guest,
                holder,
                stray,
            } => self.reserve(guest, holder, holder ^ usize::from(stray), guest.slot())?,
            ReserveElsewhere { guest, holder } => {
                self.reserve(guest, holder, holder, 1 - guest.slot())?;
            }
            Release {
                guest,
                holder,
                stray,
            } => {
                let Some(value) = self.model.held[holder][guest as usize].take() else {
                    return Ok(());
                };
                let verified = self.held[holder][guest as usize].take();
                let verifier = holder ^ usize::from(stray);
                let seen = self
                    .host
                    .release(verifier, verified.expect("the model holds this value"));
                let (wanted, event) = if self.model.take_entry(verifier, value) {
                    (Reply::Released, Event::Released)
                } else {
                    let event = self.model.mismatch(Call::Release, verifier, value);
                    (Reply::Mismatch, event)
                };
                self.events.push(event);
                self.settle(seen, wanted)?;
            }
            Answer {
                approve,
                pick,
                slot,
                stray,
            } => self.answer(approve, pick, slot, stray)?,
            Cancel { slot, stray } => {
                let Phase::Waiting { value, .. } = self.model.slots[slot] else {
                    return Ok(());
                };
                let verifier = value.owner ^ usize::from(stray);
                let seen = self.host.cancel(verifier, slot);
                let (wanted, event) = self.model.cancel(verifier, slot);
                self.events.push(event);
                self.settle(seen, wanted)?;
            }
            Add {
                slot,
                stray,
                finish,
            } => {
                let Phase::Approved(value) = self.model.slots[slot] else {
                    return Ok(());
                };
                let verifier = value.owner ^ usize::from(stray);
                let apply_at = match finish {
                    Finish::Apply => Some(self.model.now),
                    Finish::ApplyLater => self.model.next_end().or(Some(self.model.now)),
                    Finish::Abandon => None,
                };
                let seen = self.host.add(verifier, slot, apply_at);
                let wanted = self.model.add(verifier, slot, finish, &mut self.events);
                self.settle(seen, wanted)?;
            }
            Lose(pick) => {
                let Some(index) = self.model.position(pick, 0) else {
                    return Ok(());
                };
                let handle = self.model.handles.remove(index);
                drop(self.outstanding.remove(index));
                let slot = handle.request.guest.slot();
                self.model.lost[slot] |= matches!(self.model.slots[slot],
                    Phase::Waiting { review, .. } if review == handle.review);
                self.events.push(Event::Lost);
                self.settle(Reply::Released, Reply::Released)?;
            }
            JustBefore | Deadline => {
                let next = if action == Deadline {
                    self.model.next_end()
                } else {
                    self.model.just_before()
                };
                self.model.now = next.unwrap_or(self.model.now);
                self.settle(Reply::Released, Reply::Released)?;
            }
            Restart => {
                self.model.restart();
                self.held = Default::default();
                self.host.restart();
                self.events.push(Event::Restarted);
                self.settle(Reply::Released, Reply::Released)?;
            }
            Renew(guest, reuse) => self.model.renew(guest, reuse),
            Altered(guest, flaw) => {
                // Everything else about this request is valid and unused.
                let now = self.model.now;
                let (issued, lifetime) = match flaw {
                    Flaw::Future => (now + SKEW + 1, LAST_REQUEST_END),
                    Flaw::TooLong => (0, LAST_REQUEST_END + 1),
                    _ => (now, LAST_REQUEST_END),
                };
                let end = INVITATION_END.min(issued + lifetime);
                let request = Request {
                    guest,
                    id: 0xfe,
                    nonce: 0xfe,
                    issued,
                    end,
                    endpoint_end: end,
                };
                let (seen, value) = self.host.verify(0, request, Some(flaw));
                self.same("verified value", value.is_some(), false)?;
                let full = self.model.entries[0]
                    .iter()
                    .filter(|entry| entry.request.end > self.model.now)
                    .count()
                    >= self.model.capacity;
                let wanted = match flaw {
                    Flaw::Invitation | Flaw::Ciphertext => Reply::Unopened,
                    _ if full && seen == Reply::Full => Reply::Full,
                    _ => Reply::Rejected,
                };
                self.events.push(Event::Refused(flaw));
                self.settle(seen, wanted)?;
            }
        }
        Ok(())
    }

    /// Every guest tries one Welcome, its own or one it might have stolen.
    fn check_members(&mut self) -> Result<(), Difference> {
        self.action = None;
        let added = self.model.added();
        for guest in Guest::ALL {
            let own = added[guest.slot()].map(|request| request.guest);
            let slot = if own.is_some() {
                guest.slot()
            } else {
                1 - guest.slot()
            };
            if added[slot].is_some() {
                let joined = self.host.join(guest, slot);
                self.same("membership", joined, (own == Some(guest)).then_some((2, 1)))?;
            }
        }
        Ok(())
    }
}

/// Compares one history with the model after every action.
pub fn replay(host: &mut dyn Host, input: &[u8]) -> Result<Vec<Event>, Difference> {
    let (scene, actions) = input.split_first().unwrap_or((&0, &[]));
    let mut run = Run {
        host,
        model: Model::new(Scene::decode(*scene)),
        held: Default::default(),
        outstanding: Vec::new(),
        events: Vec::new(),
        at: 0,
        action: None,
    };
    run.settle(Reply::Released, Reply::Released)?;
    for byte in actions.iter().take(LIMIT - 1) {
        run.at += 1;
        run.action = Some(decode(*byte));
        run.step(decode(*byte))?;
    }
    run.check_members()?;
    Ok(run.events)
}
/// Runs one input against a fresh host. Panics at the first difference.
pub fn check(input: &[u8]) -> Vec<Event> {
    let scene = Scene::decode(input.first().copied().unwrap_or(0));
    replay(real_host(scene).as_mut(), input).unwrap_or_else(|found| {
        let actions = input.iter().skip(1).take(found.at);
        let history: Vec<_> = actions.map(|byte| decode(*byte)).collect();
        panic!(
            "{} after {:?}\n  saw    {}\n  wanted {}\n  history {history:?}\n  {scene:?}",
            found.what, found.action, found.seen, found.wanted
        )
    })
}

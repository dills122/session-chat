//! What a history must do, worked out from labels alone.
//!
//! The rules come from the ADR 0022 amendment, ADR 0008, ADR 0009 and #277.
//! Nothing here calls or receives a production value.

use super::{
    Finish, Flaw, Guest, LAST_REQUEST_END, Pick, Reply, Request, Reuse, Scene, Seen, Shown,
    Snapshot,
};
use session_core::InvitationLifecycle;

/// The call that met a verifier without the value's own replay entry.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Call {
    Reserve,
    Release,
    Decline,
    Approve,
    Cancel,
    Add,
}

/// Why something happened. The coarse provider errors do not say, so the model
/// names the reason after the real result matched.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Event {
    Verified,
    /// Another request's expired entry no longer counted against the limit.
    RoomAfterDeadline,
    /// The entry that held the same ID or nonce had expired.
    ReusedAfterDeadline,
    ReplayedRequest,
    ReusedId,
    ReusedNonce,
    RequestEnded,
    EndpointEnded,
    Full,
    /// A request with this one flaw left everything unchanged.
    Refused(Flaw),
    Review,
    TwoReviews,
    /// Reserved after its deadline. The contract does not say whether a review
    /// may still open. Either way it can never be approved.
    LateReserve,
    InvitationTaken,
    InvitationUsed,
    InvitationForgotten,
    WrongInvitation,
    Released,
    /// The other verifier had not seen this request.
    Foreign(Call),
    /// The other verifier held its own entry for an identical request.
    ForeignCopy(Call),
    /// The right verifier had already dropped the expired entry.
    Pruned(Call),
    MisdirectedApproval,
    MisdirectedDecline,
    MisdirectedStray,
    /// An old answer met a new review of an identical request.
    StaleAnswer,
    AnswerAfterRestart,
    /// A misdirected answer later decided its own request.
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
}

/// A verified value and the ledger entry it needs.
#[derive(Clone, Copy, Debug)]
pub struct Value {
    pub owner: usize,
    pub serial: u32,
    pub request: Request,
}

#[derive(Clone, Copy, Debug)]
pub struct Entry {
    pub serial: u32,
    pub request: Request,
}

#[derive(Clone, Copy, Debug)]
pub enum Phase {
    Open,
    Waiting { value: Value, review: u32 },
    Approved(Value),
    Added(Request),
    Forgotten(Request),
}

#[derive(Clone, Copy, Debug)]
pub struct Handle {
    pub review: u32,
    pub request: Request,
    /// The first answer is final.
    pub approve: Option<bool>,
    pub misdirected: bool,
    pub restarted: bool,
}

/// The oracle.
#[derive(Clone, Debug)]
pub struct Model {
    pub now: u64,
    pub capacity: usize,
    pub requests: [Request; 3],
    pub ends: Vec<u64>,
    pub held: [[Option<Value>; 3]; 2],
    pub entries: [Vec<Entry>; 2],
    pub slots: [Phase; 2],
    pub handles: Vec<Handle>,
    pub serial: u32,
    pub tag: u8,
    pub lost: [bool; 2],
    pub abandoned: [bool; 2],
}

impl Model {
    pub fn new(scene: Scene) -> Self {
        let mut model = Self {
            now: 0,
            capacity: scene.capacity,
            requests: scene.requests,
            ends: Vec::new(),
            held: [[None; 3]; 2],
            entries: [Vec::new(), Vec::new()],
            slots: [Phase::Open; 2],
            handles: Vec::new(),
            serial: 0,
            tag: 2,
            lost: [false; 2],
            abandoned: [false; 2],
        };
        for request in scene.requests {
            model.ends.extend([request.end, request.endpoint_end]);
        }
        model
    }

    fn next_serial(&mut self) -> u32 {
        self.serial += 1;
        self.serial
    }

    pub fn next_end(&self) -> Option<u64> {
        self.ends
            .iter()
            .copied()
            .filter(|end| *end > self.now)
            .min()
    }

    pub fn just_before(&self) -> Option<u64> {
        let last_seconds = self.ends.iter().map(|end| end - 1);
        last_seconds.filter(|second| *second > self.now).min()
    }

    pub fn position(&self, pick: Pick, slot: usize) -> Option<usize> {
        match pick {
            Pick::Oldest => (!self.handles.is_empty()).then_some(0),
            Pick::Newest => self.handles.len().checked_sub(1),
            Pick::Own => match self.slots[slot] {
                Phase::Waiting { review, .. } => self
                    .handles
                    .iter()
                    .position(|handle| handle.review == review),
                _ => None,
            },
        }
    }

    /// The value waiting or approved on an invitation.
    fn value(&self, slot: usize) -> Option<Value> {
        match self.slots[slot] {
            Phase::Waiting { value, .. } | Phase::Approved(value) => Some(value),
            _ => None,
        }
    }

    /// Removes the value's own entry from the verifier it went through.
    pub fn take_entry(&mut self, verifier: usize, value: Value) -> bool {
        let entries = &mut self.entries[verifier];
        let position = entries
            .iter()
            .position(|entry| entry.serial == value.serial);
        position.map(|index| entries.remove(index)).is_some()
    }

    fn holds(&self, verifier: usize, value: Value) -> bool {
        let mut entries = self.entries[verifier].iter();
        entries.any(|entry| entry.serial == value.serial)
    }

    pub fn mismatch(&self, call: Call, verifier: usize, value: Value) -> Event {
        let mut entries = self.entries[verifier].iter();
        if verifier == value.owner {
            Event::Pruned(call)
        } else if entries.any(|entry| entry.request == value.request) {
            Event::ForeignCopy(call)
        } else {
            Event::Foreign(call)
        }
    }

    pub fn verify(
        &mut self,
        verifier: usize,
        request: Request,
        seen: Reply,
        events: &mut Vec<Event>,
    ) -> Reply {
        if !request.live(self.now) {
            events.push(if self.now < request.end {
                Event::EndpointEnded
            } else {
                Event::RequestEnded
            });
            return Reply::Rejected;
        }
        let (live, ended): (Vec<_>, Vec<_>) = self.entries[verifier]
            .iter()
            .copied()
            .partition(|entry| entry.request.end > self.now);
        let full = live.len() >= self.capacity;
        let same_slot = live
            .iter()
            .filter(|entry| entry.request.guest.slot() == request.guest.slot());
        let mut reused = None;
        for entry in same_slot {
            let id = entry.request.id == request.id;
            let nonce = entry.request.nonce == request.nonce;
            reused = match (id, nonce) {
                (true, true) => Some(Event::ReplayedRequest),
                (true, false) => reused.or(Some(Event::ReusedId)),
                (false, true) => reused.or(Some(Event::ReusedNonce)),
                (false, false) => reused,
            };
        }
        let (reply, event) = match reused {
            // Which refusal comes first is not specified when both apply.
            Some(_) if full && seen == Reply::Full => (Reply::Full, Event::Full),
            Some(event) => (Reply::Replay, event),
            None if full => (Reply::Full, Event::Full),
            None => {
                let room = live.len() + ended.len() >= self.capacity;
                let again = ended.iter().map(|entry| entry.request).any(|old| {
                    old.guest.slot() == request.guest.slot()
                        && (old.id == request.id || old.nonce == request.nonce)
                });
                events.extend(room.then_some(Event::RoomAfterDeadline));
                events.extend(again.then_some(Event::ReusedAfterDeadline));
                let serial = self.next_serial();
                self.entries[verifier] = live;
                self.entries[verifier].push(Entry { serial, request });
                self.held[verifier][request.guest as usize] = Some(Value {
                    owner: verifier,
                    serial,
                    request,
                });
                (Reply::Verified, Event::Verified)
            }
        };
        events.push(event);
        reply
    }

    pub fn reserve(
        &mut self,
        value: Value,
        verifier: usize,
        invitation: usize,
        seen: Reply,
        events: &mut Vec<Event>,
    ) -> Reply {
        if !self.holds(verifier, value) {
            events.push(self.mismatch(Call::Reserve, verifier, value));
            return Reply::Mismatch;
        }
        let refusal = match self.slots[invitation] {
            _ if invitation != value.request.guest.slot() => Some(Event::WrongInvitation),
            Phase::Open => None,
            Phase::Waiting { .. } | Phase::Approved(_) => Some(Event::InvitationTaken),
            Phase::Added(_) => Some(Event::InvitationUsed),
            Phase::Forgotten(_) => Some(Event::InvitationForgotten),
        };
        let late = !value.request.live(self.now);
        if let Some(event) =
            refusal.or((late && seen == Reply::Rejected).then_some(Event::LateReserve))
        {
            events.push(event);
            self.take_entry(verifier, value);
            return Reply::Rejected;
        }
        let review = self.next_serial();
        self.slots[invitation] = Phase::Waiting { value, review };
        self.lost[invitation] = false;
        self.handles.push(Handle {
            review,
            request: value.request,
            approve: None,
            misdirected: false,
            restarted: false,
        });
        events.push(if late {
            Event::LateReserve
        } else {
            Event::Review
        });
        if self
            .slots
            .iter()
            .all(|phase| matches!(phase, Phase::Waiting { .. }))
        {
            events.push(Event::TwoReviews);
        }
        Reply::Review
    }

    pub fn answer(
        &mut self,
        verifier: usize,
        index: usize,
        slot: usize,
        events: &mut Vec<Event>,
    ) -> Reply {
        let Phase::Waiting { value, review } = self.slots[slot] else {
            unreachable!("only a waiting request is answered");
        };
        let handle = &mut self.handles[index];
        let approve = handle.approve.expect("the reviewer has answered");
        if handle.review != review {
            handle.misdirected = true;
            events.push(if approve {
                Event::MisdirectedApproval
            } else {
                Event::MisdirectedDecline
            });
            if handle.restarted {
                events.push(Event::AnswerAfterRestart);
            } else if handle.request == value.request {
                events.push(Event::StaleAnswer);
            }
            if verifier != value.owner {
                events.push(Event::MisdirectedStray);
            }
            return Reply::Misdirected;
        }
        let handle = self.handles.remove(index);
        self.slots[slot] = Phase::Open;
        if !self.holds(verifier, value) {
            let call = if approve {
                Call::Approve
            } else {
                Call::Decline
            };
            events.push(self.mismatch(call, verifier, value));
            return Reply::Mismatch;
        }
        let live = value.request.live(self.now);
        if approve && live {
            self.slots[slot] = Phase::Approved(value);
            let end = value.request.end.min(value.request.endpoint_end);
            events.push(if self.now + 1 == end {
                Event::ApprovedLastSecond
            } else {
                Event::Approved
            });
        } else {
            self.take_entry(verifier, value);
            events.push(match (approve, live) {
                (true, _) if self.now < value.request.end => Event::ApprovedAfterEndpoint,
                (true, _) => Event::ApprovedTooLate,
                (false, true) => Event::Declined,
                (false, false) => Event::DeclinedLate,
            });
        }
        if handle.misdirected && (live || !approve) {
            events.push(Event::Corrected);
        }
        match (approve, live) {
            (true, true) => Reply::Approved,
            (true, false) => Reply::Rejected,
            (false, _) => Reply::Declined,
        }
    }

    pub fn cancel(&mut self, verifier: usize, slot: usize) -> (Reply, Event) {
        let value = self.value(slot).expect("a waiting request");
        self.slots[slot] = Phase::Open;
        if !self.take_entry(verifier, value) {
            return (
                Reply::Mismatch,
                self.mismatch(Call::Cancel, verifier, value),
            );
        }
        let event = if self.lost[slot] {
            Event::CancelledLost
        } else {
            Event::Cancelled
        };
        (Reply::Cancelled, event)
    }

    pub fn add(
        &mut self,
        verifier: usize,
        slot: usize,
        finish: Finish,
        events: &mut Vec<Event>,
    ) -> Reply {
        let value = self.value(slot).expect("an approval");
        self.slots[slot] = Phase::Open;
        if !self.holds(verifier, value) {
            events.push(self.mismatch(Call::Add, verifier, value));
            return Reply::Mismatch;
        }
        let refused = if !value.request.live(self.now) {
            let event = if self.now < value.request.end {
                Event::AddAfterEndpoint
            } else {
                Event::AddTooLate
            };
            Some((Reply::Rejected, event))
        } else {
            if finish == Finish::ApplyLater {
                self.now = self.next_end().expect("this request has not ended");
            }
            if finish == Finish::Abandon {
                self.abandoned[slot] = true;
                Some((Reply::Abandoned, Event::Abandoned))
            } else if !value.request.live(self.now) {
                self.abandoned[slot] = true;
                let event = if self.now < value.request.end {
                    Event::ApplyAfterEndpoint
                } else {
                    Event::ApplyTooLate
                };
                Some((Reply::Unapplied, event))
            } else {
                None
            }
        };
        if let Some((reply, event)) = refused {
            self.take_entry(verifier, value);
            events.push(event);
            return reply;
        }
        self.slots[slot] = Phase::Added(value.request);
        let end = value.request.end.min(value.request.endpoint_end);
        events.push(match finish {
            Finish::ApplyLater => Event::AddedAfterAnotherDeadline,
            _ if self.now + 1 == end => Event::AddedLastSecond,
            _ => Event::Added,
        });
        if self.abandoned[slot] {
            events.push(Event::AddedAfterAbandon);
        }
        if self.added().iter().all(Option::is_some) {
            events.push(Event::BothAdded);
        }
        Reply::Added
    }

    pub fn restart(&mut self) {
        self.held = [[None; 3]; 2];
        self.entries = [Vec::new(), Vec::new()];
        self.lost = [false; 2];
        for handle in &mut self.handles {
            handle.restarted = true;
        }
        self.slots = self.slots.map(|phase| match phase {
            Phase::Added(request) | Phase::Forgotten(request) => Phase::Forgotten(request),
            _ => Phase::Open,
        });
    }

    pub fn renew(&mut self, guest: Guest, reuse: Reuse) {
        self.tag += 1;
        let tag = self.tag;
        let request = &mut self.requests[guest as usize];
        let end = (request.end + 60).min(LAST_REQUEST_END);
        *request = Request {
            guest,
            id: if reuse == Reuse::Id { request.id } else { tag },
            nonce: if reuse == Reuse::Nonce {
                request.nonce
            } else {
                tag
            },
            issued: 0,
            end,
            endpoint_end: end,
        };
        self.ends.push(end);
    }

    pub fn added(&self) -> [Option<Request>; 2] {
        self.slots.map(|phase| match phase {
            Phase::Added(request) | Phase::Forgotten(request) => Some(request),
            _ => None,
        })
    }

    pub fn snapshot(&self) -> Snapshot {
        let added = self.added();
        let forgotten = |phase: &Phase| matches!(phase, Phase::Forgotten(_));
        Snapshot {
            slots: [0, 1].map(|slot| Seen {
                invitation: match self.slots[slot] {
                    Phase::Open => Some(InvitationLifecycle::Available),
                    Phase::Waiting { .. } | Phase::Approved(_) => {
                        Some(InvitationLifecycle::Reserved)
                    }
                    Phase::Added(_) => Some(InvitationLifecycle::Consumed),
                    Phase::Forgotten(_) => None,
                },
                waiting: match self.slots[slot] {
                    Phase::Waiting { value, .. } => Some(value.request.shown()),
                    _ => None,
                },
                approved: match self.slots[slot] {
                    Phase::Approved(value) => Some(value.request.shown()),
                    _ => None,
                },
                added: added[slot].map(|request| Shown {
                    end: request.endpoint_end,
                    ..request.shown()
                }),
                members: 1 + usize::from(added[slot].is_some()),
                epoch: u64::from(added[slot].is_some()),
            }),
            entries: [self.entries[0].len(), self.entries[1].len()],
            invitations: self.slots.iter().filter(|phase| !forgotten(phase)).count(),
            reissued: false,
        }
    }
}

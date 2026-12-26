//! SEC-003, SEC-006, SEC-008 and SEC-009 for the one-time LocalV1 Welcome mailbox.
//!
//! The model follows the mailbox lifecycle in PROTECTED_CAPABILITY_JOIN_V1 and
//! the crate README. Every prefix of a history runs on fresh owners and is
//! probed afterwards. A probe can therefore never repair or hide an effect
//! that a later action would have met. Diagnostics carry aliases only.
use std::{cell::RefCell, collections::BTreeMap};

use proptest::{
    prelude::*,
    test_runner::{Config, RngAlgorithm, RngSeed, TestError, TestRunner},
};
use session_protocol::{DepositCapability, LocalWelcomeDepositEndpoint, OpaqueEnvelope};
use session_transport::{
    DeliveryId, LocalMailboxPolicy, LocalMemoryWelcomeTransport, LocalTransportError,
    LocalWelcomeAcknowledgementCapability, LocalWelcomeReceiveCapability,
};

const START: u64 = 1_700_000_000;
const LIFE: u64 = 4;
const CAPACITY: usize = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Side {
    A,
    B,
}
use Side::{A, B};

impl Side {
    fn other(self) -> Self {
        if self == A { B } else { A }
    }
}

/// The rights last issued for a seat, or the ones issued before them.
#[derive(Clone, Copy, Debug)]
enum Age {
    New,
    Old,
}
use Age::{New, Old};

#[derive(Clone, Copy, Debug)]
struct Rights(Side, u8, Age);

/// Which owner is asked: the one that issued the right, or the other one.
#[derive(Clone, Copy, Debug)]
enum At {
    Home,
    Away,
}
use At::{Away, Home};

#[derive(Clone, Copy, Debug)]
enum End {
    Now,
    Next,
    Deadline,
    PastDeadline,
}

#[derive(Clone, Copy, Debug)]
enum Change {
    Nothing,
    Id,
    Body,
    Expiry,
}

#[derive(Clone, Copy, Debug)]
enum Mail {
    Fresh(u8, u8, End),
    /// The letter that mailbox already accepted, exactly or altered. Before
    /// it accepts one, a plain letter that lasts until this deadline.
    Copy(Rights, Change),
}

#[derive(Clone, Copy, Debug)]
enum Item {
    Own,
    Of(Rights),
    Unissued,
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Wait(u64),
    Open(Side, u8, u64),
    Deposit(At, Rights, Mail),
    Receive(At, Rights),
    Ack(At, Rights, Item),
}
use Action::*;

/// Expiry counts seconds from START.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Letter {
    id: u8,
    body: u8,
    expiry: u64,
}

/// An action with its aliases resolved. Numbers name mailboxes in issue order.
#[derive(Clone, Copy, Debug)]
enum Step {
    Wait(u64),
    Open(Side, u64),
    Deposit(Side, usize, Letter),
    Receive(Side, usize),
    Ack(Side, usize, Option<usize>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Seen {
    Waited,
    Opened,
    Full,
    Stored,
    Repeated,
    Empty,
    Mail(usize, Letter),
    Acked,
    Refused,
    /// Never expected. Names a result that no contract state allows.
    Broken(&'static str),
}

#[derive(Clone, Copy, Debug)]
enum Want {
    Only(Seen),
    /// The contract is silent. Either answer is allowed, a new effect is not.
    Either(Seen, Seen),
}

impl Want {
    fn allows(self, seen: Seen) -> bool {
        match self {
            Self::Only(a) => a == seen,
            Self::Either(a, b) => a == seen || b == seen,
        }
    }
}

#[derive(Clone, Copy)]
struct Mailbox {
    side: Side,
    deadline: u64,
    accepted: Option<Letter>,
    held: bool,
}

#[derive(Default)]
struct Model {
    now: u64,
    boxes: Vec<Mailbox>,
    seats: [[[Option<usize>; 2]; 2]; 2],
    // Expired mailboxes stay counted until that owner next opens one.
    counts: [usize; 2],
}

impl Model {
    fn find(&self, Rights(side, seat, age): Rights) -> Option<usize> {
        self.seats[side as usize][seat as usize][age as usize]
    }

    fn seat(&mut self, side: Side, seat: u8) {
        let ages = &mut self.seats[side as usize][seat as usize];
        *ages = [Some(self.boxes.len() - 1), ages[New as usize]];
    }

    fn live(&self, index: usize) -> bool {
        self.now < self.boxes[index].deadline
    }

    /// None when the history has not issued the rights yet.
    fn resolve(&self, action: Action) -> Option<Step> {
        let at = |at, index: usize| {
            let home = self.boxes[index].side;
            if matches!(at, Home) {
                home
            } else {
                home.other()
            }
        };
        Some(match action {
            Wait(seconds) => Step::Wait(seconds),
            Open(side, _, life) => Step::Open(side, life),
            Receive(place, rights) => {
                let index = self.find(rights)?;
                Step::Receive(at(place, index), index)
            }
            Ack(place, rights, item) => {
                let index = self.find(rights)?;
                let item = match item {
                    Item::Own => Some(index),
                    Item::Of(rights) => Some(self.find(rights)?),
                    Item::Unissued => None,
                };
                Step::Ack(at(place, index), index, item)
            }
            Deposit(place, rights, mail) => {
                let index = self.find(rights)?;
                let letter = match mail {
                    Mail::Fresh(id, body, end) => Letter {
                        id,
                        body,
                        expiry: match end {
                            End::Now => self.now,
                            End::Next => self.now + 1,
                            End::Deadline => self.boxes[index].deadline,
                            End::PastDeadline => self.boxes[index].deadline + 1,
                        },
                    },
                    Mail::Copy(rights, change) => {
                        let plain = Letter {
                            id: 1,
                            body: 1,
                            expiry: self.boxes[index].deadline,
                        };
                        let source = self.find(rights)?;
                        altered(self.boxes[source].accepted.unwrap_or(plain), change)
                    }
                };
                Step::Deposit(at(place, index), index, letter)
            }
        })
    }

    fn step(&mut self, step: Step) -> Want {
        use Want::{Either, Only};
        match step {
            Step::Wait(seconds) => {
                self.now += seconds;
                Only(Seen::Waited)
            }
            Step::Open(side, life) => {
                let live = (0..self.boxes.len())
                    .filter(|&i| self.boxes[i].side == side && self.live(i))
                    .count();
                let valid = (1..=LIFE).contains(&life);
                match (valid, live < CAPACITY) {
                    (true, true) => {
                        self.boxes.push(Mailbox {
                            side,
                            deadline: self.now + life,
                            accepted: None,
                            held: false,
                        });
                        self.counts[side as usize] = live + 1;
                        Only(Seen::Opened)
                    }
                    (true, false) => Only(Seen::Full),
                    (false, true) => Only(Seen::Refused),
                    // No contract ranks these two reasons.
                    (false, false) => Either(Seen::Refused, Seen::Full),
                }
            }
            Step::Deposit(at, index, letter) => {
                let mailbox = self.boxes[index];
                if at != mailbox.side
                    || !self.live(index)
                    || letter.expiry <= self.now
                    || letter.expiry > mailbox.deadline
                {
                    return Only(Seen::Refused);
                }
                match mailbox.accepted {
                    None => {
                        self.boxes[index].accepted = Some(letter);
                        self.boxes[index].held = true;
                        Only(Seen::Stored)
                    }
                    Some(first) if first == letter => Only(Seen::Repeated),
                    Some(_) => Only(Seen::Refused),
                }
            }
            Step::Receive(at, index) => {
                let mailbox = self.boxes[index];
                if at != mailbox.side || !self.live(index) {
                    return Only(Seen::Refused);
                }
                match mailbox.accepted {
                    Some(letter) if mailbox.held && self.now < letter.expiry => {
                        Only(Seen::Mail(index, letter))
                    }
                    _ => Only(Seen::Empty),
                }
            }
            Step::Ack(at, index, item) => {
                let mailbox = self.boxes[index];
                let Some(letter) = mailbox.accepted else {
                    return Only(Seen::Refused);
                };
                if at != mailbox.side || !self.live(index) || item != Some(index) {
                    return Only(Seen::Refused);
                }
                self.boxes[index].held = false;
                if self.now < letter.expiry {
                    Only(Seen::Acked)
                } else {
                    // Only mailbox expiry ends the right in writing. No text
                    // covers a letter that expired earlier.
                    Either(Seen::Acked, Seen::Refused)
                }
            }
        }
    }
}

fn altered(mut letter: Letter, change: Change) -> Letter {
    match change {
        Change::Nothing => {}
        Change::Id => letter.id = 3 - letter.id,
        Change::Body => letter.body = 3 - letter.body,
        // Earlier, so that the deadline check cannot be the reason to refuse.
        Change::Expiry => letter.expiry -= 1,
    }
    letter
}

fn seal(letter: Letter) -> OpaqueEnvelope {
    OpaqueEnvelope::new(
        [letter.id; 16],
        START + letter.expiry,
        vec![letter.body; 32],
    )
    .expect("bounded synthetic envelope")
}

/// Broken test doubles. Each one wraps the real adapter with a single defect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    RejectsEverything,
    AcceptsEverything,
    IgnoresOwner,
    ReceiveConsumes,
    RetryRevives,
    RightLastsThroughDeadline,
    AckIgnoresDelivery,
    AckReachesEqualLetters,
    RefusedAckDeletes,
}

struct Held {
    side: Side,
    deposit: LocalWelcomeDepositEndpoint,
    receive: LocalWelcomeReceiveCapability,
    ack: LocalWelcomeAcknowledgementCapability,
    delivery: Option<DeliveryId>,
    // Used by doubles only.
    letter: Option<Letter>,
    taken: bool,
    acked: bool,
    revived: bool,
}

struct Driver {
    owners: [LocalMemoryWelcomeTransport; 2],
    held: Vec<Held>,
    now: u64,
    fault: Option<Fault>,
}

impl Driver {
    fn new(fault: Option<Fault>) -> Self {
        let policy = LocalMailboxPolicy::new(LIFE, CAPACITY).expect("valid policy");
        Self {
            owners: [(); 2].map(|()| {
                LocalMemoryWelcomeTransport::new(policy).expect("create synthetic owner")
            }),
            held: Vec::new(),
            now: START,
            fault,
        }
    }

    fn has(&self, fault: Fault) -> bool {
        self.fault == Some(fault)
    }

    fn step(&mut self, step: Step) -> Seen {
        match step {
            Step::Wait(seconds) => {
                self.now += seconds;
                Seen::Waited
            }
            Step::Open(side, life) => self.open(side, life),
            Step::Deposit(at, index, letter) => {
                let at = self.route(at, index);
                self.deposit(at, index, letter)
            }
            Step::Receive(at, index) => {
                let at = self.route(at, index);
                self.receive(at, index)
            }
            Step::Ack(at, index, item) => {
                let at = self.route(at, index);
                self.ack(at, index, item)
            }
        }
    }

    fn route(&self, at: Side, index: usize) -> Side {
        if self.has(Fault::IgnoresOwner) {
            self.held[index].side
        } else {
            at
        }
    }

    fn open(&mut self, side: Side, life: u64) -> Seen {
        match self.owners[side as usize].create_welcome_mailbox(self.now + life, self.now) {
            Ok(mailbox) => {
                let (deposit, receive, ack) = mailbox.into_parts();
                self.held.push(Held {
                    side,
                    deposit,
                    receive,
                    ack,
                    delivery: None,
                    letter: None,
                    taken: false,
                    acked: false,
                    revived: false,
                });
                Seen::Opened
            }
            Err(error) => refusal(error),
        }
    }

    fn deposit(&mut self, at: Side, index: usize, letter: Letter) -> Seen {
        let result =
            self.owners[at as usize].deposit(&self.held[index].deposit, seal(letter), self.now);
        let reused = |id| self.held.iter().any(|held| held.delivery == Some(id));
        let seen = match (result, self.held[index].delivery) {
            (Err(error), _) => refusal(error),
            (Ok(id), Some(first)) if id == first => Seen::Repeated,
            (Ok(_), Some(_)) => Seen::Broken("a retry changed the delivery"),
            (Ok(id), None) if reused(id) => Seen::Broken("two mailboxes share a delivery"),
            (Ok(id), None) => {
                self.held[index].delivery = Some(id);
                self.held[index].letter = Some(letter);
                Seen::Stored
            }
        };
        if seen == Seen::Repeated && self.held[index].acked && self.has(Fault::RetryRevives) {
            self.held[index].revived = true;
        }
        match seen {
            Seen::Stored | Seen::Repeated if self.has(Fault::RejectsEverything) => Seen::Refused,
            Seen::Refused if self.has(Fault::AcceptsEverything) => Seen::Repeated,
            _ => seen,
        }
    }

    fn receive(&mut self, at: Side, index: usize) -> Seen {
        let late = u64::from(self.has(Fault::RightLastsThroughDeadline));
        let held = &self.held[index];
        let result = self.owners[at as usize].receive(&held.receive, self.now - late);
        let seen = match result {
            Err(error) => refusal(error),
            Ok(None) => match held.letter {
                Some(letter) if held.revived => Seen::Mail(index, letter),
                _ => Seen::Empty,
            },
            Ok(Some(item)) => {
                let source = self
                    .held
                    .iter()
                    .position(|held| held.delivery.as_ref() == Some(item.delivery_id()));
                match (source, read(item.envelope())) {
                    (None, _) => Seen::Broken("unknown delivery"),
                    (_, None) => Seen::Broken("envelope bytes changed"),
                    (Some(source), Some(letter)) => Seen::Mail(source, letter),
                }
            }
        };
        if matches!(seen, Seen::Mail(..)) && self.has(Fault::ReceiveConsumes) {
            if self.held[index].taken {
                return Seen::Empty;
            }
            self.held[index].taken = true;
        }
        match seen {
            Seen::Mail(..) | Seen::Empty if self.has(Fault::RejectsEverything) => Seen::Refused,
            Seen::Refused if self.has(Fault::AcceptsEverything) => Seen::Empty,
            _ => seen,
        }
    }

    fn ack(&mut self, at: Side, index: usize, item: Option<usize>) -> Seen {
        let item = if self.has(Fault::AckIgnoresDelivery) {
            Some(index)
        } else {
            item
        };
        let unissued = DeliveryId::from_provider_bytes([0xee; 16]).expect("nonzero identifier");
        let delivery = item.and_then(|i| self.held[i].delivery).unwrap_or(unissued);
        let result =
            self.owners[at as usize].acknowledge(&self.held[index].ack, delivery, self.now);
        let seen = match result {
            Ok(()) => Seen::Acked,
            Err(error) => refusal(error),
        };
        if seen == Seen::Acked {
            self.held[index].acked = true;
        }
        if seen == Seen::Acked && self.has(Fault::AckReachesEqualLetters) {
            for other in 0..self.held.len() {
                if self.held[other].letter == self.held[index].letter {
                    self.delete(other);
                }
            }
        }
        if seen == Seen::Refused && self.has(Fault::RefusedAckDeletes) {
            self.delete(index);
        }
        match seen {
            Seen::Acked if self.has(Fault::RejectsEverything) => Seen::Refused,
            Seen::Refused if self.has(Fault::AcceptsEverything) => Seen::Acked,
            _ => seen,
        }
    }

    /// The hidden effect of a broken double. Its own result is discarded.
    fn delete(&mut self, index: usize) {
        let held = &self.held[index];
        if let Some(delivery) = held.delivery {
            let _ = self.owners[held.side as usize].acknowledge(&held.ack, delivery, self.now);
        }
    }
}

fn refusal(error: LocalTransportError) -> Seen {
    match error {
        LocalTransportError::Rejected => Seen::Refused,
        LocalTransportError::CapacityExceeded => Seen::Full,
        LocalTransportError::InvalidPolicy => Seen::Broken("invalid policy"),
        LocalTransportError::ProviderFailure => Seen::Broken("provider failure"),
    }
}

fn read(envelope: &OpaqueEnvelope) -> Option<Letter> {
    let letter = Letter {
        id: envelope.envelope_id()[0],
        body: *envelope.ciphertext().first()?,
        expiry: envelope.expires_at_unix_seconds().checked_sub(START)?,
    };
    (seal(letter) == *envelope).then_some(letter)
}

/// One history on fresh owners. Each side starts with one open mailbox.
struct Run {
    model: Model,
    driver: Driver,
}

impl Run {
    fn new(fault: Option<Fault>) -> Result<Self, String> {
        let mut run = Self {
            model: Model::default(),
            driver: Driver::new(fault),
        };
        for side in [A, B] {
            run.act(Open(side, 0, LIFE))?;
        }
        Ok(run)
    }

    fn act(&mut self, action: Action) -> Result<Option<(Step, Seen)>, String> {
        let Some(step) = self.model.resolve(action) else {
            return Ok(None);
        };
        let seen = self.step(step)?;
        if let (Open(side, seat, _), Seen::Opened) = (action, seen) {
            self.model.seat(side, seat);
        }
        Ok(Some((step, seen)))
    }

    fn step(&mut self, step: Step) -> Result<Seen, String> {
        let want = self.model.step(step);
        let seen = self.driver.step(step);
        if !want.allows(seen) {
            return Err(format!("{step:?}: expected {want:?}, got {seen:?}"));
        }
        // Counting is read-only, so it is safe inside the continuing history.
        for side in [A, B] {
            let retained = self.driver.owners[side as usize].mailbox_count();
            if retained != self.model.counts[side as usize] {
                return Err(format!("{step:?}: {side:?} retains {retained} mailboxes"));
            }
        }
        Ok(seen)
    }

    /// Uses up every remaining right. Call this on a disposable run only.
    fn probe(mut self) -> Result<(), String> {
        let boxes = self.model.boxes.clone();
        let now = self.model.now;
        let receive_all = |run: &mut Self| -> Result<(), String> {
            for (index, mailbox) in boxes.iter().enumerate() {
                run.step(Step::Receive(mailbox.side, index))?;
            }
            Ok(())
        };
        receive_all(&mut self)?;
        for (index, mailbox) in boxes.iter().enumerate() {
            let (home, away) = (mailbox.side, mailbox.side.other());
            let neighbour = (index + 1) % boxes.len();
            self.step(Step::Receive(away, index))?;
            self.step(Step::Ack(away, index, Some(index)))?;
            self.step(Step::Ack(away, index, Some(neighbour)))?;
            self.step(Step::Ack(home, index, Some(neighbour)))?;
            self.step(Step::Ack(home, index, None))?;
            let letter = mailbox.accepted.unwrap_or(Letter {
                id: 1,
                body: 1,
                expiry: now + 1,
            });
            self.step(Step::Deposit(away, index, letter))?;
            if mailbox.accepted.is_some() {
                for change in [Change::Id, Change::Body, Change::Expiry] {
                    self.step(Step::Deposit(home, index, altered(letter, change)))?;
                }
            }
        }
        receive_all(&mut self)?;
        for (index, mailbox) in boxes.iter().enumerate() {
            let letter = mailbox.accepted.unwrap_or(Letter {
                id: 1,
                body: 1,
                expiry: now + 1,
            });
            self.step(Step::Deposit(mailbox.side, index, letter))?;
            self.step(Step::Receive(mailbox.side, index))?;
            self.step(Step::Ack(mailbox.side, index, Some(index)))?;
            self.step(Step::Deposit(mailbox.side, index, letter))?;
            receive_all(&mut self)?;
        }
        for side in [A, B] {
            for _ in 0..=CAPACITY {
                self.step(Step::Open(side, LIFE))?;
            }
        }
        receive_all(&mut self)
    }
}

/// Situations the generated run must reach. A name is added once per arrival.
#[derive(Default)]
struct Reached {
    actions: usize,
    probes: usize,
    situations: BTreeMap<&'static str, usize>,
}

const REQUIRED: [&str; 19] = [
    "ack after the letter expired",
    "ack before any deposit",
    "ack repeated",
    "changed letter refused after ack",
    "changed letter refused while held",
    "equal letters on both owners",
    "exact retry after ack",
    "exact retry while held",
    "foreign ack refused",
    "foreign deposit refused",
    "foreign receive refused",
    "full",
    "letter expired in a live mailbox",
    "old right refused beside a live replacement",
    "other delivery refused",
    "receive repeated",
    "refilled after expiry",
    "right refused at its deadline",
    "success after a refusal",
];

fn situations(before: &Model, step: Step, seen: Seen, last: Option<Seen>) -> Vec<&'static str> {
    let mut found = Vec::new();
    if matches!(last, Some(Seen::Refused | Seen::Full))
        && matches!(seen, Seen::Stored | Seen::Mail(..) | Seen::Acked)
    {
        found.push("success after a refusal");
    }
    let (at, index) = match step {
        Step::Wait(_) => return found,
        Step::Open(side, _) => {
            let expired = |(i, mailbox): (usize, &Mailbox)| mailbox.side == side && !before.live(i);
            match seen {
                Seen::Full => found.push("full"),
                Seen::Opened if before.boxes.iter().enumerate().any(expired) => {
                    found.push("refilled after expiry");
                }
                _ => {}
            }
            return found;
        }
        Step::Deposit(at, index, _) | Step::Receive(at, index) | Step::Ack(at, index, _) => {
            (at, index)
        }
    };
    let mailbox = before.boxes[index];
    let held = |m: &Mailbox| m.held && m.accepted.is_some_and(|l| before.now < l.expiry);
    let home = at == mailbox.side;
    if !before.live(index) {
        if home && seen == Seen::Refused {
            if before.now == mailbox.deadline {
                found.push("right refused at its deadline");
            }
            let later = index + 1..before.boxes.len();
            if later
                .into_iter()
                .any(|i| before.boxes[i].side == at && before.live(i))
            {
                found.push("old right refused beside a live replacement");
            }
        }
        return found;
    }
    match (step, seen) {
        (Step::Deposit(_, _, letter), Seen::Refused)
            if before.now < letter.expiry && letter.expiry <= mailbox.deadline =>
        {
            if !home {
                found.push("foreign deposit refused");
            } else if mailbox.held {
                found.push("changed letter refused while held");
            } else {
                found.push("changed letter refused after ack");
            }
        }
        (Step::Deposit(..), Seen::Repeated) if mailbox.held => {
            found.push("exact retry while held");
        }
        (Step::Deposit(..), Seen::Repeated) => found.push("exact retry after ack"),
        (Step::Receive(..), Seen::Refused) if !home && held(&mailbox) => {
            found.push("foreign receive refused");
        }
        (Step::Receive(..), Seen::Empty) if mailbox.held => {
            found.push("letter expired in a live mailbox");
        }
        (Step::Receive(..), Seen::Mail(..)) => {
            if last == Some(seen) {
                found.push("receive repeated");
            }
            let equal = |(i, m): (usize, &Mailbox)| {
                m.side != at && m.accepted == mailbox.accepted && before.live(i) && held(m)
            };
            if before.boxes.iter().enumerate().any(equal) {
                found.push("equal letters on both owners");
            }
        }
        (Step::Ack(_, _, item), Seen::Refused) => {
            if home && mailbox.accepted.is_none() {
                found.push("ack before any deposit");
            } else if !home && held(&mailbox) && item == Some(index) {
                found.push("foreign ack refused");
            } else if home && held(&mailbox) && item.is_some_and(|i| i != index) {
                found.push("other delivery refused");
            }
        }
        (Step::Ack(..), Seen::Acked) if !mailbox.held => found.push("ack repeated"),
        _ => {}
    }
    let expired = mailbox.accepted.is_some_and(|l| l.expiry <= before.now);
    if home && expired && matches!(step, Step::Ack(_, _, Some(item)) if item == index) {
        found.push("ack after the letter expired");
    }
    found
}

/// Runs every prefix on fresh owners, probes each one, then records coverage.
fn check(
    history: &[Action],
    fault: Option<Fault>,
    mut reached: Option<&mut Reached>,
) -> Result<(), String> {
    for length in 0..=history.len() {
        let executed = &history[..length];
        let context = |error| format!("after {executed:?}: {error}");
        let mut run = Run::new(fault).map_err(context)?;
        let mut last = None;
        for (position, &action) in executed.iter().enumerate() {
            let before = Model {
                now: run.model.now,
                boxes: run.model.boxes.clone(),
                ..Model::default()
            };
            let Some((step, seen)) = run.act(action).map_err(context)? else {
                continue;
            };
            if let Some(reached) = reached.as_deref_mut().filter(|_| position + 1 == length) {
                reached.actions += 1;
                for name in situations(&before, step, seen, last) {
                    *reached.situations.entry(name).or_default() += 1;
                }
            }
            last = Some(seen);
        }
        run.probe()
            .map_err(|error| format!("after {executed:?}, probe {error}"))?;
        if let Some(reached) = reached.as_deref_mut() {
            reached.probes += 1;
        }
    }
    Ok(())
}

fn rights() -> impl Strategy<Value = Rights> {
    let age = prop_oneof![4 => Just(New), 1 => Just(Old)];
    let seat = prop_oneof![3 => Just(0), 1 => Just(1)];
    (prop_oneof![Just(A), Just(B)], seat, age).prop_map(|(side, seat, age)| Rights(side, seat, age))
}

fn action() -> impl Strategy<Value = Action> {
    let at = || prop_oneof![5 => Just(Home), 1 => Just(Away)];
    let end = prop_oneof![
        1 => Just(End::Now),
        3 => Just(End::Next),
        4 => Just(End::Deadline),
        1 => Just(End::PastDeadline),
    ];
    let change = prop_oneof![
        4 => Just(Change::Nothing),
        1 => Just(Change::Id),
        1 => Just(Change::Body),
        1 => Just(Change::Expiry),
    ];
    let mail = prop_oneof![
        (1..=2u8, 1..=2u8, end).prop_map(|(id, body, end)| Mail::Fresh(id, body, end)),
        (rights(), change).prop_map(|(rights, change)| Mail::Copy(rights, change)),
    ];
    let item = prop_oneof![
        5 => Just(Item::Own),
        2 => rights().prop_map(Item::Of),
        1 => Just(Item::Unissued),
    ];
    let life = prop_oneof![1 => Just(0), 8 => 1..=LIFE, 1 => Just(LIFE + 1)];
    prop_oneof![
        2 => (1..=2u64).prop_map(Wait),
        2 => (prop_oneof![Just(A), Just(B)], 0..=1u8, life)
            .prop_map(|(side, seat, life)| Open(side, seat, life)),
        5 => (at(), rights(), mail).prop_map(|(at, rights, mail)| Deposit(at, rights, mail)),
        3 => (at(), rights()).prop_map(|(at, rights)| Receive(at, rights)),
        3 => (at(), rights(), item).prop_map(|(at, rights, item)| Ack(at, rights, item)),
    ]
}

/// Single actions rarely line up into a delivery before the rights expire.
/// Ordered pieces of ordinary use make the later refusals meaningful.
fn part() -> impl Strategy<Value = Vec<Action>> {
    let letter = (1..=2u8, 1..=2u8).prop_map(|(id, body)| Mail::Fresh(id, body, End::Deadline));
    prop_oneof![
        8 => action().prop_map(|action| vec![action]),
        1 => (rights(), letter).prop_map(|(own, letter)| {
            let Rights(side, seat, age) = own;
            let twin = Rights(side.other(), seat, age);
            vec![Deposit(Home, own, letter), Deposit(Home, twin, exact(own))]
        }),
        1 => rights().prop_map(|own| vec![
            Deposit(Home, own, LASTING),
            Receive(Home, own),
            Receive(Home, own),
        ]),
        1 => (rights(), rights()).prop_map(|(own, other)| vec![
            Deposit(Home, own, LASTING),
            Ack(Away, own, Item::Own),
            Ack(Home, own, Item::Of(other)),
        ]),
        1 => rights().prop_map(|own| vec![
            Deposit(Home, own, BRIEF),
            Wait(1),
            Receive(Home, own),
        ]),
        2 => rights().prop_map(|own| vec![
            Open(own.0, own.1, LIFE),
            Deposit(Home, own, LASTING),
        ]),
    ]
}

/// Drops single actions while the history still fails.
fn reduce(mut history: Vec<Action>) -> Vec<Action> {
    let mut position = 0;
    while position < history.len() {
        let mut shorter = history.clone();
        shorter.remove(position);
        if check(&shorter, None, None).is_err() {
            history = shorter;
            position = 0;
        } else {
            position += 1;
        }
    }
    history
}

fn explore(seed: u64, cases: u32, longest: usize) -> Reached {
    let config = Config {
        cases,
        rng_seed: RngSeed::Fixed(seed),
        rng_algorithm: RngAlgorithm::ChaCha,
        failure_persistence: None,
        max_shrink_iters: 512,
        max_shrink_time: 0,
        fork: false,
        timeout: 0,
        verbose: 0,
        ..Config::default()
    };
    let reached = RefCell::new(Reached::default());
    let histories = prop::collection::vec(part(), 1..=longest).prop_map(|parts| parts.concat());
    let result = TestRunner::new(config).run(&histories, |history| {
        check(&history, None, Some(&mut reached.borrow_mut())).map_err(TestCaseError::fail)
    });
    match result {
        Ok(()) => {}
        Err(TestError::Abort(reason)) => panic!("seed={seed} generation aborted: {reason}"),
        Err(TestError::Fail(_, history)) => {
            // Report the reduced history itself, not the last one tried.
            let history = reduce(history);
            let reason = check(&history, None, None).expect_err("a reduced failure must repeat");
            panic!("seed={seed} cases={cases} longest={longest} {reason}");
        }
    }
    let reached = reached.into_inner();
    println!(
        "seed={seed} cases={cases} longest={longest} actions={} probes={} {:?}",
        reached.actions, reached.probes, reached.situations
    );
    reached
}

#[test]
fn generated_histories_match_the_contract() {
    let reached = explore(0x5eed, 64, 24);
    let missing = REQUIRED
        .into_iter()
        .filter(|name| !reached.situations.contains_key(name))
        .collect::<Vec<_>>();
    assert!(missing.is_empty(), "never reached: {missing:?}");
}

#[test]
#[ignore = "extended exploration for explicit runs"]
fn extended_histories() {
    let seed = std::env::var("WELCOME_MAILBOX_MODEL_SEED")
        .map(|value| value.parse().expect("expected a decimal u64 seed"))
        .unwrap_or(123_456);
    explore(seed, 512, 48);
}

const A0: Rights = Rights(A, 0, New);
const B0: Rights = Rights(B, 0, New);
const OLD_A0: Rights = Rights(A, 0, Old);
const LASTING: Mail = Mail::Fresh(1, 1, End::Deadline);
const BRIEF: Mail = Mail::Fresh(1, 1, End::Next);

fn exact(rights: Rights) -> Mail {
    Mail::Copy(rights, Change::Nothing)
}

/// Every history of up to three of these actions, shortest first.
const SHORT: [Action; 16] = [
    Wait(1),
    Wait(LIFE),
    Open(A, 0, LIFE),
    Open(A, 0, LIFE + 1),
    Deposit(Home, A0, LASTING),
    Deposit(Home, A0, BRIEF),
    Deposit(Home, A0, Mail::Fresh(1, 1, End::PastDeadline)),
    Deposit(Home, A0, Mail::Fresh(1, 2, End::Deadline)),
    Deposit(Home, B0, LASTING),
    Deposit(Away, A0, LASTING),
    Receive(Home, A0),
    Ack(Home, A0, Item::Own),
    Ack(Home, A0, Item::Of(B0)),
    Ack(Away, A0, Item::Own),
    Ack(Home, B0, Item::Own),
    Ack(Home, OLD_A0, Item::Of(A0)),
];

#[test]
fn every_short_history_matches_the_contract() {
    let mut tried = 0;
    for length in 0..=3u32 {
        for number in 0..SHORT.len().pow(length) {
            let mut rest = number;
            let mut run = Run::new(None).expect("open the first mailboxes");
            let mut history = Vec::new();
            for _ in 0..length {
                history.push(SHORT[rest % SHORT.len()]);
                rest /= SHORT.len();
            }
            // Shorter prefixes were probed when they were histories themselves.
            let outcome = history
                .iter()
                .try_for_each(|&action| run.act(action).map(drop))
                .and_then(|()| run.probe());
            if let Err(error) = outcome {
                panic!("shortest failure {history:?}: {error}");
            }
            tried += 1;
        }
    }
    assert_eq!(tried, 1 + 16 + 256 + 4_096);
}

/// Checks written outcomes as well as the model, so that the two cannot share
/// a mistake. Every action in a named trace must be possible.
fn trace(steps: &[(Action, Seen)]) {
    let history = steps.iter().map(|step| step.0).collect::<Vec<_>>();
    check(&history, None, None).unwrap_or_else(|error| panic!("{error}"));
    let mut run = Run::new(None).expect("open the first mailboxes");
    for (position, &(action, expected)) in steps.iter().enumerate() {
        let (_, seen) = run.act(action).unwrap().expect("rights were issued");
        assert_eq!(seen, expected, "step {} {action:?}", position + 1);
    }
}

fn mail(index: usize, expiry: u64) -> Seen {
    Seen::Mail(
        index,
        Letter {
            id: 1,
            body: 1,
            expiry,
        },
    )
}

#[test]
fn equal_letters_are_consumed_separately_by_each_owner() {
    trace(&[
        (Deposit(Home, A0, LASTING), Seen::Stored),
        (Deposit(Home, B0, exact(A0)), Seen::Stored),
        (Ack(Away, A0, Item::Own), Seen::Refused),
        (Ack(Home, A0, Item::Of(B0)), Seen::Refused),
        (Ack(Home, A0, Item::Own), Seen::Acked),
        (Receive(Home, A0), Seen::Empty),
        (Receive(Home, B0), mail(1, LIFE)),
        (Deposit(Home, A0, exact(B0)), Seen::Repeated),
        (Receive(Home, A0), Seen::Empty),
        (Ack(Home, B0, Item::Own), Seen::Acked),
        (Receive(Home, B0), Seen::Empty),
    ]);
}

#[test]
fn an_early_acknowledgement_does_not_spend_the_right() {
    trace(&[
        (Ack(Home, A0, Item::Unissued), Seen::Refused),
        (Ack(Home, A0, Item::Own), Seen::Refused),
        (Deposit(Home, A0, LASTING), Seen::Stored),
        (Receive(Home, A0), mail(0, LIFE)),
        (Receive(Home, A0), mail(0, LIFE)),
        (Ack(Home, A0, Item::Own), Seen::Acked),
        (Ack(Home, A0, Item::Own), Seen::Acked),
    ]);
}

#[test]
fn acknowledgement_does_not_make_room_for_a_second_letter() {
    let changed = |change| Deposit(Home, A0, Mail::Copy(A0, change));
    trace(&[
        (Deposit(Home, A0, LASTING), Seen::Stored),
        (Ack(Home, A0, Item::Own), Seen::Acked),
        (changed(Change::Id), Seen::Refused),
        (changed(Change::Body), Seen::Refused),
        (changed(Change::Expiry), Seen::Refused),
        (Deposit(Home, A0, exact(A0)), Seen::Repeated),
        (Receive(Home, A0), Seen::Empty),
    ]);
}

#[test]
fn a_letter_can_expire_before_its_mailbox() {
    trace(&[
        (Open(A, 1, LIFE), Seen::Opened),
        (Deposit(Home, A0, BRIEF), Seen::Stored),
        (Wait(1), Seen::Waited),
        (Deposit(Home, A0, exact(A0)), Seen::Refused),
        (Receive(Home, A0), Seen::Empty),
        // The slot is spent and still occupied until the mailbox expires.
        (Deposit(Home, A0, LASTING), Seen::Refused),
        (Open(A, 1, LIFE), Seen::Full),
        (Wait(LIFE - 1), Seen::Waited),
        (Receive(Home, A0), Seen::Refused),
        (Open(A, 1, LIFE), Seen::Opened),
    ]);
}

#[test]
fn a_replacement_ignores_the_rights_it_replaced() {
    trace(&[
        (Deposit(Home, A0, LASTING), Seen::Stored),
        (Deposit(Home, B0, exact(A0)), Seen::Stored),
        (Wait(LIFE), Seen::Waited),
        (Open(A, 0, LIFE), Seen::Opened),
        (Deposit(Home, A0, LASTING), Seen::Stored),
        (Receive(Home, OLD_A0), Seen::Refused),
        (Ack(Home, OLD_A0, Item::Of(A0)), Seen::Refused),
        (Ack(Home, A0, Item::Of(OLD_A0)), Seen::Refused),
        (Deposit(Home, OLD_A0, exact(A0)), Seen::Refused),
        (Receive(Home, A0), mail(2, 2 * LIFE)),
        (Ack(Home, A0, Item::Own), Seen::Acked),
    ]);
}

/// The deposit endpoint is a wire value, so a sender can present any fields.
/// Changing one field at a time must refuse and leave the real right usable.
#[test]
fn an_altered_endpoint_cannot_use_or_spend_the_slot() {
    let mut run = Run::new(None).expect("open the first mailboxes");
    run.act(Open(A, 1, LIFE)).unwrap();
    let [real, sibling, foreign] = [0, 2, 1].map(|index| &run.driver.held[index].deposit);
    let altered = |instance: &LocalWelcomeDepositEndpoint,
                   mailbox: &LocalWelcomeDepositEndpoint,
                   secret: &LocalWelcomeDepositEndpoint,
                   expiry| {
        LocalWelcomeDepositEndpoint::new(
            *instance.transport_instance_id(),
            *mailbox.mailbox_id(),
            DepositCapability::new(*secret.deposit_capability().expose_secret()).unwrap(),
            expiry,
        )
        .expect("well-formed endpoint")
    };
    let deadline = START + LIFE;
    let forged = [
        altered(foreign, real, real, deadline),
        altered(real, sibling, real, deadline),
        altered(real, real, sibling, deadline),
        altered(real, real, real, deadline + 1),
        altered(real, real, real, deadline - 1),
    ];
    let control = altered(real, real, real, deadline);
    let letter = Letter {
        id: 1,
        body: 1,
        expiry: 1,
    };
    // The second pass repeats every attempt after the real deposit.
    for first in [true, false] {
        for (index, endpoint) in forged.iter().enumerate() {
            let result = run.driver.owners[0].deposit(endpoint, seal(letter), START);
            assert_eq!(
                result.map(drop),
                Err(LocalTransportError::Rejected),
                "altered endpoint {index}"
            );
        }
        let untouched = if first { Seen::Empty } else { mail(0, 1) };
        assert_eq!(run.driver.receive(A, 0), untouched);
        assert_eq!(run.driver.receive(A, 2), Seen::Empty);
        let kept = run.driver.deposit(A, 0, letter);
        assert_eq!(kept, if first { Seen::Stored } else { Seen::Repeated });
    }
    // A faithful copy still works, so the fields above caused the refusals.
    let copied = run.driver.owners[0].deposit(&control, seal(letter), START);
    assert!(copied.is_ok_and(|id| run.driver.held[0].delivery == Some(id)));
}

/// Each double must fail, and for its own reason. The real adapter passes the
/// same histories first.
#[test]
fn broken_doubles_are_caught_at_the_intended_observation() {
    let held = [Deposit(Home, A0, LASTING), Deposit(Home, B0, LASTING)];
    let due = [Deposit(Home, A0, LASTING), Wait(LIFE)];
    let acked = [Deposit(Home, A0, LASTING), Ack(Home, A0, Item::Own)];
    let cases: [(Fault, &[Action], &str); 9] = [
        (
            Fault::RejectsEverything,
            &[],
            "Receive(A, 0): expected Only(Empty), got Refused",
        ),
        (
            Fault::AcceptsEverything,
            &[],
            "Receive(B, 0): expected Only(Refused), got Empty",
        ),
        (
            Fault::IgnoresOwner,
            &[],
            "Receive(B, 0): expected Only(Refused), got Empty",
        ),
        (
            Fault::ReceiveConsumes,
            &held[..1],
            "expected Only(Mail(0, Letter { id: 1, body: 1, expiry: 4 })), got Empty",
        ),
        (
            Fault::RetryRevives,
            &acked,
            "Receive(A, 0): expected Only(Empty), got Mail(0,",
        ),
        (
            Fault::RightLastsThroughDeadline,
            &due,
            "Receive(A, 0): expected Only(Refused), got Mail(0,",
        ),
        (
            Fault::AckIgnoresDelivery,
            &held[..1],
            "Ack(A, 0, Some(1)): expected Only(Refused), got Acked",
        ),
        (
            Fault::AckReachesEqualLetters,
            &[held[0], held[1], Ack(Home, A0, Item::Own)],
            "Receive(B, 1): expected Only(Mail(1,",
        ),
        (
            Fault::RefusedAckDeletes,
            &[held[0], Ack(Home, A0, Item::Unissued)],
            "Receive(A, 0): expected Only(Mail(0,",
        ),
    ];
    for (fault, history, reason) in cases {
        check(history, None, None).unwrap_or_else(|error| panic!("real adapter {error}"));
        let error = check(history, Some(fault), None).expect_err("a broken double passed");
        assert!(
            error.contains(reason),
            "{fault:?} failed elsewhere: {error}"
        );
    }
}

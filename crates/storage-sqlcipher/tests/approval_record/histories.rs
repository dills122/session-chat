//! Generated histories of one host with two invitations and one MLS group.
//!
//! The model tracks labels only: who waits, who is a member and whether an
//! offered record was built to be exact. It never reads bytes or calls store
//! decisions.
//!
//! The driver compares each answer with the model. Then, depending on the step:
//!
//! - After a successful step it compares the selected facts in `View`. A lease
//!   with nothing ready is also checked this way.
//! - A refused request, replay, commit or open must leave every table unchanged,
//!   and so must recovery that has nothing to resolve or is refused.
//! - Recovery of a contradictory result is the exception. Only its answer is
//!   checked here. The fixed cases in `approval_record.rs` compare every table
//!   around it.

use std::{cell::RefCell, collections::BTreeMap, path::Path};

use proptest::{
    prelude::*,
    test_runner::{Config, RngAlgorithm, RngSeed, TestCaseError, TestError, TestRunner},
};
use rusqlite::params;
use session_transport::WelcomeOutboxPort;
use storage_sqlcipher::{
    ApprovedAuthorization, AuthorizationState, MembershipAuthorization, PendingAuthorization,
    PersistenceFault, StoreError,
};
use test_private_dir::TestDatabase;

use super::host::{
    COMMITTED, CONTRADICTIONS, Guest, Host, INVITATION_EXPIRES_AT, Invitation, NOW,
    REFUSED_AT_COMMIT, REFUSED_AT_STAGING, Request, Rows, connect, edit, edit_record, rows,
    shift_row, stored_record,
};

/// Rows kept for one invitation until it expires.
const RETAINED_PER_INVITATION: usize = 8;

/// How the offered record relates to the exact one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Offer {
    Exact,
    /// One flipped bit, by position in the 73 bytes.
    Bit(u16),
    Cut,
    Padded,
    Method(u8),
    OneSecondLater,
    InvitationExpiry,
    /// The valid record of another request in this history.
    Sibling,
}

/// What another writer does to the row after staging succeeded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Change {
    None,
    SameValue,
    Expiry,
    Proof,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Ending {
    Replied,
    ReplyLost,
    KnownFailure,
}

/// One part of a history. Earlier steps that a part needs run first, and each
/// of them is checked too.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Part {
    Decline(usize),
    Withdraw(usize),
    /// Authorize, then never write. The outcome stays unknown.
    Stall(usize),
    Commit(usize, Offer, Change, Ending),
    Resolve(usize),
    Replay(usize),
    Deliver,
    Restart,
    /// Contradict a stored result, by position in `CONTRADICTIONS`.
    Contradict(usize),
}
use Part::*;

/// Synthetic faults that the comparison must notice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Defect {
    None,
    /// The store before this rule: any bounded record commits.
    TrustsCaller,
    /// The record is compared only when it is staged.
    TrustsStaging,
    /// The caller sees a refusal, but the Add was stored.
    RefusesAfterWriting,
    RefusalFreesInvitation,
    RefusalForgetsRequest,
    CommitLosesWelcome,
    RecoveryAbandonsCommit,
    OpensContradiction,
}

/// The first observation that disagreed with the model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Mismatch {
    part: usize,
    seen: &'static str,
}

type Events = BTreeMap<&'static str, usize>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Pending,
    Approved,
    /// `live` while this open store may still write the Add.
    Unknown {
        live: bool,
    },
    Committed,
    Rejected,
    Abandoned,
}

#[derive(Clone, Copy)]
struct Entry {
    slot: usize,
    phase: Phase,
}

#[derive(Default)]
struct Model {
    entries: Vec<Entry>,
    leased: bool,
}

impl Model {
    fn holder(&self, slot: usize) -> Option<usize> {
        self.entries.iter().position(|entry| {
            entry.slot == slot
                && matches!(
                    entry.phase,
                    Phase::Pending | Phase::Approved | Phase::Unknown { .. }
                )
        })
    }

    fn member(&self) -> Option<usize> {
        self.entries
            .iter()
            .position(|entry| entry.phase == Phase::Committed)
    }

    fn consumed(&self, slot: usize) -> bool {
        self.member()
            .is_some_and(|member| self.entries[member].slot == slot)
    }

    fn accepts_request(&self, slot: usize) -> bool {
        self.holder(slot).is_none()
            && !self.consumed(slot)
            && self
                .entries
                .iter()
                .filter(|entry| entry.slot == slot)
                .count()
                < RETAINED_PER_INVITATION
    }

    fn view(&self) -> View {
        View {
            attempts: self
                .entries
                .iter()
                .map(|entry| match entry.phase {
                    Phase::Pending => 1,
                    Phase::Approved => 2,
                    Phase::Unknown { .. } => 3,
                    Phase::Committed => 4,
                    Phase::Rejected => 5,
                    Phase::Abandoned => 6,
                })
                .collect(),
            invitations: [0, 1].map(|slot| {
                if self.consumed(slot) {
                    3
                } else if self.holder(slot).is_some() {
                    2
                } else {
                    1
                }
            }),
            results: self
                .member()
                .map(|member| (member, true, if self.leased { 2 } else { 1 }))
                .into_iter()
                .collect(),
            consumed_reservations: i64::from(self.member().is_some()),
            members: self.member().map(|_| 2),
        }
    }
}

/// Durable facts by request number. No identifiers.
#[derive(Eq, PartialEq)]
struct View {
    attempts: Vec<i64>,
    invitations: [i64; 2],
    /// Request number, whether its record is exact, and the outbox state.
    results: Vec<(usize, bool, i64)>,
    consumed_reservations: i64,
    members: Option<usize>,
}

enum Handle {
    Spent,
    Pending(PendingAuthorization),
    Approved(ApprovedAuthorization),
    Membership(MembershipAuthorization),
}

struct Entrant {
    request: Request,
    guest: Option<Guest>,
    attempt: [u8; 16],
    handle: Handle,
}

struct Run<'a> {
    path: &'a Path,
    host: Option<Host>,
    invitations: [Invitation; 2],
    entrants: Vec<Entrant>,
    model: Model,
    defect: Defect,
    events: &'a mut Events,
}

type Checked = Result<(), &'static str>;

fn agree(holds: bool, seen: &'static str) -> Checked {
    if holds { Ok(()) } else { Err(seen) }
}

impl Run<'_> {
    fn host(&self) -> &Host {
        self.host.as_ref().expect("open store")
    }

    fn record(&mut self, event: &'static str) {
        *self.events.entry(event).or_default() += 1;
    }

    fn observe(&self) -> View {
        let connection = connect(self.path);
        let count = |sql: &str| -> i64 {
            connection
                .query_row(sql, [], |row| row.get(0))
                .expect("count")
        };
        let attempts: Vec<i64> = self
            .entrants
            .iter()
            .filter_map(|entrant| {
                connection
                    .query_row(
                        "SELECT state FROM authorization_attempts WHERE attempt_id = ?1",
                        params![entrant.attempt],
                        |row| row.get(0),
                    )
                    .ok()
            })
            .collect();
        assert_eq!(
            count("SELECT count(*) FROM authorization_attempts"),
            i64::try_from(attempts.len()).expect("bounded"),
            "an attempt this history did not make"
        );
        let results: Vec<_> = self
            .entrants
            .iter()
            .enumerate()
            .filter_map(|(number, entrant)| {
                let state = connection
                    .query_row(
                        "SELECT outbox_state FROM inviter_joins WHERE transaction_id = ?1",
                        params![entrant.request.transaction],
                        |row| row.get(0),
                    )
                    .ok()?;
                let stored = stored_record(self.path, &entrant.request.transaction);
                Some((number, stored == entrant.request.record(), state))
            })
            .collect();
        assert_eq!(
            count("SELECT count(*) FROM inviter_joins"),
            i64::try_from(results.len()).expect("bounded"),
            "a result this history did not make"
        );
        View {
            attempts,
            invitations: self.invitations.map(|invitation| {
                connection
                    .query_row(
                        "SELECT state FROM invitation_opening_contexts WHERE invitation_id = ?1",
                        params![invitation.id],
                        |row| row.get(0),
                    )
                    .expect("invitation")
            }),
            results,
            consumed_reservations: count("SELECT count(*) FROM reservations WHERE state = 2"),
            members: self.host().members(self.path),
        }
    }

    fn compare(&self, seen: &'static str) -> Checked {
        agree(self.observe() == self.model.view(), seen)
    }

    fn unchanged(&self, before: &Rows, seen: &'static str) -> Checked {
        agree(rows(self.path) == *before, seen)
    }

    fn ask(&mut self, slot: usize) -> Checked {
        let number = self.entrants.len();
        let tag = u8::try_from(number + 1).expect("bounded history");
        let guest = Guest::new(self.invitations[slot], tag, NOW, NOW + 100 + u64::from(tag));
        let request = guest.request;
        let before = rows(self.path);
        let host = self.host();
        let reserved = host
            .storage
            .reserve_authorization(&host.protector, request.shadow(), NOW);
        if !self.model.accepts_request(slot) {
            self.record("request refused");
            agree(reserved.is_err(), "a request that should be refused")?;
            return self.unchanged(&before, "effects of a refused request");
        }
        let pending = reserved.map_err(|_| "a request that should be accepted")?;
        self.entrants.push(Entrant {
            request,
            guest: Some(guest),
            attempt: *pending.attempt_id(),
            handle: Handle::Pending(pending),
        });
        self.model.entries.push(Entry {
            slot,
            phase: Phase::Pending,
        });
        self.compare("rows after a request")
    }

    fn approve(&mut self, number: usize) -> Checked {
        let Handle::Pending(pending) =
            std::mem::replace(&mut self.entrants[number].handle, Handle::Spent)
        else {
            return Err("a pending handle");
        };
        let host = self.host();
        let approved = host
            .storage
            .approve_authorization(pending, &host.protector, NOW)
            .map_err(|_| "an approval that should be accepted")?;
        self.entrants[number].handle = Handle::Approved(approved);
        self.model.entries[number].phase = Phase::Approved;
        self.compare("rows after an approval")
    }

    fn begin(&mut self, number: usize) -> Checked {
        let Handle::Approved(approved) =
            std::mem::replace(&mut self.entrants[number].handle, Handle::Spent)
        else {
            return Err("an approved handle");
        };
        let transaction = self.entrants[number].request.transaction;
        let host = self.host();
        let membership = host
            .storage
            .begin_membership_authorization(approved, transaction, &host.protector, NOW)
            .map_err(|_| "a transaction that should be recorded")?;
        self.entrants[number].handle = Handle::Membership(membership);
        self.model.entries[number].phase = Phase::Unknown { live: true };
        self.compare("rows after recording the transaction")
    }

    /// Brings one invitation to a request whose Add can still be written.
    fn authorize(&mut self, slot: usize) -> Result<Option<usize>, &'static str> {
        for _ in 0..5 {
            let Some(number) = self.model.holder(slot) else {
                let accepted = self.model.accepts_request(slot);
                self.ask(slot)?;
                if !accepted {
                    return Ok(None);
                }
                continue;
            };
            match self.model.entries[number].phase {
                Phase::Pending => self.approve(number)?,
                Phase::Approved => self.begin(number)?,
                Phase::Unknown { live: true } => return Ok(Some(number)),
                Phase::Unknown { live: false } => self.resolve(number)?,
                Phase::Committed | Phase::Rejected | Phase::Abandoned => {
                    return Err("a holder that is still open");
                }
            }
        }
        Err("an authorization within five steps")
    }

    /// The bytes for one offer. The label is only as good as this function, so
    /// each inexact offer must really differ.
    fn bytes(&self, offer: Offer, number: usize) -> Vec<u8> {
        let request = self.entrants[number].request;
        let exact = request.record().to_vec();
        let mut bytes = exact.clone();
        let at = |expires_at| Request {
            expires_at,
            ..request
        };
        match offer {
            Offer::Exact => return exact,
            Offer::Bit(position) => {
                bytes[usize::from(position / 8)] ^= 1 << (position % 8);
            }
            Offer::Cut => bytes.truncate(72),
            Offer::Padded => bytes.push(0),
            Offer::Method(method) => bytes[0] = method,
            Offer::OneSecondLater => bytes = at(request.expires_at + 1).record().to_vec(),
            Offer::InvitationExpiry => bytes = at(INVITATION_EXPIRES_AT).record().to_vec(),
            Offer::Sibling => {
                let sibling = self
                    .entrants
                    .iter()
                    .enumerate()
                    .rev()
                    .find(|(other, _)| *other != number);
                bytes = match sibling {
                    Some((_, other)) => other.request.record().to_vec(),
                    None => at(request.expires_at - 1).record().to_vec(),
                };
            }
        }
        assert!(bytes != exact, "{offer:?} must differ");
        bytes
    }

    fn commit(&mut self, slot: usize, offer: Offer, change: Change, ending: Ending) -> Checked {
        if self.model.member().is_some() {
            // One group holds one guest, so only the request can be tried.
            return self.ask(slot);
        }
        let Some(number) = self.authorize(slot)? else {
            return Ok(());
        };
        let exact = offer == Offer::Exact;
        let row_agrees = matches!(change, Change::None | Change::SameValue);
        let commits = exact && row_agrees && ending != Ending::KnownFailure;
        let expected = match (exact, commits && ending == Ending::Replied) {
            (false, _) => REFUSED_AT_STAGING,
            (true, false) => REFUSED_AT_COMMIT,
            (true, true) => COMMITTED,
        };
        self.record(match (exact, row_agrees, ending) {
            (false, ..) if offer == Offer::Sibling => "sibling record refused",
            (false, ..) => "inexact record refused",
            (true, false, _) => "changed row refused",
            (true, true, Ending::Replied) => "committed",
            (true, true, Ending::ReplyLost) => "committed, reply lost",
            (true, true, Ending::KnownFailure) => "known failure",
        });
        if commits && number > 0 {
            self.record("committed after an earlier request");
        }

        let bytes = self.bytes(offer, number);
        let request = self.entrants[number].request;
        let guest = self.entrants[number]
            .guest
            .take()
            .ok_or("an unused guest")?;
        let Handle::Membership(membership) =
            std::mem::replace(&mut self.entrants[number].handle, Handle::Spent)
        else {
            return Err("a membership handle");
        };
        let fault = match ending {
            Ending::Replied => PersistenceFault::None,
            Ending::ReplyLost => PersistenceFault::AfterCommit,
            Ending::KnownFailure => PersistenceFault::BeforeCommit,
        };
        let path = self.path;
        let apply = |sign: i64| match change {
            Change::None => {}
            Change::SameValue => shift_row(path, &request.transaction, "request_expires_at", 0),
            Change::Expiry => shift_row(path, &request.transaction, "request_expires_at", sign),
            Change::Proof => {
                shift_row(path, &request.transaction, "admission_proof_version", sign);
            }
        };
        let mut before = rows(path);
        let mut changed = false;
        // These two hosts accept what the real store refuses. Their commit is
        // real and the wrong state is added afterwards.
        let accepts_offer = matches!(
            self.defect,
            Defect::TrustsCaller | Defect::RefusesAfterWriting
        ) && !exact;
        let offered = if accepts_offer {
            request.record().to_vec()
        } else {
            bytes.clone()
        };
        let mut reply = self
            .host()
            .add(guest, &offered, fault, Some(membership), || {
                if self.defect != Defect::TrustsStaging {
                    apply(1);
                    before = rows(path);
                    changed = true;
                }
            });
        if accepts_offer && reply == COMMITTED {
            edit_record(path, &request.transaction, |record| *record = bytes);
        }
        if self.defect == Defect::RefusesAfterWriting {
            reply = expected;
        }
        agree(reply == expected, "the reply")?;
        if commits {
            if self.defect == Defect::CommitLosesWelcome {
                edit(path, "DELETE FROM inviter_joins", []);
            }
            self.model.entries[number].phase = Phase::Committed;
            return self.compare("rows after a commit");
        }
        match self.defect {
            Defect::RefusalFreesInvitation => edit(
                path,
                "UPDATE invitation_opening_contexts SET state = 1 WHERE invitation_id = ?1",
                params![request.invitation.id],
            ),
            Defect::RefusalForgetsRequest => edit(
                path,
                "DELETE FROM authorization_attempts WHERE transaction_id = ?1",
                params![request.transaction],
            ),
            _ => {}
        }
        self.unchanged(&before, "effects of a refused commit")?;
        if changed {
            apply(-1);
        }
        self.model.entries[number].phase = Phase::Unknown { live: false };
        self.compare("rows after a refused commit")
    }

    fn resolve(&mut self, number: usize) -> Checked {
        let entrant = &self.entrants[number];
        let (attempt, transaction) = (entrant.attempt, entrant.request.transaction);
        let phase = self.model.entries[number].phase;
        if self.defect == Defect::RecoveryAbandonsCommit && phase == Phase::Committed {
            edit(
                self.path,
                "UPDATE authorization_attempts SET state = 6 WHERE transaction_id = ?1",
                params![transaction],
            );
        }
        let before = rows(self.path);
        let host = self.host();
        let outcome = host.storage.recover_authorization_outcome(
            &attempt,
            &transaction,
            &host.protector,
            NOW + 1,
        );
        match phase {
            Phase::Unknown { live: false } => {
                self.record("resolved as abandoned");
                agree(outcome == Ok(AuthorizationState::Abandoned), "recovery")?;
                self.model.entries[number].phase = Phase::Abandoned;
            }
            Phase::Committed => {
                self.record("resolved as committed");
                agree(outcome == Ok(AuthorizationState::Committed), "recovery")?;
                self.unchanged(&before, "effects of a repeated recovery")?;
            }
            Phase::Unknown { live: true } => {
                self.record("recovery refused while live");
                agree(outcome == Err(StoreError::Conflict), "recovery")?;
                self.unchanged(&before, "effects of a refused recovery")?;
            }
            // Never reached a transaction, or already resolved.
            Phase::Pending | Phase::Approved | Phase::Rejected | Phase::Abandoned => {
                agree(
                    matches!(
                        outcome,
                        Err(StoreError::Conflict) | Ok(AuthorizationState::Abandoned)
                    ),
                    "recovery",
                )?;
                self.unchanged(&before, "effects of a repeated recovery")?;
            }
        }
        self.compare("rows after recovery")
    }

    fn settle_early(&mut self, slot: usize, approve: bool) -> Checked {
        if self.model.holder(slot).is_none() {
            self.ask(slot)?;
        }
        let Some(number) = self.model.holder(slot) else {
            return Ok(());
        };
        if approve && self.model.entries[number].phase == Phase::Pending {
            self.approve(number)?;
        }
        let handle = std::mem::replace(&mut self.entrants[number].handle, Handle::Spent);
        let host = self.host();
        let (settled, phase, event) = match handle {
            Handle::Pending(pending) => (
                host.storage
                    .reject_authorization(pending, &host.protector, NOW),
                Phase::Rejected,
                "declined",
            ),
            Handle::Approved(approved) => (
                host.storage
                    .abandon_approved_authorization(approved, &host.protector, NOW),
                Phase::Abandoned,
                "withdrawn after approval",
            ),
            // Too late to withdraw. Only recovery may end it.
            other => {
                self.entrants[number].handle = other;
                return Ok(());
            }
        };
        settled.map_err(|_| "a settled request")?;
        self.record(event);
        self.model.entries[number].phase = phase;
        self.compare("rows after settling a request")
    }

    fn replay(&mut self, slot: usize) -> Checked {
        let spent = |entry: &Entry| entry.slot == slot;
        let Some(number) = self.model.entries.iter().position(spent) else {
            return self.ask(slot);
        };
        let before = rows(self.path);
        let host = self.host();
        let replayed = host.storage.reserve_authorization(
            &host.protector,
            self.entrants[number].request.shadow(),
            NOW + 1,
        );
        self.record("replay refused");
        agree(replayed.is_err(), "a replayed request")?;
        self.unchanged(&before, "effects of a replayed request")
    }

    fn deliver(&mut self) -> Checked {
        let ready = self.model.member().is_some() && !self.model.leased;
        let host = self.host.as_mut().expect("open store");
        let leased = host
            .storage
            .lease_next(NOW + 1, 30)
            .map_err(|_| "a lease attempt")?
            .is_some();
        agree(leased == ready, "whether a Welcome may be delivered")?;
        if leased {
            self.record("Welcome leased");
            self.model.leased = true;
        }
        self.compare("rows after a lease")
    }

    fn close(&mut self) {
        for (entrant, entry) in self.entrants.iter_mut().zip(&mut self.model.entries) {
            entrant.handle = Handle::Spent;
            if let Phase::Unknown { live } = &mut entry.phase {
                *live = false;
            }
        }
        self.host = None;
    }

    fn reopen(&mut self) -> Checked {
        self.host = Some(Host::open(self.path).map_err(|_| "a store that should open")?);
        self.compare("rows after opening")?;
        let waiting = |entry: &&mut Entry| matches!(entry.phase, Phase::Pending | Phase::Approved);
        let mut abandoned = 0;
        for entry in self.model.entries.iter_mut().filter(waiting) {
            entry.phase = Phase::Abandoned;
            abandoned += 1;
        }
        if abandoned > 0 {
            self.record("restart abandoned a waiting request");
        }
        let host = self.host();
        agree(
            host.storage
                .recover_pre_membership_authorizations(&host.protector, NOW + 1)
                == Ok(abandoned),
            "how many requests a restart abandons",
        )?;
        self.compare("rows after a restart")
    }

    fn restart(&mut self) -> Checked {
        self.close();
        self.reopen()
    }

    fn contradict(&mut self, which: usize) -> Checked {
        let Some(member) = self.model.member() else {
            return self.restart();
        };
        let entrant = &self.entrants[member];
        let (attempt, transaction) = (entrant.attempt, entrant.request.transaction);
        let (_, contradict, undo) = CONTRADICTIONS[which % CONTRADICTIONS.len()];
        if self.defect != Defect::OpensContradiction {
            contradict(self.path, &transaction);
            let host = self.host();
            let outcome = host.storage.recover_authorization_outcome(
                &attempt,
                &transaction,
                &host.protector,
                NOW + 1,
            );
            agree(
                outcome == Err(StoreError::Conflict),
                "recovery of a contradiction",
            )?;
        }
        let before = rows(self.path);
        self.close();
        self.record("contradiction refused at open");
        agree(
            matches!(Host::open(self.path), Err(StoreError::Rejected)),
            "opening a contradiction",
        )?;
        self.unchanged(&before, "effects of a refused open")?;
        undo(self.path, &transaction);
        self.reopen()
    }

    fn part(&mut self, part: Part) -> Checked {
        match part {
            Decline(slot) => self.settle_early(slot, false),
            Withdraw(slot) => self.settle_early(slot, true),
            Stall(slot) => self.authorize(slot).map(|_| ()),
            Commit(slot, offer, change, ending) => self.commit(slot, offer, change, ending),
            Resolve(slot) => {
                let latest = |entry: &Entry| entry.slot == slot;
                match self.model.entries.iter().rposition(latest) {
                    Some(number) => self.resolve(number),
                    None => self.ask(slot),
                }
            }
            Replay(slot) => self.replay(slot),
            Deliver => self.deliver(),
            Restart => self.restart(),
            Contradict(which) => self.contradict(which),
        }
    }
}

fn check(parts: &[Part], defect: Defect, events: &mut Events) -> Result<(), Mismatch> {
    let database = TestDatabase::new("approval-record-history");
    let host = Host::create(&database.0);
    let invitations = [host.invite(), host.invite()];
    let mut run = Run {
        path: &database.0,
        host: Some(host),
        invitations,
        entrants: Vec::new(),
        model: Model::default(),
        defect,
        events,
    };
    for (part, action) in parts.iter().enumerate() {
        run.part(*action).map_err(|seen| Mismatch { part, seen })?;
    }
    Ok(())
}

fn offer() -> impl Strategy<Value = Offer> {
    prop_oneof![
        5 => Just(Offer::Exact),
        2 => (0_u16..584).prop_map(Offer::Bit),
        1 => Just(Offer::Cut),
        1 => Just(Offer::Padded),
        1 => prop_oneof![Just(0_u8), 2_u8..=255].prop_map(Offer::Method),
        1 => Just(Offer::OneSecondLater),
        1 => Just(Offer::InvitationExpiry),
        2 => Just(Offer::Sibling),
    ]
}

fn part() -> impl Strategy<Value = Part> {
    let slot = || 0_usize..2;
    let change = prop_oneof![
        4 => Just(Change::None),
        1 => Just(Change::SameValue),
        1 => Just(Change::Expiry),
        1 => Just(Change::Proof),
    ];
    let ending = prop_oneof![
        2 => Just(Ending::Replied),
        2 => Just(Ending::ReplyLost),
        1 => Just(Ending::KnownFailure),
    ];
    prop_oneof![
        1 => slot().prop_map(Decline),
        1 => slot().prop_map(Withdraw),
        1 => slot().prop_map(Stall),
        6 => (slot(), offer(), change, ending)
            .prop_map(|(slot, offer, change, ending)| Commit(slot, offer, change, ending)),
        2 => slot().prop_map(Resolve),
        1 => slot().prop_map(Replay),
        1 => Just(Deliver),
        2 => Just(Restart),
        2 => (0..CONTRADICTIONS.len()).prop_map(Contradict),
    ]
}

/// Runs `cases` histories. Returns the shortest failure proptest found.
fn explore(
    seed: u64,
    cases: u32,
    parts: usize,
    defect: Defect,
    events: &RefCell<Events>,
) -> Result<(), (String, Vec<Part>)> {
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
    TestRunner::new(config)
        .run(&prop::collection::vec(part(), 1..=parts), |history| {
            check(&history, defect, &mut events.borrow_mut()).map_err(|mismatch| {
                TestCaseError::fail(format!("part {}: {}", mismatch.part, mismatch.seen))
            })
        })
        .map_err(|error| match error {
            TestError::Fail(reason, history) => (reason.to_string(), history),
            TestError::Abort(reason) => panic!("generation stopped: {reason}"),
        })
}

/// Every event a useful run must reach at least once.
const EVENTS: [&str; 17] = [
    "Welcome leased",
    "changed row refused",
    "committed",
    "committed after an earlier request",
    "committed, reply lost",
    "contradiction refused at open",
    "declined",
    "inexact record refused",
    "known failure",
    "recovery refused while live",
    "replay refused",
    "request refused",
    "resolved as abandoned",
    "resolved as committed",
    "restart abandoned a waiting request",
    "sibling record refused",
    "withdrawn after approval",
];

fn require_every_event(events: &Events) {
    println!("approval record events: {events:?}");
    let missing: Vec<_> = EVENTS
        .iter()
        .filter(|event| !events.contains_key(*event))
        .collect();
    assert!(missing.is_empty(), "never reached: {missing:?}");
    assert_eq!(events.len(), EVENTS.len(), "an unlisted event");
}

const SEED: u64 = 20_261_226;

#[test]
fn generated_histories_agree_with_the_model() {
    let events = RefCell::new(Events::new());
    if let Err((reason, history)) = explore(SEED, 64, 16, Defect::None, &events) {
        panic!("seed {SEED}: {reason} in {history:?}");
    }
    require_every_event(&events.borrow());
}

#[test]
#[ignore = "extended exploration for explicit runs"]
fn extended_histories() {
    let seed = std::env::var("APPROVAL_RECORD_MODEL_SEED")
        .map(|value| value.parse().expect("expected a decimal u64 seed"))
        .unwrap_or(SEED);
    let events = RefCell::new(Events::new());
    if let Err((reason, history)) = explore(seed, 512, 48, Defect::None, &events) {
        panic!("seed {seed}: {reason} in {history:?}");
    }
    require_every_event(&events.borrow());
}

/// Every offer with every later change and ending, then a restart, recovery, a
/// fresh request with its exact record, a contradiction and delivery.
#[test]
fn every_offer_change_and_ending_resolves_to_one_member() {
    let mut events = Events::new();
    let mut histories = 0;
    for offer in [
        Offer::Exact,
        Offer::Bit(0),
        Offer::Bit(583),
        Offer::Cut,
        Offer::Padded,
        Offer::Method(2),
        Offer::OneSecondLater,
        Offer::InvitationExpiry,
        Offer::Sibling,
    ] {
        for change in [
            Change::None,
            Change::SameValue,
            Change::Expiry,
            Change::Proof,
        ] {
            for ending in [Ending::Replied, Ending::ReplyLost, Ending::KnownFailure] {
                let history = [
                    Decline(0),
                    Commit(0, offer, change, ending),
                    Restart,
                    Resolve(0),
                    Commit(0, Offer::Exact, Change::None, Ending::Replied),
                    Contradict(histories),
                    Resolve(0),
                    Replay(0),
                    Deliver,
                ];
                assert_eq!(
                    check(&history, Defect::None, &mut events),
                    Ok(()),
                    "{history:?}"
                );
                histories += 1;
            }
        }
    }
    assert_eq!(histories, 108);
    // One exact offer in nine, with two of four changes and two of three endings.
    let first_offer_commits = 4;
    assert_eq!(events["committed, reply lost"], 2);
    assert_eq!(events["committed"], 2 + 108 - first_offer_commits);
    assert_eq!(events["changed row refused"], 2 * 3);
    assert_eq!(events["known failure"], 2);
    assert_eq!(events["inexact record refused"], 7 * 12);
    assert_eq!(events["sibling record refused"], 12);
    assert_eq!(events["contradiction refused at open"], 108);
    assert_eq!(events["Welcome leased"], 108);
}

const WRONG: Part = Commit(0, Offer::Bit(300), Change::None, Ending::Replied);
const RIGHT: Part = Commit(0, Offer::Exact, Change::None, Ending::Replied);
const LOST: Part = Commit(0, Offer::Exact, Change::None, Ending::ReplyLost);
const LATE: Part = Commit(0, Offer::Exact, Change::Expiry, Ending::Replied);

/// Each broken host fails at the observation meant to catch it, and the same
/// history passes on the real store.
#[test]
fn broken_hosts_fail_where_expected() {
    let broken: [(Defect, &[Part], usize, &str); 8] = [
        (Defect::TrustsCaller, &[WRONG], 0, "the reply"),
        (Defect::TrustsStaging, &[LATE], 0, "the reply"),
        (
            Defect::RefusesAfterWriting,
            &[WRONG],
            0,
            "effects of a refused commit",
        ),
        (
            Defect::RefusalFreesInvitation,
            &[WRONG],
            0,
            "effects of a refused commit",
        ),
        (
            Defect::RefusalForgetsRequest,
            &[LATE],
            0,
            "effects of a refused commit",
        ),
        (
            Defect::CommitLosesWelcome,
            &[RIGHT],
            0,
            "rows after a commit",
        ),
        (
            Defect::RecoveryAbandonsCommit,
            &[LOST, Resolve(0)],
            1,
            "recovery",
        ),
        (
            Defect::OpensContradiction,
            &[RIGHT, Contradict(3)],
            1,
            "opening a contradiction",
        ),
    ];
    for (defect, history, part, seen) in broken {
        assert_eq!(
            check(history, Defect::None, &mut Events::new()),
            Ok(()),
            "{history:?}"
        );
        assert_eq!(
            check(history, defect, &mut Events::new()),
            Err(Mismatch { part, seen }),
            "{defect:?}"
        );
    }
}

/// The ordinary run would have found each broken host without a named history.
#[test]
fn the_generator_finds_every_broken_host() {
    for defect in [
        Defect::TrustsCaller,
        Defect::TrustsStaging,
        Defect::RefusesAfterWriting,
        Defect::RefusalFreesInvitation,
        Defect::RefusalForgetsRequest,
        Defect::CommitLosesWelcome,
        Defect::RecoveryAbandonsCommit,
        Defect::OpensContradiction,
    ] {
        let events = RefCell::new(Events::new());
        let (reason, history) =
            explore(SEED, 64, 16, defect, &events).expect_err("a broken host passed");
        println!("{defect:?}: {reason} in {history:?}");
        assert!(history.len() <= 2, "{defect:?} shrank only to {history:?}");
    }
}

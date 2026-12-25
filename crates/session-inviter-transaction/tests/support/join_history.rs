//! Two independent joins sharing a deterministic owner store and one clock.
//! Inputs select actions only. The membership and delivery fixtures are fixed.
use session_inviter_transaction::{
    CommitFault, CommitOutcome, DeliveryLease, InMemoryInviterJoinStore as Store, InvitationState,
    InviterJoinCommit, OutboxState, ReservedInvitation, TransactionError as Error,
    TransactionPolicy, TransactionView,
};
use session_protocol::{DepositCapability, LocalWelcomeDepositEndpoint, OpaqueEnvelope};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Event {
    RolledBack(u8),
    Committed,
    LostResponse,
    Retried,
    Leased,
    Replaced,
    BothLive,
    Unavailable,
    Failed,
    Exhausted,
    Delivered,
    Repeated,
    Stale,
    Expired,
}

use Event::*;

const FAULTS: [CommitFault; 7] = [
    CommitFault::None,
    CommitFault::AfterReservationCheck,
    CommitFault::AfterReplayCheck,
    CommitFault::AfterApprovalStaging,
    CommitFault::AfterMlsStaging,
    CommitFault::AfterOutboxStaging,
    CommitFault::AfterCommit,
];

// The model tracks logical state separately from the worker handles. Expiry
// makes a lease replaceable but does not itself write a new recovery record.
#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Reserved,
    Pending,
    Working(u64),
    Done,
    Spent,
}

struct Join {
    id: u8,
    deadline: u64,
    commit: InviterJoinCommit,
    welcome: Vec<u8>,
    endpoint: Vec<u8>,
    phase: Phase,
    attempts: u32,
    worker: Option<DeliveryLease>,
    previous: Option<DeliveryLease>,
}

impl Join {
    fn new(store: &mut Store, id: u8, deadline: u64) -> Self {
        let invitation = [10 + id; 16];
        let request = [20 + id; 16];
        let reservation = ReservedInvitation::new(invitation, [id; 64], request, 120).unwrap();
        store.seed_reservation(reservation, 100).unwrap();
        let welcome = OpaqueEnvelope::new([id; 16], 120, vec![id; 32])
            .unwrap()
            .encode_canonical()
            .unwrap();
        let endpoint = LocalWelcomeDepositEndpoint::new(
            [id; 16],
            [id; 16],
            DepositCapability::new([id; 32]).unwrap(),
            120,
        )
        .unwrap()
        .encode_canonical()
        .unwrap();
        let commit = InviterJoinCommit::new(
            [id; 16],
            invitation,
            [id; 64],
            request,
            [id; 32],
            vec![id; 16],
            u64::from(id) + 6,
            u64::from(id) + 7,
            vec![id; 32],
            vec![id; 64],
            welcome.clone(),
            endpoint.clone(),
            deadline,
        );
        Self {
            id,
            deadline,
            commit,
            welcome,
            endpoint,
            phase: Phase::Reserved,
            attempts: 0,
            worker: None,
            previous: None,
        }
    }

    fn submit(&mut self, store: &mut Store, now: u64, stage: u8) -> Event {
        let result = store.commit_with_fault(&self.commit, now, FAULTS[usize::from(stage)]);
        if self.phase != Phase::Reserved {
            assert_eq!(result, Ok(CommitOutcome::AlreadyCommitted));
            Retried
        } else if now >= self.deadline {
            assert_eq!(result, Err(Error::Expired));
            Expired
        } else if (1..=5).contains(&stage) {
            assert_eq!(result, Err(Error::InjectedFailure));
            RolledBack(stage)
        } else {
            self.phase = Phase::Pending;
            if stage == 6 {
                assert_eq!(result, Err(Error::OutcomeUnknown));
                LostResponse
            } else {
                assert_eq!(result, Ok(CommitOutcome::Committed));
                Committed
            }
        }
    }

    fn live(&self, now: u64) -> bool {
        matches!(self.phase, Phase::Working(until) if now < until)
    }

    fn eligible(&self, now: u64) -> bool {
        now < self.deadline
            && self.attempts < 2
            && !self.live(now)
            && matches!(self.phase, Phase::Pending | Phase::Working(_))
    }

    fn lease(&mut self, store: &mut Store, now: u64) -> Event {
        let result = store.lease_delivery([self.id; 16], now, 1);
        if self.eligible(now) {
            let new = result.expect("eligible delivery");
            self.previous = self.worker.replace(new);
            self.attempts += 1;
            let replacing = matches!(self.phase, Phase::Working(_));
            self.phase = Phase::Working(now + 1);
            return if replacing { Replaced } else { Leased };
        }
        let error = result.err().expect("unexpected lease");
        if self.phase != Phase::Reserved && now >= self.deadline {
            assert_eq!(error, Error::Expired);
            Expired
        } else if self.attempts == 2 && !self.live(now) && self.phase != Phase::Done {
            assert_eq!(error, Error::AttemptsExhausted);
            self.phase = Phase::Spent;
            Exhausted
        } else {
            assert_eq!(error, Error::DeliveryUnavailable);
            Unavailable
        }
    }

    fn report(&mut self, store: &mut Store, now: u64, op: u8) -> Option<Event> {
        let older = op >= 10;
        let lease = if older {
            self.previous.as_ref()?
        } else {
            self.worker.as_ref()?
        };
        let accepted = op == 9 || op == 10;
        let result = if accepted {
            store.complete_delivery(lease, now)
        } else {
            store.fail_delivery(lease)
        };
        // A failure releases an unreplaced worker without a time argument.
        // A successful report needs a live lease unless already recorded.
        if !older && self.phase == Phase::Done && accepted {
            assert_eq!(result, Ok(()));
            Some(Repeated)
        } else if older || !matches!(self.phase, Phase::Working(_)) || (accepted && !self.live(now))
        {
            assert_eq!(result, Err(Error::LeaseMismatch));
            Some(Stale)
        } else {
            assert_eq!(result, Ok(()));
            let (phase, event) = if accepted {
                (Phase::Done, Delivered)
            } else if self.attempts == 2 {
                (Phase::Spent, Exhausted)
            } else {
                (Phase::Pending, Failed)
            };
            self.phase = phase;
            Some(event)
        }
    }

    fn verify(&self, store: &Store, now: u64) {
        if self.live(now) {
            let payload = store
                .delivery_payload(self.worker.as_ref().unwrap(), now)
                .expect("live worker");
            verify_material(
                (
                    payload.welcome_envelope,
                    payload.deposit_endpoint,
                    payload.outbox_expires_at_unix_seconds,
                ),
                (&self.welcome, &self.endpoint, self.deadline),
            );
        }
        let expected = match self.phase {
            Phase::Reserved => None,
            Phase::Pending => Some(OutboxState::Pending),
            Phase::Working(_) => Some(OutboxState::Leased),
            Phase::Done => Some(OutboxState::Delivered),
            Phase::Spent => Some(OutboxState::AttemptsExhausted),
        };
        let invitation = if expected.is_some() {
            InvitationState::Consumed
        } else {
            InvitationState::Reserved
        };
        assert_eq!(
            store.invitation_state(&[10 + self.id; 16]),
            Some(invitation)
        );
        assert_eq!(
            store.recover(&[self.id; 16]),
            expected.map(|outbox_state| TransactionView {
                epoch_after: u64::from(self.id) + 7,
                outbox_state,
                delivery_attempts: self.attempts,
            })
        );
    }
}

pub fn verify_material(actual: (&[u8], &[u8], u64), expected: (&[u8], &[u8], u64)) {
    // Do not print envelope or endpoint bytes on a mismatch.
    assert!(actual == expected, "delivery material");
}

pub fn verify_pending(ids: &[[u8; 16]], expected: &[bool; 2]) {
    assert!(
        ids.len() == expected.iter().filter(|&&v| v).count()
            && ids.contains(&[1; 16]) == expected[0]
            && ids.contains(&[2; 16]) == expected[1],
        "pending work"
    );
}

pub fn check(input: &[u8]) -> Vec<Event> {
    let policy = TransactionPolicy::new(2, 32, 64, 128, 512, 512, 2, 1).unwrap();
    let mut store = Store::new(policy);
    let mut joins = [Join::new(&mut store, 1, 106), Join::new(&mut store, 2, 109)];
    let mut now = 100;
    let mut events = Vec::new();
    for byte in input.iter().take(32) {
        let join = &mut joins[usize::from((byte >> 4) & 1)];
        let event = match byte & 15 {
            stage @ 0..=6 => Some(join.submit(&mut store, now, stage)),
            7 | 14 => Some(join.lease(&mut store, now)),
            op @ 8..=11 => join.report(&mut store, now, op),
            12 => {
                now += 1;
                None
            }
            13 => {
                now += 3;
                None
            }
            _ => Some(join.submit(&mut store, now, 0)),
        };
        events.extend(event);
        if matches!(event, Some(Leased | Replaced)) && joins.iter().all(|j| j.live(now)) {
            events.push(BothLive);
        }
        for entry in &joins {
            entry.verify(&store, now);
        }
        assert_eq!(
            store.committed_count(),
            joins.iter().filter(|j| j.phase != Phase::Reserved).count()
        );
        verify_pending(
            &store.pending_transaction_ids(now),
            &joins.each_ref().map(|j| j.eligible(now)),
        );
    }
    events
}

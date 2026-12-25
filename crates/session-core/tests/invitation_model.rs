//! Sequential, offline check of ADR 0008. Only symbolic operations and public
//! outcomes may reach Proptest's diagnostics, including while shrinking.
use std::cell::RefCell;
use std::sync::atomic::Ordering;

use ed25519_dalek::SigningKey;
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, RngSeed, TestCaseResult, TestError, TestRunner};
use proptest_state_machine::ReferenceStateMachine;
use session_core::{
    InvitationLifecycle as Phase, InvitationLifecycleError as Error, InvitationPolicy,
    InvitationRegistry, InvitationReservation, ValidatedCapabilityInvitation,
    ValidatedCapabilityInvitationV2,
};
use session_crypto_hpke::{AwsLcInvitationJoinProtector, InvitationJoinProtector};
use session_protocol::{CapabilityInvitationClaims, SecretCapability, SignedCapabilityInvitation};

const START: u64 = 1_700_000_000;
const TTL: u64 = 3;

#[derive(Clone, Copy, Debug)]
enum Slot {
    A,
    B,
}
use Slot::{A, B};

#[derive(Clone, Copy, Debug)]
enum Action {
    Issue(Slot),
    Remote(Slot),
    Reserve(Slot, u8),
    Release(usize),
    Consume(usize),
    Advance(u64),
}
use Action::*;

type Outcome = Result<(), Error>;

#[derive(Clone, Copy, Debug)]
struct Record {
    expiry: u64,
    phase: Phase,
}

// One owner per issuance. Reuse is possible only after expiry, so with a
// fixed lifetime and monotonic time (slot, expiry) uniquely names an issuance.
#[derive(Clone, Debug)]
struct Model {
    capacity: usize,
    now: u64,
    records: [Option<Record>; 2],
    handles: Vec<(Slot, u64)>,
}

impl Model {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            now: START,
            records: [
                Some(Record {
                    expiry: START + TTL,
                    phase: Phase::Available,
                }),
                None,
            ],
            handles: vec![],
        }
    }

    fn live(&self, slot: Slot) -> Result<Record, Error> {
        let entry = self.records[slot as usize].ok_or(Error::UnknownInvitation)?;
        if self.now >= entry.expiry {
            return Err(Error::Expired {
                expires_at: entry.expiry,
                now: self.now,
            });
        }
        Ok(entry)
    }

    fn owner(&self, (slot, expiry): (Slot, u64)) -> Outcome {
        if self.live(slot)?.expiry == expiry {
            Ok(())
        } else {
            Err(Error::ReservationMismatch)
        }
    }

    fn step(&mut self, action: Action) -> Outcome {
        match action {
            Advance(seconds) => self.now += seconds,
            Issue(slot) => {
                if self.live(slot).is_ok() {
                    return Err(Error::DuplicateInvitationId);
                }
                // Pruning belongs to a successful issue, even if an expired
                // record has become unusable several actions earlier.
                let mut survivors = self.records.map(|r| r.filter(|r| self.now < r.expiry));
                if survivors.iter().flatten().count() == self.capacity {
                    return Err(Error::CapacityExceeded {
                        maximum: self.capacity,
                    });
                }
                survivors[slot as usize] = Some(Record {
                    expiry: self.now + TTL,
                    phase: Phase::Available,
                });
                self.records = survivors;
            }
            Remote(slot) => {
                return Err(if self.records[slot as usize].is_some() {
                    Error::DescriptorMismatch
                } else {
                    Error::UnknownInvitation
                });
            }
            Reserve(_, 0) => return Err(Error::ZeroJoinRequestId),
            Reserve(slot, _) => {
                let mut entry = self.live(slot)?;
                match entry.phase {
                    Phase::Reserved => return Err(Error::AlreadyReserved),
                    Phase::Consumed => return Err(Error::AlreadyConsumed),
                    Phase::Available => entry.phase = Phase::Reserved,
                }
                self.records[slot as usize] = Some(entry);
                self.handles.push((slot, entry.expiry));
            }
            Release(index) | Consume(index) => {
                // The API moves the handle even when it rejects the attempt.
                let handle = self.handles.remove(index);
                self.owner(handle)?;
                let phase = if matches!(action, Release(_)) {
                    Phase::Available
                } else {
                    Phase::Consumed
                };
                self.records[handle.0 as usize] = Some(Record {
                    expiry: handle.1,
                    phase,
                });
            }
        }
        Ok(())
    }
}

impl ReferenceStateMachine for Model {
    type State = Self;
    type Transition = Action;

    fn init_state() -> BoxedStrategy<Self> {
        (1usize..=2).prop_map(Self::new).boxed()
    }

    fn transitions(state: &Self) -> BoxedStrategy<Action> {
        let mut actions = vec![Advance(1), Advance(2), Advance(3)];
        for slot in [A, B] {
            actions.extend([Issue(slot), Remote(slot)]);
            if state.records[slot as usize].is_some() {
                actions.extend([Reserve(slot, 0), Reserve(slot, 1), Reserve(slot, 2)]);
            }
        }
        for index in 0..state.handles.len() {
            actions.extend([Release(index), Consume(index)]);
        }
        prop::sample::select(actions).boxed()
    }

    fn preconditions(state: &Self, action: &Action) -> bool {
        // A shrink must keep the input available. Stale inputs are intentional.
        match *action {
            Reserve(slot, _) => state.records[slot as usize].is_some(),
            Release(i) | Consume(i) => i < state.handles.len(),
            _ => true,
        }
    }

    fn apply(mut state: Self, action: &Action) -> Self {
        let _ = state.step(*action);
        state
    }
}

// Keep real descriptors and move-only authorities entirely outside the model.
enum Descriptor {
    V1(ValidatedCapabilityInvitation),
    V2(ValidatedCapabilityInvitationV2),
}

struct Driver {
    registry: InvitationRegistry,
    ids: [[u8; 16]; 2],
    descriptors: [Option<Descriptor>; 2],
    handles: Vec<InvitationReservation>,
    now: u64,
}

impl Driver {
    fn new(capacity: usize) -> Self {
        let mut registry =
            InvitationRegistry::new(InvitationPolicy::new(TTL, 0, capacity).expect("valid policy"));
        let generated = AwsLcInvitationJoinProtector::new()
            .generate_capability_invitation(START, START + TTL)
            .expect("generate test invitation");
        let issued = registry.issue_v2(generated, START).expect("initial issue");
        let a = *issued.invitation_id();
        let b = if a == [1; 16] { [2; 16] } else { [1; 16] };
        let validated = registry
            .validate_descriptor_v2(&issued.encode_canonical().expect("encode v2"), START)
            .expect("validate v2");
        Self {
            registry,
            ids: [a, b],
            descriptors: [Some(Descriptor::V2(validated)), None],
            handles: vec![],
            now: START,
        }
    }

    fn claims(&self, slot: Slot) -> CapabilityInvitationClaims {
        CapabilityInvitationClaims::new(
            self.ids[slot as usize],
            self.now,
            self.now + TTL,
            [3; 32],
            SecretCapability::new([4; 32]).expect("test capability"),
        )
        .expect("test claims")
    }

    fn step(&mut self, action: Action) -> Outcome {
        match action {
            Advance(seconds) => self.now += seconds,
            Issue(slot) => {
                let issued = self.registry.issue(
                    self.claims(slot),
                    &SigningKey::from_bytes(&[5; 32]),
                    self.now,
                )?;
                let validated = self
                    .registry
                    .validate_descriptor(&issued.encode_canonical()?, self.now)?;
                self.descriptors[slot as usize] = Some(Descriptor::V1(validated));
            }
            Remote(slot) => {
                let signed = SignedCapabilityInvitation::sign(
                    self.claims(slot),
                    &SigningKey::from_bytes(&[6; 32]),
                )?;
                let remote = self
                    .registry
                    .validate_descriptor(&signed.encode_canonical()?, self.now)
                    .expect("valid remote descriptor must pass read-only validation");
                self.registry
                    .reserve_after_admission(&remote, [1; 16], self.now)?;
            }
            Reserve(slot, request) => {
                let handle = match self.descriptors[slot as usize]
                    .as_ref()
                    .expect("issued descriptor")
                {
                    Descriptor::V1(v1) => {
                        self.registry
                            .reserve_after_admission(v1, [request; 16], self.now)?
                    }
                    Descriptor::V2(v2) => {
                        self.registry
                            .reserve_v2_after_admission(v2, [request; 16], self.now)?
                    }
                };
                self.handles.push(handle);
            }
            Release(index) => self
                .registry
                .release(self.handles.remove(index), self.now)?,
            Consume(index) => self
                .registry
                .consume_after_membership(self.handles.remove(index), self.now)?,
        }
        Ok(())
    }

    fn check(&self, model: &Model) -> TestCaseResult {
        prop_assert_eq!(
            self.registry.record_count(),
            model.records.iter().flatten().count()
        );
        for slot in [A, B] {
            let expected = model.records[slot as usize].map(|r| r.phase);
            prop_assert_eq!(
                self.registry.lifecycle(&self.ids[slot as usize]),
                expected,
                "slot {:?}",
                slot
            );
        }
        prop_assert_eq!(self.handles.len(), model.handles.len());
        for (i, handle) in self.handles.iter().enumerate() {
            prop_assert_eq!(
                self.registry.validate_reservation(handle, self.now),
                model.owner(model.handles[i]),
                "handle {}",
                i
            );
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
struct Coverage {
    actions: usize,
    full: usize,
    stale: usize,
    expired: usize,
    released: usize,
    consumed: usize,
    competing: usize,
    reused: usize,
}

fn replay(
    mut model: Model,
    actions: &[Action],
    seen: Option<&std::sync::atomic::AtomicUsize>,
    coverage: &mut Coverage,
) -> TestCaseResult {
    let mut driver = Driver::new(model.capacity);
    driver.check(&model)?;
    for (i, &action) in actions.iter().enumerate() {
        // The shrinker removes the unexecuted suffix before reducing the history.
        if let Some(counter) = seen {
            counter.store(i + 1, Ordering::SeqCst);
        }
        let expected = model.step(action);
        let actual = driver.step(action);
        // Keep the executed prefix with its failure. During shrinking the
        // runner's final candidate can differ from the last failing history.
        let check = if actual == expected {
            driver.check(&model)
        } else {
            Err(TestCaseError::fail(format!(
                "expected {expected:?}, got {actual:?}"
            )))
        };
        check.map_err(|error| {
            TestCaseError::fail(format!(
                "capacity={} history={:?}\nstep {} {action:?}: {error}",
                model.capacity,
                &actions[..=i],
                i + 1
            ))
        })?;
        coverage.actions += 1;
        match (action, actual) {
            (_, Err(Error::CapacityExceeded { .. })) => coverage.full += 1,
            (_, Err(Error::ReservationMismatch)) => coverage.stale += 1,
            (_, Err(Error::Expired { .. })) => coverage.expired += 1,
            (_, Err(Error::AlreadyReserved)) => coverage.competing += 1,
            (_, Err(Error::AlreadyConsumed)) => coverage.reused += 1,
            (Release(_), Ok(())) => coverage.released += 1,
            (Consume(_), Ok(())) => coverage.consumed += 1,
            _ => {}
        }
    }
    Ok(())
}

fn exercise(seed: u64, cases: u32, steps: usize) -> Coverage {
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
    let coverage = RefCell::new(Coverage::default());
    let result = TestRunner::new(config).run(
        &Model::sequential_strategy(1..=steps),
        |(model, actions, seen)| {
            replay(model, &actions, seen.as_deref(), &mut coverage.borrow_mut())
        },
    );
    match result {
        Err(TestError::Fail(reason, _)) => {
            panic!("seed={seed} cases={cases} steps={steps} {reason}")
        }
        Err(TestError::Abort(reason)) => panic!("seed={seed} generation aborted: {reason}"),
        Ok(()) => {}
    }
    let coverage = coverage.into_inner();
    println!("seed={seed} cases={cases} steps={steps} {coverage:?}");
    coverage
}

#[test]
fn generated_histories() {
    let coverage = exercise(0x5eed, 64, 24);
    assert!(coverage.stale > 0, "no stale ownership checks");
    assert!(coverage.full > 0, "no capacity refusals");
    assert!(coverage.expired > 0, "no expiry refusals");
    assert!(
        coverage.released > 0
            && coverage.consumed > 0
            && coverage.competing > 0
            && coverage.reused > 0,
        "incomplete lifecycle"
    );
}

#[test]
fn failed_duplicate_keeps_expired_sibling_until_successful_issue() -> TestCaseResult {
    replay(
        Model::new(2),
        &[Advance(1), Issue(B), Advance(2), Issue(B), Issue(A)],
        None,
        &mut Coverage::default(),
    )
}

#[test]
fn consumed_invitation_still_counts_toward_capacity_until_expiry() -> TestCaseResult {
    replay(
        Model::new(1),
        &[Reserve(A, 2), Consume(0), Issue(B), Advance(TTL), Issue(B)],
        None,
        &mut Coverage::default(),
    )
}

#[test]
fn stale_owner_cannot_change_a_replacement() -> TestCaseResult {
    for stale_attempt in [Release(0), Consume(0)] {
        replay(
            Model::new(1),
            &[
                Reserve(A, 1),
                Advance(TTL),
                Issue(A),
                Reserve(A, 1),
                stale_attempt,
                // The old handle moved out of the list. The new one is now at index 0.
                Consume(0),
                Reserve(A, 2),
            ],
            None,
            &mut Coverage::default(),
        )?;
    }
    Ok(())
}

#[test]
#[ignore = "extended exploration for scheduled and explicit runs"]
fn extended_histories() {
    let seed = std::env::var("INVITATION_MODEL_SEED")
        .map(|value| value.parse().expect("expected a decimal u64 seed"))
        .unwrap_or(123456);
    exercise(seed, 512, 48);
}

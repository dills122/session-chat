//! Generated sequences of capability and synthetic account sessions (#511).
//! See SEC-001, SEC-002, SEC-003 and SEC-005. The model tracks only run numbers,
//! phases and counts. Only symbolic actions and those values reach diagnostics.

#[allow(dead_code, reason = "the #484 tests use the one-shot runs")]
#[path = "support/mixed_admission.rs"]
mod mixed_admission;
#[path = "../examples/support/offline_proof.rs"]
mod offline_proof;
#[allow(
    dead_code,
    reason = "the #483 laboratory tests use the rest of this module"
)]
#[path = "support/signed_admission.rs"]
mod signed_admission;

use std::cell::RefCell;
use std::collections::HashSet;

use admission_capability::{ApprovedCapabilityAdmission, ManualApprovalDecision};
use ed25519_dalek::Signature;
use mixed_admission::{
    AccountService, Calls, CapabilityRun, Fresh, Method, MixedLab, Stop, TargetedRun,
    capability_run, targeted_run,
};
use offline_proof::{Evidence, LIFETIME, NOW, TARGET};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, RngSeed, TestCaseResult, TestError, TestRunner};
use session_crypto_mls::SessionMlsConfig;
use session_protocol::ProtectedJoinRequest;
use signed_admission::{Account, Choice, OTHER_ACCOUNT, Stopped, TARGET_ACCOUNT};

use Action::*;
use Method::{Capability, TargetedAccount};

#[derive(Clone, Copy, Debug)]
enum Action {
    /// Issuer becomes available or unavailable.
    Issuer(bool),
    /// The host's saved account, used by later invitations, is current or stale.
    Selection(bool),
    /// Starts a conversation with a fresh invitation and device.
    Begin(Method),
    /// The guest asks to join. The choice matters only for account disclosure.
    Request(Choice),
    /// The host reviews account evidence it holds.
    Review,
    Approve,
    Decline,
    /// Tries the MLS Add with the latest approval, whichever run granted it.
    Add,
    /// Restarts the host's in-memory admission state.
    Restart,
    /// Offers the previous run's request or proof to the current run.
    Replay,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Effect {
    Done,
    Stopped(Stop),
    Refused,
    /// The host had nothing to act on.
    Nothing,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Observed {
    calls: Calls,
    members: usize,
    epoch: u64,
    /// Run whose exact device the current host group added.
    added: Option<usize>,
}

// ---- Independent model ----

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    /// No request is held. The invitation can still take one.
    Open,
    /// A capability request awaits a decision, or a proof awaits review.
    Waiting,
    /// A capability decision allows one Add.
    Approved,
    /// Nothing in this run can proceed.
    Finished,
}

#[derive(Clone, Copy, Debug)]
struct Run {
    number: usize,
    method: Method,
    phase: Phase,
    /// The invitation names an account that has since changed.
    stale: bool,
    /// The host once received account evidence in this run.
    evidence: bool,
}

#[derive(Debug, Default)]
struct Model {
    issuer_down: bool,
    stale: bool,
    runs: usize,
    current: Option<Run>,
    previous: Option<Run>,
    /// Run that granted the latest unused approval.
    approval: Option<usize>,
    observed: Observed,
}

impl Model {
    fn step(&mut self, action: Action) -> Effect {
        match action {
            Issuer(up) => {
                self.issuer_down = !up;
                return Effect::Done;
            }
            Selection(current) => {
                self.stale = !current;
                return Effect::Done;
            }
            Begin(method) => {
                self.previous = self.current.take();
                self.current = Some(Run {
                    number: self.runs,
                    method,
                    phase: Phase::Open,
                    stale: self.stale,
                    evidence: false,
                });
                self.runs += 1;
                self.observed = Observed {
                    members: 1,
                    calls: self.observed.calls,
                    ..Observed::default()
                };
                return Effect::Done;
            }
            _ => {}
        }
        let Some(mut run) = self.current else {
            return Effect::Nothing;
        };
        let effect = match (run.method, action) {
            (_, Restart) => {
                // A targeted host with no request yet has nothing to lose.
                if run.method == Capability || run.phase != Phase::Open {
                    run.phase = Phase::Finished;
                }
                Effect::Done
            }
            (_, Replay) => self.replay(run),
            (Capability, Request(_)) => {
                if run.phase == Phase::Open {
                    run.phase = Phase::Waiting;
                    Effect::Done
                } else {
                    Effect::Refused
                }
            }
            (Capability, Approve | Decline) if run.phase == Phase::Waiting => {
                if matches!(action, Approve) {
                    run.phase = Phase::Approved;
                    self.approval = Some(run.number);
                } else {
                    run.phase = Phase::Open;
                }
                Effect::Done
            }
            (_, Add) => match self.approval.take() {
                None => Effect::Nothing,
                Some(number) if number == run.number && run.phase == Phase::Approved => {
                    run.phase = Phase::Finished;
                    self.observed.members = 2;
                    self.observed.epoch = 1;
                    self.observed.added = Some(number);
                    Effect::Done
                }
                Some(_) => Effect::Refused,
            },
            (TargetedAccount, Request(choice)) => self.targeted_request(&mut run, choice),
            (TargetedAccount, Review) if run.evidence => {
                self.observed.calls.review += 1;
                if run.phase == Phase::Waiting {
                    run.phase = Phase::Finished;
                    Effect::Done
                } else {
                    Effect::Refused
                }
            }
            _ => Effect::Nothing,
        };
        self.current = Some(run);
        effect
    }

    fn targeted_request(&mut self, run: &mut Run, choice: Choice) -> Effect {
        let calls = &mut self.observed.calls;
        calls.lookup += 1;
        if run.stale {
            return Effect::Stopped(Stop::StaleSelection);
        }
        if choice == Choice::Decline {
            return Effect::Stopped(Stop::Guest(Stopped::Declined));
        }
        calls.bridge += 1;
        if self.issuer_down {
            return Effect::Stopped(Stop::IssuerUnavailable);
        }
        calls.evidence += 1;
        if run.phase == Phase::Open {
            run.phase = Phase::Waiting;
            run.evidence = true;
            Effect::Done
        } else {
            Effect::Refused
        }
    }

    fn replay(&mut self, run: Run) -> Effect {
        match (self.previous, run.method) {
            (None, _) => Effect::Nothing,
            (Some(previous), TargetedAccount)
                if previous.method == TargetedAccount && !previous.evidence =>
            {
                Effect::Nothing
            }
            (Some(_), TargetedAccount) => {
                self.observed.calls.review += 1;
                Effect::Refused
            }
            (Some(_), Capability) => Effect::Refused,
        }
    }
}

// ---- Driver over the shared headless steps ----

enum Session<H: SessionMlsConfig, G: SessionMlsConfig, T: SessionMlsConfig> {
    Capability(Box<CapabilityRun<H, G>>),
    Targeted(Box<TargetedRun<T>>),
}

/// What a finished run leaves for someone to replay.
enum Leftover {
    Capability {
        request: ProtectedJoinRequest,
        invitation_signature: [u8; 64],
    },
    Targeted {
        claims: Vec<u8>,
        proof: Option<Evidence>,
    },
}

struct Driver<H: SessionMlsConfig, G: SessionMlsConfig, T: SessionMlsConfig> {
    accounts: AccountService,
    selection: Account,
    session: Option<Session<H, G, T>>,
    leftover: Option<Leftover>,
    approval: Option<Box<ApprovedCapabilityAdmission>>,
    started: Vec<Fresh>,
    begin_capability: fn() -> CapabilityRun<H, G>,
    begin_targeted: fn(&AccountService, u64) -> TargetedRun<T>,
}

fn driver() -> Driver<impl SessionMlsConfig, impl SessionMlsConfig, impl SessionMlsConfig> {
    Driver {
        accounts: MixedLab::new().accounts,
        selection: TARGET_ACCOUNT,
        session: None,
        leftover: None,
        approval: None,
        started: Vec::new(),
        begin_capability: capability_run,
        begin_targeted: targeted_run,
    }
}

const fn done(ok: bool) -> Effect {
    if ok { Effect::Done } else { Effect::Refused }
}

impl<H: SessionMlsConfig, G: SessionMlsConfig, T: SessionMlsConfig> Driver<H, G, T> {
    fn begin(&mut self, method: Method) {
        self.leftover = self.session.take().map(|session| match session {
            Session::Capability(run) => Leftover::Capability {
                invitation_signature: *run.issued.invitation().signature(),
                request: run.request,
            },
            Session::Targeted(run) => Leftover::Targeted {
                claims: run.guest.0.request.payload(TARGET, NOW, NOW + LIFETIME),
                proof: run.proof,
            },
        });
        let session = match method {
            Capability => Session::Capability(Box::new((self.begin_capability)())),
            TargetedAccount => Session::Targeted(Box::new((self.begin_targeted)(
                &self.accounts,
                self.selection.subject,
            ))),
        };
        self.started.push(match &session {
            Session::Capability(run) => run.fresh(),
            Session::Targeted(run) => run.fresh(),
        });
        self.session = Some(session);
    }

    fn step(&mut self, action: Action) -> Effect {
        match action {
            Issuer(up) => self.accounts.available = up,
            Selection(true) => self.selection = TARGET_ACCOUNT,
            Selection(false) => self.selection = OTHER_ACCOUNT,
            Begin(method) => self.begin(method),
            _ => {
                return match self.session.take() {
                    None => Effect::Nothing,
                    Some(Session::Capability(mut run)) => {
                        let effect = self.capability(&mut run, action);
                        self.session = Some(Session::Capability(run));
                        effect
                    }
                    Some(Session::Targeted(mut run)) => {
                        let effect = self.targeted(&mut run, action);
                        self.session = Some(Session::Targeted(run));
                        effect
                    }
                };
            }
        }
        Effect::Done
    }

    fn capability(&mut self, run: &mut CapabilityRun<H, G>, action: Action) -> Effect {
        match action {
            Request(_) => done(run.present()),
            Approve if run.awaits_decision() => {
                self.approval = run.decide(ManualApprovalDecision::Approve);
                done(self.approval.is_some())
            }
            Decline if run.awaits_decision() => {
                done(run.decide(ManualApprovalDecision::Reject).is_none())
            }
            Add => self.approval.take().map_or(Effect::Nothing, |approval| {
                let added = run.add(approval);
                if added {
                    // Fails unless this run's own guest can open the Welcome.
                    run.join();
                }
                done(added)
            }),
            Restart => {
                run.restart_host();
                Effect::Done
            }
            Replay => self
                .leftover
                .as_ref()
                .map_or(Effect::Nothing, |leftover| match leftover {
                    Leftover::Capability { request, .. } => done(run.opens(request)),
                    Leftover::Targeted { claims, proof } => {
                        let mut bytes = claims.clone();
                        if let Some(proof) = proof {
                            bytes.extend(proof.signature.to_bytes());
                        }
                        let invitation = run.issued.invitation();
                        let wrapped = ProtectedJoinRequest::new(
                            *invitation.invitation_id(),
                            *invitation.invitation_key_id(),
                            [7; 32],
                            bytes,
                        )
                        .expect("well-formed envelope");
                        done(run.opens(&wrapped))
                    }
                }),
            _ => Effect::Nothing,
        }
    }

    fn targeted(&mut self, run: &mut TargetedRun<T>, action: Action) -> Effect {
        match action {
            Request(choice) => match run.request(&mut self.accounts, choice) {
                Ok(()) => Effect::Done,
                Err(Stop::Host(_)) => Effect::Refused,
                Err(stop) => Effect::Stopped(stop),
            },
            Review => {
                let Some(proof) = run.proof.take() else {
                    return Effect::Nothing;
                };
                let effect = done(run.review(&mut self.accounts, &proof).is_ok());
                run.proof = Some(proof);
                effect
            }
            // There is no way to spend a capability approval here.
            Add => self
                .approval
                .take()
                .map_or(Effect::Nothing, |_| Effect::Refused),
            Restart => {
                run.restart_host();
                Effect::Done
            }
            Replay => {
                let borrowed;
                let proof = match &self.leftover {
                    None | Some(Leftover::Targeted { proof: None, .. }) => return Effect::Nothing,
                    Some(Leftover::Targeted {
                        proof: Some(proof), ..
                    }) => proof,
                    Some(Leftover::Capability {
                        invitation_signature,
                        ..
                    }) => {
                        borrowed = Evidence {
                            subject: TARGET,
                            issued: NOW,
                            expires: NOW + LIFETIME,
                            signature: Signature::from_bytes(invitation_signature),
                        };
                        &borrowed
                    }
                };
                done(run.review(&mut self.accounts, proof).is_ok())
            }
            _ => Effect::Nothing,
        }
    }

    fn observe(&mut self) -> Observed {
        let (membership, device) = match &mut self.session {
            None => {
                return Observed {
                    calls: self.accounts.calls(),
                    ..Observed::default()
                };
            }
            Some(Session::Capability(run)) => (run.membership(), run.added_device()),
            Some(Session::Targeted(run)) => (run.membership(), None),
        };
        assert!(!membership.welcome_waiting, "an unread Welcome remains");
        Observed {
            calls: self.accounts.calls(),
            members: membership.members,
            epoch: membership.epoch,
            added: device.map(|device| {
                self.started
                    .iter()
                    .position(|run| run.device == device)
                    .expect("added a known device")
            }),
        }
    }
}

// ---- Replay ----

#[derive(Debug, Default)]
struct Coverage {
    actions: usize,
    joined: usize,
    joined_after_account_stop: usize,
    reviewed: usize,
    declined: usize,
    stale: usize,
    outage: usize,
    foreign_approval: usize,
    approval_lost_in_restart: usize,
    cross_method_replay: usize,
}

fn replay(actions: &[Action], coverage: &mut Coverage) -> TestCaseResult {
    let mut model = Model::default();
    let mut driver = driver();
    let mut account_stopped = false;
    for (index, &action) in actions.iter().enumerate() {
        let approval = model.approval;
        let expected = model.step(action);
        let actual = driver.step(action);
        let observed = driver.observe();
        prop_assert!(
            actual == expected && observed == model.observed,
            "history={:?}\nstep {}: expected {expected:?} {:?}, got {actual:?} {observed:?}",
            &actions[..=index],
            index + 1,
            model.observed,
        );

        coverage.actions += 1;
        let run = model.current;
        match (action, expected) {
            (Add, Effect::Done) => {
                coverage.joined += 1;
                coverage.joined_after_account_stop += usize::from(account_stopped);
            }
            (Add, Effect::Refused) if approval == run.map(|run| run.number) => {
                coverage.approval_lost_in_restart += 1;
            }
            (Add, Effect::Refused) => coverage.foreign_approval += 1,
            (Review, Effect::Done) => coverage.reviewed += 1,
            (Request(_), Effect::Stopped(stop)) => {
                account_stopped = true;
                match stop {
                    Stop::StaleSelection => coverage.stale += 1,
                    Stop::IssuerUnavailable => coverage.outage += 1,
                    _ => coverage.declined += 1,
                }
            }
            (Replay, Effect::Refused)
                if model.previous.map(|run| run.method) != run.map(|run| run.method) =>
            {
                coverage.cross_method_replay += 1;
            }
            _ => {}
        }
    }
    let fields: [fn(&Fresh) -> &[u8]; 4] = [
        |run| &run.invitation,
        |run| &run.request,
        |run| &run.device,
        |run| &run.group,
    ];
    for field in fields {
        let distinct: HashSet<_> = driver.started.iter().map(field).collect();
        prop_assert_eq!(
            distinct.len(),
            model.runs,
            "a run reused earlier state: history={:?}",
            actions
        );
    }
    Ok(())
}

/// Mixes ordered parts of each method's normal flow with single actions, so
/// complete flows and interruptions are both common in short histories.
fn part() -> impl Strategy<Value = Vec<Action>> {
    let capability = vec![Begin(Capability), Request(Choice::Share), Approve, Add];
    let targeted = vec![Begin(TargetedAccount), Request(Choice::Share), Review];
    prop_oneof![
        2 => prop::sample::subsequence(capability, 1..=4),
        1 => prop::sample::subsequence(targeted, 1..=3),
        3 => action().prop_map(|action| vec![action]),
    ]
}

fn action() -> impl Strategy<Value = Action> {
    prop_oneof![
        any::<bool>().prop_map(Issuer),
        any::<bool>().prop_map(Selection),
        Just(Begin(Capability)),
        Just(Begin(TargetedAccount)),
        Just(Request(Choice::Share)),
        Just(Request(Choice::Decline)),
        Just(Review),
        Just(Approve),
        Just(Decline),
        Just(Add),
        Just(Restart),
        Just(Replay),
    ]
}

fn exercise(seed: u64, cases: u32, parts: usize) -> Coverage {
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
    let coverage = RefCell::new(Coverage::default());
    let result = TestRunner::new(config)
        .run(&prop::collection::vec(part(), 1..=parts), |history| {
            replay(&history.concat(), &mut coverage.borrow_mut())
        });
    match result {
        Err(TestError::Fail(reason, _)) => {
            panic!("seed={seed} cases={cases} parts={parts} {reason}")
        }
        Err(TestError::Abort(reason)) => panic!("seed={seed} generation aborted: {reason}"),
        Ok(()) => {}
    }
    let coverage = coverage.into_inner();
    println!("seed={seed} cases={cases} parts={parts} {coverage:?}");
    coverage
}

#[test]
fn generated_sequences() {
    let coverage = exercise(0x5e55, 64, 24);
    let Coverage {
        actions: _,
        joined,
        joined_after_account_stop,
        reviewed,
        declined,
        stale,
        outage,
        foreign_approval,
        approval_lost_in_restart: _, // Rare here. See the directed case.
        cross_method_replay,
    } = coverage;
    for (reached, name) in [
        (joined, "capability join"),
        (joined_after_account_stop, "join after an account stop"),
        (reviewed, "targeted review"),
        (declined, "declined disclosure"),
        (stale, "stale selection"),
        (outage, "issuer outage"),
        (foreign_approval, "approval from another run"),
        (cross_method_replay, "cross-method replay"),
    ] {
        assert!(reached > 0, "never reached: {name}");
    }
}

/// Manual exploration. Set `ADMISSION_MODEL_SEED` to a decimal seed.
#[test]
#[ignore = "extended exploration for explicit runs"]
fn extended_sequences() {
    let seed = std::env::var("ADMISSION_MODEL_SEED")
        .map(|value| value.parse().expect("expected a decimal u64 seed"))
        .unwrap_or(123_456);
    exercise(seed, 512, 48);
}

#[test]
fn capability_control_joins_with_no_account_calls() -> TestCaseResult {
    let mut coverage = Coverage::default();
    replay(
        &[
            Begin(Capability),
            Request(Choice::Share),
            Approve,
            Add,
            Request(Choice::Share),
        ],
        &mut coverage,
    )?;
    assert_eq!(coverage.joined, 1);
    Ok(())
}

#[test]
fn targeted_control_reaches_one_review() -> TestCaseResult {
    let mut coverage = Coverage::default();
    replay(
        &[
            Begin(TargetedAccount),
            Request(Choice::Share),
            Review,
            Review,
        ],
        &mut coverage,
    )?;
    assert_eq!(coverage.reviewed, 1);
    Ok(())
}

/// Minimized from `ADMISSION_MODEL_SEED=20261225`. The driver once rechecked the
/// latest selection instead of the account named by this invitation, so the
/// guest disclosed evidence that the run could never accept.
#[test]
fn a_corrected_selection_cannot_rebind_an_open_invitation() -> TestCaseResult {
    let mut coverage = Coverage::default();
    replay(
        &[
            Selection(false),
            Begin(TargetedAccount),
            Selection(true),
            Request(Choice::Share),
        ],
        &mut coverage,
    )?;
    assert_eq!(coverage.stale, 1);
    Ok(())
}

#[test]
fn a_restart_ends_an_approval_without_blocking_a_fresh_session() -> TestCaseResult {
    let mut coverage = Coverage::default();
    replay(
        &[
            Begin(Capability),
            Request(Choice::Share),
            Approve,
            Restart,
            Add,
            Request(Choice::Share),
            Begin(Capability),
            Request(Choice::Share),
            Approve,
            Add,
        ],
        &mut coverage,
    )?;
    assert_eq!((coverage.approval_lost_in_restart, coverage.joined), (1, 1));
    Ok(())
}

#[test]
fn a_refused_account_request_cannot_use_an_earlier_approval() -> TestCaseResult {
    let mut coverage = Coverage::default();
    replay(
        &[
            Begin(Capability),
            Request(Choice::Share),
            Approve,
            Begin(TargetedAccount),
            Request(Choice::Decline),
            Add,
            Replay,
            Request(Choice::Share),
            Review,
        ],
        &mut coverage,
    )?;
    assert_eq!((coverage.foreign_approval, coverage.joined), (1, 0));
    assert_eq!(coverage.reviewed, 1);
    Ok(())
}

/// Minimized from an injected fault that refused every Add after an account
/// flow had failed. The outage must not affect the fresh capability session.
#[test]
fn an_outage_then_a_fresh_capability_session_joins() -> TestCaseResult {
    let mut coverage = Coverage::default();
    replay(
        &[
            Issuer(false),
            Begin(TargetedAccount),
            Request(Choice::Share),
            Begin(Capability),
            Request(Choice::Share),
            Approve,
            Add,
        ],
        &mut coverage,
    )?;
    assert_eq!(
        (coverage.outage, coverage.joined_after_account_stop),
        (1, 1)
    );
    Ok(())
}

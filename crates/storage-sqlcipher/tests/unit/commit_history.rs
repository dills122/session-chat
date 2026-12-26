//! Stopped and reopened histories of one durable inviter commit (#509).
//!
//! Each history runs a real MLS Add through the provider callback into a real
//! SQLCipher file. Effects are read through a second keyed connection and by
//! reloading the MLS group, then compared with a small model after every step.
//! See SEC-002, SEC-006 and SEC-009.
//!
//! One tick is one second, the resolution of a stored deadline. The caller's Unix
//! time drops its fraction, so a partial second counts as a whole one.

use std::{path::Path, time::Duration};

use rusqlite::Connection;
use session_crypto_hpke::AwsLcInvitationJoinProtector;
use session_crypto_mls::{
    SessionGroupId, ValidatedKeyPackage, create_client, create_durable_client_with_storage,
    create_key_package_validator, load_durable_client_with_storage,
};
use test_private_dir::TestDatabase;

use crate::{
    AuthorizationShadowInput, InviterJoinTransaction, PersistenceFault, SqlCipherStorage,
    StoreError, VaultKey,
    commit_clock::tests::{FAR, ManualClock, NOW, approval_record, endpoint, second_connection},
};

const LIFE: Duration = Duration::from_secs(120);
const TICK: Duration = Duration::from_secs(1);
const NANO: Duration = Duration::from_nanos(1);
const YEAR: Duration = Duration::from_secs(365 * 86_400);
const GROUP_ID: [u8; 32] = [0x51; 32];
const FIRST: u8 = 0x60;
const FRESH: u8 = 0x70;

/// The deadline placed at `NOW + LIFE`. Others sit at `FAR`, except that a
/// request may never outlive its invitation.
#[derive(Clone, Copy, Debug)]
enum Deadline {
    Request,
    Invitation,
    Outbox,
}

/// What the monotonic clock does between staging and the provider callback.
#[derive(Clone, Copy, Debug)]
enum Delay {
    Elapsed(Duration),
    Regressed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Ending {
    /// The provider callback runs and its reply arrives.
    Replied,
    /// The provider callback runs but a committed reply is lost.
    ReplyLost,
    /// The process stops after staging, before the provider callback.
    StoppedBeforeCallback,
}

#[derive(Clone, Copy, Debug)]
struct History {
    deadline: Deadline,
    delay: Delay,
    ending: Ending,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Authorized,
    BeforeRetry,
    Reopened,
    Resolved,
    ResolvedAgain,
    Retried,
}

/// Synthetic faults that a useful check must notice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    None,
    /// The store never sees the delay, as if it skipped the commit-time check.
    DelayIgnored,
    /// A refusal still consumes the invitation.
    RefusalConsumesInvitation,
    /// A committed Welcome disappears while its reply is in flight.
    CommittedWelcomeLost,
}

/// Durable facts only. No identifiers, so equal histories compare equal.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Durable {
    /// Authorization states ordered by request.
    attempts: Vec<&'static str>,
    invitation: &'static str,
    /// Members of the reloaded MLS group, or `None` when no group is stored.
    members: Option<usize>,
    /// Outbox state and delivery attempts for each retained Welcome.
    welcomes: Vec<(&'static str, i64)>,
}

impl Durable {
    fn uncommitted(attempt: &'static str, invitation: &'static str) -> Self {
        Self {
            attempts: vec![attempt],
            invitation,
            members: None,
            welcomes: Vec::new(),
        }
    }

    fn committed(attempts: &[&'static str]) -> Self {
        Self {
            attempts: attempts.to_vec(),
            invitation: "consumed",
            members: Some(2),
            welcomes: vec![("pending", 0)],
        }
    }
}

impl History {
    /// Derived from the contract, without calling store decision logic. Up to a
    /// tick may be missing from the staging time, so a whole tick must remain.
    fn commits(self) -> bool {
        self.ending != Ending::StoppedBeforeCallback
            && matches!(self.delay, Delay::Elapsed(elapsed) if elapsed + TICK <= LIFE)
    }

    /// Unix time a caller would supply after the delay.
    fn later(self) -> u64 {
        match self.delay {
            Delay::Elapsed(elapsed) => NOW + elapsed.as_secs(),
            Delay::Regressed => NOW,
        }
    }

    fn expected(self, step: Step) -> Durable {
        let invitation_expired =
            matches!(self.deadline, Deadline::Invitation) && self.later() >= NOW + LIFE.as_secs();
        match step {
            Step::Authorized => Durable::uncommitted("outcome unknown", "reserved"),
            _ if self.commits() => Durable::committed(&["committed"]),
            Step::BeforeRetry | Step::Reopened => {
                Durable::uncommitted("outcome unknown", "reserved")
            }
            Step::Resolved | Step::ResolvedAgain | Step::Retried if invitation_expired => {
                Durable::uncommitted("abandoned", "unusable")
            }
            Step::Resolved | Step::ResolvedAgain => Durable::uncommitted("abandoned", "available"),
            Step::Retried => Durable::committed(&["abandoned", "committed"]),
        }
    }

    fn limit(self, deadline_applies: bool) -> u64 {
        if deadline_applies {
            NOW + LIFE.as_secs()
        } else {
            FAR
        }
    }
}

/// The public invitation record, which outlives either process.
#[derive(Clone, Copy)]
struct Invitation {
    id: [u8; 16],
    generation: [u8; 64],
    challenge: [u8; 32],
    verifier: [u8; 32],
    expires_at: u64,
}

#[derive(Clone, Copy)]
struct Request {
    marker: u8,
    key_package: [[u8; 32]; 3],
    issued_at: u64,
    expires_at: u64,
}

impl Request {
    fn new(marker: u8, issued_at: u64, expires_at: u64) -> (Self, ValidatedKeyPackage) {
        let key_package = create_client()
            .expect("guest client")
            .generate_key_package(issued_at)
            .expect("guest KeyPackage");
        let validated = create_key_package_validator()
            .validate_key_package(key_package.as_bytes(), issued_at)
            .expect("validated KeyPackage");
        let request = Self {
            marker,
            key_package: [
                *validated.key_package_reference(),
                *validated.credential_identity(),
                *validated.leaf_signature_key(),
            ],
            issued_at,
            expires_at,
        };
        (request, validated)
    }

    fn transaction_id(self) -> [u8; 16] {
        [self.marker + 1; 16]
    }

    fn fingerprint(self) -> [u8; 32] {
        [self.marker + 2; 32]
    }

    fn shadow(self, invitation: Invitation) -> AuthorizationShadowInput {
        AuthorizationShadowInput::new(
            invitation.id,
            invitation.generation,
            invitation.challenge,
            [self.marker; 16],
            [self.marker + 3; 32],
            invitation.verifier,
            self.key_package[0],
            self.key_package[1],
            self.key_package[2],
            self.fingerprint(),
            self.issued_at,
            self.expires_at,
            invitation.expires_at,
        )
        .expect("bounded request")
    }
}

/// One process lifetime: an open store with its own monotonic clock.
struct Process {
    storage: SqlCipherStorage,
    clock: ManualClock,
    protector: AwsLcInvitationJoinProtector,
}

impl Process {
    fn start(path: &Path, create: bool) -> Self {
        let key = VaultKey::new([0x83; 32]).expect("nonzero test key");
        let mut storage = if create {
            SqlCipherStorage::create(path, key)
        } else {
            SqlCipherStorage::open(path, key)
        }
        .expect("store opens");
        let clock = ManualClock::new();
        clock.control(&mut storage);
        Self {
            storage,
            clock,
            protector: AwsLcInvitationJoinProtector::new(),
        }
    }

    fn invite(&self, expires_at: u64) -> Invitation {
        let issued = self
            .storage
            .issue_capability_invitation(&self.protector, NOW, expires_at, NOW)
            .expect("invitation issued");
        let record = issued.invitation();
        Invitation {
            id: *record.invitation_id(),
            generation: *record.signature(),
            challenge: *record.join_challenge(),
            verifier: *record.inviter_verifying_key(),
            expires_at,
        }
    }

    /// Approves one request and attempts its MLS Add. Returns the attempt and
    /// whether a successful reply reached the caller. `authorized` runs before
    /// the Add. `delay` runs after staging and before the provider callback.
    #[allow(clippy::too_many_arguments)]
    fn admit(
        &self,
        invitation: Invitation,
        (request, validated): (Request, ValidatedKeyPackage),
        now: u64,
        outbox_expires_at: u64,
        ending: Ending,
        authorized: impl FnOnce(),
        delay: impl FnOnce(&ManualClock),
    ) -> ([u8; 16], bool) {
        let pending = self
            .storage
            .reserve_authorization(&self.protector, request.shadow(invitation), now)
            .expect("request reserved");
        let approved = self
            .storage
            .approve_authorization(pending, &self.protector, now)
            .expect("request approved");
        let membership = self
            .storage
            .begin_membership_authorization(
                approved,
                request.transaction_id(),
                &self.protector,
                now,
            )
            .expect("membership authorized");
        let attempt_id = *membership.attempt_id();
        authorized();

        let group_id = SessionGroupId::new(GROUP_ID).expect("group id");
        let host = load_durable_client_with_storage(
            group_id,
            self.storage.clone(),
            self.storage.clone(),
            self.storage.clone(),
        )
        .expect("host identity reloads");
        let mut group = host.create_group(group_id, now).expect("host group");
        let replied = group
            .prepare_add(validated, now)
            .expect("prepared Add")
            .apply()
            .expect("applied Add")
            .stage_and_write_to_storage(&mut group, |binding| {
                let transaction = InviterJoinTransaction::new_bound(
                    request.transaction_id(),
                    invitation.id,
                    invitation.generation,
                    [request.marker; 16],
                    request.fingerprint(),
                    GROUP_ID,
                    0,
                    1,
                    approval_record(
                        &invitation.id,
                        &[request.marker; 16],
                        &request.key_package[0],
                        request.expires_at,
                    ),
                    [request.marker + 4; 16],
                    FAR,
                    endpoint(),
                    outbox_expires_at,
                )?;
                self.storage.stage_authorized_inviter(
                    membership,
                    binding,
                    transaction,
                    now,
                    if ending == Ending::ReplyLost {
                        PersistenceFault::AfterCommit
                    } else {
                        PersistenceFault::None
                    },
                )?;
                delay(&self.clock);
                if ending == Ending::StoppedBeforeCallback {
                    return Err(StoreError::Rejected);
                }
                Ok(())
            })
            .is_ok();
        (attempt_id, replied)
    }

    /// Reads committed rows outside this store handle, then reloads the group.
    fn durable(&self, path: &Path) -> Durable {
        let rows = second_connection(path);
        let column = |sql: &str| -> Vec<i64> {
            rows.prepare(sql)
                .and_then(|mut statement| {
                    statement
                        .query_map([], |row| row.get(0))?
                        .collect::<Result<_, _>>()
                })
                .expect("durable rows")
        };
        let invitations = column("SELECT state FROM invitation_opening_contexts");
        assert_eq!(invitations.len(), 1, "one invitation");
        let groups = column("SELECT count(*) FROM mls_groups")[0];

        let group_id = SessionGroupId::new(GROUP_ID).expect("group id");
        let host = load_durable_client_with_storage(
            group_id,
            self.storage.clone(),
            self.storage.clone(),
            self.storage.clone(),
        )
        .expect("host identity reloads");
        let members = (groups > 0).then(|| {
            assert_eq!(groups, 1, "one group");
            host.load_group(group_id)
                .expect("stored group reloads")
                .member_count()
        });
        Durable {
            attempts: column("SELECT state FROM authorization_attempts ORDER BY join_request_id")
                .into_iter()
                .map(|state| match state {
                    3 => "outcome unknown",
                    4 => "committed",
                    6 => "abandoned",
                    _ => "unexpected",
                })
                .collect(),
            invitation: match invitations[0] {
                1 => "available",
                2 => "reserved",
                3 => "consumed",
                4 => "unusable",
                _ => "unexpected",
            },
            members,
            welcomes: column("SELECT outbox_state FROM inviter_joins ORDER BY transaction_id")
                .into_iter()
                .map(|state| if state == 1 { "pending" } else { "unexpected" })
                .zip(column(
                    "SELECT delivery_attempts FROM inviter_joins ORDER BY transaction_id",
                ))
                .collect(),
        }
    }

    fn resolve(&self, attempt_id: &[u8; 16], request: Request, now: u64) {
        self.storage
            .recover_authorization_outcome(
                attempt_id,
                &request.transaction_id(),
                &self.protector,
                now,
            )
            .expect("exact outcome resolves");
    }
}

fn tamper(fault: Fault, rows: &Connection) {
    let sql = match fault {
        Fault::None | Fault::DelayIgnored => return,
        Fault::RefusalConsumesInvitation => {
            "UPDATE invitation_opening_contexts SET state = 3, hpke_private_key = zeroblob(32)"
        }
        Fault::CommittedWelcomeLost => "DELETE FROM inviter_joins",
    };
    assert_eq!(rows.execute(sql, []).expect("synthetic fault"), 1);
}

/// Runs one history, comparing durable state with the model after every step.
fn check(history: History, fault: Fault) -> Vec<(Step, Durable)> {
    let database = TestDatabase::new("commit-history");
    let path = database.0.as_path();
    let mut trace = Vec::new();
    let mut observe = |process: &Process, step: Step| {
        let observed = process.durable(path);
        assert_eq!(
            observed,
            history.expected(step),
            "at {step:?} in {history:?}"
        );
        trace.push((step, observed));
    };
    let later = history.later();
    let invitation_limit = history.limit(matches!(history.deadline, Deadline::Invitation));
    let request_limit = history.limit(!matches!(history.deadline, Deadline::Outbox));
    let outbox_limit = history.limit(matches!(history.deadline, Deadline::Outbox));

    let process = Process::start(path, true);
    drop(
        create_durable_client_with_storage(
            SessionGroupId::new(GROUP_ID).expect("group id"),
            process.storage.clone(),
            process.storage.clone(),
            process.storage.clone(),
        )
        .expect("host identity stored"),
    );
    let invitation = process.invite(invitation_limit);
    let first = Request::new(FIRST, NOW, request_limit);
    let request = first.0;
    let (attempt_id, replied) = process.admit(
        invitation,
        first,
        NOW,
        outbox_limit,
        history.ending,
        || observe(&process, Step::Authorized),
        |clock| match history.delay {
            _ if fault == Fault::DelayIgnored => {}
            Delay::Elapsed(elapsed) => clock.advance(elapsed),
            Delay::Regressed => clock.rewind(TICK),
        },
    );
    tamper(fault, &second_connection(path));
    observe(&process, Step::BeforeRetry);
    assert_eq!(
        replied,
        history.commits() && history.ending == Ending::Replied,
        "reply in {history:?}"
    );

    // Stop: no handle, clock reading or staged authority survives.
    drop(process);
    let process = Process::start(path, false);
    observe(&process, Step::Reopened);
    process.resolve(&attempt_id, request, later);
    observe(&process, Step::Resolved);
    process.resolve(&attempt_id, request, later);
    observe(&process, Step::ResolvedAgain);

    // The spent request never returns. A fresh one succeeds only while the
    // invitation is still available.
    if later < request.expires_at {
        assert!(
            process
                .storage
                .reserve_authorization(&process.protector, request.shadow(invitation), later)
                .is_err(),
            "replayed request in {history:?}"
        );
    }
    if later < invitation.expires_at {
        let fresh = Request::new(FRESH, later, invitation.expires_at);
        if history.commits() {
            assert!(
                process
                    .storage
                    .reserve_authorization(&process.protector, fresh.0.shadow(invitation), later)
                    .is_err(),
                "consumed invitation in {history:?}"
            );
        } else {
            let (_, replied) = process.admit(
                invitation,
                fresh,
                later,
                FAR,
                Ending::Replied,
                || {},
                |_| {},
            );
            assert!(replied, "fresh request in {history:?}");
        }
    }
    observe(&process, Step::Retried);
    trace
}

fn durable_at(trace: &[(Step, Durable)], step: Step) -> &Durable {
    &trace
        .iter()
        .find(|(candidate, _)| *candidate == step)
        .expect("observed step")
        .1
}

/// Positive control: the same path commits when it is on time.
#[test]
fn timely_commit_stays_single_after_a_lost_reply_and_reopening() {
    let trace = check(
        History {
            deadline: Deadline::Request,
            delay: Delay::Elapsed(LIFE - TICK),
            ending: Ending::ReplyLost,
        },
        Fault::None,
    );
    for step in [Step::BeforeRetry, Step::Reopened, Step::Retried] {
        let durable = durable_at(&trace, step);
        assert_eq!(durable.members, Some(2), "{step:?}");
        assert_eq!(durable.welcomes, [("pending", 0)], "{step:?}");
        assert_eq!(durable.invitation, "consumed", "{step:?}");
    }
}

/// Regression for treating `now == expires_at` as still valid.
#[test]
fn commit_exactly_at_the_request_deadline_admits_nobody() {
    let trace = check(
        History {
            deadline: Deadline::Request,
            delay: Delay::Elapsed(LIFE),
            ending: Ending::Replied,
        },
        Fault::None,
    );
    for step in [Step::BeforeRetry, Step::Reopened, Step::ResolvedAgain] {
        let durable = durable_at(&trace, step);
        assert_eq!(durable.members, None, "{step:?}");
        assert!(durable.welcomes.is_empty(), "{step:?}");
        assert_ne!(durable.invitation, "consumed", "{step:?}");
    }
}

/// The early refusal costs one attempt. The invitation is still live, and a
/// fresh request in its last second succeeds.
#[test]
fn a_refusal_in_the_last_second_leaves_the_invitation_usable() {
    for elapsed in [LIFE - TICK + NANO, LIFE - NANO] {
        let trace = check(
            History {
                deadline: Deadline::Invitation,
                delay: Delay::Elapsed(elapsed),
                ending: Ending::Replied,
            },
            Fault::None,
        );
        for (step, attempts, invitation, members, welcomes) in [
            (
                Step::BeforeRetry,
                vec!["outcome unknown"],
                "reserved",
                None,
                0,
            ),
            (Step::Reopened, vec!["outcome unknown"], "reserved", None, 0),
            (Step::ResolvedAgain, vec!["abandoned"], "available", None, 0),
            (
                Step::Retried,
                vec!["abandoned", "committed"],
                "consumed",
                Some(2),
                1,
            ),
        ] {
            let durable = durable_at(&trace, step);
            assert_eq!(durable.attempts, attempts, "{step:?} {elapsed:?}");
            assert_eq!(durable.invitation, invitation, "{step:?} {elapsed:?}");
            assert_eq!(durable.members, members, "{step:?} {elapsed:?}");
            assert_eq!(durable.welcomes.len(), welcomes, "{step:?} {elapsed:?}");
        }
    }
}

#[test]
fn identical_histories_repeat_every_durable_effect() {
    let mut committed = 0;
    let mut refused = 0;
    for deadline in [Deadline::Request, Deadline::Invitation, Deadline::Outbox] {
        for delay in [
            Delay::Elapsed(Duration::ZERO),
            Delay::Elapsed(LIFE - TICK),
            Delay::Elapsed(LIFE - TICK + NANO),
            Delay::Elapsed(LIFE - NANO),
            Delay::Elapsed(LIFE),
            Delay::Elapsed(LIFE + TICK),
            Delay::Elapsed(YEAR),
            Delay::Regressed,
        ] {
            for ending in [
                Ending::Replied,
                Ending::ReplyLost,
                Ending::StoppedBeforeCallback,
            ] {
                let history = History {
                    deadline,
                    delay,
                    ending,
                };
                let first = check(history, Fault::None);
                assert_eq!(check(history, Fault::None), first, "{history:?}");
                if history.commits() {
                    committed += 1;
                } else {
                    refused += 1;
                }
            }
        }
    }
    assert_eq!((committed, refused), (12, 60));
}

#[test]
#[should_panic(expected = "at BeforeRetry")]
fn catches_a_store_that_ignores_the_delay() {
    check(
        History {
            deadline: Deadline::Request,
            delay: Delay::Elapsed(LIFE),
            ending: Ending::Replied,
        },
        Fault::DelayIgnored,
    );
}

#[test]
#[should_panic(expected = "at BeforeRetry")]
fn catches_a_refusal_that_consumes_the_invitation() {
    check(
        History {
            deadline: Deadline::Request,
            delay: Delay::Elapsed(LIFE),
            ending: Ending::Replied,
        },
        Fault::RefusalConsumesInvitation,
    );
}

#[test]
#[should_panic(expected = "at BeforeRetry")]
fn catches_a_committed_welcome_that_disappears() {
    check(
        History {
            deadline: Deadline::Request,
            delay: Delay::Elapsed(Duration::ZERO),
            ending: Ending::ReplyLost,
        },
        Fault::CommittedWelcomeLost,
    );
}

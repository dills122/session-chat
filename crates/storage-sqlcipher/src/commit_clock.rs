//! Elapsed-time source for the durable inviter commit.
//!
//! Callers supply Unix time only when staging. The commit advances that value
//! by measured monotonic time, so a delay before the provider callback counts
//! toward expiry even if the wall clock is set back. A reading earlier than
//! staging, or an unrepresentable result, refuses the commit.
//!
//! A partial second counts as a whole one (ADR 0023). A commit can therefore be
//! refused less than one second early, but this check never passes late when
//! staging immediately follows the caller's Unix reading. The monotonic clock
//! may pause while the system is suspended, and this module cannot detect that.
//!
//! Only unit tests in this crate can control the clock. Other builds have no
//! variant, feature or function that replaces it.

use std::time::{Duration, Instant};

use super::StoreError;

#[derive(Clone)]
pub(super) struct CommitClock {
    source: Source,
}

#[derive(Clone)]
enum Source {
    Monotonic,
    #[cfg(test)]
    Manual(tests::ManualClock),
}

/// Caller time paired with the monotonic reading taken as staging is requested.
#[derive(Clone, Copy)]
pub(super) struct StagedTime {
    unix_seconds: u64,
    read_at: Instant,
}

impl CommitClock {
    pub(super) const fn monotonic() -> Self {
        Self {
            source: Source::Monotonic,
        }
    }

    fn read(&self) -> Instant {
        match &self.source {
            Source::Monotonic => Instant::now(),
            #[cfg(test)]
            Source::Manual(clock) => clock.read(),
        }
    }

    /// Call on entry, before waiting for the store, so that wait counts.
    pub(super) fn stage(&self, now_unix_seconds: u64) -> StagedTime {
        StagedTime {
            unix_seconds: now_unix_seconds,
            read_at: self.read(),
        }
    }

    /// Returns a whole second to compare with whole-second deadlines. If it is
    /// before one, so was the time of this reading.
    pub(super) fn commit_unix_seconds(&self, staged: StagedTime) -> Result<u64, StoreError> {
        let now = self.read();
        // Compare first. On Windows, `checked_duration_since` reports a step
        // back within one counter tick as zero elapsed time.
        if now < staged.read_at {
            return Err(StoreError::Rejected);
        }
        let elapsed = now
            .checked_duration_since(staged.read_at)
            .ok_or(StoreError::Rejected)?;
        advance(staged.unix_seconds, elapsed)
    }
}

/// Rounds up because `unix_seconds` has already lost its own fraction.
fn advance(unix_seconds: u64, elapsed: Duration) -> Result<u64, StoreError> {
    elapsed
        .as_secs()
        .checked_add(u64::from(elapsed.subsec_nanos() > 0))
        .and_then(|seconds| unix_seconds.checked_add(seconds))
        .ok_or(StoreError::Rejected)
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::{Arc, Mutex, Weak, mpsc};

    use mls_rs_core::group::{GroupState, GroupStateStorage};
    use rusqlite::Connection;
    use session_crypto_hpke::AwsLcInvitationJoinProtector;
    use session_crypto_mls::{
        CommittedAdditionStorageBinding, SessionGroupId, create_client,
        create_durable_client_with_storage, create_key_package_validator,
        create_transient_client_with_storage,
    };
    use session_protocol::{DepositCapability, LocalWelcomeDepositEndpoint, OpaqueEnvelope};
    use test_private_dir::TestDatabase;
    use zeroize::Zeroizing;

    use super::*;
    use crate::{
        AuthorizationShadowInput, AuthorizationState, InvitationOpeningState, InvitationState,
        InviterJoinTransaction, PersistenceFault, SqlCipherStorage, StorageInner, VaultKey,
    };

    pub(crate) const NOW: u64 = 1_900_000_000;
    const DAY: Duration = Duration::from_secs(86_400);
    const SECOND: Duration = Duration::from_secs(1);
    const TICK: Duration = Duration::from_nanos(1);
    /// Later than every deadline under test.
    pub(crate) const FAR: u64 = NOW + 1_000 * 86_400;
    /// Staging offset, leaving room to move the manual clock backwards.
    const STAGED_OFFSET: Duration = Duration::from_secs(10);
    const TRANSACTION_ID: [u8; 16] = [0x41; 16];
    const INVITATION_ID: [u8; 16] = [0x42; 16];
    const GENERATION: [u8; 64] = [0x43; 64];
    const JOIN_REQUEST_ID: [u8; 16] = [0x44; 16];
    const FINGERPRINT: [u8; 32] = [0x45; 32];
    const GROUP_ID: [u8; 32] = [0x46; 32];
    const WELCOME_ID: [u8; 16] = [0x47; 16];

    type Probe = Box<dyn FnMut() + Send>;

    #[derive(Clone)]
    pub(crate) struct ManualClock {
        origin: Instant,
        offset: Arc<Mutex<Duration>>,
        on_read: Arc<Mutex<Option<Probe>>>,
    }

    impl ManualClock {
        pub(crate) fn new() -> Self {
            Self {
                origin: Instant::now(),
                offset: Arc::new(Mutex::new(STAGED_OFFSET)),
                on_read: Arc::new(Mutex::new(None)),
            }
        }

        pub(super) fn read(&self) -> Instant {
            // Sample first: a probe may let another thread move the clock.
            let reading = self.origin + *self.offset.lock().expect("offset");
            if let Some(probe) = self.on_read.lock().expect("probe").as_mut() {
                probe();
            }
            reading
        }

        /// Replaces the clock of a store this test opened.
        pub(crate) fn control(&self, storage: &mut SqlCipherStorage) {
            storage.commit_clock = CommitClock {
                source: Source::Manual(self.clone()),
            };
        }

        pub(crate) fn advance(&self, elapsed: Duration) {
            *self.offset.lock().expect("offset") += elapsed;
        }

        pub(crate) fn rewind(&self, elapsed: Duration) {
            *self.offset.lock().expect("offset") -= elapsed;
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Staging {
        Reserved,
        Bound,
        Authorized,
    }

    /// The one deadline a case places at `NOW + life`; the others sit at `FAR`.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Deadline {
        Outbox,
        Reservation,
        Request,
    }

    const CASES: [(Staging, Deadline); 6] = [
        (Staging::Reserved, Deadline::Outbox),
        (Staging::Reserved, Deadline::Reservation),
        (Staging::Bound, Deadline::Outbox),
        (Staging::Bound, Deadline::Reservation),
        (Staging::Authorized, Deadline::Outbox),
        (Staging::Authorized, Deadline::Request),
    ];

    /// Durable effects. All four must agree: a refusal leaves none of them.
    #[derive(Debug, Eq, PartialEq)]
    struct Effects {
        write_succeeded: bool,
        group_stored: bool,
        welcome_queued: bool,
        invitation_consumed: bool,
    }

    const COMMITTED: Effects = Effects {
        write_succeeded: true,
        group_stored: true,
        welcome_queued: true,
        invitation_consumed: true,
    };
    const REFUSED: Effects = Effects {
        write_succeeded: false,
        group_stored: false,
        welcome_queued: false,
        invitation_consumed: false,
    };

    struct Fixture {
        storage: SqlCipherStorage,
        clock: ManualClock,
        database: TestDatabase,
    }

    impl Fixture {
        fn new() -> Self {
            let database = TestDatabase::new("commit-clock");
            let clock = ManualClock::new();
            let mut storage = SqlCipherStorage::create(
                &database.0,
                VaultKey::new([0x83; 32]).expect("nonzero test key"),
            )
            .expect("storage created");
            clock.control(&mut storage);
            Self {
                storage,
                clock,
                database,
            }
        }

        /// Runs one real MLS Add. `between` runs after staging succeeds and
        /// before the provider callback reaches SQLCipher.
        fn run(
            &self,
            case: (Staging, Deadline),
            life: Duration,
            between: impl FnOnce(&Self),
        ) -> Effects {
            self.run_with(case, life, |_| {}, between)
        }

        /// As `run`, with `before` called as the last step ahead of staging.
        fn run_with(
            &self,
            (staging, deadline): (Staging, Deadline),
            life: Duration,
            before: impl FnOnce(&Self),
            between: impl FnOnce(&Self),
        ) -> Effects {
            let limit = |candidate| {
                if candidate == deadline {
                    NOW + life.as_secs()
                } else {
                    FAR
                }
            };
            let bob = create_client().expect("Bob client");
            let key_package = bob.generate_key_package(NOW).expect("Bob KeyPackage");
            let validated = create_key_package_validator()
                .validate_key_package(key_package.as_bytes(), NOW)
                .expect("validated KeyPackage");
            let group_id = SessionGroupId::new(GROUP_ID).expect("group id");

            let write_succeeded = match staging {
                Staging::Reserved => {
                    self.reserve(limit(Deadline::Reservation));
                    let alice = create_transient_client_with_storage(
                        self.storage.clone(),
                        self.storage.clone(),
                    )
                    .expect("transient Alice");
                    let mut group = alice.create_group(group_id, NOW).expect("Alice group");
                    let addition = group
                        .prepare_add(validated, NOW)
                        .expect("prepared Add")
                        .apply()
                        .expect("applied Add");
                    let welcome = OpaqueEnvelope::new(
                        WELCOME_ID,
                        FAR,
                        addition.welcome().as_bytes().to_vec(),
                    )
                    .and_then(|envelope| envelope.encode_canonical())
                    .expect("canonical Welcome");
                    let transaction = InviterJoinTransaction::new(
                        TRANSACTION_ID,
                        INVITATION_ID,
                        GENERATION,
                        JOIN_REQUEST_ID,
                        FINGERPRINT,
                        GROUP_ID,
                        0,
                        1,
                        vec![0x48; 32],
                        welcome,
                        endpoint(),
                        limit(Deadline::Outbox),
                    )
                    .expect("bounded transaction");
                    before(self);
                    self.storage
                        .stage_inviter(transaction, NOW, PersistenceFault::None)
                        .expect("transaction staged");
                    between(self);
                    group.write_transient_state_to_storage().is_ok()
                }
                Staging::Bound => {
                    self.reserve(limit(Deadline::Reservation));
                    self.durable_add(group_id, validated, |binding| {
                        before(self);
                        self.storage
                            .stage_bound_inviter(
                                binding,
                                bound(
                                    INVITATION_ID,
                                    GENERATION,
                                    vec![0x48; 32],
                                    limit(Deadline::Outbox),
                                ),
                                NOW,
                                PersistenceFault::None,
                            )
                            .expect("transaction staged");
                        between(self);
                        Ok(())
                    })
                }
                Staging::Authorized => {
                    let protector = AwsLcInvitationJoinProtector::new();
                    let issued = self
                        .storage
                        .issue_capability_invitation(&protector, NOW, FAR, NOW)
                        .expect("invitation issued");
                    let invitation = issued.invitation();
                    let shadow = AuthorizationShadowInput::new(
                        *invitation.invitation_id(),
                        *invitation.signature(),
                        *invitation.join_challenge(),
                        JOIN_REQUEST_ID,
                        [0x49; 32],
                        *invitation.inviter_verifying_key(),
                        *validated.key_package_reference(),
                        *validated.credential_identity(),
                        *validated.leaf_signature_key(),
                        FINGERPRINT,
                        NOW,
                        limit(Deadline::Request),
                        FAR,
                    )
                    .expect("authorization shadow");
                    let pending = self
                        .storage
                        .reserve_authorization(&protector, shadow, NOW)
                        .expect("authorization reserved");
                    let approved = self
                        .storage
                        .approve_authorization(pending, &protector, NOW)
                        .expect("authorization approved");
                    let membership = self
                        .storage
                        .begin_membership_authorization(approved, TRANSACTION_ID, &protector, NOW)
                        .expect("membership authorized");
                    let attempt_id = *membership.attempt_id();
                    let record = approval_record(
                        invitation.invitation_id(),
                        &JOIN_REQUEST_ID,
                        validated.key_package_reference(),
                        limit(Deadline::Request),
                    );
                    let succeeded = self.durable_add(group_id, validated, |binding| {
                        before(self);
                        self.storage
                            .stage_authorized_inviter(
                                membership,
                                binding,
                                bound(
                                    *invitation.invitation_id(),
                                    *invitation.signature(),
                                    record,
                                    limit(Deadline::Outbox),
                                ),
                                NOW,
                                PersistenceFault::None,
                            )
                            .expect("transaction staged");
                        between(self);
                        Ok(())
                    });
                    // Recovery must reach the same verdict from durable rows.
                    let recovered = self
                        .storage
                        .recover_authorization_outcome(
                            &attempt_id,
                            &TRANSACTION_ID,
                            &protector,
                            NOW,
                        )
                        .expect("exact recovery");
                    let opening = self
                        .storage
                        .invitation_opening_state(invitation.invitation_id())
                        .expect("opening state");
                    let expected = if succeeded {
                        (
                            AuthorizationState::Committed,
                            InvitationOpeningState::Consumed,
                        )
                    } else {
                        (
                            AuthorizationState::Abandoned,
                            InvitationOpeningState::Available,
                        )
                    };
                    assert_eq!((recovered, opening), (expected.0, Some(expected.1)));
                    return self.effects(succeeded, succeeded);
                }
            };
            let invitation_consumed = self
                .storage
                .invitation_state(&INVITATION_ID)
                .expect("invitation state")
                == Some(InvitationState::Consumed);
            self.effects(write_succeeded, invitation_consumed)
        }

        fn reserve(&self, expires_at: u64) {
            self.storage
                .seed_reservation(INVITATION_ID, GENERATION, JOIN_REQUEST_ID, expires_at, NOW)
                .expect("reservation stored");
        }

        fn durable_add(
            &self,
            group_id: SessionGroupId,
            validated: session_crypto_mls::ValidatedKeyPackage,
            stage: impl FnOnce(CommittedAdditionStorageBinding) -> Result<(), StoreError>,
        ) -> bool {
            let alice = create_durable_client_with_storage(
                group_id,
                self.storage.clone(),
                self.storage.clone(),
                self.storage.clone(),
            )
            .expect("durable Alice");
            let mut group = alice.create_group(group_id, NOW).expect("Alice group");
            group
                .prepare_add(validated, NOW)
                .expect("prepared Add")
                .apply()
                .expect("applied Add")
                .stage_and_write_to_storage(&mut group, stage)
                .is_ok()
        }

        fn effects(&self, write_succeeded: bool, invitation_consumed: bool) -> Effects {
            Effects {
                write_succeeded,
                group_stored: self.storage.state(&GROUP_ID).expect("group").is_some(),
                welcome_queued: self
                    .storage
                    .recover_inviter(&TRANSACTION_ID)
                    .expect("inviter recovery")
                    .is_some(),
                invitation_consumed,
            }
        }
    }

    pub(crate) fn second_connection(path: &std::path::Path) -> Connection {
        let connection = Connection::open(path).expect("second connection");
        connection
            .execute_batch(&format!("PRAGMA key = \"x'{}'\";", "83".repeat(32)))
            .expect("second connection keyed");
        connection
    }

    pub(crate) fn endpoint() -> Vec<u8> {
        LocalWelcomeDepositEndpoint::new(
            [0x4a; 16],
            [0x4b; 16],
            DepositCapability::new([0x4c; 32]).expect("deposit capability"),
            FAR,
        )
        .expect("endpoint")
        .encode_canonical()
        .expect("canonical endpoint")
    }

    /// The exact record an authorized commit must offer.
    pub(crate) fn approval_record(
        invitation_id: &[u8; 16],
        join_request_id: &[u8; 16],
        key_package_reference: &[u8; 32],
        request_expires_at: u64,
    ) -> Vec<u8> {
        [
            &[1][..],
            invitation_id,
            join_request_id,
            key_package_reference,
            &request_expires_at.to_be_bytes(),
        ]
        .concat()
    }

    fn bound(
        invitation_id: [u8; 16],
        generation: [u8; 64],
        approval_record: Vec<u8>,
        outbox_expires_at: u64,
    ) -> InviterJoinTransaction {
        InviterJoinTransaction::new_bound(
            TRANSACTION_ID,
            invitation_id,
            generation,
            JOIN_REQUEST_ID,
            FINGERPRINT,
            GROUP_ID,
            0,
            1,
            approval_record,
            WELCOME_ID,
            FAR,
            endpoint(),
            outbox_expires_at,
        )
        .expect("bounded transaction")
    }

    fn run_after(case: (Staging, Deadline), life: Duration, elapsed: Duration) -> Effects {
        Fixture::new().run(case, life, |fixture| fixture.clock.advance(elapsed))
    }

    #[test]
    fn opened_stores_use_the_real_monotonic_clock() {
        let database = TestDatabase::new("commit-clock-source");
        let key = || VaultKey::new([0x83; 32]).expect("nonzero test key");
        let created = SqlCipherStorage::create(&database.0, key()).expect("storage created");
        let reopened = SqlCipherStorage::open(&database.0, key()).expect("storage reopened");
        for storage in [created, reopened] {
            assert!(matches!(storage.commit_clock.source, Source::Monotonic));
            let before = Instant::now();
            let staged = storage.commit_clock.stage(NOW);
            assert!((before..=Instant::now()).contains(&staged.read_at));
        }
    }

    #[test]
    fn commits_only_strictly_before_each_deadline() {
        let life = Duration::from_secs(120);
        for case in CASES {
            for (elapsed, expected) in [
                (Duration::ZERO, COMMITTED),
                (life - SECOND, COMMITTED),
                (life, REFUSED),
                (life + SECOND, REFUSED),
            ] {
                assert_eq!(
                    run_after(case, life, elapsed),
                    expected,
                    "{case:?} {elapsed:?}"
                );
            }
        }
    }

    #[test]
    fn a_partial_second_that_may_reach_the_deadline_is_refused() {
        let life = Duration::from_secs(120);
        for case in CASES {
            for (elapsed, expected) in [
                (life - SECOND - TICK, COMMITTED),
                (life - SECOND, COMMITTED),
                (life - SECOND + TICK, REFUSED),
                (life - TICK, REFUSED),
            ] {
                assert_eq!(
                    run_after(case, life, elapsed),
                    expected,
                    "{case:?} {elapsed:?}"
                );
            }
        }
    }

    /// Compares with exact time in nanoseconds, including the fraction that the
    /// caller dropped from its Unix reading.
    #[test]
    fn a_commit_is_never_late_and_a_refusal_is_less_than_a_second_early() {
        let second = SECOND.as_nanos();
        let mut accepted = 0;
        let mut refused = 0;
        for life in 1..=3_u64 {
            let deadline = u128::from(life) * second;
            for whole in 0..=life {
                for offset in [0, 1, second / 2, second - 1] {
                    let elapsed = u128::from(whole) * second + offset;
                    let measured = Duration::from_nanos(elapsed.try_into().expect("bounded"));
                    let passes = advance(NOW, measured).expect("bounded") < NOW + life;
                    for dropped in [0, 1, second / 2, second - 1] {
                        let exact = elapsed + dropped;
                        if passes {
                            accepted += 1;
                            assert!(exact < deadline, "late: {life} {elapsed} {dropped}");
                        } else {
                            refused += 1;
                            assert!(exact + second > deadline, "early: {life} {elapsed}");
                        }
                    }
                }
            }
        }
        // 15 of the 36 elapsed values leave a whole second, times 4 fractions.
        assert_eq!((accepted, refused), (60, 84));
    }

    /// Without a controlled clock, any measured time spends the last second.
    #[test]
    fn the_real_clock_cannot_commit_within_the_last_second() {
        for case in CASES {
            for (life, expected) in [(SECOND, REFUSED), (DAY, COMMITTED)] {
                let mut fixture = Fixture::new();
                fixture.storage.commit_clock = CommitClock::monotonic();
                assert_eq!(fixture.run(case, life, |_| {}), expected, "{case:?}");
            }
        }
    }

    #[test]
    fn long_delays_are_decided_without_waiting() {
        let life = 30 * DAY;
        for case in CASES {
            for (elapsed, expected) in [
                (29 * DAY, COMMITTED),
                (30 * DAY, REFUSED),
                (365 * DAY, REFUSED),
            ] {
                assert_eq!(
                    run_after(case, life, elapsed),
                    expected,
                    "{case:?} {elapsed:?}"
                );
            }
        }
    }

    #[test]
    fn identical_schedules_give_identical_outcomes() {
        let life = Duration::from_secs(120);
        for elapsed in [life - SECOND, life] {
            let first = run_after(CASES[5], life, elapsed);
            for _ in 0..4 {
                assert_eq!(run_after(CASES[5], life, elapsed), first, "{elapsed:?}");
            }
        }
    }

    #[test]
    fn clock_regression_is_refused_and_cannot_be_retried_into_a_commit() {
        for case in CASES {
            let fixture = Fixture::new();
            // One nanosecond is less than a Windows counter tick.
            let effects = fixture.run(case, DAY, |fixture| fixture.clock.rewind(TICK));
            assert_eq!(effects, REFUSED, "{case:?}");

            // The refused stage is spent, so a recovered clock revives nothing.
            fixture.clock.advance(SECOND);
            assert!(
                fixture
                    .storage
                    .clone()
                    .write(
                        GroupState {
                            id: GROUP_ID.to_vec(),
                            data: Zeroizing::new(vec![0xee; 32]),
                        },
                        Vec::new(),
                        Vec::new(),
                    )
                    .is_err(),
                "{case:?}"
            );
            assert_eq!(fixture.effects(false, false), REFUSED, "{case:?}");
        }
    }

    #[test]
    fn unrepresentable_commit_time_is_rejected() {
        assert_eq!(
            advance(u64::MAX - 1, SECOND).expect("last second"),
            u64::MAX
        );
        assert_eq!(advance(u64::MAX - 1, TICK).expect("last second"), u64::MAX);
        for (unix_seconds, elapsed) in [
            (u64::MAX, SECOND),
            (u64::MAX, TICK),
            (0, Duration::MAX),
            (NOW, Duration::MAX),
        ] {
            assert!(
                matches!(advance(unix_seconds, elapsed), Err(StoreError::Rejected)),
                "{unix_seconds} {elapsed:?}"
            );
        }
    }

    /// Whether the in-process owner is free and the database accepts a writer.
    fn lock_probe(owner: Weak<Mutex<StorageInner>>, database: Connection) -> (bool, bool) {
        let owner = owner.upgrade().expect("open store");
        let owner_free = owner.try_lock().is_ok();
        let writable = database.execute_batch("BEGIN IMMEDIATE; ROLLBACK;").is_ok();
        (owner_free, writable)
    }

    #[test]
    fn staging_reads_before_the_store_mutex_and_commit_reads_under_the_write_lock() {
        for case in CASES {
            let fixture = Fixture::new();
            let reads = Arc::new(Mutex::new(Vec::new()));
            let recorded = Arc::clone(&reads);
            let owner = Arc::downgrade(&fixture.storage.inner);
            let path = fixture.database.0.clone();
            *fixture.clock.on_read.lock().expect("probe") = Some(Box::new(move || {
                let connection = second_connection(&path);
                connection
                    .busy_timeout(Duration::ZERO)
                    .expect("probe never waits");
                recorded
                    .lock()
                    .expect("reads")
                    .push(lock_probe(owner.clone(), connection));
            }));

            assert_eq!(fixture.run(case, DAY, |_| {}), COMMITTED, "{case:?}");
            assert_eq!(
                *reads.lock().expect("reads"),
                [(true, true), (false, false)],
                "{case:?}"
            );
        }
    }

    #[test]
    fn time_spent_waiting_for_the_store_before_staging_counts() {
        // No SQL lock is held here. Another user of the same open store owns
        // its mutex while the staging call waits.
        const FAILURE_BOUND: Duration = Duration::from_secs(10);
        for case in CASES {
            let life = Duration::from_secs(120);
            let fixture = Fixture::new();
            let mut holder = None;
            let effects = fixture.run_with(
                case,
                life,
                |fixture| {
                    let (reading, was_read) = mpsc::channel();
                    *fixture.clock.on_read.lock().expect("probe") = Some(Box::new(move || {
                        let _ = reading.send(());
                    }));
                    let (holding, is_held) = mpsc::channel();
                    let owner = Arc::clone(&fixture.storage.inner);
                    let clock = fixture.clock.clone();
                    holder = Some(std::thread::spawn(move || {
                        let guard = owner.lock().expect("store mutex");
                        holding.send(()).expect("staging side is waiting");
                        let read_before_wait = was_read.recv_timeout(FAILURE_BOUND).is_ok();
                        clock.advance(life - SECOND + TICK);
                        drop(guard);
                        read_before_wait
                    }));
                    is_held.recv().expect("store mutex is held");
                },
                |_| {},
            );
            let read_before_wait = holder.expect("holder").join().expect("holder finished");
            assert_eq!((read_before_wait, effects), (true, REFUSED), "{case:?}");
        }
    }

    #[test]
    fn time_spent_waiting_for_another_writer_counts() {
        for case in CASES {
            let life = Duration::from_secs(120);
            let mut contender = None;
            let fixture = Fixture::new();
            let effects = fixture.run(case, life, |fixture| {
                let connection = second_connection(&fixture.database.0);
                connection
                    .execute_batch("BEGIN IMMEDIATE;")
                    .expect("contender holds the write lock");
                let clock = fixture.clock.clone();
                // Time moves before the lock is released, so the waiting commit
                // can only ever read a time that may be expired.
                contender = Some(std::thread::spawn(move || {
                    clock.advance(life - SECOND + TICK);
                    connection
                        .execute_batch("ROLLBACK;")
                        .expect("contender releases the write lock");
                }));
            });
            contender
                .expect("contender started")
                .join()
                .expect("contender finished");
            assert_eq!(effects, REFUSED, "{case:?}");
        }
    }
}

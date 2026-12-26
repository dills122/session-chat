use std::{
    future::Future,
    path::Path,
    pin::pin,
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use rusqlite::{Connection, params};
use session_crypto_mls::{
    DurableClientIdentityStorage, SessionGroupId, create_client,
    create_durable_client_with_storage, create_key_package_validator,
    load_durable_client_with_storage,
};
use session_protocol::{DepositCapability, LocalWelcomeDepositEndpoint, OpaqueEnvelope};
use session_transport::{
    CoordinatorError, CoordinatorOutcome, CoordinatorPolicy, DispatchControl, EnvelopeTransport,
    ExactWelcomeOutboxPort, LocalMailboxPolicy, LocalMemoryWelcomeTransport,
    LocalV1DepositEndpointResolver, OutboxPortError, RetryAdvice, TransportFailure,
    TransportFailureCode, WelcomeDeliveryCoordinator, WelcomeOutboxPort,
};
use storage_sqlcipher::{
    InvitationState, InviterJoinTransaction, MAXIMUM_WELCOME_DELIVERY_ATTEMPTS, PersistenceFault,
    SqlCipherStorage, VaultKey, WelcomeOutboxState,
};

const NOW: u64 = 1_900_000_000;
const TRANSACTION_ID: [u8; 16] = [4; 16];
const INVITATION_ID: [u8; 16] = [1; 16];
const V2_LEASED_TRANSACTION_ID: [u8; 16] = [51; 16];
const V2_DELIVERED_TRANSACTION_ID: [u8; 16] = [52; 16];
const V2_EXHAUSTED_TRANSACTION_ID: [u8; 16] = [53; 16];
const V2_STORE_ID: [u8; 16] = [54; 16];
const V3_IDENTITY_GROUP_ID: [u8; 32] = [0xa1; 32];

use test_private_dir::TestDatabase;

struct TestControl {
    monotonic_now: Instant,
    wall_now_unix_seconds: u64,
}

impl DispatchControl for TestControl {
    fn monotonic_now(&self) -> Instant {
        self.monotonic_now
    }

    fn wall_now_unix_seconds(&self) -> Option<u64> {
        Some(self.wall_now_unix_seconds)
    }

    fn is_cancelled(&self) -> bool {
        false
    }
}

fn ready<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("local durable-outbox future unexpectedly pending"),
    }
}

fn vault_key() -> VaultKey {
    VaultKey::new([7; 32]).expect("nonzero test key")
}

fn canonical_endpoint(expires_at: u64) -> Vec<u8> {
    LocalWelcomeDepositEndpoint::new(
        [9; 16],
        [10; 16],
        DepositCapability::new([11; 32]).expect("deposit capability"),
        expires_at,
    )
    .expect("endpoint")
    .encode_canonical()
    .expect("canonical endpoint")
}

fn commit_real_mls_inviter(
    storage: &SqlCipherStorage,
    group_id: SessionGroupId,
    endpoint: Vec<u8>,
    envelope_id: [u8; 16],
    fault: PersistenceFault,
) -> (Vec<u8>, Result<(), ()>) {
    storage
        .seed_reservation(INVITATION_ID, [2; 64], [3; 16], NOW + 300, NOW)
        .expect("reservation stored");
    let alice = create_durable_client_with_storage(
        group_id,
        storage.clone(),
        storage.clone(),
        storage.clone(),
    )
    .expect("durable Alice client");
    let mut alice_group = alice.create_group(group_id, NOW).expect("Alice group");
    let bob = create_client().expect("Bob client");
    let bob_key_package = bob.generate_key_package(NOW).expect("Bob KeyPackage");
    let validated = create_key_package_validator()
        .validate_key_package(bob_key_package.as_bytes(), NOW)
        .expect("validated KeyPackage");
    let addition = alice_group
        .prepare_add(validated, NOW)
        .expect("prepared Add")
        .apply()
        .expect("applied Add");
    let result = addition.stage_and_write_to_storage(&mut alice_group, |binding| {
        let transaction = InviterJoinTransaction::new_bound(
            TRANSACTION_ID,
            INVITATION_ID,
            [2; 64],
            [3; 16],
            [6; 32],
            *group_id.as_bytes(),
            0,
            1,
            vec![7; 32],
            envelope_id,
            NOW + 180,
            endpoint,
            NOW + 120,
        )
        .expect("bounded transaction");
        storage.stage_bound_inviter(binding, transaction, NOW, fault)
    });
    let welcome = result
        .as_ref()
        .map(|persisted| {
            OpaqueEnvelope::new(
                envelope_id,
                NOW + 180,
                persisted.welcome().as_bytes().to_vec(),
            )
            .expect("Welcome envelope")
            .encode_canonical()
            .expect("canonical Welcome")
        })
        .unwrap_or_default();
    let result = result.map(|_| ()).map_err(|_| ());
    drop(alice_group);
    drop(alice);
    drop(bob);
    (welcome, result)
}

fn committed_store(name: &str) -> (TestDatabase, SqlCipherStorage) {
    let database = TestDatabase::new(name);
    let storage = SqlCipherStorage::create(&database.0, vault_key()).expect("storage created");
    let (_welcome, result) = commit_real_mls_inviter(
        &storage,
        SessionGroupId::new([5; 32]).expect("group id"),
        canonical_endpoint(NOW + 240),
        [8; 16],
        PersistenceFault::None,
    );
    result.expect("inviter transaction committed");
    (database, storage)
}

#[test]
fn schema_v1_fixture_migrates_atomically_to_pending_v6_work() {
    let database = TestDatabase::new("migration-v1");
    let welcome = OpaqueEnvelope::new([21; 16], NOW + 180, vec![22; 32])
        .expect("Welcome")
        .encode_canonical()
        .expect("canonical Welcome");
    let endpoint = canonical_endpoint(NOW + 240);
    create_schema_v1_fixture(&database.0, &welcome, &endpoint);

    let mut migrated = SqlCipherStorage::open(&database.0, vault_key()).expect("v1 migrates");
    assert_eq!(migrated.schema_version().expect("schema version"), 6);
    assert!(
        migrated
            .load_client_identity(&SessionGroupId::new([0x31; 32]).expect("group id"))
            .expect("identity lookup")
            .is_none()
    );
    let recovered = migrated
        .recover_inviter(&TRANSACTION_ID)
        .expect("recovery")
        .expect("committed fixture");
    assert_eq!(recovered.outbox_state, WelcomeOutboxState::Pending);
    assert_eq!(recovered.delivery_attempts, 0);
    let lease = migrated
        .lease_next(NOW, 10)
        .expect("lease transition")
        .expect("migrated work");
    migrated
        .report_failed(lease.discard_payload())
        .expect("migrated lease releases");
    drop(migrated);

    let connection = open_fixture_connection(&database.0);
    assert_eq!(
        connection
            .query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
            .expect("application schema version"),
        6
    );
    assert_eq!(
        connection
            .query_row(
                "SELECT maximum_delivery_attempts FROM inviter_joins
                 WHERE transaction_id = ?1",
                params![TRANSACTION_ID],
                |row| row.get::<_, i64>(0),
            )
            .expect("migrated attempt ceiling"),
        i64::from(MAXIMUM_WELCOME_DELIVERY_ATTEMPTS)
    );
    drop(connection);

    let reopened = SqlCipherStorage::open(&database.0, vault_key()).expect("v6 reopens");
    assert_eq!(reopened.schema_version().expect("schema version"), 6);
}

#[test]
fn frozen_schema_v2_fixture_preserves_nondefault_outbox_states_in_v6() {
    let database = TestDatabase::new("migration-v2");
    let welcome = OpaqueEnvelope::new([55; 16], NOW + 180, vec![56; 32])
        .expect("Welcome")
        .encode_canonical()
        .expect("canonical Welcome");
    create_schema_v2_fixture(&database.0, &welcome, &canonical_endpoint(NOW + 240));

    let migrated = SqlCipherStorage::open(&database.0, vault_key()).expect("v2 migrates");
    assert_eq!(migrated.schema_version().expect("schema version"), 6);
    assert!(
        migrated
            .load_client_identity(&SessionGroupId::new([0x32; 32]).expect("group id"))
            .expect("identity lookup")
            .is_none()
    );
    let leased = migrated
        .recover_inviter(&V2_LEASED_TRANSACTION_ID)
        .expect("leased recovery")
        .expect("leased fixture");
    assert_eq!(leased.outbox_state, WelcomeOutboxState::Leased);
    assert_eq!(leased.delivery_attempts, 2);
    let delivered = migrated
        .recover_inviter(&V2_DELIVERED_TRANSACTION_ID)
        .expect("delivered recovery")
        .expect("delivered fixture");
    assert_eq!(delivered.outbox_state, WelcomeOutboxState::Delivered);
    assert_eq!(delivered.delivery_attempts, 1);
    let exhausted = migrated
        .recover_inviter(&V2_EXHAUSTED_TRANSACTION_ID)
        .expect("exhausted recovery")
        .expect("exhausted fixture");
    assert_eq!(
        exhausted.outbox_state,
        WelcomeOutboxState::AttemptsExhausted
    );
    assert_eq!(exhausted.delivery_attempts, 3);
    drop(migrated);

    let connection = open_fixture_connection(&database.0);
    assert_eq!(fixture_versions(&connection), (6, 6));
    assert_eq!(fixture_store_id(&connection), V2_STORE_ID);
    assert_eq!(
        connection
            .query_row(
                "SELECT lease_generation, lease_id, lease_expires_at
                 FROM inviter_joins WHERE transaction_id = ?1",
                params![V2_LEASED_TRANSACTION_ID],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .expect("leased authority survives migration"),
        (4, vec![91_u8; 16], (NOW + 60) as i64)
    );
}

#[test]
fn frozen_schema_v3_identity_is_bound_to_its_sole_group_in_v6() {
    let database = TestDatabase::new("migration-v3-identity");
    create_schema_v3_fixture(&database.0, true);

    let migrated = SqlCipherStorage::open(&database.0, vault_key()).expect("v3 migrates");
    assert_eq!(migrated.schema_version().expect("schema version"), 6);
    let group_id = SessionGroupId::new(V3_IDENTITY_GROUP_ID).expect("group id");
    let record = migrated
        .load_client_identity(&group_id)
        .expect("bound identity lookup")
        .expect("identity retained");
    assert_eq!(record.into_storage_bytes().len(), 141);
    assert!(
        migrated
            .load_client_identity(&SessionGroupId::new([0xa2; 32]).expect("foreign group id"))
            .is_err()
    );
    let reloaded = load_durable_client_with_storage(
        group_id,
        migrated.clone(),
        migrated.clone(),
        migrated.clone(),
    )
    .expect("migrated v3 identity remains usable");
    let reloaded_group = reloaded
        .load_group(group_id)
        .expect("migrated v3 group remains usable by the retained identity");
    assert_eq!(reloaded_group.group_id(), group_id.as_bytes());
    drop(migrated);

    let connection = open_fixture_connection(&database.0);
    assert_eq!(fixture_versions(&connection), (6, 6));
    assert_eq!(
        connection
            .query_row(
                "SELECT group_id FROM mls_client_identity WHERE singleton = 1",
                [],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .expect("migrated identity group"),
        V3_IDENTITY_GROUP_ID
    );
}

#[test]
fn ambiguous_schema_v3_identity_binding_rolls_migration_back() {
    let database = TestDatabase::new("migration-v3-identity-rollback");
    create_schema_v3_fixture(&database.0, false);

    assert!(SqlCipherStorage::open(&database.0, vault_key()).is_err());
    let connection = open_fixture_connection(&database.0);
    assert_eq!(fixture_versions(&connection), (3, 3));
    assert_eq!(
        connection
            .query_row("SELECT count(*) FROM mls_client_identity", [], |row| {
                row.get::<_, i64>(0)
            })
            .expect("identity survives rollback"),
        1
    );
    assert_eq!(
        connection
            .query_row(
                "SELECT count(*) FROM sqlite_master
                 WHERE type = 'table' AND name IN (
                     'storage_metadata_v3', 'mls_client_identity_v3'
                 )",
                [],
                |row| row.get::<_, i64>(0),
            )
            .expect("temporary migration tables"),
        0
    );
}

#[test]
fn schema_v3_structural_binding_defers_malformed_group_rejection_to_mls() {
    let database = TestDatabase::new("migration-v3-malformed-group");
    create_schema_v3_fixture(&database.0, true);
    let connection = open_fixture_connection(&database.0);
    connection
        .execute(
            "UPDATE mls_groups SET state = ?1 WHERE group_id = ?2",
            params![vec![0xb3_u8; 64], V3_IDENTITY_GROUP_ID],
        )
        .expect("malformed MLS state inserted");
    drop(connection);

    let migrated = SqlCipherStorage::open(&database.0, vault_key())
        .expect("structurally unambiguous v3 state migrates");
    let group_id = SessionGroupId::new(V3_IDENTITY_GROUP_ID).expect("group id");
    let reloaded =
        load_durable_client_with_storage(group_id, migrated.clone(), migrated.clone(), migrated)
            .expect("valid identity reloads");
    assert!(reloaded.load_group(group_id).is_err());
}

#[test]
fn failed_schema_v2_migration_restores_versions_and_outbox_rows() {
    let database = TestDatabase::new("migration-v2-rollback");
    let welcome = OpaqueEnvelope::new([57; 16], NOW + 180, vec![58; 32])
        .expect("Welcome")
        .encode_canonical()
        .expect("canonical Welcome");
    create_schema_v2_fixture(&database.0, &welcome, &canonical_endpoint(NOW + 240));
    let connection = open_fixture_connection(&database.0);
    connection
        .execute_batch(
            "CREATE TABLE mls_client_identity (
                 conflicting INTEGER PRIMARY KEY
             ) STRICT;",
        )
        .expect("conflicting future table");
    drop(connection);

    assert!(SqlCipherStorage::open(&database.0, vault_key()).is_err());
    let connection = open_fixture_connection(&database.0);
    assert_eq!(fixture_versions(&connection), (2, 2));
    assert_eq!(fixture_store_id(&connection), V2_STORE_ID);
    assert_eq!(
        connection
            .query_row(
                "SELECT outbox_state FROM inviter_joins WHERE transaction_id = ?1",
                params![V2_LEASED_TRANSACTION_ID],
                |row| row.get::<_, i64>(0),
            )
            .expect("leased fixture survives rollback"),
        2
    );
    assert_eq!(
        connection
            .query_row(
                "SELECT count(*) FROM sqlite_master
                 WHERE type = 'table' AND name = 'storage_metadata_v2'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .expect("temporary metadata table lookup"),
        0
    );
}

#[test]
fn invalid_v1_delivery_material_rolls_migration_back() {
    let database = TestDatabase::new("migration-v1-invalid");
    create_schema_v1_fixture(&database.0, &[0xff], &canonical_endpoint(NOW + 240));

    assert!(SqlCipherStorage::open(&database.0, vault_key()).is_err());
    let connection = open_fixture_connection(&database.0);
    assert_eq!(
        connection
            .query_row("SELECT schema_version FROM storage_metadata", [], |row| {
                row.get::<_, i64>(0)
            })
            .expect("v1 metadata survives failed migration"),
        1
    );
}

#[test]
fn schema_metadata_and_user_version_must_match() {
    let (database, storage) = committed_store("version-mismatch");
    drop(storage);
    let connection = open_fixture_connection(&database.0);
    connection
        .execute_batch("PRAGMA user_version = 1;")
        .expect("set mismatched application version");
    drop(connection);

    assert!(SqlCipherStorage::open(&database.0, vault_key()).is_err());
}

#[test]
fn close_and_reopen_reconstructs_the_sole_owner_ledger() {
    let (database, storage) = committed_store("restart");
    drop(storage);

    let mut reopened = SqlCipherStorage::open(&database.0, vault_key()).expect("store reopens");
    let lease = reopened
        .lease_next(NOW, 10)
        .expect("lease transition")
        .expect("pending Welcome");
    reopened
        .report_accepted(lease.discard_payload(), NOW)
        .expect("acceptance retained");
    drop(reopened);

    let final_store =
        SqlCipherStorage::open(&database.0, vault_key()).expect("store reopens again");
    let recovered = final_store
        .recover_inviter(&TRANSACTION_ID)
        .expect("recovery")
        .expect("committed transaction");
    assert_eq!(recovered.outbox_state, WelcomeOutboxState::Delivered);
    assert_eq!(recovered.delivery_attempts, 1);
    assert_eq!(recovered.epoch_after, 1);
    assert_eq!(
        final_store
            .invitation_state(&INVITATION_ID)
            .expect("invitation state"),
        Some(InvitationState::Consumed)
    );
}

#[test]
fn lease_from_a_previous_open_scope_cannot_report_a_result() {
    let (database, mut first_open) = committed_store("reopen-scope");
    let pre_reopen_lease = first_open
        .lease_next(NOW, 1)
        .expect("lease transition")
        .expect("pending Welcome")
        .discard_payload();

    let mut reopened = SqlCipherStorage::open(&database.0, vault_key()).expect("second open");
    assert_eq!(
        reopened.report_failed(pre_reopen_lease),
        Err(OutboxPortError::Conflict)
    );
    let replacement = reopened
        .lease_next(NOW + 1, 1)
        .expect("expired prior scope")
        .expect("replacement lease");
    reopened
        .report_failed(replacement.discard_payload())
        .expect("replacement released");
}

#[test]
fn stale_and_foreign_store_leases_fail_closed() {
    let (_database_a, mut store_a) = committed_store("lease-a");
    let (_database_b, mut store_b) = committed_store("lease-b");
    let foreign = store_a
        .lease_next(NOW, 1)
        .expect("first lease")
        .expect("work")
        .discard_payload();
    assert_eq!(
        store_b.report_failed(foreign),
        Err(OutboxPortError::Conflict)
    );

    let replacement_after_foreign = store_a
        .lease_next(NOW + 1, 1)
        .expect("expired lease can be replaced")
        .expect("replacement work");
    store_a
        .report_failed(replacement_after_foreign.discard_payload())
        .expect("owner replacement releases");

    let (_database_c, mut store_c) = committed_store("lease-c");
    let stale = store_c
        .lease_next(NOW, 1)
        .expect("stale lease")
        .expect("work")
        .discard_payload();
    let replacement = store_c
        .lease_next(NOW + 1, 1)
        .expect("replacement lease")
        .expect("work")
        .discard_payload();
    assert_eq!(store_c.report_failed(stale), Err(OutboxPortError::Conflict));
    store_c
        .report_accepted(replacement, NOW + 1)
        .expect("replacement accepted");
}

#[test]
fn persisted_attempt_ceiling_is_not_reinterpreted_after_reopen() {
    let (database, storage) = committed_store("persisted-attempt-ceiling");
    drop(storage);
    let connection = open_fixture_connection(&database.0);
    connection
        .execute(
            "UPDATE inviter_joins SET maximum_delivery_attempts = 1
             WHERE transaction_id = ?1",
            params![TRANSACTION_ID],
        )
        .expect("narrow retained attempt ceiling");
    drop(connection);

    let mut reopened = SqlCipherStorage::open(&database.0, vault_key()).expect("store reopens");
    let lease = reopened
        .lease_next(NOW, 1)
        .expect("first lease")
        .expect("one retained attempt");
    reopened
        .report_failed(lease.discard_payload())
        .expect("attempt terminalized");
    assert!(
        reopened
            .lease_next(NOW + 1, 1)
            .expect("terminal enumeration")
            .is_none()
    );
    assert_eq!(
        reopened
            .recover_inviter(&TRANSACTION_ID)
            .expect("recovery")
            .expect("transaction")
            .outbox_state,
        WelcomeOutboxState::AttemptsExhausted
    );
}

#[test]
fn failed_attempts_terminalize_at_the_persisted_bound() {
    let (_database, mut storage) = committed_store("exhaustion");
    for attempt in 0..MAXIMUM_WELCOME_DELIVERY_ATTEMPTS {
        let lease = storage
            .lease_next(NOW + u64::from(attempt), 1)
            .expect("lease transition")
            .expect("bounded attempt");
        storage
            .report_failed(lease.discard_payload())
            .expect("failure retained");
    }
    assert!(
        storage
            .lease_next(NOW + u64::from(MAXIMUM_WELCOME_DELIVERY_ATTEMPTS), 1)
            .expect("terminal enumeration")
            .is_none()
    );
    let recovered = storage
        .recover_inviter(&TRANSACTION_ID)
        .expect("recovery")
        .expect("transaction");
    assert_eq!(
        recovered.outbox_state,
        WelcomeOutboxState::AttemptsExhausted
    );
    assert_eq!(
        recovered.delivery_attempts,
        MAXIMUM_WELCOME_DELIVERY_ATTEMPTS
    );
}

#[test]
fn expiry_terminalizes_work_and_rejects_a_late_result() {
    let (_database, mut storage) = committed_store("expiry");
    let lease = storage
        .lease_next(NOW, 10)
        .expect("lease transition")
        .expect("live work")
        .discard_payload();
    assert_eq!(
        storage.report_accepted(lease, NOW + 120),
        Err(OutboxPortError::Conflict)
    );
    assert!(
        storage
            .lease_next(NOW + 120, 1)
            .expect("expired enumeration")
            .is_none()
    );
    assert_eq!(
        storage
            .recover_inviter(&TRANSACTION_ID)
            .expect("recovery")
            .expect("transaction")
            .outbox_state,
        WelcomeOutboxState::Expired
    );
}

#[test]
fn ambiguous_prior_acceptance_retries_byte_identically_after_restart() {
    let database = TestDatabase::new("ambiguous-restart");
    let storage = SqlCipherStorage::create(&database.0, vault_key()).expect("storage created");
    let mut adapter =
        LocalMemoryWelcomeTransport::new(LocalMailboxPolicy::new(600, 1).expect("mailbox policy"))
            .expect("local adapter");
    let (endpoint, receive, _acknowledgement) = adapter
        .create_welcome_mailbox(NOW + 300, NOW)
        .expect("Welcome mailbox")
        .into_parts();
    let (welcome, result) = commit_real_mls_inviter(
        &storage,
        SessionGroupId::new([5; 32]).expect("group id"),
        endpoint.encode_canonical().expect("canonical endpoint"),
        [31; 16],
        PersistenceFault::None,
    );
    result.expect("inviter commit");

    let mut lease_owner = storage.clone();
    let _abandoned_lease = lease_owner
        .lease_next(NOW, 1)
        .expect("owner lease")
        .expect("pending Welcome")
        .discard_payload();
    let expected = OpaqueEnvelope::decode_canonical(&welcome).expect("Welcome decodes");
    let first_delivery = EnvelopeTransport::deposit(&mut adapter, &endpoint, expected, NOW)
        .expect("remote accepted before owner result");
    drop(storage);

    let mut reopened = SqlCipherStorage::open(&database.0, vault_key()).expect("store reopens");
    let coordinator = WelcomeDeliveryCoordinator::new(
        CoordinatorPolicy::new(Duration::from_secs(1), 1, 65_536).expect("coordinator policy"),
    );
    let control = TestControl {
        monotonic_now: Instant::now(),
        wall_now_unix_seconds: NOW + 1,
    };
    let mut resolver = LocalV1DepositEndpointResolver;
    assert_eq!(
        ready(coordinator.run_once(&mut reopened, &mut resolver, &mut adapter, &control))
            .expect("exact retry reconciles"),
        CoordinatorOutcome::Accepted
    );
    assert_eq!(
        adapter
            .receive(&receive, NOW + 1)
            .expect("receive")
            .expect("one logical Welcome")
            .delivery_id(),
        &first_delivery
    );
    let recovered = reopened
        .recover_inviter(&TRANSACTION_ID)
        .expect("recovery")
        .expect("transaction");
    assert_eq!(recovered.epoch_after, 1);
    assert_eq!(recovered.delivery_attempts, 2);
    assert_eq!(recovered.outbox_state, WelcomeOutboxState::Delivered);
    assert_eq!(
        reopened
            .invitation_state(&INVITATION_ID)
            .expect("invitation state"),
        Some(InvitationState::Consumed)
    );
}

/// Reaches its deadline while the lease commits. The first two readings set the
/// deadline and check it before the lease.
struct SlowLease {
    start: Instant,
    limit: Duration,
    readings: AtomicUsize,
}

impl DispatchControl for SlowLease {
    fn monotonic_now(&self) -> Instant {
        match self.readings.fetch_add(1, SeqCst) {
            0 | 1 => self.start,
            _ => self.start + self.limit,
        }
    }

    fn wall_now_unix_seconds(&self) -> Option<u64> {
        Some(NOW)
    }

    fn is_cancelled(&self) -> bool {
        false
    }
}

#[test]
fn a_lease_that_outlasts_its_deadline_deposits_nothing_and_stays_deliverable() {
    let database = TestDatabase::new("slow-lease");
    let mut storage = SqlCipherStorage::create(&database.0, vault_key()).expect("storage created");
    let mut adapter =
        LocalMemoryWelcomeTransport::new(LocalMailboxPolicy::new(600, 1).expect("mailbox policy"))
            .expect("local adapter");
    let (endpoint, receive, _acknowledgement) = adapter
        .create_welcome_mailbox(NOW + 300, NOW)
        .expect("Welcome mailbox")
        .into_parts();
    let (_welcome, result) = commit_real_mls_inviter(
        &storage,
        SessionGroupId::new([5; 32]).expect("group id"),
        endpoint.encode_canonical().expect("canonical endpoint"),
        [31; 16],
        PersistenceFault::None,
    );
    result.expect("inviter commit");

    let limit = Duration::from_secs(1);
    let coordinator = WelcomeDeliveryCoordinator::new(
        CoordinatorPolicy::new(limit, 30, 65_536).expect("coordinator policy"),
    );
    let mut resolver = LocalV1DepositEndpointResolver;
    let late = SlowLease {
        start: Instant::now(),
        limit,
        readings: AtomicUsize::new(0),
    };
    assert_eq!(
        ready(coordinator.run_once(&mut storage, &mut resolver, &mut adapter, &late)),
        Err(CoordinatorError::Transport(TransportFailure::new(
            TransportFailureCode::DeadlineExceeded,
            RetryAdvice::Never,
        )))
    );
    assert!(adapter.receive(&receive, NOW).expect("receive").is_none());
    let outbox = |storage: &SqlCipherStorage| {
        let recovery = storage
            .recover_inviter(&TRANSACTION_ID)
            .expect("recovery")
            .expect("transaction");
        (recovery.outbox_state, recovery.delivery_attempts)
    };
    // The attempt was spent, so the lease did commit before the deadline check.
    assert_eq!(outbox(&storage), (WelcomeOutboxState::Pending, 1));

    drop(storage);
    let mut reopened = SqlCipherStorage::open(&database.0, vault_key()).expect("store reopens");
    let on_time = TestControl {
        monotonic_now: Instant::now(),
        wall_now_unix_seconds: NOW,
    };
    assert_eq!(
        ready(coordinator.run_once(&mut reopened, &mut resolver, &mut adapter, &on_time)),
        Ok(CoordinatorOutcome::Accepted)
    );
    assert_eq!(outbox(&reopened), (WelcomeOutboxState::Delivered, 2));
    assert!(adapter.receive(&receive, NOW).expect("receive").is_some());
}

#[test]
fn rolled_back_membership_exposes_no_outbox_work() {
    let database = TestDatabase::new("atomic-invisibility");
    let mut storage = SqlCipherStorage::create(&database.0, vault_key()).expect("storage created");
    let (_welcome, result) = commit_real_mls_inviter(
        &storage,
        SessionGroupId::new([5; 32]).expect("group id"),
        canonical_endpoint(NOW + 240),
        [41; 16],
        PersistenceFault::BeforeCommit,
    );
    assert!(result.is_err());
    assert!(
        storage
            .lease_next(NOW, 10)
            .expect("owner enumeration")
            .is_none()
    );
    assert!(
        storage
            .recover_inviter(&TRANSACTION_ID)
            .expect("recovery")
            .is_none()
    );
    assert_eq!(
        storage
            .invitation_state(&INVITATION_ID)
            .expect("invitation state"),
        Some(InvitationState::Reserved)
    );
}

fn create_schema_v1_fixture(path: &Path, welcome: &[u8], endpoint: &[u8]) {
    let connection = open_fixture_connection(path);
    connection
        .execute_batch(include_str!("fixtures/schema-v1.sql"))
        .expect("schema v1 fixture");
    connection
        .execute(
            "INSERT INTO reservations(invitation_id, generation, join_request_id, expires_at, state)
             VALUES (?1, ?2, ?3, ?4, 2)",
            params![
                INVITATION_ID,
                [2_u8; 64],
                [3_u8; 16],
                (NOW + 300) as i64
            ],
        )
        .expect("consumed reservation fixture");
    connection
        .execute(
            "INSERT INTO mls_groups(group_id, state) VALUES (?1, ?2)",
            params![[5_u8; 32], vec![42_u8; 64]],
        )
        .expect("MLS fixture");
    connection
        .execute(
            "INSERT INTO inviter_joins(
                 transaction_id, invitation_id, generation, join_request_id,
                 request_fingerprint, group_id, epoch_before, epoch_after,
                 approval_record, welcome, endpoint, outbox_expires_at, outbox_state
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 1, ?7, ?8, ?9, ?10, 1)",
            params![
                TRANSACTION_ID,
                INVITATION_ID,
                [2_u8; 64],
                [3_u8; 16],
                [6_u8; 32],
                [5_u8; 32],
                vec![7_u8; 32],
                welcome,
                endpoint,
                (NOW + 120) as i64,
            ],
        )
        .expect("inviter fixture");
}

fn create_schema_v2_fixture(path: &Path, welcome: &[u8], endpoint: &[u8]) {
    let connection = open_fixture_connection(path);
    connection
        .execute_batch(include_str!("fixtures/schema-v2.sql"))
        .expect("frozen schema v2 fixture");
    let rows = [
        (
            V2_LEASED_TRANSACTION_ID,
            [61_u8; 16],
            [71_u8; 16],
            [81_u8; 32],
            2_i64,
            2_i64,
            5_i64,
            4_i64,
            Some([91_u8; 16]),
            Some((NOW + 60) as i64),
        ),
        (
            V2_DELIVERED_TRANSACTION_ID,
            [62_u8; 16],
            [72_u8; 16],
            [82_u8; 32],
            3_i64,
            1_i64,
            5_i64,
            1_i64,
            None,
            None,
        ),
        (
            V2_EXHAUSTED_TRANSACTION_ID,
            [63_u8; 16],
            [73_u8; 16],
            [83_u8; 32],
            4_i64,
            3_i64,
            3_i64,
            3_i64,
            None,
            None,
        ),
    ];
    for (
        transaction_id,
        invitation_id,
        join_request_id,
        group_id,
        outbox_state,
        delivery_attempts,
        maximum_delivery_attempts,
        lease_generation,
        lease_id,
        lease_expires_at,
    ) in rows
    {
        connection
            .execute(
                "INSERT INTO reservations(
                     invitation_id, generation, join_request_id, expires_at, state
                 ) VALUES (?1, ?2, ?3, ?4, 2)",
                params![
                    invitation_id,
                    [2_u8; 64],
                    join_request_id,
                    (NOW + 300) as i64
                ],
            )
            .expect("v2 consumed reservation fixture");
        connection
            .execute(
                "INSERT INTO inviter_joins(
                     transaction_id, invitation_id, generation, join_request_id,
                     request_fingerprint, group_id, epoch_before, epoch_after,
                     approval_record, welcome, endpoint, outbox_expires_at,
                     outbox_state, delivery_attempts, maximum_delivery_attempts,
                     lease_generation, lease_id, lease_expires_at
                 ) VALUES (
                     ?1, ?2, ?3, ?4, ?5, ?6, 0, 1, ?7, ?8, ?9, ?10,
                     ?11, ?12, ?13, ?14, ?15, ?16
                 )",
                params![
                    transaction_id,
                    invitation_id,
                    [2_u8; 64],
                    join_request_id,
                    [6_u8; 32],
                    group_id,
                    vec![7_u8; 32],
                    welcome,
                    endpoint,
                    (NOW + 120) as i64,
                    outbox_state,
                    delivery_attempts,
                    maximum_delivery_attempts,
                    lease_generation,
                    lease_id,
                    lease_expires_at,
                ],
            )
            .expect("v2 inviter fixture");
    }
}

fn create_schema_v3_fixture(path: &Path, include_group: bool) {
    let source_database = TestDatabase::new("semantic-v5-source");
    let source_storage =
        SqlCipherStorage::create(&source_database.0, vault_key()).expect("semantic source created");
    let group_id = SessionGroupId::new(V3_IDENTITY_GROUP_ID).expect("v3 group id");
    let (_welcome, result) = commit_real_mls_inviter(
        &source_storage,
        group_id,
        canonical_endpoint(NOW + 240),
        [0xb0; 16],
        PersistenceFault::None,
    );
    result.expect("semantic source committed");
    drop(source_storage);
    let source_connection = open_fixture_connection(&source_database.0);
    let group_state = source_connection
        .query_row(
            "SELECT state FROM mls_groups WHERE group_id = ?1",
            params![V3_IDENTITY_GROUP_ID],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .expect("semantic v3 group state");
    let identity_record = source_connection
        .query_row(
            "SELECT identity_record FROM mls_client_identity WHERE singleton = 1",
            [],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .expect("semantic v3 identity record");
    drop(source_connection);

    let welcome = OpaqueEnvelope::new([0xb1; 16], NOW + 180, vec![0xb2; 32])
        .expect("Welcome")
        .encode_canonical()
        .expect("canonical Welcome");
    create_schema_v2_fixture(path, &welcome, &canonical_endpoint(NOW + 240));
    let connection = open_fixture_connection(path);
    connection
        .execute_batch(include_str!("fixtures/schema-v3-upgrade.sql"))
        .expect("frozen schema v3 upgrade");
    if include_group {
        connection
            .execute(
                "INSERT INTO mls_groups(group_id, state) VALUES (?1, ?2)",
                params![V3_IDENTITY_GROUP_ID, group_state],
            )
            .expect("sole v3 MLS group");
    }
    connection
        .execute(
            "INSERT INTO mls_client_identity(singleton, identity_record) VALUES (1, ?1)",
            params![identity_record],
        )
        .expect("v3 identity fixture");
}

fn fixture_versions(connection: &Connection) -> (i64, i64) {
    (
        connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .expect("application schema version"),
        connection
            .query_row("SELECT schema_version FROM storage_metadata", [], |row| {
                row.get(0)
            })
            .expect("metadata schema version"),
    )
}

fn fixture_store_id(connection: &Connection) -> [u8; 16] {
    connection
        .query_row("SELECT store_id FROM storage_metadata", [], |row| {
            row.get::<_, Vec<u8>>(0)
        })
        .expect("store identity")
        .try_into()
        .expect("exact store identity")
}

fn open_fixture_connection(path: &Path) -> Connection {
    let connection = Connection::open(path).expect("fixture database");
    connection
        .execute_batch(
            "PRAGMA key = \"x'0707070707070707070707070707070707070707070707070707070707070707'\";",
        )
        .expect("fixture key");
    connection
}

/// Sorts before `TRANSACTION_ID`, so an unnamed lease would take it first.
const NEIGHBOUR_ID: [u8; 16] = [2; 16];

/// Copies the committed row under other IDs. One store holds one client
/// identity, so a second real commit is not possible here.
fn two_pending(name: &str) -> (TestDatabase, SqlCipherStorage) {
    let (database, storage) = committed_store(name);
    drop(storage);
    let connection = open_fixture_connection(&database.0);
    connection
        .execute(
            "INSERT INTO reservations
             SELECT ?1, generation, ?1, expires_at, state FROM reservations",
            params![NEIGHBOUR_ID],
        )
        .expect("second reservation");
    connection
        .execute(
            "INSERT INTO inviter_joins
             SELECT ?1, ?1, generation, ?1, request_fingerprint, group_id, epoch_before,
                    epoch_after, approval_record, welcome, endpoint, outbox_expires_at,
                    outbox_state, delivery_attempts, maximum_delivery_attempts,
                    lease_generation, lease_id, lease_expires_at
             FROM inviter_joins",
            params![NEIGHBOUR_ID],
        )
        .expect("second pending Welcome");
    drop(connection);
    let storage = SqlCipherStorage::open(&database.0, vault_key()).expect("store reopens");
    (database, storage)
}

fn outbox(storage: &SqlCipherStorage, transaction_id: &[u8; 16]) -> (WelcomeOutboxState, u32) {
    let view = storage
        .recover_inviter(transaction_id)
        .expect("recovery")
        .expect("committed transaction");
    (view.outbox_state, view.delivery_attempts)
}

#[test]
fn an_exact_lease_spends_only_the_named_budget_across_reopen() {
    let (database, mut storage) = two_pending("exact-lease");
    let untouched = (WelcomeOutboxState::Pending, 0);
    assert!(matches!(
        storage.lease_exact(&[0x99; 16], NOW, 1),
        Err(OutboxPortError::Conflict)
    ));
    assert!(matches!(
        storage.lease_exact(&TRANSACTION_ID, NOW, 0),
        Err(OutboxPortError::Conflict)
    ));
    assert_eq!(outbox(&storage, &TRANSACTION_ID), untouched);

    for attempt in 0..MAXIMUM_WELCOME_DELIVERY_ATTEMPTS {
        let now = NOW + u64::from(attempt);
        let lease = storage
            .lease_exact(&TRANSACTION_ID, now, 1)
            .expect("lease transition")
            .expect("named Welcome");
        // Held or spent, the named item never yields the other one instead.
        let held = storage.lease_exact(&TRANSACTION_ID, now, 1);
        assert!(held.expect("still leased").is_none());
        storage
            .report_failed(lease.discard_payload())
            .expect("failure retained");
        drop(storage);
        storage = SqlCipherStorage::open(&database.0, vault_key()).expect("store reopens");
        assert_eq!(outbox(&storage, &NEIGHBOUR_ID), untouched);
    }
    let later = NOW + 10;
    let spent = storage.lease_exact(&TRANSACTION_ID, later, 1);
    assert!(spent.expect("terminal state").is_none());
    assert_eq!(
        outbox(&storage, &TRANSACTION_ID),
        (
            WelcomeOutboxState::AttemptsExhausted,
            MAXIMUM_WELCOME_DELIVERY_ATTEMPTS
        )
    );
    assert_eq!(outbox(&storage, &NEIGHBOUR_ID), untouched);

    // The unnamed lease still takes the first eligible Welcome.
    let first = storage.lease_next(later, 1).expect("lease").expect("work");
    storage
        .report_accepted(first.discard_payload(), later)
        .expect("acceptance retained");
    assert_eq!(
        outbox(&storage, &NEIGHBOUR_ID),
        (WelcomeOutboxState::Delivered, 1)
    );
}

#[test]
fn an_exact_lease_settles_expiry_for_the_named_transaction_only() {
    let (_database, mut storage) = two_pending("exact-expiry");
    let expired = NOW + 120;
    let lease = storage.lease_exact(&TRANSACTION_ID, expired, 1);
    assert!(lease.expect("terminal state").is_none());
    assert_eq!(
        outbox(&storage, &TRANSACTION_ID),
        (WelcomeOutboxState::Expired, 0)
    );
    assert_eq!(
        outbox(&storage, &NEIGHBOUR_ID),
        (WelcomeOutboxState::Pending, 0)
    );
    assert!(storage.lease_next(expired, 1).expect("sweep").is_none());
    assert_eq!(
        outbox(&storage, &NEIGHBOUR_ID),
        (WelcomeOutboxState::Expired, 0)
    );
}

#[test]
fn an_exact_lease_does_not_settle_another_transactions_lost_attempt() {
    let (_database, mut storage) = two_pending("exact-lost-attempt");
    for attempt in 0..MAXIMUM_WELCOME_DELIVERY_ATTEMPTS {
        let now = NOW + u64::from(attempt);
        let _lost_result = storage
            .lease_exact(&NEIGHBOUR_ID, now, 1)
            .expect("lease transition")
            .expect("neighbour Welcome");
    }
    let spent = MAXIMUM_WELCOME_DELIVERY_ATTEMPTS;
    let later = NOW + 10;
    let lease = storage.lease_exact(&TRANSACTION_ID, later, 1);
    assert!(lease.expect("lease transition").is_some());
    assert_eq!(
        outbox(&storage, &NEIGHBOUR_ID),
        (WelcomeOutboxState::Leased, spent)
    );
    assert!(storage.lease_next(later, 1).expect("sweep").is_none());
    assert_eq!(
        outbox(&storage, &NEIGHBOUR_ID),
        (WelcomeOutboxState::AttemptsExhausted, spent)
    );
}

/// The outbox expires at `NOW + 120`. A ten-second lease last fits at equality.
#[test]
fn an_exact_lease_that_cannot_fit_before_expiry_keeps_its_attempts() {
    let (_database, mut storage) = two_pending("exact-lease-fit");
    let untouched = (WelcomeOutboxState::Pending, 0);
    for now in NOW + 111..NOW + 120 {
        let late = storage.lease_exact(&TRANSACTION_ID, now, 10);
        assert!(late.expect("lease transition").is_none());
        assert_eq!(outbox(&storage, &TRANSACTION_ID), untouched);
    }
    for (attempts, now) in [(1, NOW + 109), (2, NOW + 110)] {
        let lease = storage
            .lease_exact(&TRANSACTION_ID, now, 10)
            .expect("lease transition")
            .expect("whole lease fits");
        let leased = (WelcomeOutboxState::Leased, attempts);
        assert_eq!(outbox(&storage, &TRANSACTION_ID), leased);
        storage
            .report_failed(lease.discard_payload())
            .expect("failure retained");
    }

    // Asking again too late never takes a live lease away.
    let live = storage
        .lease_exact(&TRANSACTION_ID, NOW + 110, 10)
        .expect("lease transition")
        .expect("last attempt");
    let late = storage.lease_exact(&TRANSACTION_ID, NOW + 111, 10);
    assert!(late.expect("lease transition").is_none());
    storage
        .report_accepted(live.discard_payload(), NOW + 119)
        .expect("live lease settles");
    assert_eq!(outbox(&storage, &NEIGHBOUR_ID), untouched);
}

/// SQLite holds signed times, so this owner's range ends at `i64::MAX`.
#[test]
fn an_exact_lease_with_no_representable_end_is_an_error_not_idle() {
    const LAST: u64 = i64::MAX as u64;
    let (_database, mut storage) = two_pending("exact-lease-range");
    let untouched = (WelcomeOutboxState::Pending, 0);
    for (now, length) in [
        (u64::MAX, 1),
        (u64::MAX - 9, 10),
        (LAST + 1, 1),
        (LAST - 9, 10),
    ] {
        assert!(matches!(
            storage.lease_exact(&TRANSACTION_ID, now, length),
            Err(OutboxPortError::Conflict)
        ));
        assert_eq!(outbox(&storage, &TRANSACTION_ID), untouched);
    }
    // The last representable end is only too late.
    assert!(matches!(
        storage.lease_exact(&TRANSACTION_ID, LAST - 10, 10),
        Ok(None)
    ));
    assert_eq!(
        outbox(&storage, &TRANSACTION_ID),
        (WelcomeOutboxState::Expired, 0)
    );
    assert_eq!(outbox(&storage, &NEIGHBOUR_ID), untouched);
}

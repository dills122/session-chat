//! SEC-002 and SEC-006. An authorized commit stores only the approval record
//! derived from its own authorization row.
//!
//! Every case runs a real MLS Add through the provider callback into a real
//! SQLCipher file. A second keyed connection reads every table before and after
//! a refusal. Restart is the store being closed and opened in this process.

#[path = "approval_record/histories.rs"]
mod histories;
#[path = "approval_record/host.rs"]
mod host;

use std::{path::Path, sync::mpsc};

use host::{
    COMMITTED, CONTRADICTIONS, GROUP, Guest, Host, NOW, RECORD_BYTES, REFUSED_AT_COMMIT,
    REFUSED_AT_STAGING, Reply, Request, connect, edit, endpoint, rows, stored_record,
};
use mls_rs_core::group::{GroupState, GroupStateStorage};
use rusqlite::params;
use session_protocol::OpaqueEnvelope;
use session_transport::WelcomeOutboxPort;
use storage_sqlcipher::{
    AuthorizationState, InvitationOpeningState, InvitationState, InviterJoinTransaction,
    PersistenceFault, StoreError, WelcomeOutboxState,
};
use test_private_dir::TestDatabase;
use zeroize::Zeroizing;

const REQUEST_EXPIRES_AT: u64 = NOW + 120;

fn assert_committed_once(host: &Host, path: &Path, attempt: &[u8; 16], request: &Request) {
    assert_eq!(
        host.storage.recover_authorization_outcome(
            attempt,
            &request.transaction,
            &host.protector,
            NOW + 1
        ),
        Ok(AuthorizationState::Committed)
    );
    assert_eq!(
        host.storage
            .invitation_opening_state(&request.invitation.id),
        Ok(Some(InvitationOpeningState::Consumed))
    );
    assert_eq!(
        host.storage.invitation_state(&request.invitation.id),
        Ok(Some(InvitationState::Consumed))
    );
    assert_eq!(host.members(path), Some(2));
    assert!(stored_record(path, &request.transaction) == request.record());
}

/// Offers one record for an otherwise exact Add and requires a refusal that
/// leaves every table alone. Then the attempt resolves, its request stays
/// spent, and a fresh request with its own exact record still commits.
fn refuse(name: &str, record: impl FnOnce(&Request) -> Vec<u8>) {
    let database = TestDatabase::new("approval-record-refused");
    let path = database.0.as_path();
    let host = Host::create(path);
    let guest = Guest::new(host.invite(), 1, NOW, REQUEST_EXPIRES_AT);
    let request = guest.request;
    let record = record(&request);
    assert!(record != request.record(), "{name} is not a mismatch");
    let membership = host.authorize(&request);
    let attempt = *membership.attempt_id();
    let before = rows(path);

    let reply = host.add(
        guest,
        &record,
        PersistenceFault::None,
        Some(membership),
        || {},
    );
    assert_eq!(reply, REFUSED_AT_STAGING, "{name}");
    assert!(rows(path) == before, "{name} changed durable state");

    drop(host);
    let host = Host::open(path).expect("refused store reopens");
    assert_eq!(
        host.storage.recover_authorization_outcome(
            &attempt,
            &request.transaction,
            &host.protector,
            NOW + 1
        ),
        Ok(AuthorizationState::Abandoned),
        "{name}"
    );
    assert_eq!(host.members(path), None, "{name}");
    assert!(matches!(
        host.storage
            .reserve_authorization(&host.protector, request.shadow(), NOW + 1),
        Err(StoreError::Replay)
    ));
    let fresh = Guest::new(request.invitation, 2, NOW, REQUEST_EXPIRES_AT);
    let (request, membership) = (fresh.request, host.authorize(&fresh.request));
    let attempt = *membership.attempt_id();
    let record = request.record();
    assert_eq!(
        host.add(
            fresh,
            &record,
            PersistenceFault::None,
            Some(membership),
            || {}
        ),
        COMMITTED,
        "{name}"
    );
    assert_committed_once(&host, path, &attempt, &request);
}

/// Positive control, with a lost reply. One commit survives reopening.
#[test]
fn the_exact_record_commits_once_and_survives_reopening() {
    for (fault, written) in [
        (PersistenceFault::None, true),
        (PersistenceFault::AfterCommit, false),
    ] {
        let database = TestDatabase::new("approval-record-exact");
        let path = database.0.as_path();
        let host = Host::create(path);
        let guest = Guest::new(host.invite(), 1, NOW, REQUEST_EXPIRES_AT);
        let request = guest.request;
        let membership = host.authorize(&request);
        let attempt = *membership.attempt_id();
        assert_eq!(
            host.add(guest, &request.record(), fault, Some(membership), || {}),
            Reply {
                staged: Ok(()),
                written
            }
        );
        assert_committed_once(&host, path, &attempt, &request);
        let committed = rows(path);

        drop(host);
        let mut host = Host::open(path).expect("committed store reopens");
        assert_committed_once(&host, path, &attempt, &request);
        assert!(rows(path) == committed, "reopening changed a commit");
        assert!(host.storage.lease_next(NOW + 1, 30).unwrap().is_some());
        let recovered = host.storage.recover_inviter(&request.transaction).unwrap();
        let recovered = recovered.expect("one result");
        assert_eq!(recovered.outbox_state, WelcomeOutboxState::Leased);
        assert_eq!((recovered.epoch_after, recovered.delivery_attempts), (1, 1));
    }
}

#[test]
fn a_known_failure_after_an_exact_record_writes_nothing() {
    let database = TestDatabase::new("approval-record-known-failure");
    let path = database.0.as_path();
    let host = Host::create(path);
    let guest = Guest::new(host.invite(), 1, NOW, REQUEST_EXPIRES_AT);
    let request = guest.request;
    let membership = host.authorize(&request);
    let before = rows(path);
    assert_eq!(
        host.add(
            guest,
            &request.record(),
            PersistenceFault::BeforeCommit,
            Some(membership),
            || {}
        ),
        REFUSED_AT_COMMIT
    );
    assert!(rows(path) == before);
}

#[test]
fn one_changed_bit_in_any_byte_is_refused() {
    for index in 0..RECORD_BYTES {
        refuse(&format!("byte {index}"), |request| {
            let mut record = request.record();
            record[index] ^= 1 << (index % 8);
            record.to_vec()
        });
    }
}

#[test]
fn unknown_and_malformed_records_are_refused() {
    let edited = |edit: fn(&mut Vec<u8>)| {
        move |request: &Request| {
            let mut record = request.record().to_vec();
            edit(&mut record);
            record
        }
    };
    refuse("method 0", edited(|record| record[0] = 0));
    refuse("method 2", edited(|record| record[0] = 2));
    refuse("method 255", edited(|record| record[0] = 255));
    refuse("72 bytes", edited(|record| record.truncate(72)));
    refuse("74 bytes", edited(|record| record.push(0)));
    refuse("no method", edited(|record| *record = record.split_off(1)));
    refuse("method only", edited(|record| record.truncate(1)));
    refuse("4096 bytes", edited(|record| record.resize(4096, 0)));
    refuse(
        "two records",
        edited(|record| record.extend(record.clone())),
    );
    refuse("zeros", edited(|record| record.fill(0)));
    refuse("opaque marker", |_| b"approved".to_vec());
    refuse(
        "little-endian expiry",
        edited(|record| record[65..].reverse()),
    );
    refuse(
        "IDs swapped",
        edited(|record| record[1..33].rotate_left(16)),
    );
}

#[test]
fn an_empty_record_cannot_be_offered() {
    assert!(matches!(
        InviterJoinTransaction::new_bound(
            [1; 16],
            [2; 16],
            [3; 64],
            [4; 16],
            [5; 32],
            GROUP,
            0,
            1,
            Vec::new(),
            [6; 16],
            NOW + 90,
            endpoint(NOW + 90),
            NOW + 90,
        ),
        Err(StoreError::Rejected)
    ));
}

#[test]
fn a_nearby_time_is_refused() {
    for (name, expires_at) in [
        ("one second early", REQUEST_EXPIRES_AT - 1),
        ("one second late", REQUEST_EXPIRES_AT + 1),
        ("issue time", NOW),
        ("outbox expiry", NOW + 90),
        ("invitation expiry", host::INVITATION_EXPIRES_AT),
        ("never", u64::MAX),
    ] {
        refuse(name, |request| {
            Request {
                expires_at,
                ..*request
            }
            .record()
            .to_vec()
        });
    }
}

/// Each foreign record is a valid one. It belongs to an earlier request on the
/// same invitation, or to a request still waiting on another invitation.
#[test]
fn a_valid_record_for_another_request_is_refused() {
    for same_invitation in [true, false] {
        let database = TestDatabase::new("approval-record-other-request");
        let path = database.0.as_path();
        let host = Host::create(path);
        let invitation = host.invite();
        let other = if same_invitation {
            invitation
        } else {
            host.invite()
        };
        let other = Guest::new(other, 1, NOW, REQUEST_EXPIRES_AT).request;
        let pending = host
            .storage
            .reserve_authorization(&host.protector, other.shadow(), NOW)
            .expect("other request reserved");
        let other_attempt = *pending.attempt_id();
        if same_invitation {
            host.storage
                .abandon_pending_authorization(pending, &host.protector, NOW)
                .expect("other request abandoned");
        }
        let other_state = host.storage.authorization_state(&other_attempt).unwrap();

        let guest = Guest::new(invitation, 2, NOW, REQUEST_EXPIRES_AT);
        let request = guest.request;
        let membership = host.authorize(&request);
        let before = rows(path);
        assert_eq!(
            host.add(
                guest,
                &other.record(),
                PersistenceFault::None,
                Some(membership),
                || {}
            ),
            REFUSED_AT_STAGING
        );
        assert!(rows(path) == before);
        assert_eq!(
            host.storage.authorization_state(&other_attempt).unwrap(),
            other_state
        );
    }
}

/// Request IDs are unique within one invitation only. The row is found by its
/// attempt and transaction, so an equal request ID elsewhere cannot supply it.
#[test]
fn an_equal_request_id_on_another_invitation_does_not_supply_the_record() {
    for exact in [true, false] {
        let database = TestDatabase::new("approval-record-equal-id");
        let path = database.0.as_path();
        let host = Host::create(path);
        let (first, second) = (host.invite(), host.invite());
        let other = Guest::new(first, 1, NOW, REQUEST_EXPIRES_AT).request;
        let guest = Guest::new(second, 1, NOW, REQUEST_EXPIRES_AT + 7);
        let request = Request {
            transaction: [0x77; 16],
            ..guest.request
        };
        assert!(other.id == request.id);
        drop(host.authorize(&other));
        let guest = guest.with_request(request);
        let membership = host.authorize(&request);
        let attempt = *membership.attempt_id();
        let before = rows(path);
        let record = if exact { request } else { other }.record();
        let reply = host.add(
            guest,
            &record,
            PersistenceFault::None,
            Some(membership),
            || {},
        );
        if exact {
            assert_eq!(reply, COMMITTED);
            assert_committed_once(&host, path, &attempt, &request);
        } else {
            assert_eq!(reply, REFUSED_AT_STAGING);
            assert!(rows(path) == before);
        }
    }
}

type RowChange = (&'static str, &'static str, bool);

/// The record was exact when it was staged. Only the comparison under the write
/// lock can see these changes. The rewritten equal value is the control.
const ROW_CHANGES: [RowChange; 5] = [
    (
        "same expiry",
        "request_expires_at = request_expires_at",
        true,
    ),
    (
        "later expiry",
        "request_expires_at = request_expires_at + 1",
        false,
    ),
    (
        "earlier expiry",
        "request_expires_at = request_expires_at - 1",
        false,
    ),
    ("unknown proof", "admission_proof_version = 2", false),
    ("no proof", "admission_proof_version = 0", false),
];

#[test]
fn a_row_changed_after_staging_is_refused_under_the_write_lock() {
    for (name, change, commits) in ROW_CHANGES {
        let database = TestDatabase::new("approval-record-after-staging");
        let path = database.0.as_path();
        let host = Host::create(path);
        let guest = Guest::new(host.invite(), 1, NOW, REQUEST_EXPIRES_AT);
        let request = guest.request;
        let membership = host.authorize(&request);
        let mut changed = None;
        let reply = host.add(
            guest,
            &request.record(),
            PersistenceFault::None,
            Some(membership),
            || {
                edit(
                    path,
                    &format!("UPDATE authorization_attempts SET {change}"),
                    [],
                );
                changed = Some(rows(path));
            },
        );
        let changed = changed.expect("the row changed after staging");
        if commits {
            assert_eq!(reply, COMMITTED, "{name}");
        } else {
            assert_eq!(reply, REFUSED_AT_COMMIT, "{name}");
            assert!(rows(path) == changed, "{name} wrote something");
            assert_eq!(host.members(path), None, "{name}");
        }
    }
}

/// As above, but the change commits while the provider callback is already
/// waiting for the write lock.
#[test]
fn a_row_changed_while_waiting_for_the_write_lock_is_refused() {
    for (name, change, commits) in ROW_CHANGES {
        let database = TestDatabase::new("approval-record-lock-wait");
        let path = database.0.as_path();
        let host = Host::create(path);
        let guest = Guest::new(host.invite(), 1, NOW, REQUEST_EXPIRES_AT);
        let request = guest.request;
        let membership = host.authorize(&request);
        let mut writer = None;
        let reply = host.add(
            guest,
            &request.record(),
            PersistenceFault::None,
            Some(membership),
            || {
                let connection = connect(path);
                connection
                    .execute_batch(&format!(
                        "PRAGMA ignore_check_constraints = ON;
                         BEGIN IMMEDIATE;
                         UPDATE authorization_attempts SET {change};"
                    ))
                    .expect("another writer holds the lock");
                let (started, has_started) = mpsc::channel();
                writer = Some(std::thread::spawn(move || {
                    started.send(()).expect("host is running");
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    connection.execute_batch("COMMIT;").expect("row changed");
                }));
                has_started.recv().expect("writer started");
            },
        );
        writer.expect("writer").join().expect("writer finished");
        assert_eq!(
            reply,
            if commits {
                COMMITTED
            } else {
                REFUSED_AT_COMMIT
            },
            "{name}"
        );
        assert_eq!(host.members(path), commits.then_some(2), "{name}");
    }
}

/// Commits one request, then returns its row to an unknown outcome in the same
/// open store. Opening already refuses this combination, so it needs no reopen.
fn unknown_with_result(host: &Host, path: &Path) -> (Request, [u8; 16]) {
    let guest = Guest::new(host.invite(), 1, NOW, REQUEST_EXPIRES_AT);
    let request = guest.request;
    let membership = host.authorize(&request);
    let attempt = *membership.attempt_id();
    let opening_key: Vec<u8> = connect(path)
        .query_row(
            "SELECT hpke_private_key FROM invitation_opening_contexts",
            [],
            |row| row.get(0),
        )
        .expect("opening key");
    assert_eq!(
        host.add(
            guest,
            &request.record(),
            PersistenceFault::AfterCommit,
            Some(membership),
            || {}
        ),
        REFUSED_AT_COMMIT
    );
    edit(path, "UPDATE authorization_attempts SET state = 3", []);
    edit(
        path,
        "UPDATE invitation_opening_contexts SET state = 2, hpke_private_key = ?1",
        params![opening_key],
    );
    (request, attempt)
}

/// A result exists, so the Add may have happened. Recovery must neither release
/// the invitation nor call the attempt committed while the record disagrees.
#[test]
fn recovery_keeps_a_contradictory_result_unknown_and_reserved() {
    for (name, contradict, undo) in CONTRADICTIONS {
        let database = TestDatabase::new("approval-record-recovery");
        let path = database.0.as_path();
        let mut host = Host::create(path);
        let (request, attempt) = unknown_with_result(&host, path);
        contradict(path, &request.transaction);
        let before = rows(path);
        for _ in 0..2 {
            assert_eq!(
                host.storage.recover_authorization_outcome(
                    &attempt,
                    &request.transaction,
                    &host.protector,
                    NOW + 1
                ),
                Err(StoreError::Conflict),
                "{name}"
            );
        }
        assert_eq!(
            host.storage
                .recover_pre_membership_authorizations(&host.protector, NOW + 1),
            Ok(0)
        );
        let fresh = Guest::new(request.invitation, 2, NOW, REQUEST_EXPIRES_AT).request;
        assert!(
            host.storage
                .reserve_authorization(&host.protector, fresh.shadow(), NOW + 1)
                .is_err(),
            "{name} freed the invitation"
        );
        assert!(rows(path) == before, "{name} was not left alone");
        assert_eq!(host.members(path), Some(2), "{name}");

        undo(path, &request.transaction);
        assert_committed_once(&host, path, &attempt, &request);
        contradict(path, &request.transaction);
        // Delivery has its own owner. This store was already open when the rows
        // changed, so the next open is what stops it.
        assert!(host.storage.lease_next(NOW + 1, 30).unwrap().is_some());
        drop(host);
        assert!(matches!(Host::open(path), Err(StoreError::Rejected)));
    }
}

/// Control for the recovery refusal: the same steps with the exact record.
#[test]
fn recovery_resolves_an_exact_result_without_another_add() {
    let database = TestDatabase::new("approval-record-recovery-exact");
    let path = database.0.as_path();
    let host = Host::create(path);
    let (request, attempt) = unknown_with_result(&host, path);
    assert_committed_once(&host, path, &attempt, &request);
    drop(host);
    let host = Host::open(path).expect("resolved store reopens");
    assert_committed_once(&host, path, &attempt, &request);
}

fn commit_one(host: &Host) -> (Request, [u8; 16]) {
    let guest = Guest::new(host.invite(), 1, NOW, REQUEST_EXPIRES_AT);
    let request = guest.request;
    let membership = host.authorize(&request);
    let attempt = *membership.attempt_id();
    assert_eq!(
        host.add(
            guest,
            &request.record(),
            PersistenceFault::None,
            Some(membership),
            || {}
        ),
        COMMITTED
    );
    (request, attempt)
}

/// Refusing to open keeps every row, so putting the exact bytes back restores
/// the committed membership and its Welcome.
#[test]
fn a_committed_contradiction_is_refused_by_recovery_and_open_and_loses_nothing() {
    for (name, contradict, undo) in CONTRADICTIONS {
        let database = TestDatabase::new("approval-record-open");
        let path = database.0.as_path();
        let host = Host::create(path);
        let (request, attempt) = commit_one(&host);
        let committed = rows(path);
        contradict(path, &request.transaction);
        let contradicted = rows(path);
        assert_eq!(
            host.storage.recover_authorization_outcome(
                &attempt,
                &request.transaction,
                &host.protector,
                NOW + 1
            ),
            Err(StoreError::Conflict),
            "{name}"
        );
        drop(host);
        assert!(
            matches!(Host::open(path), Err(StoreError::Rejected)),
            "{name}"
        );
        assert!(rows(path) == contradicted, "{name} was not left alone");

        undo(path, &request.transaction);
        assert!(rows(path) == committed);
        let mut host = Host::open(path).expect("the exact record opens again");
        assert_committed_once(&host, path, &attempt, &request);
        assert!(host.storage.lease_next(NOW + 1, 30).unwrap().is_some());
    }
}

/// Compaction removes the only source for the comparison. The result stays and
/// the store opens as before, but the old request and attempt can do nothing.
#[test]
fn a_result_whose_row_expired_still_opens_and_authorizes_nothing() {
    for comparable in [true, false] {
        let database = TestDatabase::new("approval-record-compacted");
        let path = database.0.as_path();
        let host = Host::create(path);
        let (request, attempt) = commit_one(&host);
        let later = host::INVITATION_EXPIRES_AT + 1;
        host.invite_at(later, later + 300);
        assert_eq!(host.storage.authorization_state(&attempt), Ok(None));
        if !comparable {
            // The documented limit: nothing is left to notice this.
            edit(path, "UPDATE inviter_joins SET approval_record = x'02'", []);
        }
        let retained = rows(path);
        drop(host);

        let mut host = Host::open(path).expect("a compacted store opens");
        assert!(
            host.storage
                .recover_inviter(&request.transaction)
                .unwrap()
                .is_some()
        );
        assert_eq!(host.members(path), Some(2));
        assert_eq!(
            host.storage.recover_authorization_outcome(
                &attempt,
                &request.transaction,
                &host.protector,
                later
            ),
            Err(StoreError::Conflict)
        );
        assert!(
            host.storage
                .reserve_authorization(&host.protector, request.shadow(), later)
                .is_err()
        );
        assert_eq!(
            host.storage
                .recover_pre_membership_authorizations(&host.protector, later),
            Ok(0)
        );
        assert!(rows(path) == retained);
        assert!(host.storage.lease_next(later, 30).unwrap().is_none());
    }
}

/// The two older entry points have no authorization row. Any bounded record is
/// kept, reopened and compared on retry exactly as before.
#[test]
fn records_without_an_authorization_row_stay_opaque() {
    for record in [vec![7], b"l2-approved".to_vec(), vec![0xa5; 4096]] {
        let database = TestDatabase::new("approval-record-opaque");
        let path = database.0.as_path();
        let mut host = Host::create(path);
        host.storage
            .seed_reservation([2; 16], [3; 64], [4; 16], NOW + 120, NOW)
            .expect("reservation");
        let write = |host: &mut Host, record: &[u8]| {
            let welcome = OpaqueEnvelope::new([8; 16], NOW + 90, vec![8])
                .and_then(|envelope| envelope.encode_canonical())
                .expect("canonical Welcome");
            let transaction = InviterJoinTransaction::new(
                [1; 16],
                [2; 16],
                [3; 64],
                [4; 16],
                [5; 32],
                [6; 32],
                0,
                1,
                record.to_vec(),
                welcome,
                endpoint(NOW + 90),
                NOW + 90,
            )
            .expect("bounded transaction");
            host.storage
                .stage_inviter(transaction, NOW, PersistenceFault::None)?;
            host.storage.write(
                GroupState {
                    id: vec![6; 32],
                    data: Zeroizing::new(vec![0x41]),
                },
                Vec::new(),
                Vec::new(),
            )
        };
        assert_eq!(write(&mut host, &record), Ok(()));
        let committed = rows(path);
        drop(host);
        let mut host = Host::open(path).expect("opaque record reopens");
        assert_eq!(write(&mut host, &record), Ok(()), "exact retry");
        assert_eq!(write(&mut host, &[9]), Err(StoreError::Conflict));
        assert!(rows(path) == committed);
        assert!(stored_record(path, &[1; 16]) == record);
        assert!(host.storage.lease_next(NOW + 1, 30).unwrap().is_some());
    }
}

/// An issued generation cannot reach the opaque path, even with exact bytes.
#[test]
fn an_issued_invitation_cannot_use_the_opaque_path() {
    let database = TestDatabase::new("approval-record-no-bypass");
    let path = database.0.as_path();
    let host = Host::create(path);
    let guest = Guest::new(host.invite(), 1, NOW, REQUEST_EXPIRES_AT);
    let request = guest.request;
    drop(host.authorize(&request));
    let before = rows(path);
    assert_eq!(
        host.add(
            guest,
            &request.record(),
            PersistenceFault::None,
            None,
            || {}
        ),
        REFUSED_AT_COMMIT
    );
    assert!(rows(path) == before);
}

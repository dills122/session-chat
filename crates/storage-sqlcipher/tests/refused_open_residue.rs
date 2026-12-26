//! What a blocked journal path leaves behind.
//!
//! A directory in the rollback journal's place makes a refusal repeatable. It
//! comes after the main file is reserved and before the key is used. Later
//! failures are not covered: an open can commit a migration and then fail.
//! These tests record current behavior. Nothing is cleaned up, and whether it
//! should be is a separate decision.

use std::{ffi::OsString, fs, path::PathBuf};

use session_crypto_hpke::AwsLcInvitationJoinProtector;
use storage_sqlcipher::{SqlCipherStorage, StoreError, VaultKey};
use test_private_dir::TestDatabase;

const NOW: u64 = 1_900_000_000;

fn key() -> VaultKey {
    VaultKey::new([0x73; 32]).expect("nonzero test key")
}

fn block_journal(database: &TestDatabase) -> PathBuf {
    let mut journal = OsString::from(database.0.as_os_str());
    journal.push("-journal");
    let journal = PathBuf::from(journal);
    fs::create_dir(&journal).expect("journal path blocked");
    journal
}

fn assert_refused(result: Result<SqlCipherStorage, StoreError>) {
    assert!(matches!(result, Err(StoreError::Rejected)));
}

#[test]
fn a_blocked_journal_leaves_a_refused_create_with_an_empty_file() {
    let database = TestDatabase::new("refused-create");
    let journal = block_journal(&database);
    assert_refused(SqlCipherStorage::create(&database.0, key()));
    fs::remove_dir(journal).expect("journal path cleared");

    let assert_empty = || {
        let left: Vec<_> = fs::read_dir(database.directory())
            .expect("listing")
            .map(|entry| entry.expect("entry").path())
            .collect();
        assert_eq!(left, std::slice::from_ref(&database.0));
        assert_eq!(fs::metadata(&database.0).expect("metadata").len(), 0);
    };
    assert_empty();
    assert_refused(SqlCipherStorage::create(&database.0, key()));
    assert_refused(SqlCipherStorage::open(&database.0, key()));
    assert_empty();

    let other = TestDatabase::new("other");
    drop(SqlCipherStorage::create(&other.0, key()).expect("another path works"));
}

#[test]
fn a_blocked_journal_leaves_an_existing_store_unchanged() {
    let database = TestDatabase::new("refused-open");
    let protector = AwsLcInvitationJoinProtector::new();
    let storage = SqlCipherStorage::create(&database.0, key()).expect("storage created");
    let issued = storage
        .issue_capability_invitation(&protector, NOW, NOW + 300, NOW)
        .expect("invitation issued");
    let id = *issued.invitation().invitation_id();
    drop((issued, storage));

    let before = fs::read(&database.0).expect("store bytes");
    let journal = block_journal(&database);
    assert_refused(SqlCipherStorage::open(&database.0, key()));
    assert_eq!(fs::read(&database.0).expect("store bytes"), before);
    fs::remove_dir(journal).expect("journal path cleared");

    let reopened = SqlCipherStorage::open(&database.0, key()).expect("a later open works");
    assert!(
        reopened
            .load_capability_invitation(&protector, &id, NOW + 1)
            .expect("context reloads")
            .is_some()
    );
}

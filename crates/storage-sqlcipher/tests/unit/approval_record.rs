//! Derived record bytes. SEC-002.

use super::*;

/// The same bytes as `the_approval_record_keeps_its_exact_bytes` in `sessionctl`.
/// Each crate has its own encoder, so both must change for this to move unseen.
fn frozen() -> (ApprovedRow, Vec<u8>) {
    let mut expected = vec![1];
    expected.extend([0x11; 16]);
    expected.extend([0x22; 16]);
    expected.extend([0x33; 32]);
    expected.extend([1, 2, 3, 4, 5, 6, 7, 8]);
    let row = ApprovedRow {
        proof_version: 1,
        invitation_id: [0x11; 16],
        join_request_id: [0x22; 16],
        key_package_reference: [0x33; 32],
        request_expires_at: 0x0102_0304_0506_0708,
    };
    (row, expected)
}

#[test]
fn the_derived_record_keeps_its_exact_bytes() {
    let (row, expected) = frozen();
    assert_eq!(expected.len(), 73);
    assert!(row.record().expect("known proof").as_slice() == expected);
    assert!(row.implies(&expected));
}

#[test]
fn an_unknown_proof_version_or_impossible_time_has_no_record() {
    let (_, expected) = frozen();
    // These become 1 in a reader that keeps only the low sixteen bits.
    let truncating = [65_537, (1 << 32) + 1, -65_535];
    for proof_version in [i64::MIN, -1, 0, 2, 255, 65_535]
        .into_iter()
        .chain(truncating)
    {
        let row = ApprovedRow {
            proof_version,
            ..frozen().0
        };
        assert!(row.record().is_none(), "{proof_version}");
        assert!(!row.implies(&expected), "{proof_version}");
        assert!(!row.implies(&[]), "{proof_version}");
    }
    for request_expires_at in [-1, i64::MIN] {
        let row = ApprovedRow {
            request_expires_at,
            ..frozen().0
        };
        assert!(row.record().is_none(), "{request_expires_at}");
    }
}

/// Both callers also select this pair first, so only a direct call can show
/// that the lookup itself needs both identifiers.
#[test]
fn only_the_exact_attempt_and_transaction_supply_the_record() {
    let (row, expected) = frozen();
    let connection = Connection::open_in_memory().expect("memory database");
    connection
        .execute_batch(
            "CREATE TABLE authorization_attempts (
                 attempt_id, transaction_id, admission_proof_version, invitation_id,
                 join_request_id, key_package_reference, request_expires_at
             )",
        )
        .expect("columns the lookup reads");
    connection
        .execute(
            "INSERT INTO authorization_attempts VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                [7_u8; 16],
                [8_u8; 16],
                row.proof_version,
                row.invitation_id,
                row.join_request_id,
                row.key_package_reference,
                row.request_expires_at
            ],
        )
        .expect("one row");
    let matches = |attempt: u8, transaction: u8| {
        matches_authorization(&connection, &[attempt; 16], &[transaction; 16], &expected)
            .expect("lookup")
    };
    assert!(matches(7, 8));
    assert!(!matches(7, 9));
    assert!(!matches(9, 8));
    assert!(!matches(8, 7));
}

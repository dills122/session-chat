//! The approval record that one durable authorization row implies.
//!
//! The caller of an authorized commit builds its record from the live request.
//! The store derives the expected bytes from its own row, without that caller.
//! The layout is in `docs/specs/INVITER_JOIN_TRANSACTION_V1.md`.

// Test-only, so it stays outside `src` and out of production coverage.
#[cfg(test)]
#[path = "../tests/unit/approval_record.rs"]
mod tests;

use rusqlite::Row;
use session_protocol::AdmissionProofVersion;

use super::{
    AUTHORIZATION_COMMITTED, Connection, OptionalExtension, StoreError, Zeroizing, params,
};

const RECORD_BYTES: usize = 73;
const SECRET_CAPABILITY_METHOD: u8 = 1;

/// The row values that an approval record names.
struct ApprovedRow {
    proof_version: i64,
    invitation_id: [u8; 16],
    join_request_id: [u8; 16],
    key_package_reference: [u8; 32],
    request_expires_at: i64,
}

impl ApprovedRow {
    /// Reads the first five columns in the order both queries below select.
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            proof_version: row.get(0)?,
            invitation_id: row.get(1)?,
            join_request_id: row.get(2)?,
            key_package_reference: row.get(3)?,
            request_expires_at: row.get(4)?,
        })
    }

    /// Returns no record for a proof version without an approval method.
    fn record(&self) -> Option<Zeroizing<[u8; RECORD_BYTES]>> {
        let proof = u16::try_from(self.proof_version).ok()?;
        // No wildcard: a new proof version must choose its own method.
        let method = match AdmissionProofVersion::try_from(proof).ok()? {
            AdmissionProofVersion::HpkePskCapability => SECRET_CAPABILITY_METHOD,
        };
        let request_expires_at = u64::try_from(self.request_expires_at).ok()?;
        let mut record = Zeroizing::new([0; RECORD_BYTES]);
        record[0] = method;
        record[1..17].copy_from_slice(&self.invitation_id);
        record[17..33].copy_from_slice(&self.join_request_id);
        record[33..65].copy_from_slice(&self.key_package_reference);
        record[65..].copy_from_slice(&request_expires_at.to_be_bytes());
        Some(record)
    }

    fn implies(&self, candidate: &[u8]) -> bool {
        self.record()
            .is_some_and(|expected| expected.as_slice() == candidate)
    }
}

/// Reports whether `candidate` is the record of this exact attempt and
/// transaction. Equal request or invitation identifiers cannot select the row.
pub(super) fn matches_authorization(
    connection: &Connection,
    attempt_id: &[u8; 16],
    transaction_id: &[u8; 16],
    candidate: &[u8],
) -> Result<bool, StoreError> {
    Ok(connection
        .query_row(
            "SELECT admission_proof_version, invitation_id, join_request_id,
                    key_package_reference, request_expires_at
             FROM authorization_attempts
             WHERE attempt_id = ?1 AND transaction_id = ?2",
            params![attempt_id, transaction_id],
            ApprovedRow::read,
        )
        .optional()?
        .is_some_and(|row| row.implies(candidate)))
}

/// Reports whether every retained committed authorization agrees with the
/// record in its inviter result. A result whose row expired has no source left.
pub(super) fn committed_results_match(connection: &Connection) -> Result<bool, StoreError> {
    let mut statement = connection.prepare(
        "SELECT a.admission_proof_version, a.invitation_id, a.join_request_id,
                a.key_package_reference, a.request_expires_at, j.approval_record
         FROM authorization_attempts AS a
         JOIN inviter_joins AS j ON j.transaction_id = a.transaction_id
         WHERE a.state = ?1",
    )?;
    let mut rows = statement.query(params![AUTHORIZATION_COMMITTED])?;
    while let Some(row) = rows.next()? {
        let stored = Zeroizing::new(row.get::<_, Vec<u8>>(5)?);
        if !ApprovedRow::read(row)?.implies(&stored) {
            return Ok(false);
        }
    }
    Ok(true)
}

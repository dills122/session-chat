//! One host with a real SQLCipher file, driven through the real MLS callback.
//!
//! The expected record is written here by offset. It never calls the store or
//! the `sessionctl` encoder, so a shared mistake cannot hide.

use std::path::Path;

use rusqlite::{Connection, params, types::Value};
use session_crypto_hpke::AwsLcInvitationJoinProtector;
use session_crypto_mls::{
    SessionGroupId, ValidatedKeyPackage, create_client, create_durable_client_with_storage,
    create_key_package_validator, load_durable_client_with_storage,
};
use session_protocol::{DepositCapability, LocalWelcomeDepositEndpoint};
use storage_sqlcipher::{
    AuthorizationShadowInput, InviterJoinTransaction, MembershipAuthorization, PersistenceFault,
    SqlCipherStorage, StoreError, VaultKey,
};

pub const NOW: u64 = 1_900_000_000;
pub const INVITATION_EXPIRES_AT: u64 = NOW + 300;
pub const GROUP: [u8; 32] = [0x51; 32];
pub const RECORD_BYTES: usize = 73;

/// Every durable table. A refusal must leave all of them exactly as they were.
const TABLES: [&str; 10] = [
    "storage_metadata",
    "reservations",
    "authorization_attempts",
    "invitation_opening_contexts",
    "inviter_joins",
    "mls_groups",
    "mls_epochs",
    "key_packages",
    "joiner_commits",
    "mls_client_identity",
];

/// Exact durable contents. Compare with `==`. It has no `Debug`, so a failure
/// cannot print rows.
#[derive(Clone, Eq, PartialEq)]
pub struct Rows(Vec<Vec<Vec<u8>>>);

pub fn vault_key() -> VaultKey {
    VaultKey::new([0x83; 32]).expect("nonzero test key")
}

/// A second keyed connection, outside the store under test.
pub fn connect(path: &Path) -> Connection {
    let connection = Connection::open(path).expect("second connection");
    connection
        .execute_batch(&format!("PRAGMA key = \"x'{}'\";", "83".repeat(32)))
        .expect("second connection keyed");
    connection
}

pub fn rows(path: &Path) -> Rows {
    let connection = connect(path);
    Rows(
        TABLES
            .iter()
            .map(|table| {
                let mut statement = connection
                    .prepare(&format!("SELECT * FROM {table}"))
                    .expect("table");
                let columns = statement.column_count();
                let mut found = statement
                    .query_map([], |row| {
                        let mut bytes = Vec::new();
                        for column in 0..columns {
                            match row.get::<_, Value>(column)? {
                                Value::Null => bytes.push(0),
                                Value::Integer(value) => {
                                    bytes.push(1);
                                    bytes.extend(value.to_le_bytes());
                                }
                                Value::Blob(value) => {
                                    bytes.push(2);
                                    bytes.extend(value.len().to_le_bytes());
                                    bytes.extend(value);
                                }
                                Value::Real(_) | Value::Text(_) => panic!("unexpected column type"),
                            }
                        }
                        Ok(bytes)
                    })
                    .expect("rows")
                    .collect::<Result<Vec<_>, _>>()
                    .expect("rows");
                found.sort();
                found
            })
            .collect(),
    )
}

/// Edits durable rows behind the store. Constraints are off so that a value no
/// supported writer can store is still reachable.
pub fn edit(path: &Path, sql: &str, parameters: impl rusqlite::Params) {
    let connection = connect(path);
    connection
        .execute_batch("PRAGMA ignore_check_constraints = ON;")
        .expect("constraints disabled");
    assert_eq!(connection.execute(sql, parameters).expect("edited"), 1);
}

pub fn stored_record(path: &Path, transaction: &[u8; 16]) -> Vec<u8> {
    connect(path)
        .query_row(
            "SELECT approval_record FROM inviter_joins WHERE transaction_id = ?1",
            params![transaction],
            |row| row.get(0),
        )
        .expect("stored record")
}

pub fn edit_record(path: &Path, transaction: &[u8; 16], change: impl FnOnce(&mut Vec<u8>)) {
    let mut record = stored_record(path, transaction);
    change(&mut record);
    edit(
        path,
        "UPDATE inviter_joins SET approval_record = ?1 WHERE transaction_id = ?2",
        params![record, transaction],
    );
}

/// Adds to one column of the authorization row that owns this transaction.
pub fn shift_row(path: &Path, transaction: &[u8; 16], column: &str, by: i64) {
    edit(
        path,
        &format!(
            "UPDATE authorization_attempts SET {column} = {column} + ?1 WHERE transaction_id = ?2"
        ),
        params![by, transaction],
    );
}

type RowEdit = fn(&Path, &[u8; 16]);

/// A contradiction between one stored result and its row, and its exact undo.
pub type Contradiction = (&'static str, RowEdit, RowEdit);

pub const CONTRADICTIONS: [Contradiction; 5] = [
    (
        "record method",
        |path, id| edit_record(path, id, |record| record[0] = 2),
        |path, id| edit_record(path, id, |record| record[0] = 1),
    ),
    (
        "last record byte",
        |path, id| edit_record(path, id, |record| record[72] ^= 1),
        |path, id| edit_record(path, id, |record| record[72] ^= 1),
    ),
    (
        "longer record",
        |path, id| edit_record(path, id, |record| record.push(0)),
        |path, id| edit_record(path, id, |record| record.truncate(73)),
    ),
    (
        "row expiry",
        |path, id| shift_row(path, id, "request_expires_at", 1),
        |path, id| shift_row(path, id, "request_expires_at", -1),
    ),
    // 65,537 is 1 again if a reader keeps only sixteen bits.
    (
        "row proof version",
        |path, id| shift_row(path, id, "admission_proof_version", 65_536),
        |path, id| shift_row(path, id, "admission_proof_version", -65_536),
    ),
];

/// The public invitation record, which outlives the process.
#[derive(Clone, Copy)]
pub struct Invitation {
    pub id: [u8; 16],
    pub generation: [u8; 64],
    challenge: [u8; 32],
    verifier: [u8; 32],
    expires_at: u64,
}

/// Neighbouring bytes differ, so a shifted or reversed field is visible.
fn ramp<const N: usize>(tag: u8, field: u8) -> [u8; N] {
    std::array::from_fn(|index| {
        tag.wrapping_mul(67)
            .wrapping_add(field.wrapping_mul(29))
            .wrapping_add(index as u8)
            | 1
    })
}

#[derive(Clone, Copy)]
pub struct Request {
    pub invitation: Invitation,
    pub id: [u8; 16],
    pub transaction: [u8; 16],
    pub key_package_reference: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub tag: u8,
    pub credential_identity: [u8; 32],
    pub leaf_signature_key: [u8; 32],
}

impl Request {
    /// The 73 bytes in the contract, placed by offset.
    pub fn record(&self) -> [u8; RECORD_BYTES] {
        let mut record = [0; RECORD_BYTES];
        record[0] = 1;
        record[1..17].copy_from_slice(&self.invitation.id);
        record[17..33].copy_from_slice(&self.id);
        record[33..65].copy_from_slice(&self.key_package_reference);
        for (place, byte) in record[65..].iter_mut().enumerate() {
            *byte = (self.expires_at >> (56 - 8 * place)) as u8;
        }
        record
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        ramp(self.tag, 3)
    }

    pub fn shadow(&self) -> AuthorizationShadowInput {
        AuthorizationShadowInput::new(
            self.invitation.id,
            self.invitation.generation,
            self.invitation.challenge,
            self.id,
            ramp(self.tag, 2),
            self.invitation.verifier,
            self.key_package_reference,
            self.credential_identity,
            self.leaf_signature_key,
            self.fingerprint(),
            self.issued_at,
            self.expires_at,
            self.invitation.expires_at,
        )
        .expect("bounded request")
    }
}

/// A request with the validated KeyPackage that only one Add can use.
pub struct Guest {
    pub request: Request,
    package: ValidatedKeyPackage,
}

impl Guest {
    pub fn new(invitation: Invitation, tag: u8, now: u64, expires_at: u64) -> Self {
        let bytes = create_client()
            .expect("guest client")
            .generate_key_package(now)
            .expect("guest KeyPackage");
        let package = create_key_package_validator()
            .validate_key_package(bytes.as_bytes(), now)
            .expect("validated KeyPackage");
        Self {
            request: Request {
                invitation,
                id: ramp(tag, 1),
                transaction: ramp(tag, 4),
                key_package_reference: *package.key_package_reference(),
                issued_at: now,
                expires_at,
                tag,
                credential_identity: *package.credential_identity(),
                leaf_signature_key: *package.leaf_signature_key(),
            },
            package,
        }
    }

    /// Replaces identifiers that do not describe the KeyPackage.
    pub fn with_request(self, request: Request) -> Self {
        assert!(request.key_package_reference == self.request.key_package_reference);
        Self { request, ..self }
    }
}

/// What the caller saw for one attempted Add.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reply {
    /// Result of staging the record with the exact applied Add.
    pub staged: Result<(), StoreError>,
    /// Whether the provider callback reported success.
    pub written: bool,
}

pub const COMMITTED: Reply = Reply {
    staged: Ok(()),
    written: true,
};
pub const REFUSED_AT_STAGING: Reply = Reply {
    staged: Err(StoreError::Conflict),
    written: false,
};
pub const REFUSED_AT_COMMIT: Reply = Reply {
    staged: Ok(()),
    written: false,
};

/// One process lifetime of the host.
pub struct Host {
    pub storage: SqlCipherStorage,
    pub protector: AwsLcInvitationJoinProtector,
}

impl Host {
    pub fn create(path: &Path) -> Self {
        Self::prepare(SqlCipherStorage::create(path, vault_key()).expect("store created"))
    }

    /// Gives a new store its host identity.
    pub fn prepare(storage: SqlCipherStorage) -> Self {
        drop(
            create_durable_client_with_storage(
                SessionGroupId::new(GROUP).expect("group id"),
                storage.clone(),
                storage.clone(),
                storage.clone(),
            )
            .expect("host identity stored"),
        );
        Self::with(storage)
    }

    pub fn open(path: &Path) -> Result<Self, StoreError> {
        SqlCipherStorage::open(path, vault_key()).map(Self::with)
    }

    pub fn with(storage: SqlCipherStorage) -> Self {
        Self {
            storage,
            protector: AwsLcInvitationJoinProtector::new(),
        }
    }

    pub fn invite(&self) -> Invitation {
        self.invite_at(NOW, INVITATION_EXPIRES_AT)
    }

    pub fn invite_at(&self, now: u64, expires_at: u64) -> Invitation {
        let issued = self
            .storage
            .issue_capability_invitation(&self.protector, now, expires_at, now)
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

    /// Reserves and approves one request, then records its transaction ID.
    pub fn authorize(&self, request: &Request) -> MembershipAuthorization {
        let now = request.issued_at;
        let pending = self
            .storage
            .reserve_authorization(&self.protector, request.shadow(), now)
            .expect("request reserved");
        let approved = self
            .storage
            .approve_authorization(pending, &self.protector, now)
            .expect("request approved");
        self.storage
            .begin_membership_authorization(approved, request.transaction, &self.protector, now)
            .expect("membership authorized")
    }

    /// Applies one real Add and offers `record` with it. `staged` runs after
    /// staging succeeds and before the provider callback reaches SQLCipher.
    pub fn add(
        &self,
        guest: Guest,
        record: &[u8],
        fault: PersistenceFault,
        membership: Option<MembershipAuthorization>,
        staged: impl FnOnce(),
    ) -> Reply {
        let Guest { request, package } = guest;
        let now = request.issued_at;
        let group_id = SessionGroupId::new(GROUP).expect("group id");
        let mut group = load_durable_client_with_storage(
            group_id,
            self.storage.clone(),
            self.storage.clone(),
            self.storage.clone(),
        )
        .expect("host identity reloads")
        .create_group(group_id, now)
        .expect("host group");
        let mut reply = REFUSED_AT_STAGING;
        reply.written = group
            .prepare_add(package, now)
            .expect("prepared Add")
            .apply()
            .expect("applied Add")
            .stage_and_write_to_storage(&mut group, |binding| {
                let transaction = InviterJoinTransaction::new_bound(
                    request.transaction,
                    request.invitation.id,
                    request.invitation.generation,
                    request.id,
                    request.fingerprint(),
                    GROUP,
                    0,
                    1,
                    record.to_vec(),
                    ramp(request.tag, 5),
                    now + 90,
                    endpoint(now + 90),
                    now + 90,
                )
                .expect("bounded transaction");
                reply.staged = match membership {
                    Some(membership) => self.storage.stage_authorized_inviter(
                        membership,
                        binding,
                        transaction,
                        now,
                        fault,
                    ),
                    None => self
                        .storage
                        .stage_bound_inviter(binding, transaction, now, fault),
                };
                if reply.staged.is_ok() {
                    staged();
                }
                reply.staged
            })
            .is_ok();
        reply
    }

    /// Members of the stored group, or `None` when no group is stored.
    pub fn members(&self, path: &Path) -> Option<usize> {
        let groups: i64 = connect(path)
            .query_row("SELECT count(*) FROM mls_groups", [], |row| row.get(0))
            .expect("groups");
        let group_id = SessionGroupId::new(GROUP).expect("group id");
        (groups > 0).then(|| {
            assert_eq!(groups, 1, "one group");
            load_durable_client_with_storage(
                group_id,
                self.storage.clone(),
                self.storage.clone(),
                self.storage.clone(),
            )
            .expect("host identity reloads")
            .load_group(group_id)
            .expect("stored group reloads")
            .member_count()
        })
    }
}

pub fn endpoint(expires_at: u64) -> Vec<u8> {
    LocalWelcomeDepositEndpoint::new(
        [0x4a; 16],
        [0x4b; 16],
        DepositCapability::new([0x4c; 32]).expect("deposit capability"),
        expires_at,
    )
    .expect("endpoint")
    .encode_canonical()
    .expect("canonical endpoint")
}

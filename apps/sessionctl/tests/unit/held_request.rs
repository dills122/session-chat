//! SEC-002, SEC-003, SEC-006 and SEC-009. Two requests held at once by one
//! provider and one encrypted store.
//!
//! Shipped runs hold one request at a time. These tests put two side by side so
//! that a swapped answer or a swapped row has somewhere wrong to land. Restart
//! is the store being closed and opened again in this process.

use super::*;
use crate::{NOW, REQUEST_EXPIRES_AT, TempDatabase, encode_approval_record};
use admission_capability::CapabilityAdmissionPolicy;
use aws_lc_rs::digest::{SHA256, digest};
use session_admission::{AdmissionMethod, ApprovalContext, ReviewBinding};
use session_core::{
    InvitationLifecycle, InvitationPolicy, IssuedCapabilityInvitationV2,
    ValidatedCapabilityInvitationV2,
};
use session_crypto_hpke::AwsLcInvitationJoinProtector;
use session_crypto_mls::{
    SessionGroupId, SessionMlsClient, SessionMlsConfig, TransientStorage, ValidatedKeyPackage,
    WelcomeMessage, create_client, create_durable_client_with_storage,
    create_key_package_validator,
};
use session_protocol::{
    CapabilityJoinRequest, DepositCapability, InvitationJoinBinding, JoinRequestBinding,
    LocalWelcomeDepositEndpoint, MlsKeyPackageBinding, ProtectedJoinRequest,
};
use storage_sqlcipher::{
    AuthorizationState, InvitationOpeningState, InviterJoinTransaction, PersistenceFault, VaultKey,
};

const GROUP: [u8; 32] = [0x71; 32];
const TRANSACTION: [u8; 16] = [0x72; 16];

struct Guest<C: SessionMlsConfig> {
    client: SessionMlsClient<C, TransientStorage>,
    package: Vec<u8>,
    exact: ValidatedKeyPackage,
}

fn guest() -> Guest<impl SessionMlsConfig> {
    let client = create_client().unwrap();
    let package = client.generate_key_package(NOW).unwrap();
    let exact = create_key_package_validator()
        .validate_key_package(package.as_bytes(), NOW)
        .unwrap();
    Guest {
        client,
        package: package.as_bytes().to_vec(),
        exact,
    }
}

/// One host with two open invitations.
struct Desk {
    storage: SqlCipherStorage,
    protector: AwsLcInvitationJoinProtector,
    registry: InvitationRegistry,
    verifier: CapabilityAdmissionVerifier,
    issued: [IssuedCapabilityInvitationV2; 2],
    validated: [ValidatedCapabilityInvitationV2; 2],
    // Dropped last, so the file outlives the open store.
    database: TempDatabase,
}

fn vault_key() -> VaultKey {
    VaultKey::new([0x73; 32]).unwrap()
}

impl Desk {
    fn new() -> Self {
        let database = TempDatabase::new().unwrap();
        let storage = SqlCipherStorage::create(database.path(), vault_key()).unwrap();
        let protector = AwsLcInvitationJoinProtector::new();
        let mut registry = InvitationRegistry::new(InvitationPolicy::new(3_600, 5, 8).unwrap());
        let issued = [(); 2].map(|()| {
            let generated = storage
                .issue_capability_invitation(&protector, NOW, NOW + 300, NOW)
                .unwrap();
            registry.issue_v2(generated, NOW).unwrap()
        });
        let validated = issued.each_ref().map(|issued| {
            registry
                .validate_descriptor_v2(&issued.encode_canonical().unwrap(), NOW)
                .unwrap()
        });
        Self {
            storage,
            protector,
            registry,
            verifier: CapabilityAdmissionVerifier::new(
                CapabilityAdmissionPolicy::new(3_600, 5, 8).unwrap(),
            ),
            issued,
            validated,
            database,
        }
    }

    fn request(
        &self,
        slot: usize,
        tag: u8,
        guest: &Guest<impl SessionMlsConfig>,
    ) -> ProtectedJoinRequest {
        let invitation = self.issued[slot].invitation();
        let request = CapabilityJoinRequest::new(
            InvitationJoinBinding::new(
                *invitation.invitation_id(),
                *invitation.join_challenge(),
                *invitation.invitation_key_id(),
                *invitation.inviter_verifying_key(),
            )
            .unwrap(),
            JoinRequestBinding::new([tag; 16], NOW, REQUEST_EXPIRES_AT, [tag; 32]).unwrap(),
            MlsKeyPackageBinding::new(
                *guest.exact.key_package_reference(),
                guest.package.clone(),
                *guest.exact.credential_identity(),
                *guest.exact.leaf_signature_key(),
            )
            .unwrap(),
            LocalWelcomeDepositEndpoint::new(
                [tag; 16],
                [tag; 16],
                DepositCapability::new([tag; 32]).unwrap(),
                REQUEST_EXPIRES_AT,
            )
            .unwrap(),
        )
        .unwrap();
        self.protector
            .seal_capability_request(invitation, &request)
            .unwrap()
    }

    /// Verifies a request and describes it for the store, without pairing them.
    fn present(
        &mut self,
        slot: usize,
        protected: &ProtectedJoinRequest,
    ) -> (PendingCapabilityApproval, AuthorizationShadowInput) {
        let issued = &self.issued[slot];
        let opened = self
            .protector
            .open_capability_request(issued.private_key(), issued.invitation(), protected)
            .unwrap();
        let request = opened.request();
        let shadow = AuthorizationShadowInput::new(
            *request.invitation_id(),
            *issued.invitation().signature(),
            *request.join_challenge(),
            *request.join_request_id(),
            *request.request_nonce(),
            *request.intended_verifier(),
            *request.key_package_reference(),
            *request.credential_identity(),
            *request.leaf_signature_key(),
            fingerprint(protected),
            request.issued_at_unix_seconds(),
            request.expires_at_unix_seconds(),
            issued.invitation().expires_at_unix_seconds(),
        )
        .unwrap();
        let verified = self.verifier.verify_and_reserve(opened, NOW).unwrap();
        let pending = self
            .verifier
            .reserve_v2_for_approval(&mut self.registry, &self.validated[slot], verified, NOW)
            .unwrap();
        (pending, shadow)
    }

    fn hold(
        &mut self,
        slot: usize,
        protected: &ProtectedJoinRequest,
    ) -> Result<HeldRequest, StoreError> {
        let (pending, shadow) = self.present(slot, protected);
        HeldRequest::reserve(pending, shadow, &self.storage, &self.protector, NOW)
    }

    fn decide(
        &mut self,
        held: HeldRequest,
        answer: ReviewedDecision,
        now: u64,
    ) -> Result<HeldOutcome, SessionCtlError> {
        held.decide(
            &mut self.verifier,
            &mut self.registry,
            &self.storage,
            &self.protector,
            answer,
            now,
        )
    }

    fn cancel(&mut self, held: HeldRequest) -> Result<(), SessionCtlError> {
        held.cancel(
            &mut self.verifier,
            &mut self.registry,
            &self.storage,
            &self.protector,
            NOW,
        )
    }

    /// The invitation as the provider and the store each see it.
    fn invitation(&self, slot: usize) -> (InvitationLifecycle, InvitationOpeningState) {
        let id = self.issued[slot].invitation_id();
        (
            self.registry.lifecycle(id).unwrap(),
            self.storage.invitation_opening_state(id).unwrap().unwrap(),
        )
    }

    fn row(&self, attempt: &[u8; 16]) -> AuthorizationState {
        self.storage.authorization_state(attempt).unwrap().unwrap()
    }

    /// Both requests still wait at both owners, with nothing decided.
    fn assert_both_wait(&self, attempts: &[[u8; 16]; 2]) {
        for (slot, attempt) in attempts.iter().enumerate() {
            assert_eq!(self.invitation(slot), RESERVED);
            assert_eq!(self.row(attempt), AuthorizationState::PendingApproval);
        }
        assert_eq!(self.verifier.pending_count(), 2);
    }

    /// Commits the approved Add with SQLCipher and returns its Welcome.
    fn commit(
        &mut self,
        slot: usize,
        protected: &ProtectedJoinRequest,
        approved: Box<ApprovedCapabilityAdmission>,
        row: ApprovedAuthorization,
    ) -> Vec<u8> {
        let (storage, protector) = (&self.storage, &self.protector);
        let context = *approved.approval_context();
        let attempt = *row.attempt_id();
        let group_id = SessionGroupId::new(GROUP).unwrap();
        let host = create_durable_client_with_storage(
            group_id,
            storage.clone(),
            storage.clone(),
            storage.clone(),
        )
        .unwrap();
        let mut group = host.create_group(group_id, NOW).unwrap();
        let applied = self
            .verifier
            .prepare_approved_add(&mut self.registry, approved, &mut group, NOW)
            .unwrap()
            .apply_awaiting_durability(NOW)
            .unwrap();
        let endpoint = applied.response_endpoint().encode_canonical().unwrap();
        let membership = storage
            .begin_membership_authorization(row, TRANSACTION, protector, NOW)
            .unwrap();
        let (addition, _, settlement) = applied.into_durable_owner_parts();
        let invitation = self.issued[slot].invitation();
        let persisted = addition
            .stage_and_write_to_storage(&mut group, |binding| {
                let transaction = InviterJoinTransaction::new_bound(
                    TRANSACTION,
                    *invitation.invitation_id(),
                    *invitation.signature(),
                    *context.join_request_id(),
                    fingerprint(protected),
                    GROUP,
                    0,
                    1,
                    encode_approval_record(&context),
                    [0x74; 16],
                    REQUEST_EXPIRES_AT,
                    endpoint,
                    REQUEST_EXPIRES_AT,
                )?;
                storage.stage_authorized_inviter(
                    membership,
                    binding,
                    transaction,
                    NOW,
                    PersistenceFault::None,
                )
            })
            .unwrap();
        assert_eq!(
            storage
                .recover_authorization_outcome(&attempt, &TRANSACTION, protector, NOW)
                .unwrap(),
            AuthorizationState::Committed
        );
        settlement.finalize_committed().unwrap();
        assert_eq!((group.member_count(), group.epoch()), (2, 1));
        persisted.welcome().as_bytes().to_vec()
    }
}

const RESERVED: (InvitationLifecycle, InvitationOpeningState) = (
    InvitationLifecycle::Reserved,
    InvitationOpeningState::Reserved,
);
const AVAILABLE: (InvitationLifecycle, InvitationOpeningState) = (
    InvitationLifecycle::Available,
    InvitationOpeningState::Available,
);
const CONSUMED: (InvitationLifecycle, InvitationOpeningState) = (
    InvitationLifecycle::Consumed,
    InvitationOpeningState::Consumed,
);

fn fingerprint(protected: &ProtectedJoinRequest) -> [u8; 32] {
    digest(&SHA256, &protected.encode_canonical().unwrap())
        .as_ref()
        .try_into()
        .unwrap()
}

fn unchanged(outcome: Result<HeldOutcome, SessionCtlError>) -> (HeldRequest, ReviewedDecision) {
    match outcome {
        Ok(HeldOutcome::Unchanged { held, answer }) => (*held, answer),
        _ => panic!("a wrong pair was decided"),
    }
}

fn approved(
    outcome: Result<HeldOutcome, SessionCtlError>,
) -> (Box<ApprovedCapabilityAdmission>, ApprovedAuthorization) {
    match outcome {
        Ok(HeldOutcome::Approved { approved, row }) => (approved, row),
        _ => panic!("the right pair was not approved"),
    }
}

/// Every wrong delivery is tried before the right one. The right one then
/// commits, only its own guest can open the Welcome, and the other still waits.
#[test]
fn swapped_rows_and_answers_change_nothing_and_the_right_pair_still_commits() {
    let mut desk = Desk::new();
    let (alice, bob) = (guest(), guest());
    let requests = [desk.request(0, 1, &alice), desk.request(1, 2, &bob)];
    let mut first = desk.hold(0, &requests[0]).unwrap();
    let mut second = desk.hold(1, &requests[1]).unwrap();
    let attempts = [*first.attempt_id(), *second.attempt_id()];
    let answer_first = first.take_review().unwrap().approve();
    let answer_second = second.take_review().unwrap().reject();
    desk.assert_both_wait(&attempts);

    // Each request with the other's row and its own, correct answer. The pair is
    // refused before the store is asked to record anything.
    let swapped_first = HeldRequest {
        pending: first.pending,
        row: second.row,
    };
    let swapped_second = HeldRequest {
        pending: second.pending,
        row: first.row,
    };
    let (swapped_first, answer_first) = unchanged(desk.decide(swapped_first, answer_first, NOW));
    let (swapped_second, answer_second) =
        unchanged(desk.decide(swapped_second, answer_second, NOW));
    desk.assert_both_wait(&attempts);
    let first = HeldRequest {
        pending: swapped_first.pending,
        row: swapped_second.row,
    };
    let second = HeldRequest {
        pending: swapped_second.pending,
        row: swapped_first.row,
    };

    // The right rows with each other's answer, first a decline, then an approval.
    let (mut first, answer_second) = unchanged(desk.decide(first, answer_second, NOW));
    let (mut second, answer_first) = unchanged(desk.decide(second, answer_first, NOW));
    desk.assert_both_wait(&attempts);
    assert!(first.take_review().is_none() && second.take_review().is_none());

    let (approved, row) = approved(desk.decide(first, answer_first, NOW));
    assert!(approved.key_package_reference() == alice.exact.key_package_reference());
    assert_eq!(
        desk.row(&attempts[0]),
        AuthorizationState::ApprovedPendingMembership
    );
    let welcome = desk.commit(0, &requests[0], approved, row);
    assert_eq!(desk.invitation(0), CONSUMED);
    assert_eq!(desk.invitation(1), RESERVED);
    assert_eq!(desk.row(&attempts[1]), AuthorizationState::PendingApproval);

    let open = |guest: &Guest<_>| {
        guest
            .client
            .join_group(WelcomeMessage::from_bytes(&welcome).unwrap(), NOW)
    };
    assert!(open(&bob).is_err(), "the wrong guest opened the Welcome");
    let joined = open(&alice).unwrap();
    assert_eq!((joined.member_count(), joined.epoch()), (2, 1));

    let Ok(HeldOutcome::Declined { row }) = desk.decide(second, answer_second, NOW) else {
        panic!("the second request's own decline was refused");
    };
    desk.storage
        .reject_authorization(row, &desk.protector, NOW)
        .unwrap();
    assert_eq!(desk.row(&attempts[1]), AuthorizationState::Rejected);
    assert_eq!(desk.invitation(1), AVAILABLE);
}

/// Equal values describe a request. They do not say which attempt it is. The
/// pair stays right because it is made once and never taken apart.
#[test]
fn equal_values_do_not_identify_an_attempt() {
    let mut desk = Desk::new();
    let request = desk.request(0, 1, &guest());
    let mut held = desk.hold(0, &request).unwrap();
    let attempt = *held.attempt_id();
    let old = held.take_review().unwrap().approve();
    // Break the pair: withdraw the live half only, then present the same bytes.
    desk.verifier
        .cancel_v2(&mut desk.registry, held.pending, NOW)
        .unwrap();
    let (pending, shadow) = desk.present(0, &request);
    let mixed = HeldRequest {
        pending,
        row: held.row,
    };
    assert!(mixed.describes_one_request(), "the bytes really are equal");
    // The live half is a new attempt, so the earlier answer still counts for
    // nothing, and the row is not approved.
    let (mixed, _) = unchanged(desk.decide(mixed, old, NOW));
    assert_eq!(desk.row(&attempt), AuthorizationState::PendingApproval);

    // `reserve` is the only way to pair outside this test. The store refuses to
    // open a second row for a request it has already seen, even once released.
    desk.storage
        .abandon_pending_authorization(mixed.row, &desk.protector, NOW)
        .unwrap();
    assert_eq!(
        HeldRequest::reserve(mixed.pending, shadow, &desk.storage, &desk.protector, NOW).err(),
        Some(StoreError::Replay)
    );
    assert_eq!(desk.row(&attempt), AuthorizationState::Abandoned);
}

#[test]
fn a_row_for_another_request_is_released_before_anyone_reviews_it() {
    let mut desk = Desk::new();
    let requests = [desk.request(0, 1, &guest()), desk.request(1, 2, &guest())];
    let (first, _) = desk.present(0, &requests[0]);
    let (_second, wrong) = desk.present(1, &requests[1]);
    assert_eq!(
        HeldRequest::reserve(first, wrong, &desk.storage, &desk.protector, NOW).err(),
        Some(StoreError::Conflict)
    );
    for slot in 0..2 {
        let (_, stored) = desk.invitation(slot);
        assert_eq!(stored, InvitationOpeningState::Available, "slot {slot}");
    }
}

#[test]
fn a_lost_review_is_cancelled_at_both_owners_and_a_fresh_request_can_join() {
    let mut desk = Desk::new();
    let request = desk.request(0, 1, &guest());
    let mut held = desk.hold(0, &request).unwrap();
    let attempt = *held.attempt_id();
    drop(held.take_review());
    assert!(held.take_review().is_none());
    desk.cancel(held).unwrap();
    assert_eq!(desk.row(&attempt), AuthorizationState::Abandoned);
    assert_eq!(desk.invitation(0), AVAILABLE);
    assert_eq!(desk.verifier.pending_count(), 0);

    let next = guest();
    let request = desk.request(0, 2, &next);
    let mut held = desk.hold(0, &request).unwrap();
    let answer = held.take_review().unwrap().approve();
    let (approved, row) = approved(desk.decide(held, answer, NOW));
    let welcome = desk.commit(0, &request, approved, row);
    let welcome = WelcomeMessage::from_bytes(&welcome).unwrap();
    assert!(next.client.join_group(welcome, NOW).is_ok());
}

/// The host role uses this path. A decline and a stray answer, even a stray
/// approval, both end its one request in memory and on disk.
#[test]
fn the_only_request_ends_at_both_owners_unless_its_own_review_approves() {
    fn stray(review: ApprovalReview) -> ApprovalReview {
        ReviewBinding::open(*review.context())
            .take_review()
            .unwrap()
    }
    type Reviewer = fn(ApprovalReview) -> ReviewedDecision;
    let cases: [(Reviewer, Option<&str>); 4] = [
        (|review| review.approve(), None),
        (|review| review.reject(), Some("join declined")),
        (
            |review| stray(review).approve(),
            Some("approval answer mismatch"),
        ),
        (
            |review| stray(review).reject(),
            Some("approval answer mismatch"),
        ),
    ];
    for (reviewer, refusal) in cases {
        let mut desk = Desk::new();
        let request = desk.request(0, 1, &guest());
        let mut held = desk.hold(0, &request).unwrap();
        let attempt = *held.attempt_id();
        let answer = reviewer(held.take_review().unwrap());
        let result = held.decide_only(
            &mut desk.verifier,
            &mut desk.registry,
            &desk.storage,
            &desk.protector,
            answer,
            NOW,
        );
        let (row, invitation, pending) = match refusal {
            None => (AuthorizationState::ApprovedPendingMembership, RESERVED, 1),
            Some(_) => (AuthorizationState::Abandoned, AVAILABLE, 0),
        };
        assert_eq!(result.as_ref().err(), refusal.map(stage).as_ref());
        assert_eq!(desk.row(&attempt), row, "{refusal:?}");
        assert_eq!(desk.invitation(0), invitation, "{refusal:?}");
        assert_eq!(desk.verifier.pending_count(), pending, "{refusal:?}");
    }
}

#[test]
fn approval_is_recorded_before_the_deadline_and_released_at_it() {
    for (now, recorded) in [(REQUEST_EXPIRES_AT - 1, true), (REQUEST_EXPIRES_AT, false)] {
        let mut desk = Desk::new();
        let request = desk.request(0, 1, &guest());
        let mut held = desk.hold(0, &request).unwrap();
        let attempt = *held.attempt_id();
        let answer = held.take_review().unwrap().approve();
        let outcome = desk.decide(held, answer, now);
        if recorded {
            drop(approved(outcome));
            assert_eq!(
                desk.row(&attempt),
                AuthorizationState::ApprovedPendingMembership
            );
        } else {
            assert_eq!(outcome.err(), Some(stage("approval decision")));
            assert_eq!(desk.row(&attempt), AuthorizationState::Abandoned);
            assert_eq!(desk.invitation(0), AVAILABLE);
        }
    }
}

/// Everything in memory survives here, which a real restart would not allow.
/// The reopened store must still refuse the old row and forget the attempt.
#[test]
fn an_answer_cannot_use_a_row_from_before_the_store_was_reopened() {
    let mut desk = Desk::new();
    let request = desk.request(0, 1, &guest());
    let mut held = desk.hold(0, &request).unwrap();
    let attempt = *held.attempt_id();
    let answer = held.take_review().unwrap().approve();
    // The open store holds a lock on its file, so close it before reopening.
    let elsewhere = TempDatabase::new().unwrap();
    desk.storage = SqlCipherStorage::create(elsewhere.path(), vault_key()).unwrap();
    desk.storage = SqlCipherStorage::open(desk.database.path(), vault_key()).unwrap();

    assert_eq!(
        desk.decide(held, answer, NOW).err(),
        Some(stage("durable approval decision"))
    );
    assert_eq!(desk.row(&attempt), AuthorizationState::PendingApproval);
    assert_eq!(
        desk.storage
            .recover_pre_membership_authorizations(&desk.protector, NOW)
            .unwrap(),
        1
    );
    assert_eq!(desk.row(&attempt), AuthorizationState::Abandoned);
}

/// Older stores keep these bytes. A change here is a record format change.
#[test]
fn the_approval_record_keeps_its_exact_bytes() {
    let context = ApprovalContext::new(
        AdmissionMethod::SecretCapability,
        [0x11; 16],
        [0x22; 16],
        [0x33; 32],
        0x0102_0304_0506_0708,
    )
    .unwrap();
    let mut expected = vec![1];
    expected.extend([0x11; 16]);
    expected.extend([0x22; 16]);
    expected.extend([0x33; 32]);
    expected.extend([1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(expected.len(), 73);
    assert!(encode_approval_record(&context) == expected);
}

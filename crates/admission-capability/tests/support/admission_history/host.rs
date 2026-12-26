//! The real provider, registry, HPKE and MLS behind one [`Host`].
//!
//! Every key, invitation, group and guest is fresh for each input. Time is
//! supplied and restart is simulated.

use super::{
    Flaw, Guest, Host, INVITATION_END, LAST_REQUEST_END, Reply, Request, SKEW, START, Scene, Seen,
    Shown, Snapshot,
};
use admission_capability::{
    ApprovedCapabilityAdmission, CapabilityAdmissionError, CapabilityAdmissionPolicy,
    CapabilityAdmissionVerifier, CapabilityApprovalOutcome, CommittedCapabilityJoin,
    PendingCapabilityApproval, VerifiedCapabilityAdmission,
};
use session_admission::{
    AdmissionMethod, ApprovalContext, ApprovalReview, PendingAdmission, ReviewedDecision,
};
use session_core::{
    InvitationPolicy, InvitationRegistry, IssuedCapabilityInvitationV2,
    ValidatedCapabilityInvitationV2,
};
use session_crypto_hpke::{AwsLcInvitationJoinProtector, InvitationJoinProtector};
use session_crypto_mls::{
    SessionGroupId, SessionMlsClient, SessionMlsConfig, SessionMlsGroup, TransientStorage,
    ValidatedKeyPackage, WelcomeMessage, create_client, create_key_package_validator,
};
use session_protocol::{
    CapabilityJoinRequest, DepositCapability, InvitationJoinBinding, JoinRequestBinding,
    LocalWelcomeDepositEndpoint, MlsKeyPackageBinding, ProtectedJoinRequest,
};

struct Device<C: SessionMlsConfig> {
    client: SessionMlsClient<C, TransientStorage>,
    package: Vec<u8>,
    exact: ValidatedKeyPackage,
}

struct Slot<G: SessionMlsConfig> {
    issued: IssuedCapabilityInvitationV2,
    validated: ValidatedCapabilityInvitationV2,
    group: SessionMlsGroup<G, TransientStorage>,
    pending: Option<PendingCapabilityApproval>,
    approved: Option<Box<ApprovedCapabilityAdmission>>,
    joined: Option<CommittedCapabilityJoin>,
}

struct RealHost<C: SessionMlsConfig, G: SessionMlsConfig> {
    now: u64,
    capacity: usize,
    registry: InvitationRegistry,
    verifiers: [CapabilityAdmissionVerifier; 2],
    slots: [Slot<G>; 2],
    devices: [Device<C>; 3],
}

fn registry() -> InvitationRegistry {
    InvitationRegistry::new(InvitationPolicy::new(3_600, SKEW, 8).expect("invitation policy"))
}

fn verifiers(capacity: usize) -> [CapabilityAdmissionVerifier; 2] {
    let policy =
        CapabilityAdmissionPolicy::new(LAST_REQUEST_END, SKEW, capacity).expect("admission policy");
    [
        CapabilityAdmissionVerifier::new(policy),
        CapabilityAdmissionVerifier::new(policy),
    ]
}

fn issue(
    registry: &mut InvitationRegistry,
    now: u64,
) -> (
    IssuedCapabilityInvitationV2,
    ValidatedCapabilityInvitationV2,
) {
    let generated = AwsLcInvitationJoinProtector::default()
        .generate_capability_invitation(START, START + INVITATION_END)
        .expect("invitation");
    let issued = registry.issue_v2(generated, now).expect("issue");
    let encoded = issued.encode_canonical().expect("encode");
    let validated = registry
        .validate_descriptor_v2(&encoded, now)
        .expect("own descriptor");
    (issued, validated)
}

/// A host with fresh invitations, groups, guests, verifiers and keys.
pub fn real_host(scene: Scene) -> Box<dyn Host> {
    let mut registry = registry();
    let groups = [0x91, 0x92].map(|tag| {
        let id = SessionGroupId::new([tag; 32]).expect("group ID");
        let client = create_client().expect("host");
        client.create_group(id, START).expect("host group")
    });
    let slots = groups.map(|group| {
        let (issued, validated) = issue(&mut registry, START);
        Slot {
            issued,
            validated,
            group,
            pending: None,
            approved: None,
            joined: None,
        }
    });
    let devices = Guest::ALL.map(|_| {
        let client = create_client().expect("guest");
        let package = client.generate_key_package(START).expect("package");
        let exact = create_key_package_validator()
            .validate_key_package(package.as_bytes(), START)
            .expect("validate package");
        Device {
            client,
            package: package.as_bytes().to_vec(),
            exact,
        }
    });
    Box::new(RealHost {
        now: START,
        capacity: scene.capacity,
        registry,
        verifiers: verifiers(scene.capacity),
        slots,
        devices,
    })
}

fn refusal(error: CapabilityAdmissionError) -> Reply {
    match error {
        CapabilityAdmissionError::Rejected => Reply::Rejected,
        CapabilityAdmissionError::Replay => Reply::Replay,
        CapabilityAdmissionError::CapacityExceeded => Reply::Full,
        CapabilityAdmissionError::ReservationMismatch => Reply::Mismatch,
        CapabilityAdmissionError::InvalidPolicy => panic!("policy checked at run time"),
    }
}

impl<C: SessionMlsConfig, G: SessionMlsConfig> RealHost<C, G> {
    /// Seals exactly this request, so sending it again is an identical copy.
    fn seal(&self, request: Request, flaw: Option<Flaw>) -> ProtectedJoinRequest {
        let own = &self.devices[request.guest as usize];
        let other = &self.devices[(request.guest as usize + 1) % 3];
        let from = |wrong| {
            if flaw == Some(wrong) { other } else { own }
        };
        let mut package = from(Flaw::Package).package.clone();
        if flaw == Some(Flaw::PackageBytes) {
            *package.last_mut().expect("package bytes") ^= 1;
        }
        let slot = request.guest.slot() ^ usize::from(flaw == Some(Flaw::Invitation));
        let issued = self.slots[slot].issued.invitation();
        let inner = CapabilityJoinRequest::new(
            InvitationJoinBinding::new(
                *issued.invitation_id(),
                *issued.join_challenge(),
                *issued.invitation_key_id(),
                *issued.inviter_verifying_key(),
            )
            .expect("invitation binding"),
            JoinRequestBinding::new(
                [request.id; 16],
                START + request.issued,
                START + request.end,
                [request.nonce; 32],
            )
            .expect("request binding"),
            MlsKeyPackageBinding::new(
                *from(Flaw::Reference).exact.key_package_reference(),
                package,
                *from(Flaw::Identity).exact.credential_identity(),
                *from(Flaw::LeafKey).exact.leaf_signature_key(),
            )
            .expect("package binding"),
            LocalWelcomeDepositEndpoint::new(
                [0x61; 16],
                [request.id; 16],
                DepositCapability::new([request.id; 32]).expect("synthetic right"),
                START + request.endpoint_end,
            )
            .expect("endpoint"),
        )
        .expect("request");
        let sealed = AwsLcInvitationJoinProtector::default()
            .seal_capability_request(issued, &inner)
            .expect("seal");
        if flaw != Some(Flaw::Ciphertext) {
            return sealed;
        }
        let mut ciphertext = sealed.ciphertext().to_vec();
        ciphertext[0] ^= 1;
        ProtectedJoinRequest::new(
            *sealed.invitation_id(),
            *sealed.invitation_key_id(),
            *sealed.encapsulated_key(),
            ciphertext,
        )
        .expect("altered request")
    }

    fn guest_of(&self, reference: &[u8; 32]) -> Option<Guest> {
        Guest::ALL
            .into_iter()
            .find(|guest| self.devices[*guest as usize].exact.key_package_reference() == reference)
    }
}

/// The label behind an identifier made of one repeated byte.
fn label(bytes: &[u8]) -> Option<u8> {
    let first = *bytes.first()?;
    bytes.iter().all(|byte| *byte == first).then_some(first)
}

impl<C: SessionMlsConfig, G: SessionMlsConfig> Host for RealHost<C, G> {
    fn verify(
        &mut self,
        verifier: usize,
        request: Request,
        flaw: Option<Flaw>,
    ) -> (Reply, Option<VerifiedCapabilityAdmission>) {
        let sealed = self.seal(request, flaw);
        let issued = &self.slots[request.guest.slot()].issued;
        let Ok(opened) = AwsLcInvitationJoinProtector::default().open_capability_request(
            issued.private_key(),
            issued.invitation(),
            &sealed,
        ) else {
            return (Reply::Unopened, None);
        };
        match self.verifiers[verifier].verify_and_reserve(opened, self.now) {
            Ok(verified) => (Reply::Verified, Some(verified)),
            Err(error) => (refusal(error), None),
        }
    }

    fn reserve(
        &mut self,
        verifier: usize,
        invitation: usize,
        verified: VerifiedCapabilityAdmission,
    ) -> (Reply, Option<ApprovalReview>) {
        let slot = &mut self.slots[invitation];
        match self.verifiers[verifier].reserve_v2_for_approval(
            &mut self.registry,
            &slot.validated,
            verified,
            self.now,
        ) {
            Ok(mut pending) => {
                let review = pending.take_review();
                assert!(slot.pending.replace(pending).is_none(), "displaced review");
                (Reply::Review, review)
            }
            Err(error) => (refusal(error), None),
        }
    }

    fn release(&mut self, verifier: usize, verified: VerifiedCapabilityAdmission) -> Reply {
        match self.verifiers[verifier].release(verified) {
            Ok(()) => Reply::Released,
            Err(error) => refusal(error),
        }
    }

    fn decide(
        &mut self,
        verifier: usize,
        slot: usize,
        answer: ReviewedDecision,
    ) -> (Reply, Option<ReviewedDecision>) {
        let slot = &mut self.slots[slot];
        let pending = slot.pending.take().expect("a waiting request");
        match self.verifiers[verifier].decide_v2(&mut self.registry, pending, answer, self.now) {
            Ok(CapabilityApprovalOutcome::Approved(approved)) => {
                slot.approved = Some(approved);
                (Reply::Approved, None)
            }
            Ok(CapabilityApprovalOutcome::Rejected) => (Reply::Declined, None),
            Ok(CapabilityApprovalOutcome::Misdirected { pending, answer }) => {
                slot.pending = Some(*pending);
                (Reply::Misdirected, Some(answer))
            }
            Err(error) => (refusal(error), None),
        }
    }

    fn cancel(&mut self, verifier: usize, slot: usize) -> Reply {
        let pending = self.slots[slot].pending.take().expect("a waiting request");
        match self.verifiers[verifier].cancel_v2(&mut self.registry, pending, self.now) {
            Ok(()) => Reply::Cancelled,
            Err(error) => refusal(error),
        }
    }

    fn add(&mut self, verifier: usize, slot: usize, apply_at: Option<u64>) -> Reply {
        let slot = &mut self.slots[slot];
        let approved = slot.approved.take().expect("an approval");
        let prepared = match self.verifiers[verifier].prepare_approved_add(
            &mut self.registry,
            approved,
            &mut slot.group,
            self.now,
        ) {
            Ok(prepared) => prepared,
            Err(error) => return refusal(error),
        };
        assert_eq!(prepared.current_group_epoch(), 0, "preparing is not adding");
        let Some(apply_at) = apply_at else {
            return Reply::Abandoned;
        };
        match prepared.apply(START + apply_at) {
            Ok(joined) => {
                slot.joined = Some(joined);
                Reply::Added
            }
            Err(CapabilityAdmissionError::Rejected) => Reply::Unapplied,
            Err(error) => refusal(error),
        }
    }

    fn set_time(&mut self, now: u64) {
        self.now = START + now;
    }

    /// Live state is lost. Added members remain and unused invitations are
    /// replaced. Reviews and answers that somehow survive must be worthless.
    fn restart(&mut self) {
        self.registry = registry();
        self.verifiers = verifiers(self.capacity);
        for slot in &mut self.slots {
            slot.pending = None;
            slot.approved = None;
            if slot.joined.is_none() {
                (slot.issued, slot.validated) = issue(&mut self.registry, self.now);
            }
        }
    }

    fn shown(&self, context: &ApprovalContext) -> Option<Shown> {
        let guest = self.guest_of(context.key_package_reference())?;
        let issued = &self.slots[guest.slot()].issued;
        (context.method() == AdmissionMethod::SecretCapability
            && context.invitation_id() == issued.invitation_id())
        .then_some(Shown {
            guest,
            id: label(context.join_request_id())?,
            end: context.expires_at_unix_seconds().checked_sub(START)?,
        })
    }

    fn look(&mut self) -> Snapshot {
        let mut reissued = false;
        for slot in &mut self.slots {
            if let Some(pending) = &mut slot.pending {
                reissued |= pending.take_review().is_some();
            }
        }
        Snapshot {
            slots: self.slots.each_ref().map(|slot| Seen {
                invitation: self.registry.lifecycle(slot.issued.invitation_id()),
                waiting: slot.pending.as_ref().and_then(|pending| {
                    let context = pending.approval_context();
                    (pending.invitation_id() == context.invitation_id()
                        && pending.join_request_id() == context.join_request_id()
                        && pending.key_package_reference() == context.key_package_reference())
                    .then(|| self.shown(&context))
                    .flatten()
                }),
                approved: slot.approved.as_ref().and_then(|approved| {
                    let context = approved.approval_context();
                    (approved.key_package_reference() == context.key_package_reference())
                        .then(|| self.shown(context))
                        .flatten()
                }),
                // The deposit right must be the one in the approved request.
                added: slot.joined.as_ref().and_then(|joined| {
                    let endpoint = joined.response_endpoint();
                    Some(Shown {
                        guest: self.guest_of(joined.key_package_reference())?,
                        id: label(endpoint.mailbox_id())?,
                        end: endpoint.expires_at_unix_seconds().checked_sub(START)?,
                    })
                }),
                members: slot.group.member_count(),
                epoch: slot.group.epoch(),
            }),
            entries: self
                .verifiers
                .each_ref()
                .map(CapabilityAdmissionVerifier::pending_count),
            invitations: self.registry.record_count(),
            reissued,
        }
    }

    fn join(&mut self, guest: Guest, slot: usize) -> Option<(usize, u64)> {
        let slot = &self.slots[slot];
        let joined = slot.joined.as_ref().expect("an added guest");
        let welcome =
            WelcomeMessage::from_bytes(joined.welcome().as_bytes()).expect("bounded Welcome");
        let group = self.devices[guest as usize]
            .client
            .join_group(welcome, self.now)
            .ok()?;
        (group.group_id() == slot.group.group_id()).then(|| (group.member_count(), group.epoch()))
    }
}

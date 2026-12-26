//! TEST-ONLY headless driver for runs that alternate admission methods (#484,
//! #511).
//!
//! Capability runs use the shipped admission, MLS and local mailbox code and
//! can add a member. Targeted runs use the #483 laboratory provider and end at
//! review. Every run gets a fresh invitation, host group, mailbox and device.
//! Only the counted account service outlives a run.

use admission_capability::{
    ApprovedCapabilityAdmission, CapabilityAdmissionPolicy, CapabilityAdmissionVerifier,
    CapabilityApprovalOutcome, ManualApprovalDecision, PendingCapabilityApproval,
};
use ed25519_dalek::VerifyingKey;
use session_admission::{PendingAdmission, ReviewedDecision};
use session_core::{
    InvitationPolicy, InvitationRegistry, IssuedCapabilityInvitationV2,
    ValidatedCapabilityInvitationV2,
};
use session_crypto_hpke::{AwsLcInvitationJoinProtector, InvitationJoinProtector};
use session_crypto_mls::{
    IncomingMessage, KeyPackageMessage, SessionGroupId, SessionMlsClient, SessionMlsConfig,
    SessionMlsGroup, TransientStorage, WelcomeMessage, create_client, create_key_package_validator,
};
use session_protocol::{
    CapabilityJoinRequest, InvitationJoinBinding, JoinRequestBinding, LocalWelcomeDepositEndpoint,
    MlsKeyPackageBinding, OpaqueEnvelope, ProtectedJoinRequest,
};
use session_transport::{
    LocalMailboxPolicy, LocalMemoryWelcomeTransport, LocalWelcomeAcknowledgementCapability,
    LocalWelcomeReceiveCapability,
};

use crate::offline_proof::{EXPECTED_HOST, Evidence, LIFETIME, NOW, TARGET};
use crate::signed_admission::{
    Account, Choice, Disclosure, Guest, Invitation, LabIssuer, OTHER_ACCOUNT, Refusal,
    SeenRequests, Stopped, TARGET_ACCOUNT, TargetedProvider, TargetedReview,
};

const REQUEST_LIFETIME: u64 = 2 * LIFETIME;

fn fresh<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    aws_lc_rs::rand::fill(&mut bytes).expect("synthetic randomness");
    bytes
}

// ---- Account service ----

/// Account-provider effects. A capability run must leave all of them unchanged.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Calls {
    /// The host resolved a display name to a stable subject.
    pub lookup: usize,
    /// The guest contacted the identity bridge.
    pub bridge: usize,
    /// The issuer signed a proof.
    pub evidence: usize,
    /// The host submitted a proof for review.
    pub review: usize,
}

impl Calls {
    fn since(self, earlier: Self) -> Self {
        Self {
            lookup: self.lookup - earlier.lookup,
            bridge: self.bridge - earlier.bridge,
            evidence: self.evidence - earlier.evidence,
            review: self.review - earlier.review,
        }
    }
}

/// The one service shared by every run. It holds no invitation or device.
pub struct AccountService {
    pub available: bool,
    issuer: LabIssuer,
    lookups: usize,
    bridge_contacts: usize,
    reviews: usize,
}

impl AccountService {
    fn new() -> Self {
        Self {
            available: true,
            issuer: LabIssuer::new(),
            lookups: 0,
            bridge_contacts: 0,
            reviews: 0,
        }
    }

    pub const fn calls(&self) -> Calls {
        Calls {
            lookup: self.lookups,
            bridge: self.bridge_contacts,
            evidence: self.issuer.contacts(),
            review: self.reviews,
        }
    }

    /// Resolves the only synthetic display name to its current subject.
    const fn lookup(&mut self) -> u64 {
        self.lookups += 1;
        TARGET
    }

    /// Contacts the bridge with one consent. An outage creates no evidence.
    pub fn prove(&mut self, run: &TargetedGuest, choice: Choice) -> Result<Evidence, Stop> {
        let guest = &run.0;
        let consent = Disclosure::prepare(&guest.request, guest.account)
            .and_then(|disclosure| disclosure.decide(choice))
            .map_err(Stop::Guest)?;
        self.bridge_contacts += 1;
        if !self.available {
            return Err(Stop::IssuerUnavailable);
        }
        self.issuer
            .attest(consent, &guest.request, guest.account)
            .map_err(Stop::Guest)
    }
}

// ---- Outcomes ----

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Capability,
    TargetedAccount,
}

/// Why a targeted run ended before review.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stop {
    StaleSelection,
    Guest(Stopped),
    IssuerUnavailable,
    Host(Refusal),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum End {
    /// The approved device joined through its Welcome.
    Joined,
    /// The host declined a capability request.
    Declined,
    /// The host saw a matching account. Nobody was approved or added.
    ReviewedWithoutMembership,
    Stopped(Stop),
}

/// Host group and mailbox state, observed directly after each step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Membership {
    pub members: usize,
    pub epoch: u64,
    pub welcome_waiting: bool,
}

impl Membership {
    pub const HOST_ONLY: Self = Self {
        members: 1,
        epoch: 0,
        welcome_waiting: false,
    };
}

/// Categories and counts only. Safe to print.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub method: Method,
    pub end: End,
    pub calls: Calls,
    pub membership: Membership,
}

/// Identifiers that must differ in every run. Compared, never printed.
pub struct Fresh {
    pub invitation: [u8; 16],
    pub request: [u8; 16],
    pub device: [u8; 32],
    pub group: [u8; 32],
}

// ---- Host session shared by both methods ----

/// One host group and Welcome mailbox. Both methods own one, so a targeted run
/// can show that review left real membership and delivery state alone.
struct HostSession<C: SessionMlsConfig> {
    group: SessionMlsGroup<C, TransientStorage>,
    transport: LocalMemoryWelcomeTransport,
    receive: LocalWelcomeReceiveCapability,
    acknowledge: LocalWelcomeAcknowledgementCapability,
}

fn host_session() -> (
    HostSession<impl SessionMlsConfig>,
    LocalWelcomeDepositEndpoint,
) {
    let mut transport = LocalMemoryWelcomeTransport::new(
        LocalMailboxPolicy::new(300, 1).expect("bounded mailbox policy"),
    )
    .expect("local transport");
    let (deposit, receive, acknowledge) = transport
        .create_welcome_mailbox(NOW + REQUEST_LIFETIME, NOW)
        .expect("Welcome mailbox")
        .into_parts();
    let group = create_client()
        .expect("host client")
        .create_group(SessionGroupId::new(fresh()).expect("group ID"), NOW)
        .expect("host group");
    (
        HostSession {
            group,
            transport,
            receive,
            acknowledge,
        },
        deposit,
    )
}

impl<C: SessionMlsConfig> HostSession<C> {
    fn membership(&mut self) -> Membership {
        Membership {
            members: self.group.member_count(),
            epoch: self.group.epoch(),
            welcome_waiting: self
                .transport
                .receive(&self.receive, NOW)
                .expect("mailbox is readable")
                .is_some(),
        }
    }
}

// ---- Capability run ----

/// One capability conversation over local delivery.
pub struct CapabilityRun<H: SessionMlsConfig, G: SessionMlsConfig> {
    session: HostSession<H>,
    pub registry: InvitationRegistry,
    pub issued: IssuedCapabilityInvitationV2,
    validated: ValidatedCapabilityInvitationV2,
    pub verifier: CapabilityAdmissionVerifier,
    guest: SessionMlsClient<G, TransientStorage>,
    pub request: ProtectedJoinRequest,
    pub key_package: KeyPackageMessage,
    device: [u8; 32],
    request_id: [u8; 16],
    pending: Option<PendingCapabilityApproval>,
    added: Option<[u8; 32]>,
    /// Bytes that crossed a boundary between the two clients.
    pub wire: Vec<Vec<u8>>,
}

fn invitation_registry() -> InvitationRegistry {
    InvitationRegistry::new(InvitationPolicy::new(3_600, 5, 8).expect("invitation policy"))
}

fn admission_verifier() -> CapabilityAdmissionVerifier {
    CapabilityAdmissionVerifier::new(
        CapabilityAdmissionPolicy::new(3_600, 5, 8).expect("admission policy"),
    )
}

pub fn capability_run() -> CapabilityRun<impl SessionMlsConfig, impl SessionMlsConfig> {
    let (session, deposit) = host_session();
    let protector = AwsLcInvitationJoinProtector::new();
    let generated = protector
        .generate_capability_invitation(NOW, NOW + 300)
        .expect("invitation");
    let mut registry = invitation_registry();
    let issued = registry.issue_v2(generated, NOW).expect("issue");
    let descriptor = issued.encode_canonical().expect("descriptor");
    let validated = registry
        .validate_descriptor_v2(&descriptor, NOW)
        .expect("valid descriptor");

    let guest = create_client().expect("guest client");
    let key_package = guest.generate_key_package(NOW).expect("guest KeyPackage");
    let exact = create_key_package_validator()
        .validate_key_package(key_package.as_bytes(), NOW)
        .expect("valid KeyPackage");
    let invitation = issued.invitation();
    let request_id = fresh();
    let request = CapabilityJoinRequest::new(
        InvitationJoinBinding::new(
            *invitation.invitation_id(),
            *invitation.join_challenge(),
            *invitation.invitation_key_id(),
            *invitation.inviter_verifying_key(),
        )
        .expect("invitation binding"),
        JoinRequestBinding::new(request_id, NOW, NOW + REQUEST_LIFETIME, fresh())
            .expect("request binding"),
        MlsKeyPackageBinding::new(
            *exact.key_package_reference(),
            key_package.as_bytes().to_vec(),
            *exact.credential_identity(),
            *exact.leaf_signature_key(),
        )
        .expect("device binding"),
        deposit,
    )
    .expect("join request");
    let request = protector
        .seal_capability_request(invitation, &request)
        .expect("sealed request");
    let wire = vec![request.encode_canonical().expect("request bytes")];
    CapabilityRun {
        session,
        registry,
        validated,
        issued,
        verifier: admission_verifier(),
        guest,
        request,
        key_package,
        device: *exact.key_package_reference(),
        request_id,
        pending: None,
        added: None,
        wire,
    }
}

impl<H: SessionMlsConfig, G: SessionMlsConfig> CapabilityRun<H, G> {
    pub fn membership(&mut self) -> Membership {
        self.session.membership()
    }

    pub fn fresh(&self) -> Fresh {
        Fresh {
            invitation: *self.issued.invitation_id(),
            request: self.request_id,
            device: self.device,
            group: *self.session.group.group_id(),
        }
    }

    /// Whether this host can open a protected request at all.
    pub fn opens(&self, request: &ProtectedJoinRequest) -> bool {
        AwsLcInvitationJoinProtector::new()
            .open_capability_request(self.issued.private_key(), self.issued.invitation(), request)
            .is_ok()
    }

    /// Verifies this run's request and holds it for a decision. Returns false
    /// when admission refuses it. A refusal leaves an earlier request waiting.
    #[must_use]
    pub fn present(&mut self) -> bool {
        let opened = AwsLcInvitationJoinProtector::new()
            .open_capability_request(
                self.issued.private_key(),
                self.issued.invitation(),
                &self.request,
            )
            .expect("own request opens");
        let Ok(verified) = self.verifier.verify_and_reserve(opened, NOW) else {
            return false;
        };
        let Ok(pending) = self.verifier.reserve_v2_for_approval(
            &mut self.registry,
            &self.validated,
            verified,
            NOW,
        ) else {
            return false;
        };
        assert!(
            pending.approval_context().key_package_reference() == &self.device,
            "review must describe the requesting device"
        );
        self.pending = Some(pending);
        true
    }

    pub const fn awaits_decision(&self) -> bool {
        self.pending.is_some()
    }

    /// Restarts the host's in-memory admission state. The invitation and any
    /// pending request or approval are lost. Existing membership remains.
    pub fn restart_host(&mut self) {
        self.pending = None;
        self.registry = invitation_registry();
        self.verifier = admission_verifier();
    }

    /// The device added to the host group, taken from the committed Add.
    pub const fn added_device(&self) -> Option<[u8; 32]> {
        self.added
    }

    /// Records the host's explicit decision. Approval alone adds nobody.
    pub fn decide(
        &mut self,
        decision: ManualApprovalDecision,
    ) -> Option<Box<ApprovedCapabilityAdmission>> {
        let answer = self.answer(decision);
        let Ok(approved) = self.offer(answer) else {
            panic!("this run refused its own review's answer")
        };
        approved
    }

    /// Answers this run's own review, without delivering the answer.
    pub fn answer(&mut self, decision: ManualApprovalDecision) -> ReviewedDecision {
        let pending = self.pending.as_mut().expect("request awaits a decision");
        let review = pending.take_review().expect("unused review");
        match decision {
            ManualApprovalDecision::Approve => review.approve(),
            ManualApprovalDecision::Reject => review.reject(),
        }
    }

    /// Offers an answer, which may belong to another run. That one comes back
    /// and this run keeps waiting.
    pub fn offer(
        &mut self,
        answer: ReviewedDecision,
    ) -> Result<Option<Box<ApprovedCapabilityAdmission>>, ReviewedDecision> {
        let pending = self.pending.take().expect("request awaits a decision");
        match self
            .verifier
            .decide_v2(&mut self.registry, pending, answer, NOW)
            .expect("decision")
        {
            CapabilityApprovalOutcome::Approved(approved) => Ok(Some(approved)),
            CapabilityApprovalOutcome::Rejected => Ok(None),
            CapabilityApprovalOutcome::Misdirected { pending, answer } => {
                self.pending = Some(*pending);
                Err(answer)
            }
        }
    }

    /// Tries to add a member with an approval, which may belong to another run.
    pub fn add(&mut self, approved: Box<ApprovedCapabilityAdmission>) -> bool {
        let Ok(prepared) = self.verifier.prepare_approved_add(
            &mut self.registry,
            approved,
            &mut self.session.group,
            NOW,
        ) else {
            return false;
        };
        let committed = prepared.apply(NOW).expect("MLS Add");
        self.added = Some(*committed.key_package_reference());
        let envelope = OpaqueEnvelope::new(
            fresh(),
            NOW + LIFETIME,
            committed.welcome().as_bytes().to_vec(),
        )
        .expect("Welcome envelope");
        self.wire
            .push(envelope.encode_canonical().expect("envelope bytes"));
        self.session
            .transport
            .deposit(committed.response_endpoint(), envelope, NOW)
            .expect("local delivery");
        true
    }

    /// The approved guest joins from its mailbox and proves shared membership.
    pub fn join(&mut self) {
        let delivery = self
            .session
            .transport
            .receive(&self.session.receive, NOW)
            .expect("mailbox is readable")
            .expect("Welcome was delivered");
        let welcome =
            WelcomeMessage::from_bytes(delivery.envelope().ciphertext()).expect("Welcome framing");
        // Only the owner of the approved KeyPackage can open this Welcome.
        let mut joined = self.guest.join_group(welcome, NOW).expect("guest joins");
        self.session
            .transport
            .acknowledge(&self.session.acknowledge, *delivery.delivery_id(), NOW)
            .expect("Welcome acknowledged");
        assert!(joined.group_id() == self.session.group.group_id());

        let sent = joined
            .encrypt_application_message(b"synthetic hello")
            .expect("guest message");
        self.wire.push(sent.as_bytes().to_vec());
        let IncomingMessage::Application(received) = self
            .session
            .group
            .process_message(sent)
            .expect("host reads the guest")
        else {
            panic!("expected an application message");
        };
        assert!(received.as_slice() == b"synthetic hello");
    }
}

// ---- Targeted run ----

/// The guest side of a targeted run.
pub struct TargetedGuest(pub Guest);

/// One targeted conversation. It ends at review.
pub struct TargetedRun<C: SessionMlsConfig> {
    session: HostSession<C>,
    issuer: VerifyingKey,
    invitation: Invitation,
    pub provider: TargetedProvider,
    pub guest: TargetedGuest,
    /// Evidence the host received but has not necessarily reviewed.
    pub proof: Option<Evidence>,
}

pub fn targeted_run(
    accounts: &AccountService,
    subject: u64,
) -> TargetedRun<impl SessionMlsConfig + use<>> {
    let (session, _deposit) = host_session();
    let invitation = Invitation {
        id: fresh(),
        challenge: fresh(),
        verifier: EXPECTED_HOST,
        expected_subject: subject,
    };
    let mut guest = Guest::new(0, TARGET_ACCOUNT);
    guest.request.invitation = invitation.id;
    guest.request.challenge = invitation.challenge;
    guest.request.request_id = fresh();
    let issuer = accounts.issuer.verifying_key();
    TargetedRun {
        session,
        issuer,
        invitation,
        provider: TargetedProvider::start(issuer, invitation, SeenRequests::default()),
        guest: TargetedGuest(guest),
        proof: None,
    }
}

impl<C: SessionMlsConfig> TargetedRun<C> {
    pub fn membership(&mut self) -> Membership {
        self.session.membership()
    }

    pub fn fresh(&self) -> Fresh {
        let request = &self.guest.0.request;
        Fresh {
            invitation: request.invitation,
            request: request.request_id,
            device: request.reference,
            group: *self.session.group.group_id(),
        }
    }

    pub fn open(&mut self) -> Result<(), Refusal> {
        let guest = &self.guest.0;
        self.provider.open(
            guest.request.request_id,
            guest.key_package.as_bytes(),
            NOW + REQUEST_LIFETIME,
            NOW,
        )
    }

    /// Everything before review. Stops at the first refusal and never tries
    /// another method.
    pub fn request(&mut self, accounts: &mut AccountService, choice: Choice) -> Result<(), Stop> {
        // Recheck the subject this invitation names. A later selection cannot
        // rebind it, so stop before the guest discloses anything.
        if accounts.lookup() != self.invitation.expected_subject {
            return Err(Stop::StaleSelection);
        }
        let proof = accounts.prove(&self.guest, choice)?;
        self.open().map_err(Stop::Host)?;
        self.proof = Some(proof);
        Ok(())
    }

    /// Restarts the host process. Only seen request IDs survive.
    pub fn restart_host(&mut self) {
        let empty = TargetedProvider::start(self.issuer, self.invitation, SeenRequests::default());
        let seen = std::mem::replace(&mut self.provider, empty).stop();
        self.provider = TargetedProvider::start(self.issuer, self.invitation, seen);
    }

    pub fn review(
        &mut self,
        accounts: &mut AccountService,
        proof: &Evidence,
    ) -> Result<TargetedReview, Refusal> {
        accounts.reviews += 1;
        self.provider
            .review(self.guest.0.request.request_id, proof, NOW)
    }
}

// ---- Driver ----

/// Runs conversations one after another. Nothing but the account service, the
/// recorded wire bytes and the log carries over.
pub struct MixedLab {
    pub accounts: AccountService,
    /// The subject the host selected earlier for the shared display name.
    pub selection: Account,
    pub wire: Vec<Vec<u8>>,
    pub log: Vec<String>,
    pub used: Vec<Fresh>,
}

impl MixedLab {
    pub fn new() -> Self {
        Self {
            accounts: AccountService::new(),
            selection: TARGET_ACCOUNT,
            wire: Vec::new(),
            log: Vec::new(),
            used: Vec::new(),
        }
    }

    /// Makes the saved selection name an account that has since changed.
    pub const fn make_selection_stale(&mut self) {
        self.selection = OTHER_ACCOUNT;
    }

    fn finish(
        &mut self,
        method: Method,
        end: End,
        before: Calls,
        membership: Membership,
    ) -> Report {
        let report = Report {
            method,
            end,
            calls: self.accounts.calls().since(before),
            membership,
        };
        self.log.push(format!("{report:?}"));
        report
    }

    pub fn capability(&mut self, decision: ManualApprovalDecision) -> Report {
        let before = self.accounts.calls();
        let mut run = capability_run();
        assert_eq!(run.membership(), Membership::HOST_ONLY);
        assert!(run.present(), "fresh request waits for a decision");
        assert_eq!(run.membership(), Membership::HOST_ONLY, "before a decision");
        let end = match run.decide(decision) {
            None => End::Declined,
            Some(approved) => {
                assert_eq!(run.membership(), Membership::HOST_ONLY, "before the Add");
                assert!(run.add(approved), "own approval adds its device");
                assert!(
                    run.added_device() == Some(run.fresh().device),
                    "only the approved device may be added"
                );
                run.join();
                End::Joined
            }
        };
        self.used.push(run.fresh());
        self.wire.append(&mut run.wire);
        let membership = run.membership();
        self.finish(Method::Capability, end, before, membership)
    }

    pub fn targeted(&mut self, choice: Choice) -> Report {
        let before = self.accounts.calls();
        let mut run = targeted_run(&self.accounts, self.selection.subject);
        let end = match self.targeted_steps(&mut run, choice) {
            Ok(review) => {
                self.log.push(format!("{review:?}"));
                End::ReviewedWithoutMembership
            }
            Err(stop) => End::Stopped(stop),
        };
        self.used.push(run.fresh());
        let membership = run.membership();
        self.finish(Method::TargetedAccount, end, before, membership)
    }

    fn targeted_steps(
        &mut self,
        run: &mut TargetedRun<impl SessionMlsConfig>,
        choice: Choice,
    ) -> Result<TargetedReview, Stop> {
        run.request(&mut self.accounts, choice)?;
        let proof = run.proof.take().expect("evidence arrived");
        run.review(&mut self.accounts, &proof).map_err(Stop::Host)
    }
}

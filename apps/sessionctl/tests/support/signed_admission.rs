//! TEST-ONLY laboratory provider for targeted signed admission (#483).
//!
//! It checks how a second provider could reach host review. It does not
//! implement `PendingAdmission`: `ApprovalContext` can only name
//! `SecretCapability`, which would misdescribe this evidence. The lab therefore
//! has its own review type until a reviewed change to ADR 0022 decides how the
//! shared contract names another method. No approval, Add, durable store, wire
//! format or network is present.

use std::fmt;

use ed25519_dalek::{SigningKey, VerifyingKey};
use session_crypto_mls::{KeyPackageMessage, ValidatedKeyPackage, create_key_package_validator};

use crate::offline_proof::{
    EXPECTED_HOST, Evidence, LIFETIME, OTHER, Request, TARGET, synthetic_issuer,
};

pub const LAB_METHOD: &str = "test-only synthetic signed proof";
pub const MAXIMUM_REQUESTS: usize = 4;

/// A synthetic account. The name is for display and never decides a match.
#[derive(Clone, Copy)]
pub struct Account {
    pub display_name: &'static str,
    pub subject: u64,
}

pub const TARGET_ACCOUNT: Account = Account {
    display_name: "Demo Guest",
    subject: TARGET,
};
pub const OTHER_ACCOUNT: Account = Account {
    display_name: "Demo Guest",
    subject: OTHER,
};

// ---- Guest: disclosure decision ----

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Choice {
    Share,
    Decline,
}

/// Why the guest stopped before contacting the issuer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stopped {
    DestinationChanged,
    Declined,
    ChangedAfterConsent,
}

/// What the guest is asked to share, and with whom.
pub struct Disclosure {
    shown: Vec<u8>,
}

impl Disclosure {
    pub const FACTS: [&str; 4] = [
        "numeric account ID",
        "session credential identity",
        "public signing key",
        "MLS KeyPackage reference",
    ];

    /// Refuses before asking when the destination is not the expected host.
    pub fn prepare(request: &Request, account: Account) -> Result<Self, Stopped> {
        if request.verifier != EXPECTED_HOST {
            return Err(Stopped::DestinationChanged);
        }
        Ok(Self {
            shown: request.payload(account.subject, 0, 0),
        })
    }

    pub fn decide(self, choice: Choice) -> Result<Consent, Stopped> {
        match choice {
            Choice::Share => Ok(Consent { shown: self.shown }),
            Choice::Decline => Err(Stopped::Declined),
        }
    }
}

/// One use, for exactly the account, destination, request and device shown.
pub struct Consent {
    shown: Vec<u8>,
}

/// In-memory issuer that counts every contact.
pub struct LabIssuer {
    key: SigningKey,
    contacts: usize,
}

impl LabIssuer {
    pub fn new() -> Self {
        Self {
            key: synthetic_issuer(),
            contacts: 0,
        }
    }

    pub const fn contacts(&self) -> usize {
        self.contacts
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// Creates evidence only for what the consent covered.
    pub fn attest(
        &mut self,
        consent: Consent,
        request: &Request,
        account: Account,
    ) -> Result<Evidence, Stopped> {
        if consent.shown != request.payload(account.subject, 0, 0) {
            return Err(Stopped::ChangedAfterConsent);
        }
        self.contacts += 1;
        Ok(request.sign(&self.key, account.subject))
    }
}

// ---- Host: targeted provider ----

/// Independently chosen by the host before any request arrives.
#[derive(Clone, Copy)]
pub struct Invitation {
    pub id: [u8; 16],
    pub challenge: [u8; 32],
    pub verifier: [u8; 32],
    pub expected_subject: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    InvalidDevice,
    RequestAlreadySeen,
    CapacityExceeded,
    InvitationInReview,
    NotPending,
    InvalidProof,
    DifferentAccount,
    OutsideLifetime,
}

/// Request IDs that must outlive the process. It holds no proof, KeyPackage or
/// decision, so it can refuse a request but never recreate one. This stands in
/// for the durable replay shadow in ADR 0023. It is not persistent storage.
#[derive(Default)]
pub struct SeenRequests(Vec<[u8; 16]>);

struct PendingRequest {
    binding: Request,
    package: ValidatedKeyPackage,
    expires_at: u64,
}

pub struct TargetedProvider {
    issuer: VerifyingKey,
    invitation: Invitation,
    pending: Vec<PendingRequest>,
    seen: SeenRequests,
    in_review: bool,
}

impl TargetedProvider {
    /// Starts with no pending request, including after a restart.
    pub const fn start(issuer: VerifyingKey, invitation: Invitation, seen: SeenRequests) -> Self {
        Self {
            issuer,
            invitation,
            pending: Vec::new(),
            seen,
            in_review: false,
        }
    }

    /// Stops the process. Pending requests and any review are lost.
    pub fn stop(self) -> SeenRequests {
        self.seen
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Validates the device and derives the expected ADR 0009 tuple from it and
    /// this host's own invitation. Checks finish before any state changes.
    pub fn open(
        &mut self,
        request_id: [u8; 16],
        key_package: &[u8],
        expires_at: u64,
        now: u64,
    ) -> Result<(), Refusal> {
        if self.in_review {
            return Err(Refusal::InvitationInReview);
        }
        if self.seen.0.contains(&request_id) {
            return Err(Refusal::RequestAlreadySeen);
        }
        if self.seen.0.len() >= MAXIMUM_REQUESTS {
            return Err(Refusal::CapacityExceeded);
        }
        if now >= expires_at {
            return Err(Refusal::OutsideLifetime);
        }
        let package = create_key_package_validator()
            .validate_key_package(key_package, now)
            .map_err(|_| Refusal::InvalidDevice)?;
        let binding = Request {
            invitation: self.invitation.id,
            challenge: self.invitation.challenge,
            request_id,
            verifier: self.invitation.verifier,
            reference: *package.key_package_reference(),
            identity: *package.credential_identity(),
            leaf: *package.leaf_signature_key(),
        };
        self.seen.0.push(request_id);
        self.pending.push(PendingRequest {
            binding,
            package,
            expires_at,
        });
        Ok(())
    }

    /// Moves one matching request into review. A refusal leaves it pending.
    pub fn review(
        &mut self,
        request_id: [u8; 16],
        proof: &Evidence,
        now: u64,
    ) -> Result<TargetedReview, Refusal> {
        let position = self
            .pending
            .iter()
            .position(|pending| pending.binding.request_id == request_id)
            .ok_or(Refusal::NotPending)?;
        let pending = &self.pending[position];
        let expected = pending
            .binding
            .payload(proof.subject, proof.issued, proof.expires);
        self.issuer
            .verify_strict(&expected, &proof.signature)
            .map_err(|_| Refusal::InvalidProof)?;
        if proof.subject != self.invitation.expected_subject {
            return Err(Refusal::DifferentAccount);
        }
        if !(proof.issued..proof.expires).contains(&now)
            || proof.expires - proof.issued > LIFETIME
            || now >= pending.expires_at
        {
            return Err(Refusal::OutsideLifetime);
        }
        let PendingRequest {
            binding,
            package,
            expires_at,
        } = self.pending.swap_remove(position);
        // One invitation has one review. Competing requests end here.
        self.pending.clear();
        self.in_review = true;
        Ok(TargetedReview {
            context: LabReviewContext {
                method: LAB_METHOD,
                invitation_id: binding.invitation,
                request_id: binding.request_id,
                key_package_reference: binding.reference,
                expires_at: proof.expires.min(expires_at),
            },
            package,
        })
    }
}

/// Display-only facts. Copying them grants nothing.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct LabReviewContext {
    pub method: &'static str,
    pub invitation_id: [u8; 16],
    pub request_id: [u8; 16],
    pub key_package_reference: [u8; 32],
    pub expires_at: u64,
}

impl fmt::Debug for LabReviewContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LabReviewContext")
            .field("method", &self.method)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// The one review, still owning the exact validated KeyPackage. It has no
/// approval, Add or package accessor and cannot be cloned.
pub struct TargetedReview {
    context: LabReviewContext,
    package: ValidatedKeyPackage,
}

impl TargetedReview {
    pub const fn context(&self) -> LabReviewContext {
        self.context
    }

    /// Whether the owned KeyPackage is the one described to the reviewer.
    pub fn owns_described_device(&self) -> bool {
        // Naming every field makes a new authority a compile error here.
        let Self { context, package } = self;
        package.key_package_reference() == &context.key_package_reference
    }
}

impl fmt::Debug for TargetedReview {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("TargetedReview")
            .field(&self.context)
            .finish()
    }
}

// ---- Offline driver ----

pub struct Guest {
    pub request: Request,
    pub key_package: KeyPackageMessage,
    pub account: Account,
}

impl Guest {
    pub fn new(marker: u8, account: Account) -> Self {
        let (mut request, key_package) = Request::generate().expect("synthetic device");
        request.request_id = [marker; 16];
        Self {
            request,
            key_package,
            account,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    GuestStopped(Stopped),
    HostRefused(Refusal),
}

/// Runs both sides in one process with a counted issuer.
pub struct OfflineLab {
    pub issuer: LabIssuer,
    pub host: TargetedProvider,
    pub invitation: Invitation,
}

impl OfflineLab {
    pub fn new() -> Self {
        let issuer = LabIssuer::new();
        let invitation = Invitation {
            id: [1; 16],
            challenge: [2; 32],
            verifier: EXPECTED_HOST,
            expected_subject: TARGET,
        };
        Self {
            host: TargetedProvider::start(
                issuer.verifying_key(),
                invitation,
                SeenRequests::default(),
            ),
            issuer,
            invitation,
        }
    }

    pub fn open(&mut self, guest: &Guest, now: u64) -> Result<(), Refusal> {
        self.host.open(
            guest.request.request_id,
            guest.key_package.as_bytes(),
            now + 2 * LIFETIME,
            now,
        )
    }

    /// Asks for evidence with the guest's consent.
    pub fn prove(&mut self, guest: &Guest, choice: Choice) -> Result<Evidence, Stopped> {
        let consent = Disclosure::prepare(&guest.request, guest.account)?.decide(choice)?;
        self.issuer.attest(consent, &guest.request, guest.account)
    }

    /// One complete attempt. The host hears nothing if the guest stops.
    pub fn attempt(
        &mut self,
        guest: &Guest,
        choice: Choice,
        now: u64,
    ) -> Result<TargetedReview, Outcome> {
        let proof = self.prove(guest, choice).map_err(Outcome::GuestStopped)?;
        self.open(guest, now).map_err(Outcome::HostRefused)?;
        self.host
            .review(guest.request.request_id, &proof, now)
            .map_err(Outcome::HostRefused)
    }

    /// Replaces the host process, keeping only seen request IDs.
    pub fn restart_host(self) -> Self {
        let Self {
            issuer,
            host,
            invitation,
        } = self;
        Self {
            host: TargetedProvider::start(issuer.verifying_key(), invitation, host.stop()),
            issuer,
            invitation,
        }
    }
}

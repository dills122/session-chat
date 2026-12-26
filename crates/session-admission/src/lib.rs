#![forbid(unsafe_code)]

//! Provider-neutral admission and approval contracts.

use std::{error::Error, fmt, sync::Arc};

/// Byte length of an invitation or join-request identifier.
pub const ADMISSION_IDENTIFIER_BYTES: usize = 16;
/// Byte length of the canonical MLS KeyPackage reference in the Phase 1 suite.
pub const KEY_PACKAGE_REFERENCE_BYTES: usize = 32;

/// Admission mechanism that produced one pending approval request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionMethod {
    /// Possession of the invitation-scoped secret capability was verified.
    SecretCapability,
}

/// What one [`ReviewedDecision`] says.
///
/// This names a decision but no request, so no provider accepts it as an
/// answer. Only [`ApprovalReview::approve`] and [`ApprovalReview::reject`]
/// create an answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalDecision {
    /// Continue with the exact provider-owned admission authority.
    Approve,
    /// Reject the request and release its provider-owned reservations.
    Reject,
}

/// Coarse failure from the provider-neutral admission contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionContractError {
    /// A required identifier, KeyPackage reference, or expiration was zero.
    InvalidContext,
}

impl fmt::Display for AdmissionContractError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid admission approval context")
    }
}

impl Error for AdmissionContractError {}

/// Non-authorizing metadata shown to an approval policy or user interface.
///
/// This value deliberately carries no admission proof, bearer capability,
/// parsed KeyPackage, invitation reservation, replay authority, or membership
/// authority. Approving a copied or reconstructed context grants nothing; the
/// concrete provider must consume its original one-shot value.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ApprovalContext {
    method: AdmissionMethod,
    invitation_id: [u8; ADMISSION_IDENTIFIER_BYTES],
    join_request_id: [u8; ADMISSION_IDENTIFIER_BYTES],
    key_package_reference: [u8; KEY_PACKAGE_REFERENCE_BYTES],
    expires_at_unix_seconds: u64,
}

impl ApprovalContext {
    /// Creates display-only approval metadata after structural validation.
    pub fn new(
        method: AdmissionMethod,
        invitation_id: [u8; ADMISSION_IDENTIFIER_BYTES],
        join_request_id: [u8; ADMISSION_IDENTIFIER_BYTES],
        key_package_reference: [u8; KEY_PACKAGE_REFERENCE_BYTES],
        expires_at_unix_seconds: u64,
    ) -> Result<Self, AdmissionContractError> {
        if invitation_id == [0; ADMISSION_IDENTIFIER_BYTES]
            || join_request_id == [0; ADMISSION_IDENTIFIER_BYTES]
            || key_package_reference == [0; KEY_PACKAGE_REFERENCE_BYTES]
            || expires_at_unix_seconds == 0
        {
            return Err(AdmissionContractError::InvalidContext);
        }
        Ok(Self {
            method,
            invitation_id,
            join_request_id,
            key_package_reference,
            expires_at_unix_seconds,
        })
    }

    /// Returns the evidence mechanism already verified by the provider.
    #[must_use]
    pub const fn method(&self) -> AdmissionMethod {
        self.method
    }

    /// Returns the invitation identifier awaiting a decision.
    #[must_use]
    pub const fn invitation_id(&self) -> &[u8; ADMISSION_IDENTIFIER_BYTES] {
        &self.invitation_id
    }

    /// Returns the join-request identifier awaiting a decision.
    #[must_use]
    pub const fn join_request_id(&self) -> &[u8; ADMISSION_IDENTIFIER_BYTES] {
        &self.join_request_id
    }

    /// Returns the exact KeyPackage reference already bound by the provider.
    #[must_use]
    pub const fn key_package_reference(&self) -> &[u8; KEY_PACKAGE_REFERENCE_BYTES] {
        &self.key_package_reference
    }

    /// Returns the request expiration that must be rechecked before mutation.
    #[must_use]
    pub const fn expires_at_unix_seconds(&self) -> u64 {
        self.expires_at_unix_seconds
    }
}

impl fmt::Debug for ApprovalContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApprovalContext")
            .field("method", &self.method)
            .field("expires_at_unix_seconds", &self.expires_at_unix_seconds)
            .finish_non_exhaustive()
    }
}

/// The provider's half of one live review.
///
/// A provider opens one binding for each reservation and keeps it inside the
/// pending value that owns the exact evidence. The binding matches an answer to
/// its review. It decides nothing about time, policy, replay or membership.
///
/// Anyone may open a binding, but its reviews answer only that binding. An
/// equal [`ApprovalContext`] in another binding is a different review.
pub struct ReviewBinding {
    context: ApprovalContext,
    // The allocation is the identity. Each half and each answer keeps it alive,
    // so a later review cannot reuse the address of one that can still answer.
    instance: Arc<()>,
    issued: bool,
}

impl ReviewBinding {
    /// Opens a new live review of one reserved request.
    #[must_use]
    pub fn open(context: ApprovalContext) -> Self {
        Self {
            context,
            instance: Arc::new(()),
            issued: false,
        }
    }

    /// Returns the display-only description of the reserved request.
    #[must_use]
    pub const fn context(&self) -> &ApprovalContext {
        &self.context
    }

    /// Hands out the only review of this request. Every later call returns
    /// `None`, even if the review was lost.
    pub fn take_review(&mut self) -> Option<ApprovalReview> {
        if self.issued {
            return None;
        }
        self.issued = true;
        Some(ApprovalReview {
            context: self.context,
            instance: Arc::clone(&self.instance),
        })
    }

    /// Reports whether this exact review produced the answer.
    #[must_use]
    pub fn accepts(&self, answer: &ReviewedDecision) -> bool {
        Arc::ptr_eq(&self.instance, &answer.instance)
    }
}

impl fmt::Debug for ReviewBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReviewBinding")
            .field("context", &self.context)
            .field("issued", &self.issued)
            .finish_non_exhaustive()
    }
}

/// The reviewer's half of one live review.
///
/// A prompt or headless policy receives this value, shows its context and
/// answers by consuming it. Answering grants nothing by itself. The provider
/// that opened the review must still consume the answer with the pending value
/// it owns and pass every other check.
///
/// ```
/// # use session_admission::{AdmissionMethod, ApprovalContext, ReviewBinding};
/// # let context = ApprovalContext::new(
/// #     AdmissionMethod::SecretCapability, [1; 16], [2; 16], [3; 32], 4).unwrap();
/// let mut binding = ReviewBinding::open(context);
/// let review = binding.take_review().unwrap();
/// let answer = review.approve();
/// assert!(binding.accepts(&answer));
/// ```
///
/// A review answers once:
///
/// ```compile_fail,E0382
/// # use session_admission::{AdmissionMethod, ApprovalContext, ReviewBinding};
/// # let context = ApprovalContext::new(
/// #     AdmissionMethod::SecretCapability, [1; 16], [2; 16], [3; 32], 4).unwrap();
/// let mut binding = ReviewBinding::open(context);
/// let review = binding.take_review().unwrap();
/// let answer = review.approve();
/// let second = review.reject();
/// ```
///
/// It cannot be copied:
///
/// ```compile_fail,E0599
/// # use session_admission::{AdmissionMethod, ApprovalContext, ReviewBinding};
/// # let context = ApprovalContext::new(
/// #     AdmissionMethod::SecretCapability, [1; 16], [2; 16], [3; 32], 4).unwrap();
/// let mut binding = ReviewBinding::open(context);
/// let review = binding.take_review().unwrap();
/// let second = review.clone();
/// ```
///
/// It cannot be built from a context:
///
/// ```compile_fail,E0451
/// # use session_admission::{AdmissionMethod, ApprovalContext, ApprovalReview};
/// # let context = ApprovalContext::new(
/// #     AdmissionMethod::SecretCapability, [1; 16], [2; 16], [3; 32], 4).unwrap();
/// let review = ApprovalReview { context, instance: Default::default() };
/// ```
#[must_use = "answer the review, or cancel the pending request"]
pub struct ApprovalReview {
    context: ApprovalContext,
    instance: Arc<()>,
}

impl ApprovalReview {
    /// Returns the display-only description of the request under review.
    #[must_use]
    pub const fn context(&self) -> &ApprovalContext {
        &self.context
    }

    /// Approves the request this review was opened for.
    pub fn approve(self) -> ReviewedDecision {
        self.answer(ApprovalDecision::Approve)
    }

    /// Declines the request this review was opened for.
    pub fn reject(self) -> ReviewedDecision {
        self.answer(ApprovalDecision::Reject)
    }

    // Private, so callers cannot turn a separate decision into an answer.
    fn answer(self, decision: ApprovalDecision) -> ReviewedDecision {
        ReviewedDecision {
            instance: self.instance,
            decision,
        }
    }
}

impl fmt::Debug for ApprovalReview {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApprovalReview")
            .field("context", &self.context)
            .finish_non_exhaustive()
    }
}

/// One answer from one live review.
///
/// Only the review it came from can produce it, and a provider consumes it.
///
/// ```compile_fail,E0451
/// # use session_admission::{ApprovalDecision, ReviewedDecision};
/// let answer = ReviewedDecision {
///     instance: Default::default(),
///     decision: ApprovalDecision::Approve,
/// };
/// ```
///
/// ```compile_fail,E0277
/// # use session_admission::{ApprovalDecision, ReviewedDecision};
/// let answer: ReviewedDecision = ApprovalDecision::Approve.into();
/// ```
///
/// ```compile_fail,E0277
/// fn require_clone<T: Clone>() {}
/// require_clone::<session_admission::ReviewedDecision>();
/// ```
#[must_use = "give the answer to the provider that opened its review"]
pub struct ReviewedDecision {
    instance: Arc<()>,
    decision: ApprovalDecision,
}

impl ReviewedDecision {
    /// Returns what the reviewer answered.
    #[must_use]
    pub const fn decision(&self) -> ApprovalDecision {
        self.decision
    }
}

impl fmt::Debug for ReviewedDecision {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReviewedDecision")
            .field("decision", &self.decision)
            .finish_non_exhaustive()
    }
}

/// Provider-neutral view of one pending admission request.
///
/// The trait is object-safe for a future composition root. It exposes a
/// display-only [`ApprovalContext`] and the request's one live review.
/// Provider-specific verified evidence and exact membership authority remain
/// concrete, linear, and non-cloneable.
pub trait PendingAdmission {
    /// Returns non-authorizing metadata for an approval decision.
    fn approval_context(&self) -> ApprovalContext;

    /// Hands out the only live review of this request, then always `None`.
    fn take_review(&mut self) -> Option<ApprovalReview>;
}

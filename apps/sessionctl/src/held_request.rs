//! One join request held by both of its owners until it is decided.
//!
//! The provider owns the live reservation. The store owns the durable row. The
//! pair is made once, when the row is reserved, and stays together until the
//! store records approval. No function here accepts a separate row, so a row
//! cannot be attached to another request later.

#[cfg(test)]
#[path = "../tests/unit/held_request.rs"]
mod tests;

use super::{SessionCtlError, StageResult, stage};
use admission_capability::{
    ApprovedCapabilityAdmission, CapabilityAdmissionVerifier, CapabilityApprovalOutcome,
    PendingCapabilityApproval,
};
use session_admission::{ApprovalReview, PendingAdmission, ReviewedDecision};
use session_core::InvitationRegistry;
use session_crypto_hpke::InvitationJoinProtector;
use storage_sqlcipher::{
    ApprovedAuthorization, AuthorizationShadowInput, PendingAuthorization, SqlCipherStorage,
    StoreError,
};

/// One live reservation and the durable row reserved for it.
#[must_use = "decide or cancel the held request"]
pub(crate) struct HeldRequest {
    pending: PendingCapabilityApproval,
    row: PendingAuthorization,
}

/// Result of offering one answer to one held request.
#[must_use]
pub(crate) enum HeldOutcome {
    /// Approved in memory, then recorded by the store.
    Approved {
        approved: Box<ApprovedCapabilityAdmission>,
        row: ApprovedAuthorization,
    },
    /// Declined and released in memory. The caller settles the pending row.
    Declined { row: PendingAuthorization },
    /// The answer or the row belongs to another request. Nothing was decided,
    /// released or recorded.
    Unchanged {
        held: Box<HeldRequest>,
        answer: ReviewedDecision,
    },
}

impl HeldRequest {
    /// Reserves the durable row for this live reservation and pairs them once.
    ///
    /// A shadow describing a different request is abandoned at once, before
    /// anyone is asked to review it.
    pub(crate) fn reserve(
        pending: PendingCapabilityApproval,
        shadow: AuthorizationShadowInput,
        storage: &SqlCipherStorage,
        protector: &dyn InvitationJoinProtector,
        now_unix_seconds: u64,
    ) -> Result<Self, StoreError> {
        let row = storage.reserve_authorization(protector, shadow, now_unix_seconds)?;
        let held = Self { pending, row };
        if !held.describes_one_request() {
            storage.abandon_pending_authorization(held.row, protector, now_unix_seconds)?;
            return Err(StoreError::Conflict);
        }
        Ok(held)
    }

    /// Hands out the provider's only live review of this request.
    pub(crate) fn take_review(&mut self) -> Option<ApprovalReview> {
        self.pending.take_review()
    }

    pub(crate) const fn attempt_id(&self) -> &[u8; 16] {
        self.row.attempt_id()
    }

    // Detects a pair that names two requests. Equal bytes grant nothing and do
    // not show that two attempts are the same. Ownership of the pair does that.
    fn describes_one_request(&self) -> bool {
        self.row.invitation_id() == self.pending.invitation_id()
            && self.row.invitation_generation() == self.pending.invitation_generation()
            && self.row.join_request_id() == self.pending.join_request_id()
            && self.row.key_package_reference() == self.pending.key_package_reference()
    }

    /// Applies one answer in memory, then records an approval on the paired row.
    pub(crate) fn decide(
        self,
        admission: &mut CapabilityAdmissionVerifier,
        registry: &mut InvitationRegistry,
        storage: &SqlCipherStorage,
        protector: &dyn InvitationJoinProtector,
        answer: ReviewedDecision,
        now_unix_seconds: u64,
    ) -> Result<HeldOutcome, SessionCtlError> {
        if !self.describes_one_request() {
            return Ok(HeldOutcome::Unchanged {
                held: Box::new(self),
                answer,
            });
        }
        let Self { pending, row } = self;
        let Ok(outcome) = admission.decide_v2(registry, pending, answer, now_unix_seconds) else {
            // The provider refused and released its side. Do the same here, and
            // report the refusal whether or not the row could be released.
            let _ = storage.abandon_pending_authorization(row, protector, now_unix_seconds);
            return Err(stage("approval decision"));
        };
        match outcome {
            CapabilityApprovalOutcome::Approved(approved) => {
                let row = storage
                    .approve_authorization(row, protector, now_unix_seconds)
                    .at_stage("durable approval decision")?;
                Ok(HeldOutcome::Approved { approved, row })
            }
            CapabilityApprovalOutcome::Rejected => Ok(HeldOutcome::Declined { row }),
            CapabilityApprovalOutcome::Misdirected { pending, answer } => {
                Ok(HeldOutcome::Unchanged {
                    held: Box::new(Self {
                        pending: *pending,
                        row,
                    }),
                    answer,
                })
            }
        }
    }

    /// Settles the only request a host holds. Anything except approval ends the
    /// request at both owners and returns an error.
    ///
    /// With one request, a stray answer has nowhere else to go and no valid one
    /// can follow, so it withdraws the request without granting.
    pub(crate) fn decide_only(
        self,
        admission: &mut CapabilityAdmissionVerifier,
        registry: &mut InvitationRegistry,
        storage: &SqlCipherStorage,
        protector: &dyn InvitationJoinProtector,
        answer: ReviewedDecision,
        now_unix_seconds: u64,
    ) -> Result<(Box<ApprovedCapabilityAdmission>, ApprovedAuthorization), SessionCtlError> {
        match self.decide(
            admission,
            registry,
            storage,
            protector,
            answer,
            now_unix_seconds,
        )? {
            HeldOutcome::Approved { approved, row } => Ok((approved, row)),
            HeldOutcome::Declined { row } => {
                storage
                    .abandon_pending_authorization(row, protector, now_unix_seconds)
                    .at_stage("process rejection cleanup")?;
                Err(stage("join declined"))
            }
            HeldOutcome::Unchanged { held, answer } => {
                drop(answer);
                held.cancel(admission, registry, storage, protector, now_unix_seconds)?;
                Err(stage("approval answer mismatch"))
            }
        }
    }

    /// Withdraws the request from both owners without an answer. Never grants.
    pub(crate) fn cancel(
        self,
        admission: &mut CapabilityAdmissionVerifier,
        registry: &mut InvitationRegistry,
        storage: &SqlCipherStorage,
        protector: &dyn InvitationJoinProtector,
        now_unix_seconds: u64,
    ) -> Result<(), SessionCtlError> {
        // Try both owners, so a failure in one cannot keep the other reserved.
        let live = admission.cancel_v2(registry, self.pending, now_unix_seconds);
        let durable = storage.abandon_pending_authorization(self.row, protector, now_unix_seconds);
        if live.is_err() || durable.is_err() {
            return Err(stage("approval cancellation"));
        }
        Ok(())
    }
}

use thiserror::Error;
use zeroize::Zeroizing;

/// One exact owner-store lease and its secret-bearing LocalV1 delivery material.
///
/// This type intentionally implements neither diagnostics nor cloning. The
/// encoded endpoint contains deposit authority and is zeroized on every exit.
pub struct LeasedWelcome<L> {
    lease: L,
    welcome_envelope: Zeroizing<Vec<u8>>,
    deposit_endpoint: Zeroizing<Vec<u8>>,
    outbox_expires_at_unix_seconds: u64,
}

impl<L> LeasedWelcome<L> {
    /// Packages one lease issued by the authoritative owner store.
    #[must_use]
    pub fn from_owner(
        lease: L,
        welcome_envelope: Vec<u8>,
        deposit_endpoint: Vec<u8>,
        outbox_expires_at_unix_seconds: u64,
    ) -> Self {
        Self {
            lease,
            welcome_envelope: Zeroizing::new(welcome_envelope),
            deposit_endpoint: Zeroizing::new(deposit_endpoint),
            outbox_expires_at_unix_seconds,
        }
    }

    pub(crate) fn into_parts(self) -> (L, Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>, u64) {
        (
            self.lease,
            self.welcome_envelope,
            self.deposit_endpoint,
            self.outbox_expires_at_unix_seconds,
        )
    }

    /// Discards the secret-bearing payload and returns only the opaque owner lease.
    ///
    /// This supports owner-store recovery and negative lease tests without
    /// exposing delivery bytes through a diagnostic or cloneable view.
    #[must_use]
    pub fn discard_payload(self) -> L {
        self.lease
    }
}

/// Stable, secret-free failures from the authoritative outbox owner.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum OutboxPortError {
    #[error("outbox owner temporarily unavailable")]
    Unavailable,
    #[error("outbox owner rejected a state transition")]
    Conflict,
    #[error("outbox owner failed")]
    Internal,
}

/// Sole-owner port consumed by the deposit-only coordinator.
///
/// Implementations own eligibility, attempt counts, leases, exact delivery
/// material, and terminal state. The coordinator owns no competing ledger.
pub trait WelcomeOutboxPort {
    /// Opaque authority required to report the result of one exact lease.
    type Lease;

    /// Leases the next exact eligible Welcome, or reports that no work exists.
    fn lease_next(
        &mut self,
        now_unix_seconds: u64,
        lease_seconds: u64,
    ) -> Result<Option<LeasedWelcome<Self::Lease>>, OutboxPortError>;

    /// Records adapter acceptance, not recipient receipt or processing.
    fn report_accepted(
        &mut self,
        lease: Self::Lease,
        now_unix_seconds: u64,
    ) -> Result<(), OutboxPortError>;

    /// Releases one failed exact lease according to owner-store retry policy.
    fn report_failed(&mut self, lease: Self::Lease) -> Result<(), OutboxPortError>;
}

/// An owner that can also lease one named Welcome and nothing else.
///
/// Permission to use a route covers one committed transaction. Route-checked
/// delivery needs this port so that it cannot spend another transaction's
/// attempt or send its Welcome on a route nobody checked for it.
pub trait ExactWelcomeOutboxPort: WelcomeOutboxPort {
    /// Leases only `transaction_id`, under the rules of
    /// [`WelcomeOutboxPort::lease_next`].
    ///
    /// Every other transaction keeps its state, attempts and deadline. Returns
    /// `None` when this one is not eligible, even if another is. That includes
    /// a lease that would end after the Welcome expires. One that ends exactly
    /// then still fits. `None` spends no attempt and leaves a live lease valid,
    /// though the owner may record that work as expired or exhausted.
    ///
    /// A transaction this owner never committed is a
    /// [`OutboxPortError::Conflict`]. A lease length the owner does not allow,
    /// or an end time it cannot represent, is an error and changes nothing.
    fn lease_exact(
        &mut self,
        transaction_id: &[u8; 16],
        now_unix_seconds: u64,
        lease_seconds: u64,
    ) -> Result<Option<LeasedWelcome<Self::Lease>>, OutboxPortError>;
}

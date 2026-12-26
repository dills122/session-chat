use std::time::Duration;

use session_protocol::{LocalWelcomeDepositEndpoint, MAX_WIRE_OBJECT_BYTES};
use thiserror::Error;

use crate::{
    CanonicalEnvelope, ConfiguredRouteV1, DepositRequest, DepositRight, DispatchControl,
    DispatchObservation, EnvelopeDeposit, ExactWelcomeOutboxPort, LeasedWelcome, OperationBudget,
    OutboxPortError, RouteInputsV1, RouteRefusalV1, TransportBindingRecordV1, TransportFailure,
    WelcomeOutboxPort, decide_retry_v1,
};

/// Hard ceiling for one owner lease in the initial local coordinator.
pub const MAX_COORDINATOR_LEASE_SECONDS: u64 = 3_600;

/// Finite policy for one owner lease and one adapter attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoordinatorPolicy {
    operation_timeout: Duration,
    lease_seconds: u64,
    maximum_network_bytes: u64,
}

impl CoordinatorPolicy {
    /// Creates a bounded policy whose operation cannot outlive its owner lease.
    pub fn new(
        operation_timeout: Duration,
        lease_seconds: u64,
        maximum_network_bytes: u64,
    ) -> Result<Self, CoordinatorError> {
        if operation_timeout.is_zero()
            || lease_seconds == 0
            || lease_seconds > MAX_COORDINATOR_LEASE_SECONDS
            || operation_timeout > Duration::from_secs(lease_seconds)
            || maximum_network_bytes == 0
            || maximum_network_bytes > MAX_WIRE_OBJECT_BYTES as u64
        {
            return Err(CoordinatorError::InvalidPolicy);
        }
        Ok(Self {
            operation_timeout,
            lease_seconds,
            maximum_network_bytes,
        })
    }
}

/// One bounded coordinator pass outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoordinatorOutcome {
    /// No owner-store work was eligible at the observed time.
    Idle,
    /// The adapter accepted one exact deposit and the owner recorded it.
    Accepted,
}

/// Stable failures from one coordinator pass.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum CoordinatorError {
    #[error("invalid coordinator policy")]
    InvalidPolicy,
    #[error("outbox owner operation failed")]
    OwnerStore(OutboxPortError),
    #[error("owner supplied invalid delivery work")]
    InvalidOwnerWork,
    #[error("transport deposit failed")]
    Transport(TransportFailure),
    /// Current policy refused before the owner leased work. Earlier attempts
    /// may still have made contact.
    #[error("route refused before delivery")]
    Route(RouteRefusalV1),
}

/// Coarse endpoint resolution failure that exposes no route or authority bytes.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum EndpointResolutionError {
    #[error("deposit endpoint rejected")]
    Rejected,
}

/// Converts exact encoded destination material into deposit-only adapter authority.
pub trait DepositEndpointResolver<D: EnvelopeDeposit> {
    fn resolve(
        &mut self,
        encoded_endpoint: &[u8],
        now_unix_seconds: u64,
    ) -> Result<DepositRight<D::DepositEndpoint>, EndpointResolutionError>;
}

/// Decoder for the existing canonical LocalV1 transferable Welcome endpoint.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LocalV1DepositEndpointResolver;

impl<D> DepositEndpointResolver<D> for LocalV1DepositEndpointResolver
where
    D: EnvelopeDeposit<DepositEndpoint = LocalWelcomeDepositEndpoint>,
{
    fn resolve(
        &mut self,
        encoded_endpoint: &[u8],
        now_unix_seconds: u64,
    ) -> Result<DepositRight<LocalWelcomeDepositEndpoint>, EndpointResolutionError> {
        let endpoint = LocalWelcomeDepositEndpoint::decode_canonical(encoded_endpoint)
            .map_err(|_| EndpointResolutionError::Rejected)?;
        if endpoint.expires_at_unix_seconds() <= now_unix_seconds {
            return Err(EndpointResolutionError::Rejected);
        }
        Ok(DepositRight::from_provider(endpoint))
    }
}

/// One committed Welcome and the route its delivery was first bound to.
///
/// The caller pairs them. No store records a binding yet, so nothing here can
/// detect a binding that belongs to another transaction.
#[derive(Clone, Copy)]
pub struct RoutedWelcomeV1<'a> {
    pub transaction_id: &'a [u8; 16],
    pub bound: Option<&'a TransportBindingRecordV1>,
}

/// Stateless policy executor over the authoritative owner-store port.
///
/// The returned future must be supervised by the composition root with a
/// timer/cancellation source that wakes it and drops it on expiry. Dropping a
/// pending run drops the adapter future and intentionally leaves the owner
/// lease to its authoritative expiry/recovery rules.
pub struct WelcomeDeliveryCoordinator {
    policy: CoordinatorPolicy,
}

impl WelcomeDeliveryCoordinator {
    #[must_use]
    pub const fn new(policy: CoordinatorPolicy) -> Self {
        Self { policy }
    }

    /// Rechecks the route, then attempts at most one deposit of `welcome`.
    ///
    /// Use this for every attempt that can leave the process. A refusal leases
    /// nothing, so it spends no attempt and moves no deadline. No other
    /// transaction is touched, whatever the outcome. `current` must be read for
    /// this attempt. One clock reading from the control replaces its time and
    /// also dates the lease.
    ///
    /// The provider in `current` only describes a route. The adapter and the
    /// resolver must each be configured for the bound route as well.
    ///
    /// The adapter must connect inside its deposit operation. One that connects
    /// earlier has already made contact before this check. A policy change
    /// during a running attempt needs cancellation through the control.
    pub async fn run_once_on_route<S, R, D>(
        &self,
        welcome: RoutedWelcomeV1<'_>,
        current: RouteInputsV1,
        store: &mut S,
        resolver: &mut R,
        adapter: &mut D,
        control: &dyn DispatchControl,
    ) -> Result<CoordinatorOutcome, CoordinatorError>
    where
        S: ExactWelcomeOutboxPort,
        D: EnvelopeDeposit + ConfiguredRouteV1,
        R: DepositEndpointResolver<D> + ConfiguredRouteV1,
    {
        let (budget, observation) = self.begin(control)?;
        let now = observation.wall_now_unix_seconds();
        for provider in [
            current.provider.clone(),
            adapter.configured_route(),
            resolver.configured_route(),
        ] {
            decide_retry_v1(
                welcome.bound,
                RouteInputsV1 {
                    provider,
                    now_unix_seconds: Some(now),
                    ..current.clone()
                },
            )
            .map_err(CoordinatorError::Route)?;
        }
        let work = store
            .lease_exact(welcome.transaction_id, now, self.policy.lease_seconds)
            .map_err(CoordinatorError::OwnerStore)?;
        deliver(work, budget, observation, store, resolver, adapter, control).await
    }

    /// Attempts at most one exact deposit under one owner lease.
    ///
    /// This checks no route policy and takes whichever transaction the owner
    /// offers first. Use it only with an adapter that stays on this machine.
    pub async fn run_once<S, R, D>(
        &self,
        store: &mut S,
        resolver: &mut R,
        adapter: &mut D,
        control: &dyn DispatchControl,
    ) -> Result<CoordinatorOutcome, CoordinatorError>
    where
        S: WelcomeOutboxPort,
        D: EnvelopeDeposit,
        R: DepositEndpointResolver<D>,
    {
        let (budget, observation) = self.begin(control)?;
        let work = store
            .lease_next(
                observation.wall_now_unix_seconds(),
                self.policy.lease_seconds,
            )
            .map_err(CoordinatorError::OwnerStore)?;
        deliver(work, budget, observation, store, resolver, adapter, control).await
    }

    /// Fixes one attempt's budget and the clock reading its lease will use.
    fn begin(
        &self,
        control: &dyn DispatchControl,
    ) -> Result<(OperationBudget, DispatchObservation), CoordinatorError> {
        let deadline = control
            .monotonic_now()
            .checked_add(self.policy.operation_timeout)
            .ok_or(CoordinatorError::InvalidPolicy)?;
        let budget = OperationBudget::new(deadline, self.policy.maximum_network_bytes, 1)
            .map_err(|_| CoordinatorError::InvalidPolicy)?;
        let observation = control
            .checkpoint(budget)
            .map_err(CoordinatorError::Transport)?;
        Ok((budget, observation))
    }
}

/// Deposits the leased work once and reports the result to its owner.
async fn deliver<S, R, D>(
    work: Option<LeasedWelcome<S::Lease>>,
    budget: OperationBudget,
    observation: DispatchObservation,
    store: &mut S,
    resolver: &mut R,
    adapter: &mut D,
    control: &dyn DispatchControl,
) -> Result<CoordinatorOutcome, CoordinatorError>
where
    S: WelcomeOutboxPort,
    D: EnvelopeDeposit,
    R: DepositEndpointResolver<D>,
{
    let Some(work) = work else {
        return Ok(CoordinatorOutcome::Idle);
    };
    let (lease, envelope_bytes, endpoint_bytes, outbox_expiry) = work.into_parts();

    let canonical = match CanonicalEnvelope::from_canonical_bytes(envelope_bytes.to_vec()) {
        Ok(canonical)
            if outbox_expiry > observation.wall_now_unix_seconds()
                && outbox_expiry <= canonical.expires_at_unix_seconds() =>
        {
            canonical
        }
        _ => return release_invalid(store, lease),
    };
    let endpoint = match resolver.resolve(
        endpoint_bytes.as_slice(),
        observation.wall_now_unix_seconds(),
    ) {
        Ok(endpoint) => endpoint,
        Err(_) => return release_invalid(store, lease),
    };
    let request = match DepositRequest::new(canonical, budget) {
        Ok(request) => request,
        Err(_) => return release_invalid(store, lease),
    };
    if let Err(failure) = control.checkpoint(budget) {
        store
            .report_failed(lease)
            .map_err(CoordinatorError::OwnerStore)?;
        return Err(CoordinatorError::Transport(failure));
    }

    match EnvelopeDeposit::deposit(adapter, &endpoint, request, control).await {
        Ok(_receipt) => {
            let completed_at =
                control
                    .wall_now_unix_seconds()
                    .ok_or(CoordinatorError::Transport(TransportFailure::new(
                        crate::TransportFailureCode::Internal,
                        crate::RetryAdvice::Never,
                    )))?;
            store
                .report_accepted(lease, completed_at)
                .map_err(CoordinatorError::OwnerStore)?;
            Ok(CoordinatorOutcome::Accepted)
        }
        Err(failure) => {
            store
                .report_failed(lease)
                .map_err(CoordinatorError::OwnerStore)?;
            Err(CoordinatorError::Transport(failure))
        }
    }
}

fn release_invalid<S: WelcomeOutboxPort>(
    store: &mut S,
    lease: S::Lease,
) -> Result<CoordinatorOutcome, CoordinatorError> {
    store
        .report_failed(lease)
        .map_err(CoordinatorError::OwnerStore)?;
    Err(CoordinatorError::InvalidOwnerWork)
}

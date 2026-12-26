use std::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use session_inviter_transaction::{
    CommitFault, InMemoryInviterJoinStore, InvitationState, InviterJoinCommit, OutboxState,
    ReservedInvitation, TransactionError, TransactionPolicy,
};
use session_protocol::{LocalWelcomeDepositEndpoint, OpaqueEnvelope};
use session_transport::{
    AdapterExecutionV1, AdapterId, AdapterLimitsV1, AdapterManifestV1, AdapterOperationsV1,
    AdapterVersionV1, BackgroundWorkV1, BindingFingerprint, ConfiguredRouteV1, CoordinatorError,
    CoordinatorOutcome, CoordinatorPolicy, DepositEndpointResolver, DepositReceipt, DepositRequest,
    DepositRight, DispatchControl, EgressDeclarationV1, EndpointResolutionError, EnvelopeDeposit,
    EnvelopeTransport, ExactWelcomeOutboxPort, InternalRetryV1, InvitationRouteV1,
    LocalMailboxPolicy, LocalMemoryWelcomeTransport, LocalRoutePolicyV1,
    LocalV1DepositEndpointResolver, OutboxPortError, ProviderRouteV1, RealmRouteV1, RouteInputsV1,
    RouteRefusalV1, RoutedWelcomeV1, TransportFailure, TransportFailureCode, TransportProfileId,
    WelcomeDeliveryCoordinator, WelcomeOutboxPort, decide_route_v1,
};

const NOW: u64 = 1_700_000_000;

struct TestControl {
    monotonic_now: Instant,
    wall_now_unix_seconds: u64,
}

impl session_transport::DispatchControl for TestControl {
    fn monotonic_now(&self) -> Instant {
        self.monotonic_now
    }

    fn wall_now_unix_seconds(&self) -> Option<u64> {
        Some(self.wall_now_unix_seconds)
    }

    fn is_cancelled(&self) -> bool {
        false
    }
}

fn ready<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("local integration future unexpectedly pending"),
    }
}

fn policy() -> TransactionPolicy {
    TransactionPolicy::new(4, 255, 4_096, 2_097_152, 65_536, 4_096, 3, 60)
        .expect("transaction policy")
}

fn coordinator() -> WelcomeDeliveryCoordinator {
    WelcomeDeliveryCoordinator::new(
        CoordinatorPolicy::new(Duration::from_secs(5), 10, 65_536).expect("coordinator policy"),
    )
}

fn seeded_commit(
    store: &mut InMemoryInviterJoinStore,
    endpoint: &LocalWelcomeDepositEndpoint,
) -> Vec<u8> {
    commit_as(store, endpoint, 0)
}

/// Commits transaction `[10 + n; 16]` for its own invitation and request.
fn commit_as(
    store: &mut InMemoryInviterJoinStore,
    endpoint: &LocalWelcomeDepositEndpoint,
    n: u8,
) -> Vec<u8> {
    let (invitation, request) = ([1 + 4 * n; 16], [3 + 4 * n; 16]);
    store
        .seed_reservation(
            ReservedInvitation::new(invitation, [2; 64], request, NOW + 300).expect("reservation"),
            NOW,
        )
        .expect("reservation seeded");
    let welcome = OpaqueEnvelope::new([8 + n; 16], NOW + 180, vec![9 + n; 32])
        .expect("Welcome envelope")
        .encode_canonical()
        .expect("canonical Welcome");
    let commit = InviterJoinCommit::new(
        [10 + n; 16],
        invitation,
        [2; 64],
        request,
        [4; 32],
        vec![5; 16],
        7,
        8,
        vec![6; 32],
        vec![7; 512],
        welcome.clone(),
        endpoint.encode_canonical().expect("canonical endpoint"),
        NOW + 120,
    );
    store
        .commit_with_fault(&commit, NOW, CommitFault::None)
        .expect("atomic commit");
    welcome
}

fn local_composition() -> (
    LocalMemoryWelcomeTransport,
    LocalWelcomeDepositEndpoint,
    session_transport::LocalWelcomeReceiveCapability,
) {
    let mut adapter =
        LocalMemoryWelcomeTransport::new(LocalMailboxPolicy::new(600, 1).expect("mailbox policy"))
            .expect("local adapter");
    let (deposit, receive, _acknowledgement) = adapter
        .create_welcome_mailbox(NOW + 300, NOW)
        .expect("Welcome mailbox")
        .into_parts();
    (adapter, deposit, receive)
}

#[test]
fn committed_inviter_outbox_delivers_once_without_reopening_membership() {
    let (mut adapter, endpoint, receive) = local_composition();
    let mut store = InMemoryInviterJoinStore::new(policy());
    let expected_bytes = seeded_commit(&mut store, &endpoint);
    let expected = OpaqueEnvelope::decode_canonical(&expected_bytes).expect("Welcome decodes");
    let start = Instant::now();
    let control = TestControl {
        monotonic_now: start,
        wall_now_unix_seconds: NOW,
    };
    let mut resolver = LocalV1DepositEndpointResolver;

    assert_eq!(
        ready(coordinator().run_once(&mut store, &mut resolver, &mut adapter, &control))
            .expect("coordinator pass"),
        CoordinatorOutcome::Accepted
    );
    assert_eq!(
        adapter
            .receive(&receive, NOW)
            .expect("receive")
            .expect("Welcome retained")
            .envelope(),
        &expected
    );
    let view = store.recover(&[10; 16]).expect("transaction retained");
    assert_eq!(view.outbox_state, OutboxState::Delivered);
    assert_eq!(view.delivery_attempts, 1);
    assert_eq!(view.epoch_after, 8);
    assert_eq!(
        store.invitation_state(&[1; 16]),
        Some(InvitationState::Consumed)
    );
    assert_eq!(store.committed_count(), 1);
    assert_eq!(
        ready(coordinator().run_once(&mut store, &mut resolver, &mut adapter, &control))
            .expect("second pass"),
        CoordinatorOutcome::Idle
    );
}

#[test]
fn ambiguous_remote_acceptance_retries_exact_identity_without_repeating_commit() {
    let (mut adapter, endpoint, receive) = local_composition();
    let mut store = InMemoryInviterJoinStore::new(policy());
    seeded_commit(&mut store, &endpoint);

    let stale = store
        .lease_delivery([10; 16], NOW, 1)
        .expect("first owner lease");
    let first_delivery = {
        let payload = store
            .delivery_payload(&stale, NOW)
            .expect("live delivery payload");
        let stored_endpoint =
            LocalWelcomeDepositEndpoint::decode_canonical(payload.deposit_endpoint)
                .expect("stored endpoint reconstructs");
        let stored_envelope = OpaqueEnvelope::decode_canonical(payload.welcome_envelope)
            .expect("stored envelope reconstructs");
        EnvelopeTransport::deposit(&mut adapter, &stored_endpoint, stored_envelope, NOW)
            .expect("remote accepted before owner result was recorded")
    };

    let start = Instant::now();
    let control = TestControl {
        monotonic_now: start,
        wall_now_unix_seconds: NOW + 1,
    };
    let mut resolver = LocalV1DepositEndpointResolver;
    assert_eq!(
        ready(coordinator().run_once(&mut store, &mut resolver, &mut adapter, &control))
            .expect("exact retry reconciles"),
        CoordinatorOutcome::Accepted
    );
    let received = adapter
        .receive(&receive, NOW + 1)
        .expect("receive")
        .expect("one logical Welcome");
    assert_eq!(received.delivery_id(), &first_delivery);
    let view = store.recover(&[10; 16]).expect("transaction retained");
    assert_eq!(view.outbox_state, OutboxState::Delivered);
    assert_eq!(view.delivery_attempts, 2);
    assert_eq!(view.epoch_after, 8);
    assert_eq!(store.committed_count(), 1);
    assert_eq!(
        store.complete_delivery(&stale, NOW + 2),
        Err(TransactionError::LeaseMismatch)
    );
}

#[test]
fn expired_final_lease_terminalizes_before_coordinator_reports_idle() {
    let (mut adapter, endpoint, _receive) = local_composition();
    let one_attempt = TransactionPolicy::new(4, 255, 4_096, 2_097_152, 65_536, 4_096, 1, 60)
        .expect("one-attempt transaction policy");
    let mut store = InMemoryInviterJoinStore::new(one_attempt);
    seeded_commit(&mut store, &endpoint);
    let _lost_result = store
        .lease_delivery([10; 16], NOW, 1)
        .expect("final owner lease becomes ambiguous");
    let start = Instant::now();
    let control = TestControl {
        monotonic_now: start,
        wall_now_unix_seconds: NOW + 1,
    };
    let mut resolver = LocalV1DepositEndpointResolver;

    assert_eq!(
        ready(coordinator().run_once(&mut store, &mut resolver, &mut adapter, &control))
            .expect("terminal housekeeping succeeds"),
        CoordinatorOutcome::Idle
    );
    let view = store.recover(&[10; 16]).expect("transaction retained");
    assert_eq!(view.outbox_state, OutboxState::AttemptsExhausted);
    assert_eq!(view.delivery_attempts, 1);
    assert_eq!(view.epoch_after, 8);
    assert_eq!(store.committed_count(), 1);
    assert_eq!(
        store.invitation_state(&[1; 16]),
        Some(InvitationState::Consumed)
    );
}

#[test]
fn invalid_lease_request_cannot_terminalize_expired_work() {
    let (_adapter, endpoint, _receive) = local_composition();
    let one_attempt = TransactionPolicy::new(4, 255, 4_096, 2_097_152, 65_536, 4_096, 1, 60)
        .expect("one-attempt transaction policy");
    let mut store = InMemoryInviterJoinStore::new(one_attempt);
    seeded_commit(&mut store, &endpoint);
    let _lost_result = store
        .lease_delivery([10; 16], NOW, 1)
        .expect("final owner lease becomes ambiguous");

    assert!(matches!(
        WelcomeOutboxPort::lease_next(&mut store, NOW + 1, 0),
        Err(OutboxPortError::Internal)
    ));
    let view = store.recover(&[10; 16]).expect("transaction retained");
    assert_eq!(view.outbox_state, OutboxState::Leased);
    assert_eq!(view.delivery_attempts, 1);
}

#[test]
fn adapter_failure_returns_only_the_outbox_to_pending() {
    let (_owning_adapter, endpoint, _receive) = local_composition();
    let mut foreign_adapter =
        LocalMemoryWelcomeTransport::new(LocalMailboxPolicy::new(600, 1).expect("mailbox policy"))
            .expect("foreign adapter");
    let mut store = InMemoryInviterJoinStore::new(policy());
    seeded_commit(&mut store, &endpoint);
    let start = Instant::now();
    let control = TestControl {
        monotonic_now: start,
        wall_now_unix_seconds: NOW,
    };
    let mut resolver = LocalV1DepositEndpointResolver;

    let result =
        ready(coordinator().run_once(&mut store, &mut resolver, &mut foreign_adapter, &control));
    assert!(matches!(
        result,
        Err(CoordinatorError::Transport(failure))
            if failure.code() == TransportFailureCode::InvalidAuthority
    ));
    let view = store.recover(&[10; 16]).expect("transaction retained");
    assert_eq!(view.outbox_state, OutboxState::Pending);
    assert_eq!(view.delivery_attempts, 1);
    assert_eq!(view.epoch_after, 8);
    assert_eq!(
        store.invitation_state(&[1; 16]),
        Some(InvitationState::Consumed)
    );
    assert_eq!(store.committed_count(), 1);
}

/// Both Welcomes are pending and the unnamed one sorts first.
#[test]
fn an_exact_lease_never_touches_the_other_pending_transaction() {
    const FIRST: [u8; 16] = [10; 16];
    const NAMED: [u8; 16] = [11; 16];
    let (_adapter, endpoint, _receive) = local_composition();
    let mut store = InMemoryInviterJoinStore::new(policy());
    commit_as(&mut store, &endpoint, 0);
    commit_as(&mut store, &endpoint, 1);
    let state = |store: &InMemoryInviterJoinStore, id| {
        let view = store.recover(id).expect("transaction retained");
        (view.outbox_state, view.delivery_attempts)
    };

    assert!(matches!(
        store.lease_exact(&[99; 16], NOW, 1),
        Err(OutboxPortError::Conflict)
    ));
    assert!(matches!(
        store.lease_exact(&NAMED, NOW, 0),
        Err(OutboxPortError::Internal)
    ));
    assert_eq!(state(&store, &NAMED), (OutboxState::Pending, 0));

    // The named budget runs out alone, and nothing falls through to the other.
    for attempt in 0..3 {
        let now = NOW + attempt;
        let lease = store.lease_exact(&NAMED, now, 1).expect("lease").unwrap();
        assert!(store.lease_exact(&NAMED, now, 1).expect("held").is_none());
        store
            .report_failed(lease.discard_payload())
            .expect("failed");
    }
    assert_eq!(state(&store, &NAMED), (OutboxState::AttemptsExhausted, 3));
    assert!(store.lease_exact(&NAMED, NOW + 3, 1).unwrap().is_none());
    assert_eq!(state(&store, &FIRST), (OutboxState::Pending, 0));

    // The unnamed lease still takes the first eligible Welcome.
    let first = store.lease_next(NOW + 3, 1).expect("lease").unwrap();
    store
        .report_accepted(first.discard_payload(), NOW + 3)
        .unwrap();
    assert_eq!(state(&store, &FIRST), (OutboxState::Delivered, 1));
}

#[test]
fn an_exact_lease_does_not_settle_another_transactions_lost_attempt() {
    let (_adapter, endpoint, _receive) = local_composition();
    let one_attempt = TransactionPolicy::new(4, 255, 4_096, 2_097_152, 65_536, 4_096, 1, 60)
        .expect("one-attempt transaction policy");
    let mut store = InMemoryInviterJoinStore::new(one_attempt);
    commit_as(&mut store, &endpoint, 0);
    commit_as(&mut store, &endpoint, 1);
    let _lost_result = store
        .lease_delivery([10; 16], NOW, 1)
        .expect("last attempt");
    let state = |store: &InMemoryInviterJoinStore| store.recover(&[10; 16]).unwrap().outbox_state;

    assert!(store.lease_exact(&[11; 16], NOW + 1, 1).unwrap().is_some());
    assert_eq!(state(&store), OutboxState::Leased);
    assert!(store.lease_next(NOW + 1, 1).unwrap().is_none());
    assert_eq!(state(&store), OutboxState::AttemptsExhausted);
}

fn local_route(configuration: u8) -> ProviderRouteV1 {
    let manifest = AdapterManifestV1::new(
        1,
        AdapterId::new("session-chat.adapter.synthetic.v1").unwrap(),
        AdapterVersionV1::new("0.1.0").unwrap(),
        TransportProfileId::LocalV1,
        AdapterLimitsV1::new(65_536, 4 * 1024 * 1024, 64, 0).unwrap(),
        AdapterOperationsV1::DepositPollAcknowledge,
        InternalRetryV1::CoordinatorOnly,
        EgressDeclarationV1::None,
        BackgroundWorkV1::None,
        AdapterExecutionV1::InProcess,
        1,
    )
    .unwrap();
    ProviderRouteV1::new(
        manifest,
        BindingFingerprint::from_bytes([configuration; 32]).unwrap(),
    )
}

/// The real LocalV1 mailbox or resolver, with its own configured route.
struct Configured<T>(T, u8);

impl<T> ConfiguredRouteV1 for Configured<T> {
    fn configured_route(&self) -> Option<ProviderRouteV1> {
        Some(local_route(self.1))
    }
}

type Mailbox = Configured<LocalMemoryWelcomeTransport>;

impl EnvelopeDeposit for Mailbox {
    type DepositEndpoint = LocalWelcomeDepositEndpoint;

    async fn deposit(
        &mut self,
        endpoint: &DepositRight<LocalWelcomeDepositEndpoint>,
        request: DepositRequest,
        control: &dyn DispatchControl,
    ) -> Result<DepositReceipt, TransportFailure> {
        EnvelopeDeposit::deposit(&mut self.0, endpoint, request, control).await
    }
}

impl DepositEndpointResolver<Mailbox> for Configured<LocalV1DepositEndpointResolver> {
    fn resolve(
        &mut self,
        encoded: &[u8],
        now: u64,
    ) -> Result<DepositRight<LocalWelcomeDepositEndpoint>, EndpointResolutionError> {
        DepositEndpointResolver::<Mailbox>::resolve(&mut self.0, encoded, now)
    }
}

/// Two Welcomes are pending and the other one sorts first. Permission for the
/// second must deliver its bytes, spend its attempt and leave the first alone.
#[test]
fn a_gated_retry_delivers_only_the_transaction_it_was_permitted_for() {
    let (adapter, endpoint, receive) = local_composition();
    let mut store = InMemoryInviterJoinStore::new(policy());
    commit_as(&mut store, &endpoint, 0);
    let named = commit_as(&mut store, &endpoint, 1);
    let mut adapter = Configured(adapter, 0xa1);
    let mut resolver = Configured(LocalV1DepositEndpointResolver, 0xa1);
    let current = RouteInputsV1 {
        local: Some(LocalRoutePolicyV1::require(TransportProfileId::LocalV1)),
        realm: RealmRouteV1::NotRequired,
        invitation: InvitationRouteV1::Silent,
        provider: Some(local_route(0xa1)),
        now_unix_seconds: Some(NOW),
    };
    let permit = decide_route_v1(current.clone()).expect("original route");
    let control = TestControl {
        monotonic_now: Instant::now(),
        wall_now_unix_seconds: NOW,
    };
    let refused = Err(CoordinatorError::Route(RouteRefusalV1::RouteChanged));
    let accepted = Ok(CoordinatorOutcome::Accepted);
    let idle = Ok(CoordinatorOutcome::Idle);
    for (configured, expected, attempts) in
        [(0xb2, refused, 0), (0xa1, accepted, 1), (0xa1, idle, 1)]
    {
        adapter.1 = configured;
        let outcome = ready(coordinator().run_once_on_route(
            RoutedWelcomeV1 {
                transaction_id: &[11; 16],
                bound: Some(permit.binding()),
            },
            current.clone(),
            &mut store,
            &mut resolver,
            &mut adapter,
            &control,
        ));
        assert_eq!(outcome, expected);
        assert_eq!(
            store.recover(&[11; 16]).unwrap().delivery_attempts,
            attempts
        );
        let other = store.recover(&[10; 16]).unwrap();
        assert_eq!(other.outbox_state, OutboxState::Pending);
        assert_eq!(other.delivery_attempts, 0);
    }
    let received = adapter.0.receive(&receive, NOW).unwrap().expect("Welcome");
    let expected = OpaqueEnvelope::decode_canonical(&named).unwrap();
    assert_eq!(received.envelope(), &expected);
}

/// The outbox expires at `NOW + 120` and the coordinator leases for ten
/// seconds, so `NOW + 110` is the last time a whole lease fits.
#[test]
fn a_named_welcome_too_close_to_expiry_is_idle_and_never_deposited() {
    let named = [11; 16];
    let current = RouteInputsV1 {
        local: Some(LocalRoutePolicyV1::require(TransportProfileId::LocalV1)),
        realm: RealmRouteV1::NotRequired,
        invitation: InvitationRouteV1::Silent,
        provider: Some(local_route(0xa1)),
        now_unix_seconds: Some(NOW),
    };
    let permit = decide_route_v1(current.clone()).expect("original route");
    for (now, fits) in [
        (NOW + 109, true),
        (NOW + 110, true),
        (NOW + 111, false),
        (NOW + 119, false),
        (NOW + 120, false),
    ] {
        let (adapter, endpoint, receive) = local_composition();
        let mut store = InMemoryInviterJoinStore::new(policy());
        commit_as(&mut store, &endpoint, 0);
        commit_as(&mut store, &endpoint, 1);
        let untouched = [store.recover(&[10; 16]), store.recover(&named)];
        let mut adapter = Configured(adapter, 0xa1);
        let mut resolver = Configured(LocalV1DepositEndpointResolver, 0xa1);
        let control = TestControl {
            monotonic_now: Instant::now(),
            wall_now_unix_seconds: now,
        };
        let outcome = ready(coordinator().run_once_on_route(
            RoutedWelcomeV1 {
                transaction_id: &named,
                bound: Some(permit.binding()),
            },
            current.clone(),
            &mut store,
            &mut resolver,
            &mut adapter,
            &control,
        ));
        let deposited = adapter.0.receive(&receive, now).unwrap().is_some();
        assert_eq!(deposited, fits, "{now}");
        assert_eq!(store.recover(&[10; 16]), untouched[0], "{now}");
        if fits {
            assert_eq!(outcome, Ok(CoordinatorOutcome::Accepted), "{now}");
            assert_eq!(store.recover(&named).unwrap().delivery_attempts, 1);
        } else {
            assert_eq!(outcome, Ok(CoordinatorOutcome::Idle), "{now}");
            assert_eq!(store.recover(&named), untouched[1], "{now}");
        }
    }
}

/// Naming a Welcome changes the answer here. The unnamed lease keeps its own.
#[test]
fn an_unnamed_lease_that_cannot_fit_is_still_a_conflict() {
    let (_adapter, endpoint, _receive) = local_composition();
    let mut store = InMemoryInviterJoinStore::new(policy());
    seeded_commit(&mut store, &endpoint);
    assert!(matches!(
        store.lease_next(NOW + 111, 10),
        Err(OutboxPortError::Conflict)
    ));
    assert_eq!(store.recover(&[10; 16]).unwrap().delivery_attempts, 0);
}

#[test]
fn an_exact_lease_with_no_representable_end_is_an_error_not_idle() {
    let (_adapter, endpoint, _receive) = local_composition();
    let one_attempt = TransactionPolicy::new(4, 255, 4_096, 2_097_152, 65_536, 4_096, 1, 60)
        .expect("one-attempt transaction policy");
    let mut store = InMemoryInviterJoinStore::new(one_attempt);
    commit_as(&mut store, &endpoint, 0);
    let _lost_result = store.lease_delivery([10; 16], NOW, 1).expect("last lease");
    let before = store.recover(&[10; 16]);
    // A length of 61 is over this policy's limit of 60.
    for (now, length) in [(u64::MAX, 1), (u64::MAX - 9, 10), (NOW + 1, 61)] {
        assert!(matches!(
            store.lease_exact(&[10; 16], now, length),
            Err(OutboxPortError::Internal)
        ));
        assert_eq!(store.recover(&[10; 16]), before);
    }
    // The last representable end is only too late.
    assert!(matches!(
        store.lease_exact(&[10; 16], u64::MAX - 10, 10),
        Ok(None)
    ));
    assert_eq!(store.recover(&[10; 16]), before);
}

/// What had already happened to the named Welcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Earlier {
    Nothing,
    LostLease,
    LiveLease,
    LostLastLease,
    Delivered,
}

/// Every clock reading and lease length around one expiry, from each earlier
/// state, against the rule the port documents.
#[test]
fn a_named_lease_is_granted_exactly_when_all_of_it_fits_before_expiry() {
    const EXPIRY: u64 = NOW + 120;
    const NAMED: [u8; 16] = [11; 16];
    let mut granted_count = 0;
    let mut cases = 0;
    for earlier in [
        Earlier::Nothing,
        Earlier::LostLease,
        Earlier::LiveLease,
        Earlier::LostLastLease,
        Earlier::Delivered,
    ] {
        for (now, length) in
            (EXPIRY - 12..=EXPIRY + 1).flat_map(|now| (1..=13).map(move |length| (now, length)))
        {
            let case = format!(
                "{earlier:?} at expiry{:+} for {length}",
                now as i64 - EXPIRY as i64
            );
            let maximum_attempts = if earlier == Earlier::LostLastLease {
                1
            } else {
                3
            };
            let policy = TransactionPolicy::new(
                4,
                255,
                4_096,
                2_097_152,
                65_536,
                4_096,
                maximum_attempts,
                60,
            )
            .expect("transaction policy");
            let (_adapter, endpoint, _receive) = local_composition();
            let mut store = InMemoryInviterJoinStore::new(policy);
            commit_as(&mut store, &endpoint, 0);
            commit_as(&mut store, &endpoint, 1);
            let held = match earlier {
                Earlier::Nothing => None,
                Earlier::LostLease | Earlier::LostLastLease | Earlier::Delivered => {
                    Some(store.lease_delivery(NAMED, NOW, 1).expect("earlier lease"))
                }
                // Ends exactly at expiry, so it is live for as long as it can be.
                Earlier::LiveLease => Some(
                    store
                        .lease_delivery(NAMED, EXPIRY - 60, 60)
                        .expect("live lease"),
                ),
            };
            if earlier == Earlier::Delivered {
                store
                    .complete_delivery(held.as_ref().unwrap(), NOW)
                    .unwrap();
            }
            let neighbour = store.recover(&[10; 16]);
            let before = store.recover(&NAMED).unwrap();

            let granted = store
                .lease_exact(&NAMED, now, length)
                .expect(&case)
                .is_some();

            let open = matches!(earlier, Earlier::Nothing | Earlier::LostLease);
            assert_eq!(granted, open && now + length <= EXPIRY, "{case}");
            let after = store.recover(&NAMED).unwrap();
            assert_eq!(
                after.delivery_attempts,
                before.delivery_attempts + u32::from(granted),
                "{case}"
            );
            let expected = if granted {
                OutboxState::Leased
            } else if earlier == Earlier::LostLastLease && now < EXPIRY {
                OutboxState::AttemptsExhausted
            } else {
                before.outbox_state
            };
            assert_eq!(after.outbox_state, expected, "{case}");
            assert_eq!(store.recover(&[10; 16]), neighbour, "{case}");
            if earlier == Earlier::LiveLease {
                // Being asked again never took the live lease away.
                let settled = store.complete_delivery(held.as_ref().unwrap(), now);
                assert_eq!(settled.is_ok(), now < EXPIRY, "{case}");
            }
            cases += 1;
            granted_count += usize::from(granted);
        }
    }
    // 14 readings by 13 lengths by 5 states. The triangle below expiry fits.
    assert_eq!((cases, granted_count), (910, 2 * 78));
}

//! P02. Host delivery retries under the current route policy.
//!
//! The Welcome comes from a real SQLCipher commit and travels through the Fast
//! adapter over loopback. Operators count arrivals independently of the client.
//! Loopback has no DNS, relay or lookup, so this says nothing about those.
//!
//! A second Welcome that sorts first stays pending throughout. No step may
//! change it, because permission always names the other one.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, params};
use session_crypto_mls::{
    SessionGroupId, create_client, create_durable_client_with_storage, create_key_package_validator,
};
use session_protocol::{DepositCapability, LocalWelcomeDepositEndpoint, MAX_WIRE_OBJECT_BYTES};
use session_transport::{
    BindingFingerprint, ConfiguredRouteV1, CoordinatorError, CoordinatorOutcome, CoordinatorPolicy,
    DepositEndpointResolver, DepositReceipt, DepositRequest, DepositRight, DispatchControl,
    EndpointResolutionError, EnvelopeDelivery, EnvelopeDeposit, InvitationRouteV1,
    LocalRoutePolicyV1, ProviderRouteV1, RealmRouteV1, RetryAdvice, RouteInputsV1, RoutePermitV1,
    RouteRefusalV1, RoutedWelcomeV1, TransportFailure, TransportFailureCode, TransportProfileId,
    WelcomeDeliveryCoordinator, decide_route_v1,
};
use storage_sqlcipher::{
    InviterJoinTransaction, MAXIMUM_WELCOME_DELIVERY_ATTEMPTS, PersistenceFault, SqlCipherStorage,
    VaultKey, WelcomeOutboxState,
};
use test_private_dir::TestDatabase;
use tokio::runtime::Runtime;
use transport_iroh::{
    FastDepositEndpoint, FastEndpointAddress, FastEndpointId, FastMailboxPolicy, IrohFastDelivery,
    IrohFastEndpoint, IrohFastError, IrohFastMailboxService, MAX_FAST_FRAME_BYTES,
};

const WAIT: Duration = Duration::from_secs(5);
const LEASE_SECONDS: u64 = 5;
const OUTBOX_LIFE: u64 = 120;
const TRANSACTION_ID: [u8; 16] = [4; 16];
const NEIGHBOUR_ID: [u8; 16] = [2; 16];

/// Which route the client's current policy and provider describe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Route {
    Original,
    PrivateRequired,
    OtherOperator,
}

/// Which component is set up for the other operator while the caller still
/// describes the original one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Misplaced {
    Nothing,
    Adapter,
    Resolver,
    Both,
}

#[derive(Clone, Copy)]
struct Step {
    tick: u64,
    route: Route,
    misplaced: Misplaced,
    /// Close and reopen the durable store first.
    restart: bool,
    /// Whether this process still holds the original route binding.
    bound: bool,
}

const fn step(tick: u64, route: Route) -> Step {
    Step {
        tick,
        route,
        misplaced: Misplaced::Nothing,
        restart: false,
        bound: true,
    }
}

const fn misplaced(tick: u64, misplaced: Misplaced) -> Step {
    Step {
        misplaced,
        ..step(tick, Route::Original)
    }
}

const fn restarted(tick: u64, bound: bool) -> Step {
    Step {
        tick,
        route: Route::Original,
        misplaced: Misplaced::Nothing,
        restart: true,
        bound,
    }
}

/// Decisions and cumulative effects. Holds no keys, addresses or timing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Observed {
    decision: Result<CoordinatorOutcome, CoordinatorError>,
    /// Connections the client started, including failed ones.
    connects: usize,
    /// Connections and deposits that reached the original operator.
    arrivals: usize,
    /// Connections that reached the other operator.
    other_arrivals: usize,
    /// Durable leases. Above zero means earlier exposure is possible.
    attempts: u32,
    state: WelcomeOutboxState,
}

struct Operator {
    address: FastEndpointAddress,
    arrivals: Arc<AtomicUsize>,
    right: FastDepositEndpoint,
}

impl Operator {
    /// Reads and drops `outages` requests, then serves normally.
    fn start(runtime: &Runtime, outages: usize, now: u64) -> Self {
        let endpoint = runtime.block_on(IrohFastEndpoint::bind_loopback()).unwrap();
        let address = endpoint.address();
        let mut service =
            IrohFastMailboxService::new(FastMailboxPolicy::new(600, 1, 1, 128 * 1024).unwrap());
        let (deposit, _, _) = service
            .issue_mailbox(endpoint.id(), now + 300, now)
            .unwrap()
            .into_dispatch_parts();
        let arrivals = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&arrivals);
        runtime.spawn(async move {
            loop {
                let link = endpoint.accept(None, Duration::from_secs(60), MAX_FAST_FRAME_BYTES);
                let Ok(mut link) = link.await else { return };
                if counter.fetch_add(1, Ordering::SeqCst) < outages {
                    link.receive_frame(WAIT).await.expect("one request");
                    // Drops this connection only. The listener keeps counting.
                    link.reject();
                } else {
                    let _ = service.serve_authorized_requests(link, 1, WAIT, WAIT).await;
                }
            }
        });
        Self {
            address,
            arrivals,
            right: deposit.provider().clone(),
        }
    }

    fn arrivals(&self) -> usize {
        self.arrivals.load(Ordering::SeqCst)
    }
}

/// Opens a new Fast connection for each deposit. A failed link is never reused.
struct Reconnecting {
    operator: FastEndpointAddress,
    connects: usize,
}

/// The route to one operator, identified by the endpoint key it answers with.
fn route_to(operator: FastEndpointId) -> ProviderRouteV1 {
    ProviderRouteV1::new(
        IrohFastDelivery::manifest().unwrap(),
        BindingFingerprint::from_bytes(*operator.as_bytes()).unwrap(),
    )
}

impl ConfiguredRouteV1 for Reconnecting {
    /// Read from the address that `deposit` dials.
    fn configured_route(&self) -> Option<ProviderRouteV1> {
        Some(route_to(self.operator.id()))
    }
}

impl EnvelopeDeposit for Reconnecting {
    type DepositEndpoint = FastDepositEndpoint;

    async fn deposit(
        &mut self,
        endpoint: &DepositRight<FastDepositEndpoint>,
        request: DepositRequest,
        control: &dyn DispatchControl,
    ) -> Result<DepositReceipt, TransportFailure> {
        self.connects += 1;
        let unavailable = |_: IrohFastError| {
            TransportFailure::new(TransportFailureCode::Unavailable, RetryAdvice::Backoff)
        };
        let link = IrohFastEndpoint::bind_loopback()
            .await
            .map_err(unavailable)?
            .connect_address(self.operator.clone(), WAIT, MAX_FAST_FRAME_BYTES)
            .await
            .map_err(unavailable)?;
        let mut delivery = IrohFastDelivery::new(link).map_err(unavailable)?;
        let result = EnvelopeDelivery::deposit(&mut delivery, endpoint, request, control).await;
        let _ = delivery.close(WAIT).await;
        result
    }
}

/// The store keeps only LocalV1 endpoints, so this maps one to the Fast right
/// after the usual decoding and expiry checks.
struct Resolver {
    operator: FastEndpointId,
    right: FastDepositEndpoint,
}

impl Resolver {
    /// Takes both values from one operator, so they cannot disagree.
    fn to(operator: &Operator) -> Self {
        Self {
            operator: operator.address.id(),
            right: operator.right.clone(),
        }
    }
}

impl ConfiguredRouteV1 for Resolver {
    fn configured_route(&self) -> Option<ProviderRouteV1> {
        Some(route_to(self.operator))
    }
}

impl DepositEndpointResolver<Reconnecting> for Resolver {
    fn resolve(
        &mut self,
        encoded: &[u8],
        now: u64,
    ) -> Result<DepositRight<FastDepositEndpoint>, EndpointResolutionError> {
        LocalWelcomeDepositEndpoint::decode_canonical(encoded)
            .ok()
            .filter(|endpoint| endpoint.expires_at_unix_seconds() > now)
            .map(|_| DepositRight::from_provider(self.right.clone()))
            .ok_or(EndpointResolutionError::Rejected)
    }
}

struct Control(u64);

impl DispatchControl for Control {
    fn monotonic_now(&self) -> Instant {
        Instant::now()
    }

    fn wall_now_unix_seconds(&self) -> Option<u64> {
        Some(self.0)
    }

    fn is_cancelled(&self) -> bool {
        false
    }
}

/// What the caller describes, which need not be what its adapter will do.
fn inputs(route: Route, operator: FastEndpointId, now: u64) -> RouteInputsV1 {
    let profile = match route {
        Route::PrivateRequired => TransportProfileId::PrivateInteractiveV1,
        Route::Original | Route::OtherOperator => TransportProfileId::FastV1,
    };
    RouteInputsV1 {
        local: Some(LocalRoutePolicyV1::require(profile)),
        realm: RealmRouteV1::NotRequired,
        invitation: InvitationRouteV1::Silent,
        provider: Some(route_to(operator)),
        now_unix_seconds: Some(now),
    }
}

fn key() -> VaultKey {
    VaultKey::new([7; 32]).unwrap()
}

/// Commits one real MLS Add with its Welcome in the durable outbox, then copies
/// that row under other IDs. One store holds one client identity, so a second
/// real commit is not possible here.
fn committed_store(
    now: u64,
    invitation_id: [u8; 16],
    group_id: [u8; 32],
) -> (TestDatabase, SqlCipherStorage) {
    let database = TestDatabase::new("route-retry");
    let storage = SqlCipherStorage::create(&database.0, key()).unwrap();
    storage
        .seed_reservation(invitation_id, [2; 64], [3; 16], now + 300, now)
        .unwrap();
    let group_id = SessionGroupId::new(group_id).unwrap();
    let alice = create_durable_client_with_storage(
        group_id,
        storage.clone(),
        storage.clone(),
        storage.clone(),
    )
    .unwrap();
    let mut group = alice.create_group(group_id, now).unwrap();
    let bob = create_client().unwrap().generate_key_package(now).unwrap();
    let bob = create_key_package_validator()
        .validate_key_package(bob.as_bytes(), now)
        .unwrap();
    let endpoint = LocalWelcomeDepositEndpoint::new(
        [9; 16],
        [10; 16],
        DepositCapability::new([11; 32]).unwrap(),
        now + 240,
    )
    .unwrap()
    .encode_canonical()
    .unwrap();
    let addition = group.prepare_add(bob, now).unwrap().apply().unwrap();
    let committed = addition.stage_and_write_to_storage(&mut group, |binding| {
        let transaction = InviterJoinTransaction::new_bound(
            TRANSACTION_ID,
            invitation_id,
            [2; 64],
            [3; 16],
            [6; 32],
            *group_id.as_bytes(),
            0,
            1,
            vec![7; 32],
            [8; 16],
            now + 180,
            endpoint,
            now + OUTBOX_LIFE,
        )
        .unwrap();
        storage.stage_bound_inviter(binding, transaction, now, PersistenceFault::None)
    });
    assert!(committed.is_ok());
    drop((group, alice, storage));
    let connection = Connection::open(&database.0).unwrap();
    connection
        .execute_batch(&format!("PRAGMA key = \"x'{}'\";", "07".repeat(32)))
        .unwrap();
    for copy in [
        "INSERT INTO reservations
         SELECT ?1, generation, ?1, expires_at, state FROM reservations",
        "INSERT INTO inviter_joins
         SELECT ?1, ?1, generation, ?1, request_fingerprint, group_id, epoch_before,
                epoch_after, approval_record, welcome, endpoint, outbox_expires_at,
                outbox_state, delivery_attempts, maximum_delivery_attempts,
                lease_generation, lease_id, lease_expires_at
         FROM inviter_joins",
    ] {
        assert_eq!(connection.execute(copy, params![NEIGHBOUR_ID]), Ok(1));
    }
    drop(connection);
    let storage = SqlCipherStorage::open(&database.0, key()).unwrap();
    (database, storage)
}

fn coordinator() -> WelcomeDeliveryCoordinator {
    WelcomeDeliveryCoordinator::new(
        CoordinatorPolicy::new(WAIT, LEASE_SECONDS, MAX_WIRE_OBJECT_BYTES as u64).unwrap(),
    )
}

fn trace(outages: usize, steps: &[Step]) -> Vec<Observed> {
    // The Fast service checks expiry against the system clock.
    let start = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let runtime = Runtime::new().unwrap();
    let original = Operator::start(&runtime, outages, start);
    let other = Operator::start(&runtime, 0, start);
    let (database, storage) = committed_store(start, [1; 16], [5; 32]);
    let mut storage = Some(storage);
    let permit = decide_route_v1(inputs(Route::Original, original.address.id(), start)).unwrap();
    let coordinator = coordinator();
    let mut connects = 0;
    let mut observed = Vec::new();
    for step in steps {
        if step.restart {
            drop(storage.take());
            storage = Some(SqlCipherStorage::open(&database.0, key()).unwrap());
        }
        let store = storage.as_mut().unwrap();
        let operator = match step.route {
            Route::OtherOperator => &other,
            Route::Original | Route::PrivateRequired => &original,
        };
        let set_up = |wrong: Misplaced| {
            if [wrong, Misplaced::Both].contains(&step.misplaced) {
                &other
            } else {
                operator
            }
        };
        let mut adapter = Reconnecting {
            operator: set_up(Misplaced::Adapter).address.clone(),
            connects: 0,
        };
        let now = start + step.tick;
        let decision = runtime.block_on(coordinator.run_once_on_route(
            RoutedWelcomeV1 {
                transaction_id: &TRANSACTION_ID,
                bound: step.bound.then(|| permit.binding()),
            },
            inputs(step.route, operator.address.id(), now),
            store,
            &mut Resolver::to(set_up(Misplaced::Resolver)),
            &mut adapter,
            &Control(now),
        ));
        connects += adapter.connects;
        let recovery = store.recover_inviter(&TRANSACTION_ID).unwrap().unwrap();
        // Refusal or failure never undoes or repeats the membership commit.
        assert_eq!(recovery.epoch_after, 1);
        let neighbour = store.recover_inviter(&NEIGHBOUR_ID).unwrap().unwrap();
        let untouched = (neighbour.outbox_state, neighbour.delivery_attempts);
        assert_eq!(untouched, (Pending, 0));
        observed.push(Observed {
            decision,
            connects,
            arrivals: original.arrivals(),
            other_arrivals: other.arrivals(),
            attempts: recovery.delivery_attempts,
            state: recovery.outbox_state,
        });
    }
    observed
}

/// Runs the trace twice with fresh keys and requires the same observations.
fn replayed(outages: usize, steps: &[Step]) -> Vec<Observed> {
    let first = trace(outages, steps);
    assert_eq!(first, trace(outages, steps));
    first
}

const ACCEPTED: Result<CoordinatorOutcome, CoordinatorError> = Ok(CoordinatorOutcome::Accepted);
const IDLE: Result<CoordinatorOutcome, CoordinatorError> = Ok(CoordinatorOutcome::Idle);

fn outage() -> Result<CoordinatorOutcome, CoordinatorError> {
    Err(CoordinatorError::Transport(TransportFailure::new(
        TransportFailureCode::Unavailable,
        RetryAdvice::Backoff,
    )))
}

const fn refused(reason: RouteRefusalV1) -> Result<CoordinatorOutcome, CoordinatorError> {
    Err(CoordinatorError::Route(reason))
}

/// Every connection the client starts must be one the operator saw.
fn row(
    decision: Result<CoordinatorOutcome, CoordinatorError>,
    contacts: usize,
    state: WelcomeOutboxState,
) -> Observed {
    Observed {
        decision,
        connects: contacts,
        arrivals: contacts,
        other_arrivals: 0,
        attempts: u32::try_from(contacts).unwrap(),
        state,
    }
}

use Route::{Original, OtherOperator, PrivateRequired};
use WelcomeOutboxState::{AttemptsExhausted, Delivered, Expired, Pending};

#[test]
fn a_same_route_retry_succeeds_within_the_attempt_bound() {
    let steps = [
        step(0, Original),
        step(1, Original),
        step(2, Original),
        step(3, Original),
    ];
    assert_eq!(MAXIMUM_WELCOME_DELIVERY_ATTEMPTS, 3);
    assert_eq!(
        replayed(2, &steps),
        [
            row(outage(), 1, Pending),
            row(outage(), 2, Pending),
            row(ACCEPTED, 3, Delivered),
            row(IDLE, 3, Delivered),
        ]
    );
}

#[test]
fn a_route_removed_after_a_request_blocks_retry_but_keeps_exposure_visible() {
    let steps = [
        step(0, Original),
        step(1, PrivateRequired),
        step(2, OtherOperator),
        step(3, PrivateRequired),
        // The retry advice never expired. Only policy allowing the route again
        // makes one more attempt possible.
        step(4, Original),
    ];
    assert_eq!(
        replayed(1, &steps),
        [
            row(outage(), 1, Pending),
            row(refused(RouteRefusalV1::ProviderIncompatible), 1, Pending),
            row(refused(RouteRefusalV1::RouteChanged), 1, Pending),
            row(refused(RouteRefusalV1::ProviderIncompatible), 1, Pending),
            row(ACCEPTED, 2, Delivered),
        ]
    );
}

/// The allowed half of an operator change. The first session stays with its
/// original operator. A second one, with its own invitation, group, KeyPackage,
/// mailbox rights and route binding, may use the other operator.
#[test]
fn a_fresh_session_may_use_the_operator_an_open_session_refused() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let runtime = Runtime::new().unwrap();
    let original = Operator::start(&runtime, 1, now);
    let other = Operator::start(&runtime, 0, now);
    let coordinator = coordinator();
    let first_route = decide_route_v1(inputs(Original, original.address.id(), now)).unwrap();
    let fresh_route = decide_route_v1(inputs(OtherOperator, other.address.id(), now)).unwrap();
    let (_first_database, mut first) = committed_store(now, [1; 16], [5; 32]);
    let (_fresh_database, mut fresh) = committed_store(now, [12; 16], [13; 32]);

    let attempt = |permit: &RoutePermitV1, route, store: &mut SqlCipherStorage, tick| {
        let operator = if route == OtherOperator {
            &other
        } else {
            &original
        };
        let mut adapter = Reconnecting {
            operator: operator.address.clone(),
            connects: 0,
        };
        let decision = runtime.block_on(coordinator.run_once_on_route(
            RoutedWelcomeV1 {
                transaction_id: &TRANSACTION_ID,
                bound: Some(permit.binding()),
            },
            inputs(route, operator.address.id(), now + tick),
            store,
            &mut Resolver::to(operator),
            &mut adapter,
            &Control(now + tick),
        ));
        let record = store.recover_inviter(&TRANSACTION_ID).unwrap().unwrap();
        (
            decision,
            adapter.connects,
            [original.arrivals(), other.arrivals()],
            record.outbox_state,
        )
    };

    assert_eq!(
        [
            attempt(&first_route, Original, &mut first, 0),
            attempt(&first_route, OtherOperator, &mut first, 1),
            attempt(&fresh_route, OtherOperator, &mut fresh, 2),
            attempt(&fresh_route, Original, &mut fresh, 3),
            attempt(&first_route, Original, &mut first, 4),
        ],
        [
            (outage(), 1, [1, 0], Pending),
            (refused(RouteRefusalV1::RouteChanged), 0, [1, 0], Pending),
            (ACCEPTED, 1, [1, 1], Delivered),
            // The rule follows the session, not a preferred operator.
            (refused(RouteRefusalV1::RouteChanged), 0, [1, 1], Delivered),
            (ACCEPTED, 1, [2, 1], Delivered),
        ]
    );
}

/// The caller describes the original operator correctly each time. What the
/// adapter would dial and what the resolver would hand over must agree too.
#[test]
fn a_component_set_up_for_another_operator_spends_and_contacts_nothing() {
    let steps = [
        step(0, Original),
        misplaced(1, Misplaced::Adapter),
        misplaced(2, Misplaced::Resolver),
        misplaced(3, Misplaced::Both),
        step(4, Original),
    ];
    assert_eq!(
        replayed(1, &steps),
        [
            row(outage(), 1, Pending),
            row(refused(RouteRefusalV1::RouteChanged), 1, Pending),
            row(refused(RouteRefusalV1::RouteChanged), 1, Pending),
            row(refused(RouteRefusalV1::RouteChanged), 1, Pending),
            row(ACCEPTED, 2, Delivered),
        ]
    );
}

#[test]
fn a_restart_without_a_binding_refuses_and_reports_the_earlier_attempt() {
    let steps = [step(0, Original), restarted(1, false), restarted(2, false)];
    assert_eq!(
        replayed(1, &steps),
        [
            row(outage(), 1, Pending),
            row(refused(RouteRefusalV1::NoRouteBinding), 1, Pending),
            row(refused(RouteRefusalV1::NoRouteBinding), 1, Pending),
        ]
    );
}

#[test]
fn exhausted_attempts_stay_exhausted_across_restart() {
    let steps = [
        step(0, Original),
        step(1, Original),
        step(2, Original),
        step(3, Original),
        restarted(4, true),
    ];
    assert_eq!(
        replayed(3, &steps),
        [
            row(outage(), 1, Pending),
            row(outage(), 2, Pending),
            row(outage(), 3, AttemptsExhausted),
            row(IDLE, 3, AttemptsExhausted),
            row(IDLE, 3, AttemptsExhausted),
        ]
    );
}

/// The last usable tick leaves room for one whole lease before expiry.
#[test]
fn waiting_and_restart_never_extend_the_original_expiry() {
    let last = OUTBOX_LIFE - LEASE_SECONDS;
    let live = [
        step(0, Original),
        step(60, PrivateRequired),
        restarted(last, true),
    ];
    assert_eq!(
        replayed(1, &live),
        [
            row(outage(), 1, Pending),
            row(refused(RouteRefusalV1::ProviderIncompatible), 1, Pending),
            row(ACCEPTED, 2, Delivered),
        ]
    );
    let expired = [
        step(0, Original),
        step(60, PrivateRequired),
        // One second later no whole lease fits, but the Welcome has not expired.
        restarted(last + 1, true),
        restarted(OUTBOX_LIFE, true),
        restarted(OUTBOX_LIFE + 1, true),
    ];
    assert_eq!(
        replayed(1, &expired),
        [
            row(outage(), 1, Pending),
            row(refused(RouteRefusalV1::ProviderIncompatible), 1, Pending),
            row(IDLE, 1, Pending),
            row(IDLE, 1, Expired),
            row(IDLE, 1, Expired),
        ]
    );
}

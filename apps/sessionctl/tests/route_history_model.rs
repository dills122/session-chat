//! SEC-007 and SEC-008. Compares each client with a small model of the
//! [decision table](../../../docs/plans/POLICY_BEFORE_CONTACT.md) over every
//! short history of contact, policy change, route loss, expiry and restart. A
//! second delivery sorts first and must stay untouched throughout.
//!
//! Production code makes the route, retry and invitation decisions. The network
//! and the work's owner are doubles, so counts are local evidence only. Durable
//! attempts and expiry are covered separately by `route_retry`.
//!
//! A failure reports the shortest mismatch, so it needs no shrinking.

use std::{
    future::Future,
    ops::AddAssign,
    pin::pin,
    sync::OnceLock,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use session_core::{InvitationPolicy, InvitationRegistry};
use session_crypto_hpke::{AwsLcInvitationJoinProtector, InvitationJoinProtector};
use session_protocol::{LocalWelcomeDepositEndpoint, OpaqueEnvelope};
use session_transport::{
    BindingFingerprint, ConfiguredRouteV1, CoordinatorError, CoordinatorOutcome, CoordinatorPolicy,
    DepositEndpointResolver, DepositReceipt, DepositRequest, DepositRight, DispatchControl,
    EndpointResolutionError, EnvelopeDeposit, ExactWelcomeOutboxPort, InvitationRouteV1,
    LeasedWelcome, LocalMailboxPolicy, LocalMemoryWelcomeTransport, LocalRoutePolicyV1,
    LocalV1DepositEndpointResolver, LocalWelcomeReceiveCapability, OutboxPortError,
    ProviderRouteV1, RealmRouteV1, RetryAdvice, RouteInputsV1, RoutePermitV1, RouteRefusalV1,
    RoutedWelcomeV1, TransportFailure, TransportFailureCode, TransportProfileId,
    WelcomeDeliveryCoordinator, WelcomeOutboxPort, decide_route_v1,
};
use transport_iroh::IrohFastDelivery;

const NOW: u64 = 1_900_000_000;
const TICK: u64 = 60;
/// Ticks from issuance to expiry, for the invitation and for delivery work.
const LIFE: u64 = 2;
const MAX_ATTEMPTS: u8 = 2;
const DEPTH: usize = 5;
/// The client only ever has permission for `WORK`. `NEIGHBOUR` sorts first.
const NEIGHBOUR: [u8; 16] = [1; 16];
const WORK: [u8; 16] = [2; 16];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Role {
    Host,
    Guest,
}
use Role::{Guest, Host};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    /// Guest only. The host gets no signal and does nothing.
    Preview,
    Start,
    Wait,
    /// Local policy changes from Fast to a required Private profile.
    Tighten,
    LoseRoute,
    RestoreRoute,
    /// The installed provider now reaches a different operator.
    SwapOperator,
    /// Only the adapter and resolver change. The caller's description is stale.
    SwapAdapter,
    /// The wall clock steps back one tick.
    Rewind,
    Retry,
    /// Today's behavior. No route binding survives.
    Restart,
    /// A restart that is handed its original binding. Nothing persists one yet.
    RestartBound,
}
use Action::*;

const ACTIONS: [Action; 12] = [
    Preview,
    Start,
    Wait,
    Tighten,
    LoseRoute,
    RestoreRoute,
    SwapOperator,
    SwapAdapter,
    Rewind,
    Retry,
    Restart,
    RestartBound,
];

/// Attempts at each boundary, counted before the attempt can fail.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Effects {
    endpoint: u8,
    dns: u8,
    relay: u8,
    directory: u8,
    issuer: u8,
    peer: u8,
}

impl AddAssign for Effects {
    fn add_assign(&mut self, more: Self) {
        self.endpoint += more.endpoint;
        self.dns += more.dns;
        self.relay += more.relay;
        self.directory += more.directory;
        self.issuer += more.issuer;
        self.peer += more.peer;
    }
}

/// `[endpoint, dns, relay, directory, issuer, peer]`
const fn effects(counts: [u8; 6]) -> Effects {
    let [endpoint, dns, relay, directory, issuer, peer] = counts;
    Effects {
        endpoint,
        dns,
        relay,
        directory,
        issuer,
        peer,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Seen {
    /// A local change with nothing to decide.
    Quiet,
    Eligible,
    Refused,
    Reached,
    /// Attempted without success. Exposure is possible.
    Failed,
    /// The route is allowed, but no live work or attempt remains.
    Idle,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Observed {
    seen: Seen,
    /// Cumulative. A refusal must never hide what was already exposed.
    effects: Effects,
    attempts: u8,
    delivered: bool,
    /// Attempts taken from the delivery nobody gave permission for.
    neighbour_attempts: u8,
}

// ---- Expected behavior, written from the table without production types ----

#[derive(Clone)]
struct Model {
    role: Role,
    tick: u64,
    private: bool,
    lost: bool,
    /// The operator the caller describes, and the one its adapter would reach.
    operator: u8,
    adapter: u8,
    /// The operator and tick of the original selection.
    bound: Option<(u8, u64)>,
    deadline: u64,
    total: Effects,
    attempts: u8,
    delivered: bool,
}

impl Model {
    fn new(role: Role) -> Self {
        Self {
            role,
            tick: 0,
            private: false,
            lost: false,
            operator: 0,
            adapter: 0,
            bound: None,
            deadline: 0,
            total: Effects::default(),
            attempts: 0,
            delivered: false,
        }
    }

    fn step(&mut self, action: Action) -> Observed {
        // Only the guest holds an invitation that someone else timed.
        let invitation_over = self.role == Guest && self.tick >= LIFE;
        let seen = match action {
            Preview if self.private || invitation_over => Seen::Refused,
            Preview => Seen::Eligible,
            Start if self.private || invitation_over => Seen::Refused,
            Start => {
                self.bound = Some((self.operator, self.tick));
                self.deadline = match self.role {
                    Host => self.tick + LIFE,
                    Guest => LIFE,
                };
                self.total += effects(match (self.role, self.lost) {
                    // The host publishes its address and waits for a peer.
                    (Host, _) => [1, 1, 1, 1, 0, 0],
                    // The guest looks the host up only once it is online.
                    (Guest, false) => [1, 1, 1, 1, 0, 1],
                    (Guest, true) => [1, 1, 1, 0, 0, 0],
                });
                self.reached()
            }
            Retry
                if self.private
                    || self.bound.is_none_or(|(operator, selected)| {
                        [self.operator, self.adapter] != [operator; 2] || self.tick < selected
                    }) =>
            {
                Seen::Refused
            }
            Retry
                if self.delivered
                    || self.tick >= self.deadline
                    || self.attempts == MAX_ATTEMPTS =>
            {
                Seen::Idle
            }
            Retry => {
                self.attempts += 1;
                self.delivered = !self.lost;
                self.total += effects(if self.lost {
                    [1, 1, 1, 0, 0, 0]
                } else {
                    [1, 1, 1, 1, 0, 1]
                });
                self.reached()
            }
            change => {
                match change {
                    Wait => self.tick += 1,
                    Tighten => self.private = true,
                    LoseRoute => self.lost = true,
                    RestoreRoute => self.lost = false,
                    SwapOperator => {
                        self.operator ^= 1;
                        self.adapter ^= 1;
                    }
                    SwapAdapter => self.adapter ^= 1,
                    Rewind => self.tick -= 1,
                    Restart => self.bound = None,
                    _ => {}
                }
                Seen::Quiet
            }
        };
        Observed {
            seen,
            effects: self.total,
            attempts: self.attempts,
            delivered: self.delivered,
            neighbour_attempts: 0,
        }
    }

    const fn reached(&self) -> Seen {
        if self.lost {
            Seen::Failed
        } else {
            Seen::Reached
        }
    }
}

// ---- Client under test ----

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Boundary {
    Endpoint,
    Dns,
    Relay,
    Directory,
    Issuer,
    Peer,
}

/// Deliberately broken clients. Each must be caught on both roles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    None,
    /// Touches one boundary before asking whether Start is permitted.
    EarlyStart(Boundary),
    /// Touches one boundary before asking whether Retry is permitted.
    EarlyRetry(Boundary),
    /// Starts Fast after a required Private route is refused.
    FallBackToFast,
    /// Treats whatever provider is installed now as the original route.
    AcceptNewOperator,
    /// The adapter and resolver repeat the caller's description of the route
    /// instead of reporting their own settings.
    EchoDescription,
    /// The owner leases whichever delivery sorts first.
    LeaseFirst,
    /// Gives the work new attempts and a new deadline on restart.
    RenewOnRestart,
    /// Reports no earlier contact once a route is refused.
    HideExposure,
}

#[derive(Default)]
struct Network {
    counts: Effects,
    /// Set by a fault that already touched this boundary for the attempt.
    early: Option<Boundary>,
    lost: bool,
}

impl Network {
    fn touch(&mut self, boundary: Boundary) {
        if self.early == Some(boundary) {
            self.early = None;
            return;
        }
        let count = match boundary {
            Boundary::Endpoint => &mut self.counts.endpoint,
            Boundary::Dns => &mut self.counts.dns,
            Boundary::Relay => &mut self.counts.relay,
            Boundary::Directory => &mut self.counts.directory,
            Boundary::Issuer => &mut self.counts.issuer,
            Boundary::Peer => &mut self.counts.peer,
        };
        *count += 1;
    }

    fn touch_early(&mut self, boundary: Boundary) {
        self.touch(boundary);
        self.early = Some(boundary);
    }

    /// Opens an endpoint and waits to be online. Relay is the call that fails.
    fn online(&mut self) -> bool {
        self.touch(Boundary::Endpoint);
        self.touch(Boundary::Dns);
        self.touch(Boundary::Relay);
        !self.lost
    }

    fn connect(&mut self) -> bool {
        let online = self.online();
        if online {
            self.touch(Boundary::Directory);
            self.touch(Boundary::Peer);
        }
        online
    }

    /// Needs a permit, like the terminal's endpoint seam.
    fn start(&mut self, role: Role, _permit: &RoutePermitV1) -> bool {
        match role {
            Host => {
                self.touch(Boundary::Directory);
                self.online()
            }
            Guest => self.connect(),
        }
    }
}

/// Connects for each deposit, then uses the existing LocalV1 mailbox.
struct Carrier<'a> {
    network: &'a mut Network,
    mailbox: &'a mut LocalMemoryWelcomeTransport,
    operator: u8,
}

/// The existing LocalV1 decoder, set up for one operator.
struct Resolver(u8);

fn route_to(operator: u8) -> ProviderRouteV1 {
    ProviderRouteV1::new(
        IrohFastDelivery::manifest().unwrap(),
        BindingFingerprint::from_bytes([0xa0 + operator; 32]).unwrap(),
    )
}

impl ConfiguredRouteV1 for Carrier<'_> {
    fn configured_route(&self) -> Option<ProviderRouteV1> {
        Some(route_to(self.operator))
    }
}

impl ConfiguredRouteV1 for Resolver {
    fn configured_route(&self) -> Option<ProviderRouteV1> {
        Some(route_to(self.0))
    }
}

impl<'a> DepositEndpointResolver<Carrier<'a>> for Resolver {
    fn resolve(
        &mut self,
        encoded: &[u8],
        now: u64,
    ) -> Result<DepositRight<LocalWelcomeDepositEndpoint>, EndpointResolutionError> {
        let mut decoder = LocalV1DepositEndpointResolver;
        DepositEndpointResolver::<Carrier<'a>>::resolve(&mut decoder, encoded, now)
    }
}

impl EnvelopeDeposit for Carrier<'_> {
    type DepositEndpoint = LocalWelcomeDepositEndpoint;

    async fn deposit(
        &mut self,
        endpoint: &DepositRight<LocalWelcomeDepositEndpoint>,
        request: DepositRequest,
        control: &dyn DispatchControl,
    ) -> Result<DepositReceipt, TransportFailure> {
        if !self.network.connect() {
            // The Fast adapter reports an outage in exactly this way.
            return Err(TransportFailure::new(
                TransportFailureCode::Unavailable,
                RetryAdvice::Backoff,
            ));
        }
        EnvelopeDeposit::deposit(self.mailbox, endpoint, request, control).await
    }
}

/// Owner of two deliveries. Its records outlive the client process.
struct Owner {
    envelope: Vec<u8>,
    endpoint: Vec<u8>,
    expires_at: u64,
    attempts: u8,
    delivered: bool,
    /// Always eligible, so an unnamed lease takes it first.
    neighbour_attempts: u8,
    lease_first: bool,
}

impl WelcomeOutboxPort for Owner {
    type Lease = [u8; 16];

    fn lease_next(
        &mut self,
        now: u64,
        _lease_seconds: u64,
    ) -> Result<Option<LeasedWelcome<[u8; 16]>>, OutboxPortError> {
        self.neighbour_attempts += 1;
        Ok(Some(LeasedWelcome::from_owner(
            NEIGHBOUR,
            self.envelope.clone(),
            self.endpoint.clone(),
            now + TICK,
        )))
    }

    fn report_accepted(&mut self, lease: [u8; 16], _now: u64) -> Result<(), OutboxPortError> {
        self.delivered |= lease == WORK;
        Ok(())
    }

    fn report_failed(&mut self, _lease: [u8; 16]) -> Result<(), OutboxPortError> {
        Ok(())
    }
}

impl ExactWelcomeOutboxPort for Owner {
    fn lease_exact(
        &mut self,
        transaction_id: &[u8; 16],
        now: u64,
        lease_seconds: u64,
    ) -> Result<Option<LeasedWelcome<[u8; 16]>>, OutboxPortError> {
        if self.lease_first {
            return self.lease_next(now, lease_seconds);
        }
        assert_eq!(*transaction_id, WORK);
        if self.delivered || now >= self.expires_at || self.attempts == MAX_ATTEMPTS {
            return Ok(None);
        }
        self.attempts += 1;
        Ok(Some(LeasedWelcome::from_owner(
            WORK,
            self.envelope.clone(),
            self.endpoint.clone(),
            self.expires_at,
        )))
    }
}

struct Work {
    owner: Owner,
    mailbox: LocalMemoryWelcomeTransport,
    receive: LocalWelcomeReceiveCapability,
}

impl Work {
    fn new(now: u64, expires_at: u64) -> Self {
        let far = now + 100 * TICK;
        let mut mailbox =
            LocalMemoryWelcomeTransport::new(LocalMailboxPolicy::new(200 * TICK, 1).unwrap())
                .unwrap();
        let (deposit, receive, _) = mailbox
            .create_welcome_mailbox(far, now)
            .unwrap()
            .into_parts();
        let envelope = OpaqueEnvelope::new([0x31; 16], far, vec![0x32; 32]).unwrap();
        Self {
            owner: Owner {
                envelope: envelope.encode_canonical().unwrap(),
                endpoint: deposit.encode_canonical().unwrap(),
                expires_at,
                attempts: 0,
                delivered: false,
                neighbour_attempts: 0,
                lease_first: false,
            },
            mailbox,
            receive,
        }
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

struct Client {
    role: Role,
    fault: Fault,
    now: u64,
    profile: TransportProfileId,
    operator: u8,
    adapter: u8,
    bound: Option<RoutePermitV1>,
    network: Network,
    work: Option<Work>,
}

impl Client {
    fn new(role: Role, fault: Fault) -> Self {
        Self {
            role,
            fault,
            now: NOW,
            profile: TransportProfileId::FastV1,
            operator: 0,
            adapter: 0,
            bound: None,
            network: Network::default(),
            work: None,
        }
    }

    /// What the real terminal supplies: current policy and the Fast adapter.
    fn inputs(&self, profile: TransportProfileId) -> RouteInputsV1 {
        RouteInputsV1 {
            local: Some(LocalRoutePolicyV1::require(profile)),
            realm: RealmRouteV1::NotRequired,
            invitation: InvitationRouteV1::Silent,
            provider: Some(route_to(self.operator)),
            now_unix_seconds: Some(self.now),
        }
    }

    /// The guest checks its invitation first. The host is about to issue one.
    fn permit(&self) -> Option<RoutePermitV1> {
        if self.role == Guest && !invitation_is_valid(self.now) {
            return None;
        }
        decide_route_v1(self.inputs(self.profile)).ok()
    }

    fn start(&mut self) -> Seen {
        if let Fault::EarlyStart(boundary) = self.fault {
            self.network.touch_early(boundary);
        }
        let mut permit = self.permit();
        if permit.is_none() && self.fault == Fault::FallBackToFast {
            permit = decide_route_v1(self.inputs(TransportProfileId::FastV1)).ok();
        }
        let Some(permit) = permit else {
            return Seen::Refused;
        };
        let reached = self.network.start(self.role, &permit);
        self.bound = Some(permit);
        let deadline = match self.role {
            Host => self.now + LIFE * TICK,
            Guest => NOW + LIFE * TICK,
        };
        self.work = Some(Work::new(self.now, deadline));
        if reached { Seen::Reached } else { Seen::Failed }
    }

    fn retry(&mut self) -> Seen {
        if let Fault::EarlyRetry(boundary) = self.fault {
            self.network.touch_early(boundary);
        }
        let current = self.inputs(self.profile);
        let replacement = (self.fault == Fault::AcceptNewOperator && self.bound.is_some())
            .then(|| decide_route_v1(current.clone()).ok())
            .flatten();
        let bound = replacement.as_ref().or(self.bound.as_ref());
        // Before Start there is no work, but the gate must still answer first.
        let work = self
            .work
            .get_or_insert_with(|| Work::new(self.now, self.now + LIFE * TICK));
        work.owner.lease_first = self.fault == Fault::LeaseFirst;
        let operator = if self.fault == Fault::EchoDescription {
            self.operator
        } else {
            self.adapter
        };
        let coordinator = WelcomeDeliveryCoordinator::new(
            CoordinatorPolicy::new(Duration::from_secs(5), 5, 65_536).unwrap(),
        );
        let outcome = ready(coordinator.run_once_on_route(
            RoutedWelcomeV1 {
                transaction_id: &WORK,
                bound: bound.map(RoutePermitV1::binding),
            },
            current,
            &mut work.owner,
            &mut Resolver(operator),
            &mut Carrier {
                network: &mut self.network,
                mailbox: &mut work.mailbox,
                operator,
            },
            &Control(self.now),
        ));
        match outcome {
            Ok(CoordinatorOutcome::Accepted) => Seen::Reached,
            Ok(CoordinatorOutcome::Idle) => Seen::Idle,
            Err(CoordinatorError::Transport(failure)) => {
                assert_eq!(failure.code(), TransportFailureCode::Unavailable);
                Seen::Failed
            }
            Err(CoordinatorError::Route(refusal)) => {
                assert!(matches!(
                    refusal,
                    RouteRefusalV1::NoRouteBinding
                        | RouteRefusalV1::RouteChanged
                        | RouteRefusalV1::ProviderIncompatible
                        | RouteRefusalV1::TimeUnknown
                ));
                Seen::Refused
            }
            Err(error) => panic!("unexpected coordinator failure: {error}"),
        }
    }

    fn step(&mut self, action: Action) -> Observed {
        let mut seen = Seen::Quiet;
        match action {
            Preview => {
                // The permit is dropped here. Looking grants nothing.
                seen = if self.permit().is_some() {
                    Seen::Eligible
                } else {
                    Seen::Refused
                };
            }
            Start => seen = self.start(),
            Retry => seen = self.retry(),
            Wait => self.now += TICK,
            Tighten => self.profile = TransportProfileId::PrivateInteractiveV1,
            LoseRoute => self.network.lost = true,
            RestoreRoute => self.network.lost = false,
            SwapOperator => {
                self.operator ^= 1;
                self.adapter ^= 1;
            }
            SwapAdapter => self.adapter ^= 1,
            Rewind => self.now -= TICK,
            Restart | RestartBound => {
                if action == Restart {
                    self.bound = None;
                }
                if let (Fault::RenewOnRestart, Some(work)) = (self.fault, &mut self.work) {
                    work.owner.attempts = 0;
                    work.owner.expires_at = self.now + LIFE * TICK;
                }
            }
        }
        self.network.early = None;
        if seen == Seen::Refused && self.fault == Fault::HideExposure {
            self.network.counts = Effects::default();
        }
        let owner = self.work.as_ref().map(|work| &work.owner);
        Observed {
            seen,
            effects: self.network.counts,
            attempts: owner.map_or(0, |owner| owner.attempts),
            delivered: owner.is_some_and(|owner| owner.delivered),
            neighbour_attempts: owner.map_or(0, |owner| owner.neighbour_attempts),
        }
    }

    /// The real mailbox must agree with the owner about what arrived.
    fn mailbox_agrees(&mut self) -> bool {
        self.work.as_mut().is_none_or(|work| {
            let received = work.mailbox.receive(&work.receive, self.now).unwrap();
            received.is_some() == work.owner.delivered
        })
    }
}

fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("offline doubles never wait"),
    }
}

/// The guest's real signature and expiry check, run once for each tick.
fn invitation_is_valid(now: u64) -> bool {
    static VALID: OnceLock<Vec<bool>> = OnceLock::new();
    let valid = VALID.get_or_init(|| {
        let bytes = AwsLcInvitationJoinProtector::new()
            .generate_capability_invitation(NOW, NOW + LIFE * TICK)
            .unwrap()
            .invitation()
            .encode_canonical()
            .unwrap();
        let registry = InvitationRegistry::new(InvitationPolicy::new(LIFE * TICK, 0, 1).unwrap());
        (0..=DEPTH as u64)
            .map(|tick| {
                registry
                    .validate_descriptor_v2(&bytes, NOW + tick * TICK)
                    .is_ok()
            })
            .collect()
    });
    valid[usize::try_from((now - NOW) / TICK).unwrap()]
}

// ---- Generation and comparison ----

/// Leaves out steps that cannot change anything. Refused attempts stay in.
fn worth_trying(role: Role, history: &[Action], next: Action) -> bool {
    let last = |wanted: &[Action]| history.iter().rfind(|past| wanted.contains(past)).copied();
    let count = |wanted| history.iter().filter(|&&past| past == wanted).count();
    match next {
        Preview => role == Guest,
        // A second Start would be a new session with its own work.
        Start | Tighten => !history.contains(&next),
        LoseRoute => last(&[LoseRoute, RestoreRoute]) != Some(LoseRoute),
        RestoreRoute => last(&[LoseRoute, RestoreRoute]) == Some(LoseRoute),
        // Both matter only against an existing selection. The clock never goes
        // back past the invitation's issue time.
        SwapAdapter => history.contains(&Start),
        Rewind => history.contains(&Start) && count(Wait) > count(Rewind),
        _ => true,
    }
}

fn histories(role: Role, length: usize) -> Vec<Vec<Action>> {
    let mut all = vec![Vec::new()];
    for _ in 0..length {
        all = all
            .into_iter()
            .flat_map(|history| {
                ACTIONS
                    .into_iter()
                    .filter(|&next| worth_trying(role, &history, next))
                    .map(|next| [history.as_slice(), &[next]].concat())
                    .collect::<Vec<_>>()
            })
            .collect();
    }
    all
}

/// Symbolic only, so it is safe to print.
#[derive(Debug, Eq, PartialEq)]
struct Mismatch {
    role: Role,
    history: Vec<Action>,
    expected: Observed,
    actual: Observed,
}

fn compare(role: Role, fault: Fault, history: &[Action]) -> Result<Vec<Observed>, Mismatch> {
    let mut model = Model::new(role);
    let mut client = Client::new(role, fault);
    let mut observed = Vec::new();
    for (index, &action) in history.iter().enumerate() {
        let expected = model.step(action);
        let actual = client.step(action);
        if expected != actual {
            return Err(Mismatch {
                role,
                history: history[..=index].to_vec(),
                expected,
                actual,
            });
        }
        observed.push(actual);
    }
    assert!(client.mailbox_agrees(), "{role:?} {history:?}");
    Ok(observed)
}

fn first_mismatch(role: Role, fault: Fault) -> Option<Mismatch> {
    (1..=DEPTH)
        .flat_map(|length| histories(role, length))
        .find_map(|history| compare(role, fault, &history).err())
}

/// Situations a history set must reach, or agreement would mean little.
#[derive(Debug, Default)]
struct Reached {
    histories: usize,
    refused_before_contact: usize,
    refused_after_contact: usize,
    retried_same_operator: usize,
    refused_other_operator: usize,
    refused_stale_description: usize,
    refused_earlier_time: usize,
    refused_after_restart: usize,
    delivered_after_restart: usize,
    out_of_attempts: usize,
    out_of_time: usize,
}

fn explore(role: Role) -> Reached {
    let mut reached = Reached::default();
    // Every shorter history is a prefix of one of these.
    for history in histories(role, DEPTH) {
        let Ok(observed) = compare(role, Fault::None, &history) else {
            panic!("shortest: {:?}", first_mismatch(role, Fault::None));
        };
        reached.histories += 1;
        let mut before = Observed {
            seen: Seen::Quiet,
            effects: Effects::default(),
            attempts: 0,
            delivered: false,
            neighbour_attempts: 0,
        };
        let mut failed = false;
        for (index, now) in observed.iter().enumerate() {
            let past = &history[..index];
            let contacted = before.effects != Effects::default();
            if now.seen == Seen::Refused {
                assert_eq!(now.effects, before.effects, "{role:?} {history:?}");
                reached.refused_before_contact += usize::from(!contacted);
                reached.refused_after_contact += usize::from(contacted);
                let only = |cause| past.contains(&cause) && !past.contains(&Tighten);
                reached.refused_other_operator +=
                    usize::from(contacted && only(SwapOperator) && !past.contains(&Restart));
                reached.refused_after_restart += usize::from(contacted && only(Restart));
                let alone = |cause| {
                    let others = [SwapOperator, SwapAdapter, Rewind, Restart];
                    only(cause) && others.iter().all(|c| *c == cause || !past.contains(c))
                };
                let retried = contacted && history[index] == Retry;
                reached.refused_stale_description += usize::from(retried && alone(SwapAdapter));
                reached.refused_earlier_time += usize::from(retried && alone(Rewind));
            }
            if history[index] == Retry && now.seen == Seen::Reached {
                reached.retried_same_operator += usize::from(failed);
                reached.delivered_after_restart += usize::from(past.contains(&RestartBound));
            }
            if now.seen == Seen::Idle && !now.delivered {
                let exhausted = now.attempts == MAX_ATTEMPTS;
                reached.out_of_attempts += usize::from(exhausted);
                reached.out_of_time += usize::from(!exhausted);
            }
            // Secret-capability admission never calls an identity provider.
            assert_eq!(now.effects.issuer, 0);
            failed |= now.seen == Seen::Failed;
            before = *now;
        }
    }
    reached
}

fn assert_every_history_matches(role: Role) {
    let reached = explore(role);
    println!("{role:?}: {reached:?}");
    for (situation, count) in [
        ("refused before contact", reached.refused_before_contact),
        ("refused after contact", reached.refused_after_contact),
        ("retried on same operator", reached.retried_same_operator),
        ("refused another operator", reached.refused_other_operator),
        (
            "refused a stale description",
            reached.refused_stale_description,
        ),
        ("refused an earlier time", reached.refused_earlier_time),
        ("refused after restart", reached.refused_after_restart),
        ("delivered after restart", reached.delivered_after_restart),
        ("out of attempts", reached.out_of_attempts),
        ("out of time", reached.out_of_time),
    ] {
        assert!(count > 0, "{role:?} never reached: {situation}");
    }
}

#[test]
fn every_short_host_history_matches_the_decision_table() {
    assert_every_history_matches(Host);
}

#[test]
fn every_short_guest_history_matches_the_decision_table() {
    assert_every_history_matches(Guest);
}

fn replay(role: Role, steps: &[(Action, Seen, [u8; 6], u8, bool)]) {
    let history: Vec<_> = steps.iter().map(|step| step.0).collect();
    let expected: Vec<_> = steps
        .iter()
        .map(|&(_, seen, counts, attempts, delivered)| Observed {
            seen,
            effects: effects(counts),
            attempts,
            delivered,
            neighbour_attempts: 0,
        })
        .collect();
    // Literal rows check the model as well as the client.
    assert_eq!(compare(role, Fault::None, &history), Ok(expected));
}

/// A route is lost after contact, then policy requires Private. Restoring Fast
/// or restarting does not bring permission back.
#[test]
fn replay_route_loss_then_required_private() {
    replay(
        Host,
        &[
            (Start, Seen::Reached, [1, 1, 1, 1, 0, 0], 0, false),
            (LoseRoute, Seen::Quiet, [1, 1, 1, 1, 0, 0], 0, false),
            (Retry, Seen::Failed, [2, 2, 2, 1, 0, 0], 1, false),
            (Tighten, Seen::Quiet, [2, 2, 2, 1, 0, 0], 1, false),
            (Retry, Seen::Refused, [2, 2, 2, 1, 0, 0], 1, false),
            (RestoreRoute, Seen::Quiet, [2, 2, 2, 1, 0, 0], 1, false),
            (Retry, Seen::Refused, [2, 2, 2, 1, 0, 0], 1, false),
            (RestartBound, Seen::Quiet, [2, 2, 2, 1, 0, 0], 1, false),
            (Retry, Seen::Refused, [2, 2, 2, 1, 0, 0], 1, false),
        ],
    );
    replay(
        Guest,
        &[
            (Preview, Seen::Eligible, [0; 6], 0, false),
            (Start, Seen::Reached, [1, 1, 1, 1, 0, 1], 0, false),
            (LoseRoute, Seen::Quiet, [1, 1, 1, 1, 0, 1], 0, false),
            (Retry, Seen::Failed, [2, 2, 2, 1, 0, 1], 1, false),
            (Tighten, Seen::Quiet, [2, 2, 2, 1, 0, 1], 1, false),
            (Preview, Seen::Refused, [2, 2, 2, 1, 0, 1], 1, false),
            (Retry, Seen::Refused, [2, 2, 2, 1, 0, 1], 1, false),
            (RestoreRoute, Seen::Quiet, [2, 2, 2, 1, 0, 1], 1, false),
            (Restart, Seen::Quiet, [2, 2, 2, 1, 0, 1], 1, false),
            (Retry, Seen::Refused, [2, 2, 2, 1, 0, 1], 1, false),
        ],
    );
}

/// Positive control. The second attempt succeeds and nothing follows it.
#[test]
fn replay_a_same_operator_retry_within_budget() {
    for (role, peer) in [(Host, 0), (Guest, 1)] {
        replay(
            role,
            &[
                (Start, Seen::Reached, [1, 1, 1, 1, 0, peer], 0, false),
                (LoseRoute, Seen::Quiet, [1, 1, 1, 1, 0, peer], 0, false),
                (Retry, Seen::Failed, [2, 2, 2, 1, 0, peer], 1, false),
                (RestoreRoute, Seen::Quiet, [2, 2, 2, 1, 0, peer], 1, false),
                (Retry, Seen::Reached, [3, 3, 3, 2, 0, peer + 1], 2, true),
                (Retry, Seen::Idle, [3, 3, 3, 2, 0, peer + 1], 2, true),
            ],
        );
    }
}

/// A restart with its binding continues on what remains and gains nothing.
#[test]
fn replay_a_restart_that_spends_only_the_original_budget() {
    for (role, peer) in [(Host, 0), (Guest, 1)] {
        let start = (Start, Seen::Reached, [1, 1, 1, 1, 0, peer], 0, false);
        let quiet = |action| (action, Seen::Quiet, [1, 1, 1, 1, 0, peer], 0, false);
        let after = [2, 2, 2, 2, 0, peer + 1];
        // One tick before expiry.
        replay(
            role,
            &[
                start,
                quiet(Wait),
                quiet(RestartBound),
                (Retry, Seen::Reached, after, 1, true),
            ],
        );
        // At expiry, and again after another restart.
        let idle = (Retry, Seen::Idle, [1, 1, 1, 1, 0, peer], 0, false);
        replay(
            role,
            &[
                start,
                quiet(Wait),
                quiet(Wait),
                quiet(RestartBound),
                idle,
                quiet(RestartBound),
                idle,
            ],
        );
    }
}

/// The caller still describes the original operator, but its adapter would now
/// reach another. Setting the adapter back makes the same retry possible.
#[test]
fn replay_an_adapter_that_no_longer_matches_its_description() {
    for (role, peer) in [(Host, 0), (Guest, 1)] {
        let started = [1, 1, 1, 1, 0, peer];
        replay(
            role,
            &[
                (Start, Seen::Reached, started, 0, false),
                (SwapAdapter, Seen::Quiet, started, 0, false),
                (Retry, Seen::Refused, started, 0, false),
                (SwapAdapter, Seen::Quiet, started, 0, false),
                (Retry, Seen::Reached, [2, 2, 2, 2, 0, peer + 1], 1, true),
            ],
        );
    }
}

/// A clock earlier than the selection refuses. Returning to it does not.
#[test]
fn replay_a_clock_that_steps_back_past_the_selection() {
    for (role, peer) in [(Host, 0), (Guest, 1)] {
        let started = [1, 1, 1, 1, 0, peer];
        replay(
            role,
            &[
                (Wait, Seen::Quiet, [0; 6], 0, false),
                (Start, Seen::Reached, started, 0, false),
                (Rewind, Seen::Quiet, started, 0, false),
                (Retry, Seen::Refused, started, 0, false),
                (Wait, Seen::Quiet, started, 0, false),
                (Retry, Seen::Reached, [2, 2, 2, 2, 0, peer + 1], 1, true),
            ],
        );
    }
}

#[test]
fn a_client_that_starts_an_endpoint_before_refusing_is_caught() {
    for role in [Host, Guest] {
        let fault = Fault::EarlyStart(Boundary::Endpoint);
        let mismatch = first_mismatch(role, fault).expect("broken client must be caught");
        // Without a refusal the early endpoint looks normal, so two steps are
        // the shortest history that can show it.
        assert_eq!(mismatch.history, [Tighten, Start]);
        assert_eq!(mismatch.expected.effects, Effects::default());
        assert_eq!(mismatch.actual.effects, effects([1, 0, 0, 0, 0, 0]));
        assert_eq!(mismatch.actual.seen, Seen::Refused);
    }
}

#[test]
fn every_boundary_and_rule_has_a_broken_client_that_is_caught() {
    let boundaries = [
        Boundary::Endpoint,
        Boundary::Dns,
        Boundary::Relay,
        Boundary::Directory,
        Boundary::Issuer,
        Boundary::Peer,
    ];
    let rules: [(Fault, &[Action]); 6] = [
        (Fault::FallBackToFast, &[Tighten, Start]),
        (Fault::AcceptNewOperator, &[Start, SwapOperator, Retry]),
        (Fault::EchoDescription, &[Start, SwapAdapter, Retry]),
        (Fault::LeaseFirst, &[Start, Retry]),
        (Fault::RenewOnRestart, &[Start, Retry, Restart]),
        (Fault::HideExposure, &[Start, Tighten, Retry]),
    ];
    for role in [Host, Guest] {
        for boundary in boundaries {
            for fault in [Fault::EarlyStart(boundary), Fault::EarlyRetry(boundary)] {
                assert!(first_mismatch(role, fault).is_some(), "{role:?} {fault:?}");
            }
        }
        for (fault, shortest) in rules {
            let mismatch = first_mismatch(role, fault).expect("broken client must be caught");
            println!("{role:?} {fault:?}: {:?}", mismatch.history);
            assert_eq!(mismatch.history.len(), shortest.len(), "{mismatch:?}");
        }
    }
}

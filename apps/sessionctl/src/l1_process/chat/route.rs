//! Local route policy for the terminal, applied above the Fast adapter.

use super::{FRAME_LIMIT, IO_WAIT, Result};
use crate::{StageResult, stage};
use aws_lc_rs::digest;
use session_transport::{
    AdapterManifestV1, BindingFingerprint, InvitationRouteV1, LocalRoutePolicyV1, ProviderRouteV1,
    RealmRouteV1, RouteInputsV1, RoutePermitV1, TransportProfileId, decide_route_v1,
};
use std::time::{SystemTime, UNIX_EPOCH};
use transport_iroh::{
    FastEndpointId, IrohFastDelivery, IrohFastEndpoint, IrohFastError, IrohFastLink,
};

/// Refusal shown to the user. The peer is never told, since that is contact.
pub(super) const NO_ROUTE: &str = "no permitted route";

/// Which Fast configuration a role would start.
#[derive(Clone, Copy)]
pub(super) enum Reach {
    PublicN0,
    Loopback,
}

/// What this client knows before contact, independent of any invitation.
#[derive(Clone)]
pub(super) struct RoutePolicy {
    pub(super) local: Option<LocalRoutePolicyV1>,
    pub(super) realm: RealmRouteV1,
    pub(super) provider: Option<AdapterManifestV1>,
    pub(super) now: fn() -> Option<u64>,
}

impl RoutePolicy {
    /// Choosing Host or Join in this experimental terminal chooses Fast.
    /// It has no realm and no setting for another profile.
    pub(super) fn explicit_fast() -> Self {
        Self {
            local: Some(LocalRoutePolicyV1::require(TransportProfileId::FastV1)),
            realm: RealmRouteV1::NotRequired,
            provider: IrohFastDelivery::manifest().ok(),
            now: unix_now,
        }
    }

    /// Decides before any runtime, invitation or endpoint exists.
    pub(super) fn permit(&self, reach: Reach) -> Result<RoutePermitV1> {
        let label: &[u8] = match reach {
            Reach::PublicN0 => b"session-chat/terminal-route/fast-public-n0/v1",
            Reach::Loopback => b"session-chat/terminal-route/fast-loopback/v1",
        };
        let mut configuration = [0; 32];
        configuration.copy_from_slice(digest::digest(&digest::SHA256, label).as_ref());
        let configuration = BindingFingerprint::from_bytes(configuration).at_stage(NO_ROUTE)?;
        decide_route_v1(RouteInputsV1 {
            local: self.local,
            realm: self.realm,
            // The signed v2 invitation has no field that states a route.
            invitation: InvitationRouteV1::Silent,
            provider: self
                .provider
                .clone()
                .map(|manifest| ProviderRouteV1::new(manifest, configuration)),
            now_unix_seconds: (self.now)(),
        })
        .map_err(|_| stage(NO_ROUTE))
    }
}

fn unix_now() -> Option<u64> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    Some(elapsed.as_secs())
}

/// Every operation with which the terminal starts public network activity.
///
/// Iroh performs DNS, address lookup and relay work inside these calls. They
/// are its only entry points here, but this seam cannot count that inner work.
pub(super) trait PublicFast {
    /// Constructs the endpoint. Requires the permit from this session's policy.
    async fn bind(
        &self,
        permit: &RoutePermitV1,
    ) -> std::result::Result<IrohFastEndpoint, IrohFastError>;
    /// Waits for a relay or other public path.
    async fn online(&self, endpoint: &IrohFastEndpoint) -> std::result::Result<(), IrohFastError>;
    /// Looks up the host's address and connects to it.
    async fn connect(
        &self,
        endpoint: IrohFastEndpoint,
        host: FastEndpointId,
    ) -> std::result::Result<IrohFastLink, IrohFastError>;
}

/// The existing public N0 path.
pub(super) struct N0;

impl PublicFast for N0 {
    async fn bind(
        &self,
        _permit: &RoutePermitV1,
    ) -> std::result::Result<IrohFastEndpoint, IrohFastError> {
        IrohFastEndpoint::bind_public().await
    }

    async fn online(&self, endpoint: &IrohFastEndpoint) -> std::result::Result<(), IrohFastError> {
        endpoint.wait_online(IO_WAIT).await
    }

    async fn connect(
        &self,
        endpoint: IrohFastEndpoint,
        host: FastEndpointId,
    ) -> std::result::Result<IrohFastLink, IrohFastError> {
        endpoint.connect_public(host, IO_WAIT, FRAME_LIMIT).await
    }
}

#[cfg(test)]
mod tests {
    //! P01 and P02. Runs the real Host and Join roles. Only the three public
    //! network operations are replaced, by a double that uses Iroh loopback.
    //! Zero counts are local evidence and not a packet capture.

    use super::super::{ChatRole, InputLine, Terminal, session_on};
    use super::*;
    use crate::{SessionCtlError, handoff::publish_invitation, l1_process::chat_invitation};
    use session_transport::{
        AdapterExecutionV1, AdapterId, AdapterLimitsV1, AdapterOperationsV1, AdapterVersionV1,
        BackgroundWorkV1, EgressDeclarationV1, InternalRetryV1,
    };
    use std::{cell::Cell, path::Path, sync::mpsc as sync, time::Duration};
    use tokio::{sync::mpsc, time::Instant};
    use transport_iroh::FastEndpointAddress;
    use zeroize::Zeroizing;

    const HOST: &str = "5866666666666666666666666666666666666666666666666666666666666666";

    /// Attempts, counted before the operation can fail.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    struct Attempts {
        endpoint: usize,
        relay: usize,
        lookup_and_peer: usize,
    }

    const NONE: Attempts = Attempts {
        endpoint: 0,
        relay: 0,
        lookup_and_peer: 0,
    };

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum Fail {
        Never,
        Bind,
        Online,
        Connect,
    }

    struct Offline {
        fail: Fail,
        attempts: Cell<Attempts>,
        /// The host publishes its loopback address here.
        publish: Option<sync::Sender<FastEndpointAddress>>,
        /// The guest resolves the invited endpoint ID to this address.
        resolve: Option<FastEndpointAddress>,
    }

    impl Offline {
        fn new(fail: Fail) -> Self {
            Self {
                fail,
                attempts: Cell::default(),
                publish: None,
                resolve: None,
            }
        }

        fn count(&self, add: impl FnOnce(&mut Attempts)) {
            let mut attempts = self.attempts.get();
            add(&mut attempts);
            self.attempts.set(attempts);
        }
    }

    impl PublicFast for Offline {
        async fn bind(
            &self,
            permit: &RoutePermitV1,
        ) -> std::result::Result<IrohFastEndpoint, IrohFastError> {
            self.count(|attempts| attempts.endpoint += 1);
            assert!(permit.binding().profile() == TransportProfileId::FastV1);
            if self.fail == Fail::Bind {
                return Err(IrohFastError::EndpointUnavailable);
            }
            let endpoint = IrohFastEndpoint::bind_loopback().await?;
            if let Some(publish) = &self.publish {
                publish.send(endpoint.address()).unwrap();
            }
            Ok(endpoint)
        }

        async fn online(&self, _: &IrohFastEndpoint) -> std::result::Result<(), IrohFastError> {
            self.count(|attempts| attempts.relay += 1);
            if self.fail == Fail::Online {
                return Err(IrohFastError::DeadlineExceeded);
            }
            Ok(())
        }

        async fn connect(
            &self,
            endpoint: IrohFastEndpoint,
            host: FastEndpointId,
        ) -> std::result::Result<IrohFastLink, IrohFastError> {
            self.count(|attempts| attempts.lookup_and_peer += 1);
            let address = self
                .resolve
                .clone()
                .filter(|_| self.fail != Fail::Connect)
                .ok_or(IrohFastError::ConnectionUnavailable)?;
            assert!(address.id() == host);
            endpoint
                .connect_address(address, IO_WAIT, FRAME_LIMIT)
                .await
        }
    }

    fn type_line(input: &mpsc::Sender<InputLine>, text: &str) {
        let line = InputLine {
            completed: Instant::now(),
            text: Zeroizing::new(text.to_owned()),
        };
        assert!(input.try_send(line).is_ok());
    }

    /// Runs one role alone. Returns its outcome and everything it displayed.
    fn alone(
        policy: &RoutePolicy,
        network: &Offline,
        role: ChatRole<'_>,
    ) -> (std::result::Result<(), SessionCtlError>, Vec<String>) {
        let (keys, input) = mpsc::channel(1);
        let mut shown = Vec::new();
        let mut show = |line: &str| {
            if line.starts_with("Host ID:") {
                type_line(&keys, "/quit");
            }
            shown.push(line.to_owned());
        };
        let mut ui = Terminal {
            input,
            show: &mut show,
        };
        let outcome = session_on(policy, network, role, &mut ui, None);
        (outcome, shown)
    }

    /// Saved as an import saves it. A Windows join refuses a file that is not
    /// owner-only, so a plain write would never reach the route decision.
    fn invitation(dir: &test_private_dir::PrivateDir) -> std::path::PathBuf {
        let path = dir.path().join("invitation.v2");
        publish_invitation(&path, &chat_invitation::tests::fixture(crate::NOW)).unwrap();
        path
    }

    fn undeclared_egress() -> AdapterManifestV1 {
        AdapterManifestV1::new(
            1,
            AdapterId::new("session-chat.adapter.synthetic.v1").unwrap(),
            AdapterVersionV1::new("0.1.0").unwrap(),
            TransportProfileId::FastV1,
            AdapterLimitsV1::new(65_536, 192 * 1024, 64, 40).unwrap(),
            AdapterOperationsV1::DepositPollAcknowledge,
            InternalRetryV1::CoordinatorOnly,
            EgressDeclarationV1::None,
            BackgroundWorkV1::Declared,
            AdapterExecutionV1::InProcess,
            1,
        )
        .unwrap()
    }

    /// Each entry changes one input of the permitted policy.
    fn refusing_policies() -> Vec<(&'static str, RoutePolicy)> {
        let fast = RoutePolicy::explicit_fast;
        let require = |profile| Some(LocalRoutePolicyV1::require(profile));
        vec![
            (
                "K2 interactive private required",
                RoutePolicy {
                    local: require(TransportProfileId::PrivateInteractiveV1),
                    ..fast()
                },
            ),
            (
                "K2 mixnet private required",
                RoutePolicy {
                    local: require(TransportProfileId::PrivateMixnetV1),
                    ..fast()
                },
            ),
            (
                "K3 realm requires private",
                RoutePolicy {
                    realm: RealmRouteV1::Requires(TransportProfileId::PrivateInteractiveV1),
                    ..fast()
                },
            ),
            (
                "K4 realm evidence missing",
                RoutePolicy {
                    realm: RealmRouteV1::Unverified,
                    ..fast()
                },
            ),
            (
                "K8 provider egress not declared",
                RoutePolicy {
                    provider: Some(undeclared_egress()),
                    ..fast()
                },
            ),
            (
                "K8 no provider",
                RoutePolicy {
                    provider: None,
                    ..fast()
                },
            ),
            (
                "K10 policy missing",
                RoutePolicy {
                    local: None,
                    ..fast()
                },
            ),
            (
                "time unknown",
                RoutePolicy {
                    now: || None,
                    ..fast()
                },
            ),
        ]
    }

    #[test]
    fn a_refused_host_starts_nothing_and_issues_no_invitation() {
        for (row, policy) in refusing_policies() {
            let network = Offline::new(Fail::Never);
            // Starting again under the same policy must not find another route.
            for _ in 0..2 {
                let (outcome, shown) = alone(&policy, &network, ChatRole::Host);
                assert_eq!(outcome, Err(stage(NO_ROUTE)), "{row}");
                assert!(shown.is_empty(), "{row}");
            }
            assert_eq!(network.attempts.get(), NONE, "{row}");
        }
    }

    #[test]
    fn a_refused_guest_starts_nothing_even_with_a_valid_fast_invitation() {
        let dir = test_private_dir::PrivateDir::new().unwrap();
        let path = invitation(&dir);
        for (row, policy) in refusing_policies() {
            let network = Offline::new(Fail::Never);
            for _ in 0..2 {
                let (outcome, shown) = alone(&policy, &network, ChatRole::Join(HOST, &path));
                assert_eq!(outcome, Err(stage(NO_ROUTE)), "{row}");
                assert!(shown.is_empty(), "{row}");
            }
            assert_eq!(network.attempts.get(), NONE, "{row}");
        }
        assert!(path.exists());
    }

    /// The loopback roles bypass the double and use the real adapter directly.
    #[test]
    fn a_refused_loopback_role_never_reaches_a_live_peer() {
        let dir = test_private_dir::PrivateDir::new().unwrap();
        let path = dir.path().join("invitation.v2");
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let listener = runtime.block_on(IrohFastEndpoint::bind_loopback()).unwrap();
        let file = chat_invitation::tests::fixture_for(listener.id(), crate::NOW);
        publish_invitation(&path, &file).unwrap();
        for (row, policy) in refusing_policies() {
            let network = Offline::new(Fail::Never);
            let (address, mut published) = tokio::sync::oneshot::channel();
            let (outcome, shown) = alone(&policy, &network, ChatRole::LoopbackHost(address));
            assert_eq!(outcome, Err(stage(NO_ROUTE)), "{row}");
            assert!(shown.is_empty(), "{row}");
            assert!(published.try_recv().is_err(), "{row}");
            let role = ChatRole::LoopbackJoin(listener.address(), &path);
            let (outcome, _) = alone(&policy, &network, role);
            assert_eq!(outcome, Err(stage(NO_ROUTE)), "{row}");
            assert_eq!(network.attempts.get(), NONE, "{row}");
        }
        let arrival =
            runtime.block_on(listener.accept(None, Duration::from_millis(50), FRAME_LIMIT));
        assert!(matches!(arrival, Err(IrohFastError::DeadlineExceeded)));
    }

    /// A failed attempt is still an attempt, and is never followed by another.
    #[test]
    fn permitted_attempts_are_counted_once_when_they_fail() {
        let dir = test_private_dir::PrivateDir::new().unwrap();
        let path = invitation(&dir);
        let policy = RoutePolicy::explicit_fast();
        let bound = Attempts {
            endpoint: 1,
            ..NONE
        };
        let online = Attempts { relay: 1, ..bound };
        let connected = Attempts {
            lookup_and_peer: 1,
            ..online
        };
        for (role, fail, reason, expected) in [
            ("host", Fail::Bind, "Fast endpoint", bound),
            ("host", Fail::Online, "Fast offline", online),
            ("guest", Fail::Bind, "Fast endpoint", bound),
            ("guest", Fail::Online, "Fast offline", online),
            ("guest", Fail::Connect, "host unavailable", connected),
        ] {
            let network = Offline::new(fail);
            let role = match role {
                "host" => ChatRole::Host,
                _ => ChatRole::Join(HOST, &path),
            };
            let (outcome, shown) = alone(&policy, &network, role);
            assert_eq!(outcome, Err(stage(reason)));
            assert!(shown.is_empty());
            assert_eq!(network.attempts.get(), expected);
        }
    }

    /// S6. The terminal has no automatic retry, so its next attempt is a new
    /// session. Each one reads current policy and inherits nothing.
    #[test]
    fn a_policy_tightened_after_contact_blocks_the_next_attempt() {
        let dir = test_private_dir::PrivateDir::new().unwrap();
        let path = invitation(&dir);
        let fast = RoutePolicy::explicit_fast();
        for (host, fail, reason) in [
            (true, Fail::Online, "Fast offline"),
            (false, Fail::Connect, "host unavailable"),
        ] {
            let network = Offline::new(fail);
            let attempt = |policy: &RoutePolicy| {
                let role = if host {
                    ChatRole::Host
                } else {
                    ChatRole::Join(HOST, &path)
                };
                alone(policy, &network, role).0
            };
            assert_eq!(attempt(&fast), Err(stage(reason)));
            let exposed = network.attempts.get();
            assert!(exposed.endpoint == 1 && exposed.relay == 1);
            for (row, policy) in refusing_policies() {
                assert_eq!(attempt(&policy), Err(stage(NO_ROUTE)), "{row}");
                assert_eq!(network.attempts.get(), exposed, "{row}");
            }
            // Positive control: the same route, allowed again, is tried once more.
            assert_eq!(attempt(&fast), Err(stage(reason)));
            assert_eq!(network.attempts.get().endpoint, 2);
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Step {
        /// A new session. The terminal has no other retry or restart.
        Start,
        Tighten,
        LoseRoute,
        /// Replaces the guest's file with an expired one. The host has none.
        Expire,
    }

    /// What one Start should report and add, written from the decision table.
    fn expected_start(host: bool, past: &[Step]) -> (&'static str, Attempts) {
        if !host && past.contains(&Step::Expire) {
            return ("network invitation validity", NONE);
        }
        if past.contains(&Step::Tighten) {
            return (NO_ROUTE, NONE);
        }
        let online = Attempts {
            endpoint: 1,
            relay: 1,
            ..NONE
        };
        if past.contains(&Step::LoseRoute) {
            return ("Fast offline", online);
        }
        if host {
            // It showed its invitation, then the test typed /quit.
            return ("hosting cancelled", online);
        }
        // Nobody answers this guest, but it has already asked.
        let connected = Attempts {
            lookup_and_peer: 1,
            ..online
        };
        ("host unavailable", connected)
    }

    /// The real roles through every history of up to four steps. The wider
    /// model, with retry and broken clients, is `tests/route_history_model.rs`.
    #[test]
    fn short_histories_never_reach_the_network_after_a_refusal() {
        let dir = test_private_dir::PrivateDir::new().unwrap();
        let valid = invitation(&dir);
        let expired = dir.path().join("expired.v2");
        publish_invitation(&expired, &chat_invitation::tests::fixture(crate::NOW - 300)).unwrap();
        let mut histories = vec![vec![]];
        for _ in 0..3 {
            histories = histories
                .iter()
                .flat_map(|past: &Vec<Step>| {
                    [Step::Start, Step::Tighten, Step::LoseRoute, Step::Expire]
                        .into_iter()
                        // Only Start can usefully repeat.
                        .filter(|next| *next == Step::Start || !past.contains(next))
                        .map(|next| [past.as_slice(), &[next]].concat())
                })
                .collect();
        }
        let mut refused_after_contact = 0;
        for host in [true, false] {
            for history in &histories {
                // End with a Start so every change is put to the test.
                let history = [history.as_slice(), &[Step::Start]].concat();
                let mut network = Offline::new(Fail::Connect);
                let mut policy = RoutePolicy::explicit_fast();
                let mut path = &valid;
                let mut total = NONE;
                for (index, step) in history.iter().enumerate() {
                    match step {
                        Step::Tighten => {
                            policy.local = Some(LocalRoutePolicyV1::require(
                                TransportProfileId::PrivateInteractiveV1,
                            ));
                        }
                        Step::LoseRoute => network.fail = Fail::Online,
                        Step::Expire => path = &expired,
                        Step::Start => {
                            let role = if host {
                                ChatRole::Host
                            } else {
                                ChatRole::Join(HOST, path)
                            };
                            let (reason, added) = expected_start(host, &history[..index]);
                            refused_after_contact += usize::from(added == NONE && total != NONE);
                            total.endpoint += added.endpoint;
                            total.relay += added.relay;
                            total.lookup_and_peer += added.lookup_and_peer;
                            let outcome = alone(&policy, &network, role).0;
                            assert_eq!(outcome, Err(stage(reason)), "host {host}: {history:?}");
                        }
                    }
                    assert_eq!(network.attempts.get(), total, "host {host}: {history:?}");
                }
            }
        }
        assert!(refused_after_contact > 0);
    }

    /// K1 on both clients: each permitted operation runs once and the pair chats.
    #[test]
    fn an_explicit_fast_choice_reaches_a_real_conversation_once() {
        let (publish, addresses) = sync::channel();
        let (send, invitations) = sync::channel();
        let host = std::thread::spawn(move || {
            let network = Offline {
                publish: Some(publish),
                ..Offline::new(Fail::Never)
            };
            let (keys, input) = mpsc::channel(4);
            let mut show = |line: &str| {
                if let Some(details) = line.strip_prefix("Host ID: ") {
                    let (id, rest) = details.split_once('\n').unwrap();
                    let path = rest.lines().next().unwrap();
                    let path = path.strip_prefix("Invitation: ").unwrap();
                    send.send((id.to_owned(), path.to_owned())).unwrap();
                } else if line.starts_with("Join request.") {
                    type_line(&keys, "/approve");
                }
            };
            let mut ui = Terminal {
                input,
                show: &mut show,
            };
            let policy = RoutePolicy::explicit_fast();
            let outcome = session_on(&policy, &network, ChatRole::Host, &mut ui, None);
            (outcome, network.attempts.get())
        });
        let wait = Duration::from_secs(15);
        let address = addresses.recv_timeout(wait).unwrap();
        let (id, path) = invitations.recv_timeout(wait).unwrap();
        let network = Offline {
            resolve: Some(address),
            ..Offline::new(Fail::Never)
        };
        let (keys, input) = mpsc::channel(4);
        let mut connected = 0;
        let mut show = |line: &str| {
            if line.starts_with("Connected.") {
                connected += 1;
                type_line(&keys, "/quit");
            }
        };
        let outcome = session_on(
            &RoutePolicy::explicit_fast(),
            &network,
            ChatRole::Join(&id, Path::new(&path)),
            &mut Terminal {
                input,
                show: &mut show,
            },
            None,
        );
        assert_eq!(outcome, Ok(()));
        assert_eq!(connected, 1);
        let guest = Attempts {
            endpoint: 1,
            relay: 1,
            lookup_and_peer: 1,
        };
        assert_eq!(network.attempts.get(), guest);
        // The host waits for its peer and never looks one up.
        let expected = Attempts {
            lookup_and_peer: 0,
            ..guest
        };
        assert_eq!(host.join().unwrap(), (Ok(()), expected));
    }
}

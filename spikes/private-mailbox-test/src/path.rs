//! The only place that opens a connection or looks up a name. Arti's own
//! connections to Tor relays start here too.

use crate::TestError;
use arti_client::{
    BootstrapBehavior, ErrorKind, HasKind, StreamPrefs, TorClient,
    config::{BoolOrAuto, TorClientConfigBuilder, dir::FallbackDir},
};
use std::{net::Ipv4Addr, sync::Arc, thread, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    runtime::Runtime,
    time::{Instant, timeout},
};
use tor_rtcompat::tokio::TokioRustlsRuntime;

/// For one attempt to open a connection over Tor.
pub const ATTEMPT_LIMIT: Duration = Duration::from_secs(60);
/// For the whole of one `open`, on every path. Over Tor that is at most two attempts.
pub const OPEN_LIMIT: Duration = Duration::from_secs(2 * ATTEMPT_LIMIT.as_secs());
/// For stopping Arti's own tasks after a failed start.
pub const STOP_LIMIT: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub host: String,
    pub port: u16,
}

/// An open connection. Call `flush` after writing: over Tor, bytes wait in a
/// buffer until then.
pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}

pub enum Path {
    /// Only 127.0.0.1, for tests of a server's rules.
    Loopback,
    /// Only onion addresses.
    Tor(TorPath),
}

impl Path {
    /// Starts Tor, or fails within `limit`, which includes stopping Arti again.
    /// There is no other route after that. Give it more than `STOP_LIMIT`.
    ///
    /// `state` is Arti's own folder. With a directory saved there from an earlier
    /// start this can succeed without contacting anyone, so only the first `open`
    /// shows that Tor works.
    pub async fn tor(state: &std::path::Path, limit: Duration) -> Result<Self, TestError> {
        let begun = Instant::now();
        let tor = TorPath::new(settings(state))?;
        tor.start(limit.saturating_sub(begun.elapsed())).await
    }

    /// Opens a connection, or fails within `OPEN_LIMIT`. On Tor it shares no circuit
    /// with another. It fails with `TorUnavailable` if Tor is the problem, and with
    /// `Closed` if Tor works but the destination cannot be reached.
    ///
    /// Accepted limit: if Tor worked in this client and is then blocked by a network
    /// that says nothing, the answer is `Closed`. Arti cannot tell the two apart. A
    /// new start gives `TorUnavailable`.
    pub async fn open(&self, to: &Address) -> Result<Box<dyn Duplex>, TestError> {
        match self {
            Self::Loopback if to.host == "127.0.0.1" => {
                let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, to.port));
                match timeout(OPEN_LIMIT, stream).await {
                    Ok(Ok(stream)) => Ok(Box::new(stream)),
                    Ok(Err(_)) | Err(_) => Err(TestError::Closed),
                }
            }
            Self::Loopback => Err(TestError::Protocol("loopback opens only 127.0.0.1")),
            Self::Tor(tor) if to.host.ends_with(".onion") => tor.open(to).await,
            Self::Tor(_) => Err(TestError::Protocol("Tor opens only .onion names")),
        }
    }
}

/// A Tor client. It does nothing on the network before `start`. Dropping it ends
/// every connection that it opened.
pub struct TorPath {
    client: Arc<TorClient<TokioRustlsRuntime>>,
    _tasks: ArtiTasks,
}

/// The runtime for Arti's own tasks. After a failed start, some of them outlived a
/// dropped client by more than six minutes and kept its folder locked. Dropping
/// this stops them.
struct ArtiTasks(Option<Runtime>);

impl ArtiTasks {
    fn new() -> std::io::Result<(Self, TokioRustlsRuntime)> {
        let runtime = Runtime::new()?;
        let handle = runtime.handle().clone();
        Ok((Self(Some(runtime)), handle.into()))
    }
}

impl Drop for ArtiTasks {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            // Tokio forbids this wait inside an async function, so a thread does
            // it. It takes milliseconds.
            let stopping = thread::spawn(move || runtime.shutdown_timeout(STOP_LIMIT));
            let _ = stopping.join();
        }
    }
}

impl TorPath {
    /// For tests only. Its one Tor directory is `port` on this computer, so a
    /// start can never work, and never contacts the real network.
    pub fn with_dead_directory_for_test(
        state: &std::path::Path,
        port: u16,
    ) -> Result<Self, TestError> {
        let mut directory = FallbackDir::builder();
        directory
            .rsa_identity([1; 20].into())
            .ed_identity([1; 32].into())
            .orports()
            .push((Ipv4Addr::LOCALHOST, port).into());
        let mut settings = settings(state);
        let network = settings.tor_network();
        network.authorities().set_v3idents(vec![[1; 20].into()]);
        network.set_fallback_caches(vec![directory]);
        Self::new(settings)
    }

    /// For tests only. The real Tor network, but every connection to a relay goes
    /// to `port` on this computer, as if this network blocked Tor. With nothing
    /// listening there each one is refused. A listener that stays silent swallows
    /// them.
    pub fn with_blocked_relays_for_test(
        state: &std::path::Path,
        port: u16,
    ) -> Result<Self, TestError> {
        let proxy = format!("socks5://{}:{port}", Ipv4Addr::LOCALHOST);
        let proxy = proxy.parse().map_err(|_| TestError::TorUnavailable)?;
        let mut settings = settings(state);
        settings.channel().outbound_proxy(Some(proxy));
        Self::new(settings)
    }

    fn new(settings: TorClientConfigBuilder) -> Result<Self, TestError> {
        // Arti panics unless the process has a default TLS provider, and has no
        // way to be given one. This is the only line that sets it, so an error
        // here means that it ran before.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let settings = settings.build().map_err(|_| TestError::TorUnavailable)?;
        let (tasks, runtime) = ArtiTasks::new().map_err(|_| TestError::TorUnavailable)?;
        let client = TorClient::with_runtime(runtime)
            .config(settings)
            .bootstrap_behavior(BootstrapBehavior::Manual)
            .create_unbootstrapped()
            .map_err(|_| TestError::TorUnavailable)?;
        Ok(Self {
            client,
            _tasks: tasks,
        })
    }

    /// Consumes the client, so that a failed one cannot be used or tried again.
    /// Dropping it here is part of `limit`.
    pub async fn start(self, limit: Duration) -> Result<Path, TestError> {
        let limit = limit.saturating_sub(STOP_LIMIT);
        match timeout(limit, self.client.bootstrap()).await {
            Ok(Ok(())) => Ok(Path::Tor(self)),
            Ok(Err(_)) | Err(_) => Err(TestError::TorUnavailable),
        }
    }

    async fn open(&self, to: &Address) -> Result<Box<dyn Duplex>, TestError> {
        let attempt = || {
            // An isolation group of its own, so each attempt gets new circuits.
            let mut choices = StreamPrefs::new();
            choices
                .new_isolation_group()
                .connect_to_onion_services(BoolOrAuto::Explicit(true));
            async move {
                self.client
                    .connect_with_prefs((to.host.as_str(), to.port), &choices)
                    .await
                    .map_err(|error| error.kind())
            }
        };
        let stream = at_most_twice(attempt, || self.tor_worked()).await?;
        Ok(Box::new(stream))
    }

    /// Whether this client has a current directory and has completed a handshake
    /// with at least one relay. Without that it cannot have built a circuit. Arti
    /// never takes the handshake back, so this stays true if Tor is blocked later.
    fn tor_worked(&self) -> bool {
        self.client.bootstrap_status().ready_for_traffic()
    }
}

/// Makes a second attempt only if the first ran out of time while Tor worked. One
/// silent relay can use all of an attempt. Trying again is safe: nothing is sent
/// before a connection opens, and the destination stays the same.
///
/// `timeout` drops an attempt that runs out, so it can no longer give a connection.
/// Arti may still finish a circuit for it, which then carries nothing.
async fn at_most_twice<T, F>(
    mut attempt: impl FnMut() -> F,
    tor_worked: impl Fn() -> bool,
) -> Result<T, TestError>
where
    F: Future<Output = Result<T, ErrorKind>>,
{
    let mut ended = timeout(ATTEMPT_LIMIT, attempt()).await;
    let mut worked = tor_worked();
    if ended.is_err() && worked {
        ended = timeout(ATTEMPT_LIMIT, attempt()).await;
        worked = tor_worked();
    }
    match ended {
        Ok(Ok(connection)) => Ok(connection),
        Ok(Err(kind)) => Err(why_not_open(Some(kind), worked)),
        Err(_) => Err(why_not_open(None, worked)),
    }
}

/// The one place that decides whether Tor or the destination is the problem.
/// `kind` is Arti's own, or `None` when the limit ran out.
fn why_not_open(kind: Option<ErrorKind>, tor_worked: bool) -> TestError {
    use ErrorKind as Kind;
    match kind {
        // Tor cannot be reached or used.
        Some(
            // No first relay could be reached. This is what a blocked network gives.
            Kind::TorAccessFailed
            // The connection to a relay broke.
            | Kind::LocalNetworkError
            // The client was never started, or its directory is missing or too old.
            | Kind::BootstrapRequired
            | Kind::DirectoryExpired
            // The directory lists no relay that would do.
            | Kind::NoPath
            | Kind::TorDirectoryUnusable
            // Tor needs the right time.
            | Kind::ClockSkew
            // The Tor network no longer accepts this version of Arti.
            | Kind::SoftwareDeprecated
            // Arti itself has stopped, or cannot use its own folder.
            | Kind::ArtiShuttingDown
            | Kind::ReactorShuttingDown
            | Kind::CacheAccessFailed
            | Kind::CacheCorrupted
            | Kind::FsPermissions
            | Kind::LocalResourceAlreadyInUse
            | Kind::LocalResourceExhausted
            | Kind::PersistentStateAccessFailed
            | Kind::PersistentStateCorrupted,
        ) => TestError::TorUnavailable,

        // The address is malformed. Arti says so before it uses the network.
        Some(Kind::InvalidStreamTarget | Kind::OnionServiceAddressInvalid)
        // A relay answered that it knows no such service.
        | Some(Kind::OnionServiceNotFound)
        // Tor reached the service's own relays or the service, and got no further.
        | Some(
            Kind::OnionServiceNotRunning
            | Kind::OnionServiceProtocolViolation
            | Kind::OnionServiceMissingClientAuth
            | Kind::OnionServiceWrongClientAuth
            | Kind::RemoteConnectionRefused
            // The service got our request but did not meet us in time.
            | Kind::RemoteNetworkTimeout
            | Kind::RemoteProtocolViolation
            | Kind::RemoteStreamClosed
            | Kind::RemoteStreamError
            | Kind::RemoteStreamReset,
        ) => TestError::Closed,

        // A fault in Arti, or settings of ours that ask for what this build cannot
        // do. Neither Tor nor the destination is to blame.
        Some(
            Kind::Internal
            | Kind::InvalidConfig
            | Kind::InvalidConfigTransition
            | Kind::NoHomeDirectory
            | Kind::NotImplemented
            | Kind::FeatureDisabled
            | Kind::ForbiddenStreamTarget,
        ) => TestError::Protocol("Arti has a fault, or our settings for it are wrong"),

        // The limit ran out, or the kind fits both. `TorNetworkTimeout`,
        // `CircuitCollapse` and `CircuitRefused` can come from any relay on the way.
        // `OnionServiceConnectionFailed` also covers having no relay to ask.
        // `BadApiUsage` is what a port that the service does not offer gives. Arti
        // may also add kinds.
        _ if tor_worked => TestError::Closed,
        _ => TestError::TorUnavailable,
    }
}

fn settings(state: &std::path::Path) -> TorClientConfigBuilder {
    TorClientConfigBuilder::from_directories(state.join("state"), state.join("cache"))
}

/// These use Tokio's paused clock, so they take no real time.
#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, future::pending};

    #[derive(Clone, Copy)]
    enum Attempt {
        Opens,
        Fails(ErrorKind),
        NeverEnds,
    }
    use Attempt::{Fails, NeverEnds, Opens};

    struct Running<'a>(&'a Cell<bool>);

    impl Drop for Running<'_> {
        fn drop(&mut self) {
            self.0.set(false);
        }
    }

    /// Plays `attempts` in order. Gives the number of the attempt that opened, how
    /// many were made, and how long it took.
    async fn play(
        attempts: &[Attempt],
        tor_worked: bool,
    ) -> (Result<usize, TestError>, usize, Duration) {
        let (made, running) = (Cell::new(0), Cell::new(false));
        let begun = Instant::now();
        let result = at_most_twice(
            || {
                assert!(!running.replace(true), "the last attempt is still running");
                let running = Running(&running);
                let attempt = attempts[made.get()];
                made.set(made.get() + 1);
                let number = made.get();
                async move {
                    let _running = running;
                    match attempt {
                        Opens => Ok(number),
                        Fails(kind) => Err(kind),
                        NeverEnds => pending().await,
                    }
                }
            },
            || tor_worked,
        )
        .await;
        (result, made.get(), begun.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn an_open_connection_needs_no_second_attempt() {
        let played = play(&[Opens, Opens], true).await;
        assert_eq!(played, (Ok(1), 1, Duration::ZERO));
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_attempt_is_made_once_more() {
        let (result, made, took) = play(&[NeverEnds, Opens], true).await;
        assert_eq!((result, made), (Ok(2), 2));
        assert_eq!(took.as_secs(), ATTEMPT_LIMIT.as_secs());
    }

    #[tokio::test(start_paused = true)]
    async fn two_silent_attempts_are_the_end() {
        let (result, made, took) = play(&[NeverEnds, NeverEnds, Opens], true).await;
        assert_eq!((result, made), (Err(TestError::Closed), 2));
        assert_eq!(took.as_secs(), OPEN_LIMIT.as_secs());
    }

    #[tokio::test(start_paused = true)]
    async fn silence_without_tor_is_not_tried_again() {
        let (result, made, took) = play(&[NeverEnds, Opens], false).await;
        assert_eq!((result, made), (Err(TestError::TorUnavailable), 1));
        assert_eq!(took.as_secs(), ATTEMPT_LIMIT.as_secs());
    }

    #[tokio::test(start_paused = true)]
    async fn a_definite_error_is_not_tried_again() {
        for (kind, tor_worked, error) in [
            (ErrorKind::OnionServiceNotFound, true, TestError::Closed),
            (ErrorKind::TorNetworkTimeout, true, TestError::Closed),
            (
                ErrorKind::TorNetworkTimeout,
                false,
                TestError::TorUnavailable,
            ),
            (ErrorKind::TorAccessFailed, true, TestError::TorUnavailable),
            (ErrorKind::TorAccessFailed, false, TestError::TorUnavailable),
        ] {
            let played = play(&[Fails(kind), Opens], tor_worked).await;
            assert_eq!(played, (Err(error), 1, Duration::ZERO), "{kind:?}");
        }
        for kind in [ErrorKind::Internal, ErrorKind::InvalidConfig] {
            for tor_worked in [true, false] {
                let (result, made, _) = play(&[Fails(kind), Opens], tor_worked).await;
                assert!(matches!(result, Err(TestError::Protocol(_))), "{kind:?}");
                assert_eq!(made, 1);
            }
        }
        // The error may also come from the second attempt.
        let after = [NeverEnds, Fails(ErrorKind::OnionServiceNotFound), Opens];
        let (result, made, _) = play(&after, true).await;
        assert_eq!((result, made), (Err(TestError::Closed), 2));
    }
}

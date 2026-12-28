//! The only place that opens a connection or looks up a name. Arti's own
//! connections to Tor relays start here too.

use crate::TestError;
use arti_client::{
    BootstrapBehavior, StreamPrefs, TorClient,
    config::{BoolOrAuto, TorClientConfigBuilder, dir::FallbackDir},
};
use std::{net::Ipv4Addr, sync::Arc, thread, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    runtime::Runtime,
    time::timeout,
};
use tor_rtcompat::tokio::TokioRustlsRuntime;

const STOP_LIMIT: Duration = Duration::from_secs(1);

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
    /// Starts Tor, or fails within `limit`. There is no other route after that.
    ///
    /// `state` is Arti's own folder. With a directory saved there from an earlier
    /// start this can succeed without contacting anyone, so only the first `open`
    /// shows that Tor works.
    pub async fn tor(state: &std::path::Path, limit: Duration) -> Result<Self, TestError> {
        TorPath::new(settings(state))?.start(limit).await
    }

    /// Opens a connection. On Tor each one gets an isolation group of its own, so
    /// it shares no circuit with another. That can take long, and this function
    /// has no limit of its own.
    pub async fn open(&self, to: &Address) -> Result<Box<dyn Duplex>, TestError> {
        match self {
            Self::Loopback if to.host == "127.0.0.1" => {
                let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, to.port)).await;
                Ok(Box::new(stream.map_err(|_| TestError::Closed)?))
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
    pub async fn start(self, limit: Duration) -> Result<Path, TestError> {
        match timeout(limit, self.client.bootstrap()).await {
            Ok(Ok(())) => Ok(Path::Tor(self)),
            Ok(Err(_)) | Err(_) => Err(TestError::TorUnavailable),
        }
    }

    async fn open(&self, to: &Address) -> Result<Box<dyn Duplex>, TestError> {
        let mut choices = StreamPrefs::new();
        choices
            .new_isolation_group()
            .connect_to_onion_services(BoolOrAuto::Explicit(true));
        let stream = self
            .client
            .connect_with_prefs((to.host.as_str(), to.port), &choices);
        Ok(Box::new(stream.await.map_err(|_| TestError::Closed)?))
    }
}

fn settings(state: &std::path::Path) -> TorClientConfigBuilder {
    TorClientConfigBuilder::from_directories(state.join("state"), state.join("cache"))
}

//! Explicit two-computer evidence harness for the connected Iroh Fast adapter.

use std::{
    fmt,
    io::{self, Write},
    path::{Path, PathBuf},
    str::FromStr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::handoff::{FastAdapterAuthorityFileGuard, read_download, validate_new_handoff_paths};
use session_transport::{
    ContentSecurityClaimV1, DispatchControl, OperationBudget, fast_profile_disclosure_v1,
};
use transport_conformance::{
    CONNECTED_DELIVERY_CONFORMANCE_REQUESTS_V1, run_connected_delivery_conformance_v1,
};
use transport_iroh::{
    FastMailboxAuthorities, FastMailboxPolicy, FastOperatorPathModeV1, FastPathClass,
    FastPathSnapshot, IrohFastDelivery, IrohFastEndpoint, IrohFastMailboxService,
    MAX_FAST_ENVELOPES_PER_MAILBOX, MAX_FAST_FRAME_BYTES, MAX_FAST_LIVE_MAILBOXES,
    MAX_FAST_MAILBOX_LIFETIME_SECONDS, MAX_FAST_OPERATOR_HANDOFF_BYTES,
    MAX_FAST_RETAINED_BYTES_PER_MAILBOX,
};
use zeroize::Zeroizing;

use crate::{SessionCtlError, stage};

const NETWORK_OPERATION_WAIT: Duration = Duration::from_secs(30);
const OPERATOR_HANDOFF_WAIT: Duration = Duration::from_secs(5 * 60);
const MAILBOX_LIFETIME_SECONDS: u64 = 10 * 60;
const OPERATION_NETWORK_BYTES: u64 = 512 * 1024;

/// Explicit path policy for a public Fast adapter evidence run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FastAdapterPathMode {
    /// Permit Iroh to select a direct or relay path.
    Auto,
    /// Remove direct IP transports so application data can use only an N0 relay.
    RelayOnly,
}

impl FastAdapterPathMode {
    /// Parses the exact CLI label.
    pub fn parse(value: &str) -> Result<Self, SessionCtlError> {
        match value {
            "auto" => Ok(Self::Auto),
            "relay-only" => Ok(Self::RelayOnly),
            _ => Err(stage("Fast adapter path mode")),
        }
    }

    /// Returns the stable evidence label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::RelayOnly => "relay-only",
        }
    }

    /// Reports whether this mode permits direct IP application paths.
    #[must_use]
    pub const fn permits_direct_paths(self) -> bool {
        matches!(self, Self::Auto)
    }

    const fn handoff_mode(self) -> FastOperatorPathModeV1 {
        match self {
            Self::Auto => FastOperatorPathModeV1::Auto,
            Self::RelayOnly => FastOperatorPathModeV1::RelayOnly,
        }
    }

    async fn bind(self) -> Result<IrohFastEndpoint, SessionCtlError> {
        map_stage(
            match self {
                Self::Auto => IrohFastEndpoint::bind_public().await,
                Self::RelayOnly => IrohFastEndpoint::bind_public_relay_only().await,
            },
            "Fast adapter endpoint",
        )
    }

    /// Validates one address-free path observation against this requested mode.
    pub fn validate_observation(
        self,
        selected: FastPathClass,
        direct_available: bool,
    ) -> Result<(), SessionCtlError> {
        if self.accepts(selected, direct_available) {
            Ok(())
        } else {
            Err(stage("Fast adapter selected path"))
        }
    }

    fn accepts(self, selected: FastPathClass, direct_available: bool) -> bool {
        if self.permits_direct_paths() {
            matches!(selected, FastPathClass::Direct | FastPathClass::Relay)
        } else {
            selected == FastPathClass::Relay && !direct_available
        }
    }
}

impl fmt::Display for FastAdapterPathMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for FastAdapterPathMode {
    type Err = SessionCtlError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

/// Address-free outcome from one common-contract adapter run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FastAdapterRunReport {
    initial_path: FastPathSnapshot,
    final_path: FastPathSnapshot,
}

impl FastAdapterRunReport {
    /// Returns the path snapshot immediately after connection setup.
    #[must_use]
    pub const fn initial_path(self) -> FastPathSnapshot {
        self.initial_path
    }

    /// Returns the path snapshot after all common-contract operations.
    #[must_use]
    pub const fn final_path(self) -> FastPathSnapshot {
        self.final_path
    }
}

struct LiveDispatchControl;

impl DispatchControl for LiveDispatchControl {
    fn monotonic_now(&self) -> Instant {
        Instant::now()
    }

    fn wall_now_unix_seconds(&self) -> Option<u64> {
        // Read the wall clock at every checkpoint, matching the live monotonic
        // clock above. A snapshot captured once before network setup lets a slow
        // authenticated peer stretch responses past an envelope's real expiry
        // while the final expiry comparison still uses the stale timestamp.
        // `None` fails the operation closed rather than reusing an old value.
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|elapsed| elapsed.as_secs())
    }

    fn is_cancelled(&self) -> bool {
        false
    }
}

/// Hosts one volatile mailbox and serves the shared connected-delivery case.
pub async fn run_fast_adapter_host(
    mode: FastAdapterPathMode,
    authority_path: PathBuf,
) -> Result<(), SessionCtlError> {
    let mut stdout = io::stdout().lock();
    prepare_fast_adapter_host_v1(&mut stdout, mode, &authority_path)?;
    drop(stdout);
    let endpoint = mode.bind().await?;
    map_stage(
        endpoint.wait_online(NETWORK_OPERATION_WAIT).await,
        "Fast adapter host online",
    )?;
    run_fast_adapter_host_with_endpoint(mode, authority_path, endpoint).await
}

async fn run_fast_adapter_host_with_endpoint(
    mode: FastAdapterPathMode,
    authority_path: PathBuf,
    endpoint: IrohFastEndpoint,
) -> Result<(), SessionCtlError> {
    let now = unix_now()?;
    let expires_at = now
        .checked_add(MAILBOX_LIFETIME_SECONDS)
        .ok_or_else(|| stage("Fast adapter mailbox expiry"))?;
    let mut service = IrohFastMailboxService::new(mailbox_policy()?);
    let authorities = map_stage(
        service.issue_mailbox(endpoint.id(), expires_at, now),
        "Fast adapter mailbox issue",
    )?;
    let encoded = map_stage(
        authorities.encode_operator_handoff_v2(mode.handoff_mode()),
        "Fast adapter handoff encode",
    )?;
    let mut authority_file =
        FastAdapterAuthorityFileGuard::create(authority_path.clone(), &encoded)?;
    drop(authorities);
    println!(
        "mode=fast-adapter-host\nprofile=fast-v1\nrequested_path={mode}\nmetadata=peer-or-relay-addresses-timing-volume\nauthority_handoff=ready"
    );

    let deadline = tokio::time::Instant::now() + OPERATOR_HANDOFF_WAIT;
    let mut complete = false;
    // A fixed overall deadline and attempt ceiling bound unauthenticated work.
    for _ in 0..32 {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let Ok(link) = endpoint
            .accept_candidate(
                None,
                remaining,
                Duration::from_secs(2),
                MAX_FAST_FRAME_BYTES,
            )
            .await
        else {
            continue;
        };
        let initial = link.path_snapshot();
        if mode
            .validate_observation(initial.selected(), initial.direct_available())
            .is_err()
        {
            link.reject();
            continue;
        }
        let result = tokio::time::timeout_at(
            deadline,
            service.serve_authorized_requests(
                link,
                CONNECTED_DELIVERY_CONFORMANCE_REQUESTS_V1,
                Duration::from_secs(2),
                NETWORK_OPERATION_WAIT,
            ),
        )
        .await;
        if matches!(result, Ok(Ok(()))) {
            print_path("initial", initial);
            complete = true;
            break;
        }
    }
    if !complete {
        return Err(stage("Fast adapter authenticated run unavailable"));
    }
    authority_file.remove()?;
    println!("mode=fast-adapter-host\nstatus=complete");
    Ok(())
}

/// Joins a public host and runs the shared common delivery contract remotely.
pub async fn run_fast_adapter_join(
    mode: FastAdapterPathMode,
    authority_path: PathBuf,
) -> Result<FastAdapterRunReport, SessionCtlError> {
    let now = unix_now()?;
    let mut stdout = io::stdout().lock();
    let authorities = prepare_fast_adapter_join_v1(&mut stdout, mode, &authority_path, now)?;
    drop(stdout);
    let server = authorities.server_id();
    let endpoint = mode.bind().await?;
    map_stage(
        endpoint.wait_online(NETWORK_OPERATION_WAIT).await,
        "Fast adapter join online",
    )?;
    let link = map_stage(
        endpoint
            .connect_public(server, NETWORK_OPERATION_WAIT, MAX_FAST_FRAME_BYTES)
            .await,
        "Fast adapter connect",
    )?;
    run_fast_adapter_client_with_link(mode, authorities, link, now).await
}

async fn run_fast_adapter_client_with_link(
    mode: FastAdapterPathMode,
    authorities: FastMailboxAuthorities,
    link: transport_iroh::IrohFastLink,
    now: u64,
) -> Result<FastAdapterRunReport, SessionCtlError> {
    let initial_path = link.path_snapshot();
    mode.validate_observation(initial_path.selected(), initial_path.direct_available())?;
    print_path("initial", initial_path);
    let mut delivery = map_stage(IrohFastDelivery::new(link), "Fast adapter binding")?;
    let (deposit, receive, acknowledgement) = authorities.into_dispatch_parts();
    let control = LiveDispatchControl;
    map_stage(
        run_connected_delivery_conformance_v1(
            &mut delivery,
            &deposit,
            &receive,
            &acknowledgement,
            now,
            &control,
            operation_budget,
        )
        .await,
        "Fast adapter common contract",
    )?;
    let final_path = delivery.path_snapshot();
    mode.validate_observation(final_path.selected(), final_path.direct_available())?;
    print_path("final", final_path);
    map_stage(
        delivery.close(NETWORK_OPERATION_WAIT).await,
        "Fast adapter join close",
    )?;
    println!(
        "mode=fast-adapter-join\nprofile=fast-v1\nrequested_path={}\ncontract=connected-delivery-v1\nbyte_identity=pass\nstatus=complete",
        mode.as_str()
    );
    Ok(FastAdapterRunReport {
        initial_path,
        final_path,
    })
}

/// Runs the same harness over a relay-free local Iroh connection.
pub async fn run_fast_adapter_loopback_demo() -> Result<FastAdapterRunReport, SessionCtlError> {
    let now = unix_now()?;
    let authority_path = fresh_handoff_path()?;
    let host = map_stage(
        IrohFastEndpoint::bind_loopback().await,
        "Fast adapter loopback host",
    )?;
    let host_address = host.address();
    let host_authority_path = authority_path.clone();
    let service_task = tokio::spawn(async move {
        run_fast_adapter_host_with_endpoint(FastAdapterPathMode::Auto, host_authority_path, host)
            .await
    });
    wait_for_handoff(&authority_path).await?;
    let imported = authority_path.with_extension("import.v2");
    let mut copy = stage_authority(FastAdapterPathMode::Auto, &authority_path, &imported)?;
    let authorities = load_authorities(&imported, unix_now()?, FastAdapterPathMode::Auto)?;
    copy.remove()?;
    let client = map_stage(
        IrohFastEndpoint::bind_loopback().await,
        "Fast adapter loopback client",
    )?;
    let link = map_stage(
        client
            .connect_address(host_address, NETWORK_OPERATION_WAIT, MAX_FAST_FRAME_BYTES)
            .await,
        "Fast adapter loopback connect",
    )?;
    let report =
        run_fast_adapter_client_with_link(FastAdapterPathMode::Auto, authorities, link, now)
            .await?;
    map_stage(service_task.await, "Fast adapter loopback service task")??;
    if authority_path.exists() {
        return Err(stage("Fast adapter loopback handoff cleanup"));
    }
    Ok(report)
}

fn mailbox_policy() -> Result<FastMailboxPolicy, SessionCtlError> {
    map_stage(
        FastMailboxPolicy::new(
            MAX_FAST_MAILBOX_LIFETIME_SECONDS,
            MAX_FAST_LIVE_MAILBOXES,
            MAX_FAST_ENVELOPES_PER_MAILBOX,
            MAX_FAST_RETAINED_BYTES_PER_MAILBOX,
        ),
        "Fast adapter mailbox policy",
    )
}

fn operation_budget() -> OperationBudget {
    OperationBudget::new(
        Instant::now() + NETWORK_OPERATION_WAIT,
        OPERATION_NETWORK_BYTES,
        1,
    )
    .expect("fixed Fast adapter evidence budget is valid")
}

fn unix_now() -> Result<u64, SessionCtlError> {
    map_stage(
        SystemTime::now().duration_since(UNIX_EPOCH),
        "Fast adapter system clock",
    )
    .map(|duration| duration.as_secs())
}

fn print_path(point: &str, snapshot: FastPathSnapshot) {
    println!(
        "path_observation={point}\nselected_path={}\ndirect_available={}\nrelay_available={}\ncustom_available={}",
        snapshot.selected().as_str(),
        snapshot.direct_available(),
        snapshot.relay_available(),
        snapshot.custom_available()
    );
}

/// Validates a prospective host handoff path and completes the public profile
/// disclosure before the caller creates a public endpoint.
#[doc(hidden)]
pub fn prepare_fast_adapter_host_v1(
    output: &mut impl Write,
    mode: FastAdapterPathMode,
    authority_path: &Path,
) -> Result<(), SessionCtlError> {
    validate_new_handoff_paths(authority_path)?;
    write_fast_adapter_profile_disclosure_v1(output, mode)
}

/// Loads and validates a join handoff and completes the public profile
/// disclosure before the caller creates a public endpoint.
#[doc(hidden)]
pub fn prepare_fast_adapter_join_v1(
    output: &mut impl Write,
    mode: FastAdapterPathMode,
    authority_path: &Path,
    now_unix_seconds: u64,
) -> Result<FastMailboxAuthorities, SessionCtlError> {
    let authorities = load_authorities(authority_path, now_unix_seconds, mode)?;
    write_fast_adapter_profile_disclosure_v1(output, mode)?;
    Ok(authorities)
}

/// Writes and flushes the complete stable disclosure shown before public Fast
/// endpoint creation.
pub fn write_fast_adapter_profile_disclosure_v1(
    output: &mut impl Write,
    mode: FastAdapterPathMode,
) -> Result<(), SessionCtlError> {
    map_stage(
        writeln!(output, "{}", fast_adapter_profile_disclosure_v1(mode)),
        "Fast adapter disclosure write",
    )?;
    map_stage(output.flush(), "Fast adapter disclosure flush")
}

/// Returns the complete stable disclosure for one requested Fast path policy.
#[must_use]
pub fn fast_adapter_profile_disclosure_v1(mode: FastAdapterPathMode) -> String {
    // FastV1 deposits whatever bounded opaque bytes the caller supplies, and this
    // evidence harness deposits literal plaintext fixtures. Disclosing end-to-end
    // encryption here would assert a property no producer has established.
    let disclosure =
        fast_profile_disclosure_v1(ContentSecurityClaimV1::unverified_producer_content());
    format!(
        "requested_path={}\ntransport_disclosure={}\ncontent_security={}\nroute_behavior={}\ndirect_exposure={}\nrelay_exposure={}\ndiscovery_exposure={}\navailability={}\nanonymous={}\noffline_delivery={}",
        mode.as_str(),
        disclosure.title(),
        disclosure.content_security(),
        disclosure.route_behavior(),
        disclosure.direct_exposure(),
        disclosure.relay_exposure(),
        disclosure.discovery_exposure(),
        disclosure.availability(),
        disclosure.anonymous(),
        disclosure.offline_delivery(),
    )
}

fn read_handoff(path: &Path) -> Result<Zeroizing<Vec<u8>>, SessionCtlError> {
    crate::handoff::read_for_join(path, MAX_FAST_OPERATOR_HANDOFF_BYTES)
}

fn load_authorities(
    path: &Path,
    now_unix_seconds: u64,
    expected_path_mode: FastAdapterPathMode,
) -> Result<FastMailboxAuthorities, SessionCtlError> {
    let encoded = read_handoff(path)?;
    decode_authorities(&encoded, now_unix_seconds, expected_path_mode)
}

fn decode_authorities(
    encoded: &[u8],
    now_unix_seconds: u64,
    expected_path_mode: FastAdapterPathMode,
) -> Result<FastMailboxAuthorities, SessionCtlError> {
    map_stage(
        FastMailboxAuthorities::decode_operator_handoff_v2(
            encoded,
            now_unix_seconds,
            expected_path_mode.handoff_mode(),
        ),
        "Fast adapter handoff decode",
    )
}

/// Checks a downloaded mailbox bundle offline and publishes a new private copy.
pub fn import_fast_authority(
    mode: FastAdapterPathMode,
    source: &Path,
    destination: &Path,
) -> Result<(), SessionCtlError> {
    stage_authority(mode, source, destination)?.persist();
    Ok(())
}

fn stage_authority(
    mode: FastAdapterPathMode,
    source: &Path,
    destination: &Path,
) -> Result<FastAdapterAuthorityFileGuard, SessionCtlError> {
    let bytes = read_download(source, MAX_FAST_OPERATOR_HANDOFF_BYTES)?;
    decode_authorities(&bytes, unix_now()?, mode)?;
    FastAdapterAuthorityFileGuard::create(destination.to_owned(), &bytes)
}

async fn wait_for_handoff(path: &Path) -> Result<(), SessionCtlError> {
    let deadline = Instant::now()
        .checked_add(NETWORK_OPERATION_WAIT)
        .ok_or_else(|| stage("Fast adapter handoff wait"))?;
    loop {
        if path.is_file() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(stage("Fast adapter handoff wait"));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn fresh_handoff_path() -> Result<PathBuf, SessionCtlError> {
    let nonce = map_stage(
        SystemTime::now().duration_since(UNIX_EPOCH),
        "Fast adapter handoff clock",
    )?
    .as_nanos();
    Ok(std::env::temp_dir().join(format!(
        "session-chat-fast-{}-{nonce}.v2",
        std::process::id()
    )))
}

fn map_stage<T, E>(result: Result<T, E>, name: &'static str) -> Result<T, SessionCtlError> {
    match result {
        Ok(value) => Ok(value),
        Err(_) => Err(stage(name)),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs, io,
        sync::atomic::{AtomicU64, Ordering},
    };

    use super::*;
    use crate::handoff::validate_new_handoff_path;

    struct TestDirectory(PathBuf);

    static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    impl TestDirectory {
        fn new() -> Self {
            let path = fresh_handoff_path()
                .expect("fresh path")
                .with_extension(format!(
                    "tests-{}",
                    NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed)
                ));
            fs::create_dir(&path).expect("create test directory");
            Self(path)
        }

        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fast_host_rejects_unauthorized_runs_and_then_completes_the_common_case() {
        let now = unix_now().unwrap();
        let path = fresh_handoff_path().unwrap();
        let host = IrohFastEndpoint::bind_loopback().await.unwrap();
        let address = host.address();
        let task = tokio::spawn(run_fast_adapter_host_with_endpoint(
            FastAdapterPathMode::Auto,
            path.clone(),
            host,
        ));
        wait_for_handoff(&path).await.unwrap();
        // Nine denied peers must not produce nine-operation completion.
        for index in 0..9 {
            let peer = IrohFastEndpoint::bind_loopback().await.unwrap();
            let mut link = peer
                .connect_address(
                    address.clone(),
                    NETWORK_OPERATION_WAIT,
                    MAX_FAST_FRAME_BYTES,
                )
                .await
                .unwrap();
            if index != 0 {
                let payload = if index == 1 {
                    vec![0xff]
                } else {
                    // Canonical v1 poll request for an unknown mailbox/right.
                    let mut bytes = vec![0x85, 1, 2, 0x50];
                    bytes.extend_from_slice(&[1; 16]);
                    bytes.extend_from_slice(&[0x58, 32]);
                    bytes.extend_from_slice(&[2; 32]);
                    bytes.push(0x40);
                    bytes
                };
                link.send_frame(&payload, NETWORK_OPERATION_WAIT)
                    .await
                    .unwrap();
            }
            assert!(link.receive_frame(Duration::from_secs(4)).await.is_err());
            link.reject();
            assert!(!task.is_finished());
        }
        let authorities = load_authorities(&path, now, FastAdapterPathMode::Auto).unwrap();
        let peer = IrohFastEndpoint::bind_loopback().await.unwrap();
        let link = peer
            .connect_address(address, NETWORK_OPERATION_WAIT, MAX_FAST_FRAME_BYTES)
            .await
            .unwrap();
        run_fast_adapter_client_with_link(FastAdapterPathMode::Auto, authorities, link, now)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!path.exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fast_host_candidate_exhaustion_fails_without_completion() {
        let path = fresh_handoff_path().unwrap();
        let host = IrohFastEndpoint::bind_loopback().await.unwrap();
        let address = host.address();
        let task = tokio::spawn(run_fast_adapter_host_with_endpoint(
            FastAdapterPathMode::Auto,
            path.clone(),
            host,
        ));
        wait_for_handoff(&path).await.unwrap();
        for _ in 0..32 {
            let peer = IrohFastEndpoint::bind_loopback().await.unwrap();
            let mut link = peer
                .connect_address(
                    address.clone(),
                    NETWORK_OPERATION_WAIT,
                    MAX_FAST_FRAME_BYTES,
                )
                .await
                .unwrap();
            link.send_frame(&[0x80], NETWORK_OPERATION_WAIT)
                .await
                .unwrap();
            assert!(link.receive_frame(Duration::from_secs(4)).await.is_err());
            link.reject();
        }
        assert!(
            tokio::time::timeout(Duration::from_secs(10), task)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        assert!(!path.exists());
    }

    #[test]
    fn path_modes_have_stable_labels_and_fail_closed_selection_rules() {
        assert_eq!(FastAdapterPathMode::Auto.as_str(), "auto");
        assert_eq!(FastAdapterPathMode::RelayOnly.as_str(), "relay-only");

        assert!(FastAdapterPathMode::Auto.accepts(FastPathClass::Direct, true));
        assert!(FastAdapterPathMode::Auto.accepts(FastPathClass::Relay, false));
        assert!(!FastAdapterPathMode::Auto.accepts(FastPathClass::Undetermined, false));
        assert!(!FastAdapterPathMode::Auto.accepts(FastPathClass::Custom, false));
        assert!(FastAdapterPathMode::RelayOnly.accepts(FastPathClass::Relay, false));
        assert!(!FastAdapterPathMode::RelayOnly.accepts(FastPathClass::Relay, true));
        assert!(!FastAdapterPathMode::RelayOnly.accepts(FastPathClass::Direct, true));
    }

    #[test]
    fn authority_file_guard_round_trips_and_removes_sensitive_bytes() {
        let directory = TestDirectory::new();
        let path = directory.join("authority.v1");
        let mut guard = FastAdapterAuthorityFileGuard::create(path.clone(), b"bounded-authority")
            .expect("create authority file");

        assert_eq!(
            read_handoff(&path).expect("read authority").as_slice(),
            b"bounded-authority"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(&path).expect("metadata").permissions().mode() & 0o777,
                0o600
            );
        }

        guard.remove().expect("remove authority file");
        guard.remove().expect("repeat removal is inert");
        assert!(!path.exists());

        let dropped_path = directory.join("dropped.v1");
        let dropped_guard =
            FastAdapterAuthorityFileGuard::create(dropped_path.clone(), b"drop-secret")
                .expect("create dropped authority file");
        drop(dropped_guard);
        assert!(!dropped_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn authority_file_guard_leaves_a_replacement_path_untouched() {
        let directory = TestDirectory::new();
        let path = directory.join("authority.v2");
        let displaced = directory.join("displaced.v2");
        let mut guard = FastAdapterAuthorityFileGuard::create(path.clone(), b"original-authority")
            .expect("create authority file");

        fs::rename(&path, &displaced).expect("move guarded authority");
        fs::write(&path, b"replacement").expect("write replacement");
        guard.remove().expect("guard handles replacement");

        assert_eq!(fs::read(&path).expect("read replacement"), b"replacement");
        assert_eq!(
            fs::read(&displaced).expect("read displaced authority"),
            b"original-authority"
        );
    }

    #[test]
    fn authority_file_guard_tolerates_external_removal() {
        let directory = TestDirectory::new();
        let path = directory.join("authority.v2");
        let mut guard = FastAdapterAuthorityFileGuard::create(path.clone(), b"bounded-authority")
            .expect("create authority file");

        fs::remove_file(&path).expect("external removal");
        guard.remove().expect("missing guarded path is inert");
    }

    #[test]
    fn authority_file_guard_rejects_destination_or_temporary_collisions() {
        let directory = TestDirectory::new();
        let destination = directory.join("authority.v2");
        fs::write(&destination, b"existing").expect("write destination collision");
        assert!(FastAdapterAuthorityFileGuard::create(destination, b"authority").is_err());

        let destination = directory.join("other.v2");
        let mut temporary = destination.as_os_str().to_owned();
        temporary.push(".partial");
        fs::write(temporary, b"existing").expect("write temporary collision");
        assert!(FastAdapterAuthorityFileGuard::create(destination, b"authority").is_err());
    }

    #[test]
    fn operator_disclosure_renders_the_complete_stable_fixture() {
        let rendered = fast_adapter_profile_disclosure_v1(FastAdapterPathMode::RelayOnly);
        let disclosure =
            fast_profile_disclosure_v1(ContentSecurityClaimV1::unverified_producer_content());
        assert!(!rendered.contains("End-to-end encrypted"));

        for expected in [
            "requested_path=relay-only",
            disclosure.title(),
            disclosure.content_security(),
            disclosure.route_behavior(),
            disclosure.direct_exposure(),
            disclosure.relay_exposure(),
            disclosure.discovery_exposure(),
            disclosure.availability(),
            "anonymous=false",
            "offline_delivery=false",
        ] {
            assert!(rendered.contains(expected));
        }

        let mut output = Vec::new();
        write_fast_adapter_profile_disclosure_v1(&mut output, FastAdapterPathMode::RelayOnly)
            .expect("write disclosure");
        assert_eq!(output, format!("{rendered}\n").as_bytes());
    }

    struct DisclosureWriter {
        fail_write: bool,
        fail_flush: bool,
    }

    impl Write for DisclosureWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.fail_write {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "write failed"))
            } else {
                Ok(bytes.len())
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail_flush {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "flush failed"))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn operator_disclosure_failure_stops_before_network_work() {
        for mut writer in [
            DisclosureWriter {
                fail_write: true,
                fail_flush: false,
            },
            DisclosureWriter {
                fail_write: false,
                fail_flush: true,
            },
        ] {
            assert!(
                write_fast_adapter_profile_disclosure_v1(&mut writer, FastAdapterPathMode::Auto)
                    .is_err()
            );
        }
    }

    #[test]
    fn handoff_files_reject_unsafe_paths_and_invalid_shapes() {
        let directory = TestDirectory::new();
        assert!(validate_new_handoff_path(Path::new("relative.v1")).is_err());
        assert!(
            validate_new_handoff_path(&PathBuf::from(format!("/{}", "x".repeat(4_097)))).is_err()
        );
        assert!(validate_new_handoff_path(&directory.join("missing/authority.v1")).is_err());

        let empty = directory.join("empty.v1");
        fs::write(&empty, []).expect("write empty fixture");
        assert!(validate_new_handoff_path(&empty).is_err());
        assert!(read_handoff(&empty).is_err());

        let oversized = directory.join("oversized.v1");
        fs::write(&oversized, vec![0_u8; MAX_FAST_OPERATOR_HANDOFF_BYTES + 1])
            .expect("write oversized fixture");
        assert!(read_handoff(&oversized).is_err());

        assert!(read_handoff(&directory.0).is_err());
        assert!(read_handoff(Path::new("relative.v1")).is_err());

        let malformed = directory.join("malformed.v1");
        fs::write(&malformed, b"not-canonical-cbor").expect("write malformed fixture");
        assert!(load_authorities(&malformed, 1, FastAdapterPathMode::Auto).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = directory.join("link.v1");
            symlink(&malformed, &link).expect("create symlink fixture");
            assert!(read_handoff(&link).is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn handoff_reader_rejects_same_length_regular_replacement() {
        let directory = TestDirectory::new();
        let path = directory.join("authority.v2");
        let moved = directory.join("original-authority.v2");
        let original = b"owner-only authority";
        let mut guard = FastAdapterAuthorityFileGuard::create(path.clone(), original).unwrap();

        fs::rename(&path, &moved).unwrap();
        fs::write(&path, vec![b'x'; original.len()]).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), original.len() as u64);

        assert_eq!(read_handoff(&path), Err(stage("Fast adapter handoff read")));

        guard.remove().unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_file(moved).unwrap();
    }
}

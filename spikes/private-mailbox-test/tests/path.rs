//! The two ways out, and what happens when a way is closed.

use private_mailbox_test::{
    TestError,
    object::ReaderSecretKey,
    path::{ATTEMPT_LIMIT, Address, OPEN_LIMIT, Path, TorPath},
    servers,
};
use safelog::DisplayRedacted;
use std::{path::PathBuf, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket},
    time::{Instant, timeout},
};
use tor_hscrypto::pk::{HsId, HsIdKey};
use tor_llcrypto::pk::ed25519::Keypair;

const START_LIMIT: Duration = Duration::from_secs(60);
/// What a test allows on top of a limit.
const SLACK: Duration = Duration::from_secs(5);

fn address(host: &str, port: u16) -> Address {
    Address {
        host: host.to_owned(),
        port,
    }
}

/// A new, empty folder inside `target/`.
fn state(name: &str) -> PathBuf {
    let state = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    if state.exists() {
        std::fs::remove_dir_all(&state).unwrap();
    }
    std::fs::create_dir_all(&state).unwrap();
    state
}

/// A well-formed onion address from a fresh random key, so nobody runs it.
fn unused_onion() -> String {
    let key = Keypair::from_bytes(&ReaderSecretKey::generate().to_bytes());
    let id = HsId::from(HsIdKey::from(key.verifying_key()));
    id.display_unredacted().to_string()
}

#[tokio::test]
async fn loopback_refuses_other_hosts() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // The first four would reach the listener if they were looked up or parsed.
    for host in [
        "localhost",
        "127.1",
        "2130706433",
        "0.0.0.0",
        "127.0.0.2",
        "::1",
        "",
        " 127.0.0.1",
        "relay.invalid",
        "127.0.0.1.invalid",
        "192.0.2.1",
        &unused_onion(),
    ] {
        let result = Path::Loopback.open(&address(host, port)).await;
        assert!(
            matches!(result.err(), Some(TestError::Protocol(_))),
            "{host}"
        );
    }

    // The accepted address does connect, and carries bytes both ways.
    let accepted = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = [0; 5];
        stream.read_exact(&mut bytes).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
    };
    let opened = async {
        let mut stream = Path::Loopback
            .open(&address("127.0.0.1", port))
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut bytes = [0; 5];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"hello");
    };
    tokio::join!(accepted, opened);

    drop(listener);
    let nobody = Path::Loopback.open(&address("127.0.0.1", port)).await;
    assert_eq!(nobody.err(), Some(TestError::Closed));
}

/// On Tokio's paused clock, so it takes no real time.
#[tokio::test(start_paused = true)]
async fn a_silent_loopback_port_does_not_wait_for_ever() {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    // It never accepts, so its short queue fills and later connections wait.
    let silent = socket.listen(1).unwrap();
    let to = address("127.0.0.1", silent.local_addr().unwrap().port());
    let mut waiting = Vec::new();
    let error = loop {
        let result = timeout(OPEN_LIMIT + SLACK, Path::Loopback.open(&to)).await;
        match result.expect("open must end by itself") {
            Ok(stream) => waiting.push(stream),
            Err(error) => break error,
        }
    };
    assert_eq!(error, TestError::Closed);
}

#[tokio::test]
async fn tor_refuses_non_onion_names() {
    let path = TorPath::with_dead_directory_for_test(&state("non-onion"), 1).unwrap();
    let path = Path::Tor(path);
    for host in [
        "relay.invalid",
        "127.0.0.1",
        "localhost",
        "::1",
        "",
        "onion",
        "example.onion.",
        "example.onion.invalid",
        "exampleonion",
    ] {
        let result = path.open(&address(host, 80)).await;
        assert!(
            matches!(result.err(), Some(TestError::Protocol(_))),
            "{host}"
        );
    }
    // An onion name passes that check. This one is malformed, so Tor is not to
    // blame. The next is well formed, but Tor is not running.
    let malformed = path.open(&address("example.onion", 80)).await;
    assert_eq!(malformed.err(), Some(TestError::Closed));
    let onion = path.open(&address(&unused_onion(), 80)).await;
    assert_eq!(onion.err(), Some(TestError::TorUnavailable));
}

/// Nothing listens on port 1 of this computer, so no directory can answer.
#[tokio::test(flavor = "multi_thread")]
async fn tor_failure_is_final() {
    const LIMIT: Duration = Duration::from_secs(10);
    // Making the client works. What fails below is the start itself.
    let path = TorPath::with_dead_directory_for_test(&state("dead"), 1).unwrap();
    let begun = Instant::now();
    let result = timeout(Duration::from_secs(60), path.start(LIMIT))
        .await
        .expect("the start must end by itself, before this test stops it");
    assert_eq!(result.err(), Some(TestError::TorUnavailable));
    assert!(begun.elapsed() <= LIMIT, "{:?}", begun.elapsed());
}

/// Arti locks its folder and asks nobody while another client holds the lock.
/// So the second client asks only if nothing of the first is still running.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_tor_start_leaves_nothing_running() {
    const LIMIT: Duration = Duration::from_secs(3);
    let state = state("silent");
    for client in ["first", "second"] {
        // A directory that accepts a connection and then says nothing.
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        let path = TorPath::with_dead_directory_for_test(&state, port).unwrap();
        let begun = Instant::now();
        let (result, asked) = tokio::join!(path.start(LIMIT), timeout(LIMIT, silent.accept()));
        assert_eq!(result.err(), Some(TestError::TorUnavailable));
        assert!(asked.is_ok(), "the {client} client asked nobody");
        assert!(begun.elapsed() <= LIMIT, "{:?}", begun.elapsed());
    }
}

#[tokio::test]
async fn tor_needs_a_usable_folder() {
    let file = state("unusable").join("file");
    std::fs::write(&file, b"not a folder").unwrap();
    let result = Path::tor(&file, Duration::from_secs(10)).await;
    assert_eq!(result.err(), Some(TestError::TorUnavailable));
}

/// Uses the public Tor network, and only our own relay on it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs servers/up.sh and the public Tor network"]
async fn our_relay_answers_over_tor() {
    let relay = address(&servers::read("relay_onion").unwrap(), 80);
    let path = Path::tor(&state("onion"), START_LIMIT).await.unwrap();
    let answer = timeout(OPEN_LIMIT + SLACK, async {
        let mut stream = path.open(&relay).await.unwrap();
        let ask = b"GET / HTTP/1.1\r\nHost: relay.example\r\nConnection: close\r\n\r\n";
        stream.write_all(ask).await.unwrap();
        stream.flush().await.unwrap();
        let mut start = [0; 9];
        stream.read_exact(&mut start).await.unwrap();
        start
    });
    assert_eq!(&answer.await.expect("no answer in time"), b"HTTP/1.1 ");
}

/// Tor worked here before and is blocked now. The saved directory still lets it
/// start, so `open` must say that Tor is the problem.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs servers/up.sh and the public Tor network"]
async fn blocked_tor_is_reported_on_a_later_start() {
    let relay = address(&servers::read("relay_onion").unwrap(), 80);
    let state = state("blocked");
    drop(Path::tor(&state, START_LIMIT).await.unwrap());

    // First a network that refuses connections to relays, then one that swallows
    // them. Nothing listens on port 1. The listener never accepts.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for port in [1, silent.local_addr().unwrap().port()] {
        let path = TorPath::with_blocked_relays_for_test(&state, port).unwrap();
        let path = path.start(START_LIMIT).await.unwrap();
        let result = timeout(ATTEMPT_LIMIT + SLACK, path.open(&relay)).await;
        let result = result.expect("open must end by itself, after one attempt");
        assert_eq!(result.err(), Some(TestError::TorUnavailable));
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs servers/up.sh and the public Tor network"]
async fn a_missing_destination_is_not_blamed_on_tor() {
    let path = Path::tor(&state("missing"), START_LIMIT).await.unwrap();
    // First an address that nobody runs, then a port that our relay does not offer.
    for missing in [
        address(&unused_onion(), 80),
        address(&servers::read("relay_onion").unwrap(), 81),
    ] {
        let result = path.open(&missing).await;
        assert_eq!(result.err(), Some(TestError::Closed));
    }
}

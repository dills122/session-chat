//! The two ways out, and what happens when a way is closed.

use private_mailbox_test::{
    TestError,
    path::{Address, Path, TorPath},
    servers,
};
use std::{path::PathBuf, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::{Instant, timeout},
};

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
        "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion",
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
    // An onion name passes that check, then stops because Tor is not running.
    let onion = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
    let result = path.open(&address(onion, 80)).await;
    assert_eq!(result.err(), Some(TestError::Closed));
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
    assert!(begun.elapsed() < LIMIT + Duration::from_secs(5));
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
        assert!(begun.elapsed() >= LIMIT);
        assert!(begun.elapsed() < LIMIT + Duration::from_secs(5));
        assert!(asked.is_ok(), "the {client} client asked nobody");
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
    const LIMIT: Duration = Duration::from_secs(60);
    let relay = address(&servers::read("relay_onion").unwrap(), 80);
    let path = Path::tor(&state("onion"), LIMIT).await.unwrap();
    let answer = timeout(LIMIT, async {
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

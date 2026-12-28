//! Our program as separate processes that never run at the same time, as for two people
//! who are never online together. The tests that use the public Tor network are ignored
//! by default. All of them use our own servers. Start those with `servers/up.sh`.

use arti_client::config::TorClientConfigBuilder;
use futures_util::{SinkExt, StreamExt};
use private_mailbox_test::{
    object::{OBJECT_BYTES, ReaderPublicKey, lock},
    path::{Address, Path as Way},
    relay::RelayMailbox,
    servers,
    smp::{SmpConnection, SmpDropOff},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle, sleep},
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, runtime::Runtime};
use tokio_tungstenite::{accept_async, tungstenite::Message};

const TEXT: &str = "Invented text for somebody who is offline.";
const NETWORKS: [&str; 2] = ["simplex", "nostr"];
const LOOPBACK: &str = "--loopback-for-test";
const WAIT: &str = "--wait-before-send-for-test";
const RUNS: usize = 5;
/// Between the visitor's end and the owner's start.
const NOBODY_THERE: Duration = Duration::from_secs(60);
const SAMPLE_EVERY: Duration = Duration::from_millis(500);
/// More than one process can need with all of its limits together.
const PROCESS_LIMIT: Duration = Duration::from_secs(600);

/// The tests share the servers, and one of them stops Tor. So only one runs at a time.
fn turn() -> MutexGuard<'static, ()> {
    static SERVERS: Mutex<()> = Mutex::new(());
    SERVERS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A new, empty folder inside `target/`.
fn new_folder(name: &str) -> PathBuf {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("offline")
        .join(name);
    if folder.exists() {
        fs::remove_dir_all(&folder).unwrap();
    }
    fs::create_dir_all(&folder).unwrap();
    folder
}

macro_rules! arguments {
    ($($argument:expr),* $(,)?) => { &[$(OsString::from($argument)),*] };
}

/// With the name of the network that it belongs to.
type Of<T> = (&'static str, T);

/// One process of our program, and a watcher for its connections.
struct Running {
    child: Child,
    begun: Instant,
    /// What it printed, and when the line came.
    said: Arc<Mutex<Vec<(Duration, String)>>>,
    printing: JoinHandle<()>,
    failing: JoinHandle<String>,
    ended: Arc<AtomicBool>,
    watching: JoinHandle<Seen>,
}

struct Ended {
    worked: bool,
    begun: Instant,
    end: Instant,
    said: Vec<(Duration, String)>,
    error: String,
    seen: Seen,
}

impl Running {
    fn start(arguments: &[OsString]) -> Self {
        let begun = Instant::now();
        let mut child = Command::new(env!("CARGO_BIN_EXE_private-mailbox-test"))
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let said = Arc::new(Mutex::new(Vec::new()));
        let (lines, record) = (BufReader::new(child.stdout.take().unwrap()), said.clone());
        let printing = thread::spawn(move || {
            for line in lines.lines() {
                let line = (begun.elapsed(), line.unwrap());
                record.lock().unwrap().push(line);
            }
        });
        let mut errors = child.stderr.take().unwrap();
        let failing = thread::spawn(move || {
            let mut text = String::new();
            errors.read_to_string(&mut text).unwrap();
            text.trim().to_owned()
        });
        let (pid, ended) = (child.id(), Arc::new(AtomicBool::new(false)));
        let until = ended.clone();
        Self {
            child,
            begun,
            said,
            printing,
            failing,
            ended,
            watching: thread::spawn(move || watch(pid, &until)),
        }
    }

    /// Whether it got as far as this step, or ended before.
    fn reaches(&mut self, step: &str) -> bool {
        loop {
            let ended = self.child.try_wait().unwrap().is_some();
            let said = self.said.lock().unwrap();
            if said.iter().any(|(_, line)| line.ends_with(step)) {
                return true;
            }
            drop(said);
            if ended || self.begun.elapsed() > PROCESS_LIMIT {
                return false;
            }
            sleep(Duration::from_millis(20));
        }
    }

    /// Ends the wait that `--wait-before-send-for-test` asks for.
    fn go_on(&mut self) {
        let input = self.child.stdin.as_mut().unwrap();
        input.write_all(b"\n").unwrap();
    }

    /// Waits for the end of the process, and makes sure that it is really gone.
    fn end(mut self) -> Ended {
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            if self.begun.elapsed() > PROCESS_LIMIT {
                self.child.kill().unwrap();
            }
            sleep(Duration::from_millis(20));
        };
        let end = Instant::now();
        self.ended.store(true, Ordering::Relaxed);
        self.printing.join().unwrap();
        let pid = self.child.id().to_string();
        let listed = Command::new("ps").args(["-p", &pid]).output().unwrap();
        assert!(!listed.status.success(), "the process still runs");
        let said = self.said.lock().unwrap().clone();
        Ended {
            worked: status.success(),
            begun: self.begun,
            end,
            said,
            error: self.failing.join().unwrap(),
            seen: self.watching.join().unwrap(),
        }
    }
}

fn run(arguments: &[OsString]) -> Ended {
    Running::start(arguments).end()
}

impl Ended {
    fn says(&self, text: &str) -> bool {
        self.said.iter().any(|(_, line)| line.contains(text))
    }

    /// The steps, as the program names them, and its own seconds for each.
    fn steps(&self) -> Vec<(String, f64)> {
        let step = |line: &str| {
            let (seconds, name) = line.split_once(" s  ")?;
            Some((name.to_owned(), seconds.trim().parse().ok()?))
        };
        self.said
            .iter()
            .filter_map(|(_, line)| step(line))
            .collect()
    }

    fn all(&self) -> String {
        let said: Vec<_> = self.said.iter().map(|(_, line)| line.trim()).collect();
        format!("{} {}", said.join(" | "), self.error)
    }
}

/// What the watcher saw of one process. This is a check for mistakes, not a packet
/// capture: a connection that opens and ends between two samples is missed.
#[derive(Default)]
struct Seen {
    samples: usize,
    remote: BTreeSet<SocketAddr>,
    /// Sockets that are not a connection to somewhere, as `lsof` describes them.
    other: BTreeSet<String>,
}

fn watch(pid: u32, ended: &AtomicBool) -> Seen {
    let mut seen = Seen::default();
    while !ended.load(Ordering::Relaxed) {
        let begun = Instant::now();
        let pid = pid.to_string();
        let sockets = Command::new("lsof")
            .args(["-nP", "-a", "-p", &pid, "-i", "-Fn"])
            .output()
            .unwrap();
        seen.samples += 1;
        for name in String::from_utf8_lossy(&sockets.stdout).lines() {
            let Some(name) = name.strip_prefix('n') else {
                continue;
            };
            match name.split_once("->").map(|(_, remote)| remote.parse()) {
                Some(Ok(remote)) => drop(seen.remote.insert(remote)),
                _ => drop(seen.other.insert(name.to_owned())),
            }
        }
        sleep(SAMPLE_EVERY.saturating_sub(begun.elapsed()));
    }
    seen
}

impl Seen {
    /// Fails with counts only: the addresses are the entry relays of this computer.
    /// `tor` is the folder that Arti used.
    fn only_tor(&self, tor: &Path) -> Result<String, String> {
        let ours = [
            servers::smp_loopback().unwrap().address.port,
            servers::relay_loopback().unwrap().port,
        ];
        let to_us =
            |remote: &&SocketAddr| remote.ip().is_loopback() && ours.contains(&remote.port());
        let direct = self.remote.iter().filter(to_us).count();
        if direct > 0 {
            return Err(format!("{direct} of our servers reached without Tor"));
        }
        let relays = tor_relays(tor);
        let strange = self.remote.difference(&relays).count();
        let (samples, remote, other) = (self.samples, self.remote.len(), self.other.len());
        if strange > 0 || remote == 0 || other > 0 {
            return Err(format!(
                "of {remote} addresses, {strange} belong to no Tor relay; {other} other sockets"
            ));
        }
        Ok(format!(
            "{samples} samples, {remote} addresses, all of Tor relays"
        ))
    }
}

/// The addresses of all relays in the directory that Arti saved, and of the relays that are
/// built into Arti. A first start asks one of those, and some are not in the directory now.
fn tor_relays(tor: &Path) -> BTreeSet<SocketAddr> {
    let mut relays = BTreeSet::new();
    for relay in TorClientConfigBuilder::default()
        .tor_network()
        .fallback_caches()
    {
        relays.extend(relay.orports().iter());
    }
    for file in fs::read_dir(tor.join("cache/dir_blobs"))
        .into_iter()
        .flatten()
    {
        for line in fs::read_to_string(file.unwrap().path()).unwrap().lines() {
            // "r" name, identity, date, time, address, port. "a" is a second address.
            let words: Vec<_> = line.split(' ').collect();
            let address = match words.as_slice() {
                ["r", _, _, _, _, host, port, ..] => format!("{host}:{port}"),
                ["a", address] => (*address).to_owned(),
                _ => continue,
            };
            relays.extend(address.parse::<SocketAddr>());
        }
    }
    relays
}

/// Two people. The visitor's folder has only what is public.
struct People {
    owner: PathBuf,
    visitor: PathBuf,
    sent: Vec<u8>,
}

impl People {
    /// Makes both mailboxes. `more` goes to every command. The same locked message is
    /// for both networks, so both mailboxes belong to one reader.
    fn meet(name: &str, more: &[OsString]) -> Result<(Self, [Of<Ended>; 2]), String> {
        let folder = new_folder(name);
        let (owner, visitor) = (folder.join("owner"), folder.join("visitor"));
        fs::create_dir(&visitor).unwrap();
        // One after the other: the first one also makes the reader's key.
        let made = ["nostr", "simplex"].map(|network| {
            let made = run(&[arguments!["new-mailbox", network, &owner], more].concat());
            (network, made)
        });
        for (network, made) in &made {
            if !made.worked {
                return Err(format!("new-mailbox {network}: {}", made.all()));
            }
            let card = format!("{network}.card");
            fs::copy(owner.join(&card), visitor.join(&card)).unwrap();
        }
        let reader = fs::read(owner.join("reader.public")).unwrap();
        let reader = ReaderPublicKey::from_bytes(&reader).unwrap();
        let sent = lock(&reader, TEXT.as_bytes()).unwrap().as_bytes().to_vec();
        assert_eq!(sent.len(), OBJECT_BYTES);
        fs::write(visitor.join("message"), &sent).unwrap();
        let people = Self {
            owner,
            visitor,
            sent,
        };
        Ok((people, made))
    }

    /// `tor` names an empty folder of the visitor.
    fn drop(&self, network: &str, tor: &str) -> Vec<OsString> {
        let card = self.visitor.join(format!("{network}.card"));
        let message = self.visitor.join("message");
        arguments!["drop", network, card, message, self.visitor.join(tor)].to_vec()
    }

    fn collect(&self, network: &str) -> Vec<OsString> {
        arguments!["collect", network, &self.owner].to_vec()
    }

    /// Nobody can read the owner's folder while `task` runs, so it cannot use a secret.
    fn without_the_owner<T>(&self, task: impl FnOnce() -> T) -> T {
        let mode = |mode| fs::set_permissions(&self.owner, fs::Permissions::from_mode(mode));
        mode(0o000).unwrap();
        let result = catch_unwind(AssertUnwindSafe(task));
        mode(0o700).unwrap();
        result.unwrap_or_else(|panic| resume_unwind(panic))
    }

    /// The messages that the owner has from this network, byte for byte.
    fn received(&self, network: &str) -> Vec<Vec<u8>> {
        let ours = |name: &str| name.starts_with(network) && name.ends_with(".object");
        fs::read_dir(&self.owner)
            .unwrap()
            .map(|file| file.unwrap().path())
            .filter(|file| ours(file.file_name().unwrap().to_str().unwrap()))
            .map(|file| fs::read(file).unwrap())
            .collect()
    }

    /// The owner has the one message, with the same bytes and the same text.
    fn has_the_message(&self, network: &str, collect: &Ended) -> Result<(), String> {
        let text = format!("text: {TEXT:?}");
        let texts = collect.said.iter().filter(|(_, line)| *line == text);
        let (texts, received) = (texts.count(), self.received(network));
        (collect.worked && texts == 1 && received == std::slice::from_ref(&self.sent))
            .then_some(())
            .ok_or_else(|| format!("{} files, {}", received.len(), collect.all()))
    }
}

/// Runs one process for each network, side by side.
fn both(command: impl Fn(&'static str) -> Vec<OsString>) -> [Of<Ended>; 2] {
    end_both(NETWORKS.map(|network| (network, Running::start(&command(network)))))
}

/// Each has its own thread, so that both ends are seen at the right moment.
fn end_both(running: [Of<Running>; 2]) -> [Of<Ended>; 2] {
    running
        .map(|(network, running)| (network, thread::spawn(|| running.end())))
        .map(|(network, ended)| (network, ended.join().unwrap()))
}

fn mode(file: &Path) -> u32 {
    fs::metadata(file).unwrap().permissions().mode() & 0o777
}

/// The whole way on this computer, without Tor.
#[test]
fn the_commands_work_on_this_computer() {
    let _turn = turn();
    let loopback = arguments![LOOPBACK];
    let (people, made) = People::meet("commands", loopback).unwrap();
    assert!(made[0].1.says("Tor was not started"));
    for secret in ["reader", "simplex.mailbox", "nostr.mailbox"] {
        assert_eq!(mode(&people.owner.join(format!("{secret}.secret"))), 0o600);
    }
    assert_eq!(mode(&people.owner), 0o700);

    // A second mailbox would take the place of the first, and lose its key.
    for network in NETWORKS {
        let arguments = arguments!["new-mailbox", network, &people.owner, LOOPBACK];
        let again = run(arguments);
        assert!(!again.worked && again.error.contains("already has"));
    }

    let left = people.without_the_owner(|| {
        both(|network| [&people.drop(network, network), loopback.as_slice()].concat())
    });
    for (network, left) in &left {
        assert!(left.worked && left.says("arrived"), "{}", left.all());
        // The folder is for one visit.
        fs::write(people.visitor.join(network).join("used"), "").unwrap();
        let again = run(&[&people.drop(network, network), loopback.as_slice()].concat());
        assert!(!again.worked && again.error.contains("must be empty"));
    }

    for (network, again) in [
        ("simplex", "is empty now"),
        ("nostr", "received again, and saved before"),
    ] {
        let collect = [&people.collect(network), loopback.as_slice()].concat();
        people.has_the_message(network, &run(&collect)).unwrap();
        let second = run(&collect);
        assert!(second.worked && second.says(again), "{}", second.all());
        assert_eq!(people.received(network).len(), 1);
    }
}

/// The server deletes a message when it is confirmed. So nothing may be confirmed that
/// is not saved, and a message that was saved before a crash may come twice.
#[test]
fn a_message_is_saved_before_it_is_confirmed() {
    let _turn = turn();
    let loopback = arguments![LOOPBACK];
    let (people, _) = People::meet("saving", loopback).unwrap();
    let leave = || run(&[&people.drop("simplex", "tor"), loopback.as_slice()].concat());
    let collect = || run(&[&people.collect("simplex"), loopback.as_slice()].concat());
    assert!(leave().worked);

    // Nothing can be saved in here now.
    let mode = |mode| fs::set_permissions(&people.owner, fs::Permissions::from_mode(mode));
    mode(0o500).unwrap();
    let failed = collect();
    mode(0o700).unwrap();
    assert!(!failed.worked && !failed.says("confirmed"));
    assert!(failed.error.contains("it stays there"));
    assert!(people.received("simplex").is_empty());
    people.has_the_message("simplex", &collect()).unwrap();

    // As after a crash between the two, or if the visitor sent it twice: the file is
    // there, and the server has the same message.
    assert!(leave().worked);
    let after = collect();
    assert!(after.says("received again, and saved before") && after.says("confirmed"));
    people.has_the_message("simplex", &after).unwrap();
    assert!(!collect().says("received"));
}

/// Anyone with the card can leave junk. The message behind it still arrives.
#[test]
fn junk_does_not_stop_the_owner() {
    let _turn = turn();
    let loopback = arguments![LOOPBACK];
    let (people, _) = People::meet("junk", loopback).unwrap();
    let card = fs::read(people.visitor.join("simplex.card")).unwrap();
    let card = SmpDropOff::from_bytes(&card).unwrap();
    let junk = async {
        let mut visitor = SmpConnection::connect(&Way::Loopback, &card.server)
            .await
            .unwrap();
        let answer = visitor.ask_for_test(&card.sender_id, None, b"SEND F junk");
        assert_eq!(answer.await.unwrap(), b"OK");
    };
    Runtime::new().unwrap().block_on(junk);
    // And one that has the right form, for another reader.
    fs::write(people.visitor.join("message"), [7; OBJECT_BYTES]).unwrap();
    assert!(run(&[&people.drop("simplex", "a"), loopback.as_slice()].concat()).worked);
    fs::write(people.visitor.join("message"), &people.sent).unwrap();
    assert!(run(&[&people.drop("simplex", "b"), loopback.as_slice()].concat()).worked);

    let collect = run(&[&people.collect("simplex"), loopback.as_slice()].concat());
    assert!(collect.worked, "{}", collect.all());
    assert!(collect.says("skipped and deleted"));
    assert!(collect.says("not a message for this reader"));
    assert!(collect.says(&format!("text: {TEXT:?}")));
    assert_eq!(people.received("simplex").len(), 2);
}

/// What a relay that we play says to the first message on a connection. With `None` it
/// ends the connection.
type Answer = fn(&Value) -> Option<Value>;

/// Plays a relay for one connection after another, and gives what it heard.
fn fake_relay(answers: [Answer; 2]) -> (Address, JoinHandle<Vec<Value>>) {
    let runtime = Runtime::new().unwrap();
    let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let relay = Address {
        host: "127.0.0.1".to_owned(),
        port: listener.local_addr().unwrap().port(),
    };
    let play = async move {
        let mut heard = Vec::new();
        for answer in answers {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = accept_async(stream).await.unwrap();
            let message = socket.next().await.unwrap().unwrap();
            let message = serde_json::from_str(message.to_text().unwrap()).unwrap();
            if let Some(answer) = answer(&message) {
                let answer = Message::text(answer.to_string());
                socket.send(answer).await.unwrap();
                while let Some(Ok(_)) = socket.next().await {}
            }
            heard.push(message);
        }
        heard
    };
    (relay, thread::spawn(move || runtime.block_on(play)))
}

/// The first answer gets lost, so the program asks again. Then the relay says "empty" and
/// has never asked who we are. A person must see that this is not the same as empty.
#[test]
fn an_empty_answer_without_a_login_is_doubted() {
    let loopback = arguments![LOOPBACK];
    let (relay, playing) = fake_relay([|_| None, |asked| Some(json!(["EOSE", asked[1]]))]);
    let owner = new_folder("no-login").join("owner");
    assert!(run(arguments!["new-mailbox", "nostr", &owner, LOOPBACK]).worked);
    let mailbox = RelayMailbox::new(relay, servers::relay_login().unwrap());
    let saved = mailbox.to_bytes().unwrap();
    fs::write(owner.join("nostr.mailbox.secret"), saved).unwrap();

    let collect = run(&[arguments!["collect", "nostr", &owner], loopback.as_slice()].concat());
    assert!(collect.worked, "{}", collect.all());
    assert!(collect.says("asking once more"));
    assert!(collect.says("NOT SURE that this was all: the relay gave 0"));
    assert_eq!(playing.join().unwrap().len(), 2);
}

/// The first answer gets lost, so the very same message goes again. Only a "yes" to that
/// ends the doubt. After a "no", the first one can still be there.
#[test]
fn a_second_try_is_the_same_message_and_a_no_proves_nothing() {
    let yes: Answer = |sent| Some(json!(["OK", sent[1]["id"], true, ""]));
    let no: Answer = |sent| Some(json!(["OK", sent[1]["id"], false, "blocked: no"]));
    for (name, second, arrived) in [
        ("yes", yes, true),
        ("no", no, false),
        ("lost", |_| None, false),
    ] {
        let (relay, playing) = fake_relay([|_| None, second]);
        let folder = new_folder("second-try").join(name);
        fs::create_dir(&folder).unwrap();
        let card = RelayMailbox::new(relay, servers::relay_login().unwrap()).drop_off();
        fs::write(folder.join("card"), card.to_bytes().unwrap()).unwrap();
        fs::write(folder.join("message"), [7; OBJECT_BYTES]).unwrap();
        let (card, message) = (folder.join("card"), folder.join("message"));
        let tor = folder.join("tor");
        let left = run(arguments!["drop", "nostr", card, message, tor, LOOPBACK]);
        assert!(left.says("once more"));
        assert_eq!(
            (left.worked, left.says("arrived")),
            (arrived, arrived),
            "{name}"
        );
        if !arrived {
            assert_eq!(left.error, "the message may not have arrived", "{name}");
        }
        let heard = playing.join().unwrap();
        assert_eq!(heard[0], heard[1], "{name}");
    }
}

/// Keys belong in `target/`, which Git ignores.
#[test]
fn keys_stay_in_the_target_folder() {
    let outside = env!("CARGO_MANIFEST_DIR");
    for folder in [
        format!("{outside}/keys"),
        format!("{outside}/target/../keys"),
    ] {
        for network in NETWORKS {
            let made = run(arguments!["new-mailbox", network, &folder, LOOPBACK]);
            assert!(!made.worked && made.error.contains("must be in"));
            assert!(!Path::new(&folder).exists());
        }
    }
}

#[test]
fn limits_are_measured() {
    let _turn = turn();
    let limits = run(arguments!["limits"]);
    assert!(limits.worked, "{}", limits.all());
    for line in [
        "SimpleX server: takes a body of 16048 bytes.",
        "message in that: 15957 bytes. Ours has 15000, in a body of 15992.",
        "One byte more: the server refused: \"LARGE_MSG\".",
        "Nostr relay: takes a WebSocket message of 131072 bytes",
        "message in that: 61440 bytes. Ours has 15000, in 27851.",
        "the notice \"message too large (131073 > 131072)\"",
    ] {
        assert!(limits.says(line), "{line}\n{}", limits.all());
    }
}

/// Without this, a watcher that sees nothing would look like a good result.
#[test]
fn the_watcher_sees_a_connection_without_tor() {
    let _turn = turn();
    prove_the_watcher();
}

/// With invented addresses. The real directory is in the folder of a Tor client.
#[test]
fn the_watcher_accepts_only_relays_of_the_saved_directory() {
    let tor = new_folder("directory");
    fs::create_dir_all(tor.join("cache/dir_blobs")).unwrap();
    let directory = "network-status-version 3 microdesc\n\
        r invented AAAA 2038-01-01 00:00:00 192.0.2.1 9001 0\n\
        a [2001:db8::1]:9001\n";
    fs::write(tor.join("cache/dir_blobs/con_microdesc"), directory).unwrap();
    let verdict = |remote: &[&str], other: &[&str]| {
        let seen = Seen {
            samples: 1,
            remote: remote
                .iter()
                .map(|remote| remote.parse().unwrap())
                .collect(),
            other: other.iter().map(|&other| other.to_owned()).collect(),
        };
        seen.only_tor(&tor).is_ok()
    };
    let relays = ["192.0.2.1:9001", "[2001:db8::1]:9001"];
    assert!(verdict(&relays, &[]));
    // Without a directory, only the relays that are built into Arti.
    assert!(tor_relays(Path::new("nowhere")).len() > 100);
    assert!(!verdict(&[], &[]));
    assert!(!verdict(&relays, &["127.0.0.1:5000"]));
    for strange in ["192.0.2.1:9002", "192.0.2.2:9001", "127.0.0.1:9001"] {
        assert!(!verdict(&[relays[0], strange], &[]));
    }
}

fn prove_the_watcher() {
    let loopback = arguments![LOOPBACK];
    let (people, made) = People::meet("watcher", loopback).unwrap();
    // This one never connects, so it cannot pass either.
    assert!(made[0].1.seen.only_tor(&people.owner).is_err());
    for network in NETWORKS {
        let more = arguments![LOOPBACK, WAIT];
        let mut visitor =
            Running::start(&[&people.drop(network, network), more.as_slice()].concat());
        assert!(visitor.reaches("connected"));
        sleep(3 * SAMPLE_EVERY);
        visitor.go_on();
        let visitor = visitor.end();
        assert!(visitor.worked, "{}", visitor.all());
        let verdict = visitor.seen.only_tor(&people.visitor.join(network));
        assert_eq!(
            verdict,
            Err("1 of our servers reached without Tor".to_owned())
        );
    }
}

/// How long each step took, over all runs.
#[derive(Default)]
struct Times(BTreeMap<(usize, &'static str, usize, String), Vec<[f64; 2]>>);

impl Times {
    const COMMANDS: [&str; 4] = ["new-mailbox", "drop", "collect", "collect again"];

    /// Also prints everything that the program said, so that nothing is hidden.
    #[allow(clippy::print_stdout)]
    fn add(&mut self, run: usize, network: &'static str, command: usize, ended: &Ended) {
        println!("run {run}, {network}, {}:", Self::COMMANDS[command]);
        for line in ended.said.iter().map(|(_, line)| line) {
            println!("    {line}");
        }
        println!("    {}", ended.error);
        let mut steps = ended.steps();
        let whole = (ended.end - ended.begun).as_secs_f64();
        steps.push(("process ended".to_owned(), whole));
        let mut before = 0.0;
        for (place, (step, at)) in steps.into_iter().enumerate() {
            let step = step.split(':').next().unwrap().to_owned();
            let times = self.0.entry((command, network, place, step)).or_default();
            times.push([at - before, at]);
            before = at;
        }
    }

    #[allow(clippy::print_stdout)]
    fn print(&self) {
        println!("Seconds: middle and slowest for the step alone, then since the start");
        for ((command, network, _, step), times) in &self.0 {
            let [alone, since] = [0, 1].map(|which| {
                let mut times: Vec<_> = times.iter().map(|time| time[which]).collect();
                times.sort_by(f64::total_cmp);
                let (middle, slowest) = (times[times.len() / 2], times[times.len() - 1]);
                format!("{middle:6.1} {slowest:6.1}")
            });
            let (command, count) = (Self::COMMANDS[*command], times.len());
            println!("{command:13} {network:7} {alone} | {since} | {count} runs | {step}");
        }
    }
}

/// Gives what the watcher saw, or what is wrong. It saves the addresses in `target/` and
/// prints none: they are the entry relays of this computer.
fn watched(what: &str, ended: &Ended, tor: &Path) -> Result<String, String> {
    let place = Path::new(env!("CARGO_TARGET_TMPDIR")).join("offline/addresses.txt");
    let mut file = fs::File::options()
        .create(true)
        .append(true)
        .open(place)
        .unwrap();
    writeln!(file, "{what}: {:?}", ended.seen.remote).unwrap();
    ended.seen.only_tor(tor)
}

/// The main test. The two people are never there at the same time.
#[test]
#[ignore = "needs servers/up.sh and the public Tor network, and takes about 10 minutes"]
#[allow(clippy::print_stdout)]
fn a_message_waits_for_somebody_who_is_offline() {
    let _turn = turn();
    prove_the_watcher();
    let (mut times, mut problems) = (Times::default(), Vec::new());
    for run in 1..=RUNS {
        let before = problems.len();
        one_visit(run, &mut times, &mut problems);
        println!("run {run}: {} problems", problems.len() - before);
    }
    times.print();
    assert!(problems.is_empty(), "{problems:#?}");
}

/// Goes on after a problem as far as it can, so that every run is complete in the list.
#[allow(clippy::print_stdout)]
fn one_visit(run: usize, times: &mut Times, problems: &mut Vec<String>) {
    let mut note = |what: &str, network: &str, result: Result<String, String>| match result {
        Ok(good) => println!("    {network}, {what}: {good}"),
        Err(bad) => problems.push(format!("run {run}, {network}, {what}: {bad}")),
    };
    let (people, made) = match People::meet(&format!("run-{run}"), &[]) {
        Ok(met) => met,
        Err(error) => return note("mailboxes", "both", Err(error)),
    };
    for (network, made) in &made {
        times.add(run, network, 0, made);
    }
    let [(_, nostr), (_, simplex)] = &made;
    let silent = nostr.seen.remote.is_empty() && nostr.seen.other.is_empty();
    let silent = silent.then(|| "no connection".to_owned());
    note(
        "connections of new-mailbox",
        "nostr",
        silent.ok_or("it connected".to_owned()),
    );
    let folder = people.owner.join("simplex.tor");
    let seen = watched(&format!("run {run}, new-mailbox"), simplex, &folder);
    note("connections of new-mailbox", "simplex", seen);

    let tor = |network| format!("{network}.tor");
    let left = people.without_the_owner(|| both(|network| people.drop(network, &tor(network))));
    for (network, left) in &left {
        assert!(made.iter().all(|(_, made)| made.end <= left.begun));
        times.add(run, network, 1, left);
        let arrived = left.worked && left.says("arrived");
        note("drop", network, arrived.then(String::new).ok_or(left.all()));
        let folder = people.visitor.join(tor(network));
        let seen = watched(&format!("run {run}, {network}, drop"), left, &folder);
        note("connections of drop", network, seen);
    }

    // Every process is gone now. `end` has checked that.
    sleep(NOBODY_THERE);
    let gone = left.iter().map(|(_, left)| left.end).max().unwrap();
    for (command, name) in [(2, "collect"), (3, "collect again")] {
        let collected = both(|network| people.collect(network));
        for (network, collected) in &collected {
            assert!(collected.begun - gone >= NOBODY_THERE);
            times.add(run, network, command, collected);
            let folder = people.owner.join(tor(network));
            let seen = watched(&format!("run {run}, {network}, {name}"), collected, &folder);
            note(&format!("connections of {name}"), network, seen);
            // SimpleX deletes what was confirmed. A relay gives it again.
            let again = match *network {
                "simplex" => collected.worked && !collected.says("received"),
                _ => collected.says("received again, and saved before"),
            };
            let result = match command {
                2 => people.has_the_message(network, collected),
                _ => again.then_some(()).ok_or_else(|| collected.all()),
            };
            note(name, network, result.map(|()| "as expected".to_owned()));
        }
    }
    // They name the entry relays of this computer.
    for network in NETWORKS {
        let _ = fs::remove_dir_all(people.owner.join(tor(network)));
        let _ = fs::remove_dir_all(people.visitor.join(tor(network)));
    }
}

/// Runs Docker Compose on our own project and nothing else.
fn compose(arguments: &[&str]) -> String {
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/servers/compose.yaml");
    let result = Command::new("docker")
        .args(["compose", "--project-name", "session-chat-mailbox-test"])
        .args(["--file", file])
        .args(arguments)
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&result.stderr).into_owned();
    assert!(result.status.success(), "{arguments:?}: {error}");
    String::from_utf8(result.stdout).unwrap()
}

fn tor_runs() -> bool {
    let running = compose(&["ps", "--services", "--status", "running"]);
    running.lines().any(|service| service == "tor")
}

/// Our servers lose Tor after the visitor has connected and before the message goes.
#[test]
#[ignore = "stops the Tor container for some minutes, and uses the public Tor network"]
#[allow(clippy::print_stdout)]
fn a_server_that_vanishes_is_never_called_arrived() {
    let _turn = turn();
    let (people, _) = People::meet("vanishes", &[]).unwrap();
    let result = catch_unwind(AssertUnwindSafe(|| leave_while_tor_stops(&people)));

    // Also after a failure above. Collecting shows that both addresses answer again, and
    // what has arrived.
    compose(&["start", "tor"]);
    let started = Instant::now();
    let collected = loop {
        let collected = both(|network| people.collect(network));
        for (network, collected) in &collected {
            let after = started.elapsed().as_secs();
            println!(
                "{network}, {after} s after Tor started: {}",
                collected.all()
            );
        }
        if collected.iter().all(|(_, collected)| collected.worked) {
            break collected;
        }
        assert!(started.elapsed() < PROCESS_LIMIT, "Tor does not work again");
    };
    for name in ["smp", "relay"] {
        let place = format!("/var/lib/tor/{name}/hostname");
        let now = compose(&["exec", "-T", "tor", "cat", &place]);
        let known = servers::read(&format!("{name}_onion")).unwrap();
        assert_eq!(now.trim(), known, "the onion address changed");
    }
    result.unwrap_or_else(|panic| resume_unwind(panic));
    for (network, collected) in &collected {
        // The connection was gone before the message went.
        assert!(
            !collected.says("received"),
            "{network}: {}",
            collected.all()
        );
    }
}

#[allow(clippy::print_stdout)]
fn leave_while_tor_stops(people: &People) {
    let mut visitors = NETWORKS.map(|network| {
        let command = [people.drop(network, network), arguments![WAIT].to_vec()].concat();
        (network, Running::start(&command))
    });
    for (network, visitor) in &mut visitors {
        assert!(visitor.reaches("connected"), "{network} did not connect");
    }
    compose(&["stop", "tor"]);
    assert!(!tor_runs());
    let stopped = Instant::now();
    for (_, visitor) in &mut visitors {
        visitor.go_on();
    }
    for (network, visitor) in end_both(visitors) {
        let took = (visitor.end - stopped).as_secs_f64();
        println!("{network}, {took:.1} s after the stop: {}", visitor.all());
        assert!(!visitor.worked && !visitor.says("arrived"));
        assert_eq!(visitor.error, "the message may not have arrived");
        let folder = people.visitor.join(network);
        println!("    {}", watched(network, &visitor, &folder).unwrap());
    }

    // Somebody who comes only now.
    let late = run(&people.drop("simplex", "late"));
    let took = (late.end - late.begun).as_secs_f64();
    println!("a new visitor, {took:.1} s: {}", late.all());
    assert!(!late.worked && !late.says("arrived"));
    assert!(late.error.contains("there is no connection to the server"));
    let folder = people.visitor.join("late");
    println!("    {}", watched("late", &late, &folder).unwrap());
    assert!(!tor_runs());
}

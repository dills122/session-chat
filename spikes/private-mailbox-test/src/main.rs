//! Commands for the test. `README.md` explains each one.
#![allow(clippy::print_stderr, clippy::print_stdout)]

mod timing;

use private_mailbox_test::{
    TestError,
    object::{LockedObject, OBJECT_BYTES, ReaderSecretKey, unlock},
    path::Path,
    relay::{Prepared, RelayConnection, RelayDropOff, RelayMailbox},
    servers,
    smp::{SmpConnection, SmpDropOff, SmpMailbox, wire},
};
use sha2::{Digest, Sha256};
use std::{
    env,
    error::Error,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{self, Component, PathBuf},
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::Instant;

/// For Tor to start.
const START_LIMIT: Duration = Duration::from_secs(60);
/// Everything secret stays in here. Git ignores it.
const TARGET: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/target");
const USAGE: &str = "usage: private-mailbox-test <command>
  new-mailbox simplex|nostr <owner folder>
  drop simplex|nostr <card> <locked message> <empty folder for Tor>
  collect simplex|nostr <owner folder>
  limits
  tor-time
  tor-open";

type Outcome = Result<(), Box<dyn Error>>;

#[tokio::main]
async fn main() -> ExitCode {
    let begun = Instant::now();
    let mut arguments: Vec<_> = env::args().skip(1).collect();
    let run = Run {
        begun,
        loopback: test_flag(&mut arguments, "--loopback-for-test"),
        wait: test_flag(&mut arguments, "--wait-before-send-for-test"),
    };
    let arguments: Vec<_> = arguments.iter().map(String::as_str).collect();
    let result = match arguments.as_slice() {
        ["new-mailbox", "simplex", folder] => new_simplex_mailbox(&run, folder).await,
        ["new-mailbox", "nostr", folder] => new_nostr_mailbox(&run, folder),
        ["drop", network @ ("simplex" | "nostr"), card, message, tor] => {
            leave(&run, network, card, message, tor).await
        }
        ["collect", "simplex", folder] => collect_simplex(&run, folder).await,
        ["collect", "nostr", folder] => collect_nostr(&run, folder).await,
        ["limits"] => limits().await,
        ["tor-time"] => timing::tor_time().await,
        ["tor-open"] => timing::tor_open().await,
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// Takes a flag that only the program built by `cargo test` knows. For any other, it stays
/// an argument that no command has.
fn test_flag(arguments: &mut Vec<String>, flag: &str) -> bool {
    let before = arguments.len();
    arguments.retain(|argument| !cfg!(feature = "test-commands") || argument != flag);
    arguments.len() < before
}

struct Run {
    begun: Instant,
    /// Use this computer and not Tor. Never a second choice after Tor.
    loopback: bool,
    /// Wait for a line of input between "connected" and the message.
    wait: bool,
}

impl Run {
    /// Prints the seconds since the program started, and what is done now.
    fn step(&self, what: &str) {
        println!("{:7.2} s  {what}", self.begun.elapsed().as_secs_f64());
    }

    async fn path(&self, tor: &path::Path) -> Result<Path, TestError> {
        if self.loopback {
            return Ok(Path::Loopback);
        }
        let path = Path::tor(tor, START_LIMIT).await?;
        self.step("Tor ready");
        Ok(path)
    }

    fn connected(&self) -> Result<(), TestError> {
        self.step("connected");
        if self.wait && !matches!(io::stdin().read_line(&mut String::new()), Ok(1..)) {
            return Err(TestError::Protocol("the test went away"));
        }
        Ok(())
    }
}

/// The folder of one person, who can have a mailbox on each network. It holds their keys.
struct Owner {
    folder: PathBuf,
    network: &'static str,
}

impl Owner {
    fn new(folder: &str, network: &'static str) -> Result<Self, Box<dyn Error>> {
        let folder = path::absolute(folder)?;
        let up = folder.components().any(|part| part == Component::ParentDir);
        if up || !folder.starts_with(TARGET) {
            return Err(format!("the owner's folder holds keys, so it must be in {TARGET}").into());
        }
        Ok(Self { folder, network })
    }

    fn file(&self, ending: &str) -> PathBuf {
        self.folder.join(format!("{}{ending}", self.network))
    }

    /// Before anything is sent, so that no mailbox is made that nobody can keep.
    fn prepare(&self) -> Outcome {
        private_folder(&self.folder)?;
        if self.file(".mailbox.secret").exists() {
            return Err(format!("this folder already has a {} mailbox", self.network).into());
        }
        let secret = self.folder.join("reader.secret");
        if !secret.exists() {
            let reader = ReaderSecretKey::generate();
            fs::write(
                self.folder.join("reader.public"),
                reader.public().to_bytes(),
            )?;
            save_new(&secret, reader.to_bytes().as_slice())?;
        }
        Ok(())
    }

    fn save_mailbox(&self, secret: &[u8], card: &[u8]) -> Outcome {
        save_new(&self.file(".mailbox.secret"), secret)?;
        fs::write(self.file(".card"), card)?;
        Ok(())
    }

    /// Saves a message, and only then says so. The file is complete or not there, also
    /// after a crash.
    ///
    /// Its name comes from the content. So the same message again changes nothing, and a
    /// server cannot replace one message with another by giving both the same ID.
    fn keep(&self, run: &Run, object: &LockedObject) -> Outcome {
        let hash = Sha256::digest(object.as_bytes());
        let name: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
        let place = self.file(&format!("-{name}.object"));
        if place.exists() {
            run.step("received again, and saved before");
        } else {
            let part = place.with_extension("part");
            let _ = fs::remove_file(&part);
            save_new(&part, object.as_bytes())
                .and_then(|()| fs::rename(&part, &place))
                .and_then(|()| File::open(&self.folder)?.sync_all())
                .map_err(|error| format!("cannot save a message, so it stays there: {error}"))?;
            run.step("received and saved");
        }
        let reader = ReaderSecretKey::from_bytes(&read(&self.folder.join("reader.secret"))?)?;
        // Escaped, because a stranger chose the text.
        match unlock(&reader, object) {
            Ok(text) => println!("text: {:?}", String::from_utf8_lossy(&text)),
            Err(error) => println!("not a message for this reader: {error}"),
        }
        Ok(())
    }
}

fn private_folder(folder: &path::Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(folder)
}

/// Only its owner can read the file. It never replaces one.
fn save_new(place: &path::Path, bytes: &[u8]) -> io::Result<()> {
    let mut new = OpenOptions::new();
    let mut file = new.write(true).create_new(true).mode(0o600).open(place)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn read(place: &path::Path) -> Result<Vec<u8>, String> {
    fs::read(place).map_err(|error| format!("cannot read {}: {error}", place.display()))
}

async fn new_simplex_mailbox(run: &Run, folder: &str) -> Outcome {
    let owner = Owner::new(folder, "simplex")?;
    owner.prepare()?;
    // The mailbox keeps the address that it is made with.
    let server = if run.loopback {
        servers::smp_loopback()?
    } else {
        servers::smp_onion()?
    };
    let path = run.path(&owner.file(".tor")).await?;
    let mut connection = SmpConnection::connect(&path, &server).await?;
    run.connected()?;
    let (mailbox, card) = connection.create().await?;
    owner.save_mailbox(&mailbox.to_bytes()?, &card.to_bytes()?)?;
    run.step("mailbox made and saved");
    Ok(())
}

fn new_nostr_mailbox(run: &Run, folder: &str) -> Outcome {
    let owner = Owner::new(folder, "nostr")?;
    owner.prepare()?;
    let relay = if run.loopback {
        servers::relay_loopback()?
    } else {
        servers::relay_onion()?
    };
    let mailbox = RelayMailbox::new(relay, servers::relay_login()?);
    owner.save_mailbox(&mailbox.to_bytes()?, &mailbox.drop_off().to_bytes()?)?;
    run.step("mailbox made and saved");
    println!("A Nostr mailbox is only a key. So Tor was not started, and the relay was not told.");
    Ok(())
}

/// The visitor. It gets only what is public, and Tor starts as if for the first time.
async fn leave(run: &Run, network: &str, card: &str, message: &str, tor: &str) -> Outcome {
    let card = read(card.as_ref())?;
    let message = LockedObject::from_bytes(&read(message.as_ref())?)?;
    let tor = path::Path::new(tor);
    private_folder(tor)?;
    if fs::read_dir(tor)?.next().is_some() {
        return Err("the folder for Tor must be empty".into());
    }
    let result = if network == "simplex" {
        leave_simplex(run, &card, &message, tor).await
    } else {
        leave_nostr(run, &card, &message, tor).await
    };
    match result {
        Ok(()) => {
            run.step("arrived");
            println!("The server has the message. That does not mean that anyone has read it.");
            Ok(())
        }
        Err(TestError::Uncertain) => Err(TestError::Uncertain.into()),
        // By the rules of both clients, no other error comes after a message has left.
        Err(error) => Err(format!("nothing was left there: {error}").into()),
    }
}

async fn leave_simplex(
    run: &Run,
    card: &[u8],
    message: &LockedObject,
    tor: &path::Path,
) -> Result<(), TestError> {
    let to = SmpDropOff::from_bytes(card)?;
    let path = run.path(tor).await?;
    let mut connection = SmpConnection::connect(&path, &to.server).await?;
    run.connected()?;
    // No second try after "uncertain": it could leave a second message.
    connection.drop_off(&to, message).await
}

async fn leave_nostr(
    run: &Run,
    card: &[u8],
    message: &LockedObject,
    tor: &path::Path,
) -> Result<(), TestError> {
    let to = RelayDropOff::from_bytes(card)?;
    let message = Prepared::new(&to.mailbox, message, seconds_from_now(3600))?;
    let path = run.path(tor).await?;
    let mut connection = RelayConnection::connect(&path, &to.relay).await?;
    run.connected()?;
    let result = connection.send(&message).await;
    if result != Err(TestError::Uncertain) {
        return result;
    }
    // The relay keeps one copy of the very same message, so a second try is safe.
    run.step("uncertain, so the same message goes once more on a new connection");
    let again = async {
        let mut connection = RelayConnection::connect(&path, &to.relay).await?;
        connection.send(&message).await
    };
    // The first one may have arrived, so only a "yes" can end the doubt.
    again.await.map_err(|_| TestError::Uncertain)
}

async fn collect_simplex(run: &Run, folder: &str) -> Outcome {
    let owner = Owner::new(folder, "simplex")?;
    let mailbox = SmpMailbox::from_bytes(&read(&owner.file(".mailbox.secret"))?)?;
    let path = run.path(&owner.file(".tor")).await?;
    let mut connection = SmpConnection::connect(&path, &mailbox.server).await?;
    run.connected()?;
    let mut next = connection.collect(&mailbox).await;
    loop {
        next = match next {
            Ok(None) => break,
            Ok(Some(message)) => {
                // In this order. The server deletes a confirmed message, so a crash
                // between the two gives the message twice, and never loses it.
                owner.keep(run, &message.object)?;
                let next = connection.confirm(&mailbox, &message.id).await;
                if next.is_ok() || connection.has_refused() {
                    run.step("confirmed, and asked for the next");
                }
                next
            }
            // Anyone can write to this mailbox. Junk must not block what is behind it.
            Err(error) if connection.has_refused() => {
                println!("skipped and deleted: {error}");
                connection.skip_refused(&mailbox).await
            }
            Err(error) => return Err(error.into()),
        };
    }
    run.step("no more: the server says that the mailbox is empty now");
    Ok(())
}

async fn collect_nostr(run: &Run, folder: &str) -> Outcome {
    let owner = Owner::new(folder, "nostr")?;
    let mailbox = RelayMailbox::from_bytes(&read(&owner.file(".mailbox.secret"))?)?;
    let public = mailbox.keys.public_key();
    let path = run.path(&owner.file(".tor")).await?;
    let mut connection = RelayConnection::connect(&path, &mailbox.relay).await?;
    run.connected()?;
    let mut found = connection.collect(Some(&mailbox), &public).await;
    if matches!(found, Err(TestError::Closed)) {
        // Our relay leaves some questions without an answer.
        run.step("no answer, so asking once more on a new connection");
        connection = RelayConnection::connect(&path, &mailbox.relay).await?;
        found = connection.collect(Some(&mailbox), &public).await;
    }
    let found = found?;
    for (_, object) in &found {
        owner.keep(run, object)?;
    }
    if connection.ignored() > 0 {
        println!("ignored {} that we cannot use", connection.ignored());
    }
    if connection.logged_in() {
        run.step(&format!(
            "that was all: the relay gave {} to the owner of this mailbox",
            found.len()
        ));
        println!("The relay keeps them until they expire. We do not ask it to delete them,");
        println!("because everybody could see that request, and the mailbox key in it.");
    } else {
        run.step(&format!(
            "NOT SURE that this was all: the relay gave {} and never asked who we are",
            found.len()
        ));
        println!("Some relays show a mailbox only to its owner, and say \"empty\" to others.");
    }
    Ok(())
}

/// Finds the largest message that each of our servers takes, on this computer.
async fn limits() -> Outcome {
    let server = servers::smp_loopback()?;
    let mut owner = SmpConnection::connect(&Path::Loopback, &server).await?;
    let (mailbox, _) = owner.create().await?;
    let largest = largest(1, wire::BLOCK_BYTES, async |size| {
        match owner.drop_off_size(size).await {
            Ok(()) => Ok(true),
            // The server's "no", or ours if it does not fit in a block.
            Err(TestError::Refused(_) | TestError::Protocol(_)) => Ok(false),
            Err(error) => Err(error),
        }
    })
    .await;
    let over = match &largest {
        Ok(size) => owner.drop_off_size(size + 1).await.err(),
        Err(_) => None,
    };
    // Everything in it goes too. On a new connection, since that one may be gone.
    let mut owner = SmpConnection::connect(&Path::Loopback, &server).await?;
    owner.close_mailbox(&mailbox).await?;
    let (largest_body, over) = (largest?, over.ok_or("the server took one byte more")?);
    println!("SimpleX server: takes a body of {largest_body} bytes.");
    println!(
        "  Room for a locked message in that: {} bytes. Ours has {OBJECT_BYTES}, in a body of {}.",
        wire::room_in(largest_body),
        wire::DROP_OFF_BYTES
    );
    println!("  One byte more: {over}. The mailbox is deleted again.");
    relay_limits().await
}

async fn relay_limits() -> Outcome {
    let mailbox = RelayMailbox::new(servers::relay_loopback()?, servers::relay_login()?);
    // At least a minute, and rounded up to the full hour.
    let soon = seconds_from_now(60);
    let mut taken = 0;
    // `None` if the relay took it, or its notice. Our relay ends a connection that brings
    // too much. Its notice was lost in 2 of 300 messages of 1 MiB, and then the same
    // message goes again.
    let mut offer = async |message: Prepared| {
        for _ in 0..5 {
            let mut visitor = RelayConnection::connect(&Path::Loopback, &mailbox.relay).await?;
            match (visitor.send(&message).await, visitor.notice()) {
                (Ok(()), _) => {
                    taken += 1;
                    return Ok(None);
                }
                (Err(TestError::Uncertain), Some(notice)) => return Ok(Some(notice.to_owned())),
                (Err(TestError::Uncertain), None) => {}
                (Err(error), _) => return Err(error),
            }
        }
        Err(TestError::Uncertain)
    };
    let largest_text = largest(1000, 1 << 20, async |size| {
        let refused = offer(Prepared::of_size(&mailbox, size, soon)?).await?;
        Ok(refused.is_none())
    })
    .await?;
    let over = offer(Prepared::of_size(&mailbox, largest_text + 1, soon)?).await?;
    let over = over.ok_or("the relay took one byte more")?;
    let room = largest(OBJECT_BYTES, largest_text, async |size| {
        Ok(Prepared::around(&mailbox, size, soon)?.as_text().len() <= largest_text)
    })
    .await?;
    let full = Prepared::around(&mailbox, room, soon)?;
    let refused = offer(full).await?;
    let ours = Prepared::around(&mailbox, OBJECT_BYTES, soon)?
        .as_text()
        .len();

    // What the relay really has. None of it is a message of ours.
    let mut owner = RelayConnection::connect(&Path::Loopback, &mailbox.relay).await?;
    let found = owner
        .collect(Some(&mailbox), &mailbox.keys.public_key())
        .await?;
    if !found.is_empty() || owner.ignored() != taken || refused.is_some() {
        return Err("the relay does not have exactly what it took".into());
    }
    println!("Nostr relay: takes a WebSocket message of {largest_text} bytes, all of it counted.");
    println!(
        "  Room for a locked message in that: {room} bytes. Ours has {OBJECT_BYTES}, in {ours}."
    );
    println!("  One byte more: no answer to the message, but the notice {over:?}.");
    println!("  It did not arrive: the relay has the {taken} that it took, and no other.");
    println!("  They expire at the next full hour, in a mailbox that nobody has a card for.");
    Ok(())
}

/// The largest size that `takes` says yes to. `yes` must be taken, and `no` must not.
async fn largest(
    mut yes: usize,
    mut no: usize,
    mut takes: impl AsyncFnMut(usize) -> Result<bool, TestError>,
) -> Result<usize, TestError> {
    if !takes(yes).await? || takes(no).await? {
        return Err(TestError::Protocol("the limit is outside of our search"));
    }
    while no - yes > 1 {
        let middle = yes + (no - yes) / 2;
        if takes(middle).await? {
            yes = middle;
        } else {
            no = middle;
        }
    }
    Ok(yes)
}

fn seconds_from_now(seconds: u64) -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |now| now.as_secs()) + seconds
}

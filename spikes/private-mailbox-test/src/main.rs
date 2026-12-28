//! Commands for the test: `tor-time` and `tor-open`.
#![allow(clippy::print_stderr, clippy::print_stdout)]

use private_mailbox_test::{
    path::{ATTEMPT_LIMIT, Address, OPEN_LIMIT, Path},
    servers,
};
use std::{
    env,
    error::Error,
    fs,
    path::PathBuf,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::{task::JoinSet, time::Instant};

const START_LIMIT: Duration = Duration::from_secs(60);
const FIRST_STARTS: u32 = 3;
const LATER_STARTS: u32 = 5;
const OPENS: u32 = 40;
const OPENS_AT_ONCE: u32 = 4;
const RAN_OUT: &str = ", first attempt ran out of time";

#[tokio::main]
async fn main() -> ExitCode {
    let arguments: Vec<_> = env::args().skip(1).collect();
    let result = match arguments.as_slice() {
        [command] if command == "tor-time" => tor_time().await,
        [command] if command == "tor-open" => tor_open().await,
        _ => Err("usage: private-mailbox-test tor-time | tor-open".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// First starts each get a new, empty folder. Later starts share the folder of a
/// first start that worked.
async fn tor_time() -> Result<(), Box<dyn Error>> {
    let relay = relay()?;
    let folder = new_folder("tor-time")?;

    let mut failures = 0;
    let mut used = None;
    println!(
        "Seconds from the start of each run. Limits: {} for Tor to start, {} for a connection.\n\
         The connection time is the real measure. On a later start, \"ready\" only means that\n\
         the saved directory was loaded, without contacting anyone. Later starts run in this\n\
         same process.",
        START_LIMIT.as_secs(),
        OPEN_LIMIT.as_secs()
    );
    for number in 1..=FIRST_STARTS {
        let state = folder.join(number.to_string());
        fs::create_dir(&state)?;
        if start(&format!("first start {number}"), &state, &relay).await {
            used = Some(state);
        } else {
            failures += 1;
        }
    }
    if let Some(state) = used {
        for number in 1..=LATER_STARTS {
            if !start(&format!("later start {number}"), &state, &relay).await {
                failures += 1;
            }
        }
    } else {
        println!("No first start worked, so there was nothing to measure later starts with.");
    }
    fs::remove_dir_all(&folder)?;
    if failures > 0 {
        return Err(format!("{failures} starts failed").into());
    }
    Ok(())
}

/// Prints both times, or what failed and when.
async fn start(name: &str, state: &std::path::Path, relay: &Address) -> bool {
    let begun = Instant::now();
    let seconds = || format!("{:.1}", begun.elapsed().as_secs_f64());
    let path = match Path::tor(state, START_LIMIT).await {
        Ok(path) => path,
        Err(error) => {
            println!("{name}: FAILED at {}: {error}", seconds());
            return false;
        }
    };
    let ready = seconds();
    let opening = Instant::now();
    let result = path.open(relay).await;
    let note = if opening.elapsed() >= ATTEMPT_LIMIT {
        RAN_OUT
    } else {
        ""
    };
    match result {
        Ok(_) => {
            println!(
                "{name}: ready {ready}, first connection open {}{note}",
                seconds()
            );
            true
        }
        Err(error) => {
            println!(
                "{name}: ready {ready}, connection FAILED at {}{note}: {error}",
                seconds()
            );
            false
        }
    }
}

/// Opens many connections to our relay with one Tor client.
async fn tor_open() -> Result<(), Box<dyn Error>> {
    let relay = Arc::new(relay()?);
    let folder = new_folder("tor-open")?;
    let path = Arc::new(Path::tor(&folder, START_LIMIT).await?);
    println!("{OPENS} connections, {OPENS_AT_ONCE} at once. Seconds for each:");
    let started = Arc::new(AtomicU32::new(0));
    let mut lanes = JoinSet::new();
    for _ in 0..OPENS_AT_ONCE {
        let (path, relay, started) = (path.clone(), relay.clone(), started.clone());
        lanes.spawn(async move {
            let (mut ran_out, mut failed) = (0, 0);
            loop {
                let number = started.fetch_add(1, Ordering::Relaxed) + 1;
                if number > OPENS {
                    return (ran_out, failed);
                }
                let begun = Instant::now();
                let result = path.open(&relay).await;
                let took = begun.elapsed();
                let mut notes = String::new();
                if took >= ATTEMPT_LIMIT {
                    ran_out += 1;
                    notes += RAN_OUT;
                }
                if let Err(error) = result {
                    failed += 1;
                    notes += &format!(", FAILED: {error}");
                }
                println!("{number}: {:.1}{notes}", took.as_secs_f64());
            }
        });
    }
    let (mut ran_out, mut failed) = (0, 0);
    while let Some(lane) = lanes.join_next().await {
        let lane = lane?;
        ran_out += lane.0;
        failed += lane.1;
    }
    drop(path);
    fs::remove_dir_all(&folder)?;
    println!("{ran_out} first attempts ran out of time, {failed} connections failed.");
    if failed > 0 {
        return Err(format!("{failed} connections failed").into());
    }
    Ok(())
}

fn relay() -> Result<Address, Box<dyn Error>> {
    Ok(Address {
        host: servers::read("relay_onion")?,
        port: 80,
    })
}

/// A folder of its own for each run, so nothing else holds Arti's lock on it.
fn new_folder(command: &str) -> std::io::Result<PathBuf> {
    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(command)
        .join(std::process::id().to_string());
    fs::create_dir_all(&folder)?;
    Ok(folder)
}

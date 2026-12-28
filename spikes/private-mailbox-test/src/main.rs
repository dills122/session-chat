//! Commands for the test. Only `tor-time` exists so far.
#![allow(clippy::print_stderr, clippy::print_stdout)]

use private_mailbox_test::{
    path::{Address, Path},
    servers,
};
use std::{env, error::Error, fs, path::PathBuf, process::ExitCode, time::Duration};
use tokio::time::{Instant, timeout};

/// One limit for starting Tor and one for the first connection, for every start.
const LIMIT: Duration = Duration::from_secs(60);
const FIRST_STARTS: u32 = 3;
const LATER_STARTS: u32 = 5;

#[tokio::main]
async fn main() -> ExitCode {
    let arguments: Vec<_> = env::args().skip(1).collect();
    let result = match arguments.as_slice() {
        [command] if command == "tor-time" => tor_time().await,
        _ => Err("usage: private-mailbox-test tor-time".into()),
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
    let relay = Address {
        host: servers::read("relay_onion")?,
        port: 80,
    };
    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/tor-time")
        .join(std::process::id().to_string());
    fs::create_dir_all(&folder)?;

    let mut failures = 0;
    let mut used = None;
    println!("Seconds from the start of each run, with a limit of 60 for each step:");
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
    let path = match Path::tor(state, LIMIT).await {
        Ok(path) => path,
        Err(error) => {
            println!("{name}: FAILED at {}: {error}", seconds());
            return false;
        }
    };
    let ready = seconds();
    let failure = match timeout(LIMIT, path.open(relay)).await {
        Ok(Ok(_)) => {
            println!(
                "{name}: Tor ready {ready}, first connection open {}",
                seconds()
            );
            return true;
        }
        Ok(Err(error)) => error.to_string(),
        Err(_) => "no connection within the limit".to_owned(),
    };
    println!(
        "{name}: Tor ready {ready}, connection FAILED at {}: {failure}",
        seconds()
    );
    false
}

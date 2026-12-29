//! What a NIP-13 puzzle would cost a visitor and somebody who sends junk, and whether
//! our own relay asks for one when its setting is on. See `servers/puzzle.yaml`.
//!
//! The puzzle is an event whose ID, a SHA-256 hash, starts with enough zero bits. The
//! relay hashes the key, the date, the kind, the tags and last the content.

use nostr::types::Timestamp;
use private_mailbox_test::{
    object::LockedObject,
    path::{Address, Path},
    relay::{Prepared, RelayConnection, RelayMailbox},
    servers,
};
use sha2::{Digest, Sha256};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

/// The same as `min_pow_difficulty` in `servers/relay-puzzle.toml`.
const LEVEL: u32 = 16;
/// The content of one of our messages: 15,000 bytes in base64, in NIP-44, in base64.
const OUR_CONTENT: usize = 27_396;

fn zeros(hash: &[u8]) -> u32 {
    let whole = hash.iter().take_while(|byte| **byte == 0).count();
    let rest = hash.get(whole).map_or(0, |byte| byte.leading_zeros());
    u32::try_from(whole).unwrap() * 8 + rest
}

/// Not a wish but a finding: our relay takes a message without the puzzle although its
/// setting asks for one. If this fails after an update, the relay has learned it.
#[tokio::test]
#[ignore = "needs the relay in servers/puzzle.yaml"]
async fn our_relay_ignores_its_puzzle_setting() {
    let relay = Address {
        host: "127.0.0.1".to_owned(),
        port: 18_081,
    };
    let mailbox = RelayMailbox::new(relay.clone(), servers::relay_login().unwrap());
    let public = mailbox.keys.public_key();
    let object = LockedObject::from_bytes(&[1; 15_000]).unwrap();
    let expires = Timestamp::now().as_secs() + 3600;
    // By chance, one message in 65,536 solves the puzzle.
    let message = loop {
        let message = Prepared::new(&public, &object, expires).unwrap();
        if zeros(message.id().as_bytes()) < LEVEL {
            break message;
        }
    };
    let connect = || RelayConnection::connect(&Path::Loopback, &relay);
    connect().await.unwrap().send(&message).await.unwrap();
    let mut owner = connect().await.unwrap();
    let found = owner.collect(Some(&mailbox), &public).await.unwrap();
    assert_eq!(found.len(), 1);
}

/// Tries in one second on one processor core. `before` stays the same for each try, and
/// `after` comes behind the number that changes.
fn tries_each_second(before: &str, after: &str) -> f64 {
    let start = Sha256::new_with_prefix(before);
    let (clock, mut tries) = (Instant::now(), 0_u64);
    while clock.elapsed() < Duration::from_secs(4) {
        for _ in 0..200 {
            let hash = start
                .clone()
                .chain_update(tries.to_be_bytes())
                .chain_update(after)
                .finalize();
            black_box(zeros(&hash));
            tries += 1;
        }
    }
    tries as f64 / clock.elapsed().as_secs_f64()
}

/// Prints speeds. Build it with `--release`. It needs no relay.
#[test]
#[ignore = "a measurement, not a check"]
#[expect(clippy::print_stdout, reason = "the result of the measurement")]
fn what_the_puzzle_costs() {
    let key = "0".repeat(64);
    let tags = format!(r#"[["p","{key}"],["expiration","1798761600"],["nonce",""#);
    let head = format!(r#"[0,"{key}",1798758000,1059,{tags}"#);
    let content = "A".repeat(OUR_CONTENT);
    // NIP-13 puts the number in a tag, before the content. Each try hashes everything.
    let standard = tries_each_second(&head, &format!(r#"","16"]],"{content}"]"#));
    // The number at the very end. Each try hashes only the last block. Somebody who
    // sends junk can always do this, because nobody has to be able to open junk.
    let at_the_end = tries_each_second(&format!(r#"{head}","16"]],"{content}"#), r#""]"#);
    println!("number in a tag: {standard:.0} tries a second");
    println!("number at the end: {at_the_end:.0} tries a second");
    for level in [16, 18, 20, 22, 24, 26, 28, 30] {
        let tries = f64::from(level).exp2();
        println!(
            "level {level}: visitor {:.2} s with a tag, {:.3} s at the end",
            tries / standard,
            tries / at_the_end
        );
    }
}

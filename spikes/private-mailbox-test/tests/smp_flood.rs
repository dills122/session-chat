//! Can a small program beside a standard SimpleX server keep a public mailbox open
//! during a flood? Our own server, on this computer. Start it with `servers/up.sh`.
//!
//! The front desk reads the public mailbox all the time, throws junk away and passes the
//! rest on to a private mailbox that no stranger knows. Here it knows junk by its first
//! byte. A real one would check a puzzle. It cannot open a locked message.

use private_mailbox_test::{
    TestError,
    object::LockedObject,
    path::Path,
    servers,
    smp::{SmpConnection, SmpDropOff, SmpMailbox},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::time::{Instant, sleep};

const JUNK: u8 = 0xff;
const REAL: u8 = 1;
const ATTACKERS: usize = 8;
const VISITS: usize = 20;
/// How long one visitor goes on trying, and how long between two tries.
const PATIENCE: Duration = Duration::from_secs(10);
const PAUSE: Duration = Duration::from_millis(500);

fn object(byte: u8) -> LockedObject {
    LockedObject::from_bytes(&[byte; 15_000]).unwrap()
}

async fn connect() -> SmpConnection {
    let server = servers::smp_loopback().unwrap();
    SmpConnection::connect(&Path::Loopback, &server)
        .await
        .unwrap()
}

#[derive(Default)]
struct Counts {
    stop: AtomicBool,
    junk_taken: AtomicUsize,
    junk_refused: AtomicUsize,
    passed_on: AtomicUsize,
}

async fn attack(to: SmpDropOff, counts: Arc<Counts>) {
    let mut connection = connect().await;
    while !counts.stop.load(Relaxed) {
        match connection.drop_off(&to, &object(JUNK)).await {
            Ok(()) => counts.junk_taken.fetch_add(1, Relaxed),
            Err(TestError::Full | TestError::Refused(_)) => {
                counts.junk_refused.fetch_add(1, Relaxed)
            }
            Err(error) => panic!("{error:?}"),
        };
    }
}

async fn front_desk(from: SmpMailbox, to: SmpDropOff, counts: Arc<Counts>) {
    let (mut public, mut private) = (connect().await, connect().await);
    let mut next = public.collect(&from).await.unwrap();
    // After the flood it goes on until the mailbox is empty.
    loop {
        let Some(message) = next else {
            if counts.stop.load(Relaxed) {
                return;
            }
            sleep(Duration::from_millis(5)).await;
            next = public.collect(&from).await.unwrap();
            continue;
        };
        // Pass it on before it is deleted, so that a crash loses nothing.
        if message.object.as_bytes()[0] == REAL {
            private.drop_off(&to, &message.object).await.unwrap();
            counts.passed_on.fetch_add(1, Relaxed);
        }
        next = public.confirm(&from, &message.id).await.unwrap();
    }
}

/// How many of the visitors got their message in, and how many tries they needed.
async fn visitors(to: &SmpDropOff) -> (usize, usize) {
    let mut visits = Vec::new();
    for number in 0..VISITS {
        let to = to.clone();
        visits.push(tokio::spawn(async move {
            sleep(PAUSE * u32::try_from(number).unwrap() / 2).await;
            let (mut connection, start, mut tries) = (connect().await, Instant::now(), 0);
            loop {
                tries += 1;
                match connection.drop_off(&to, &object(REAL)).await {
                    Ok(()) => return (true, tries),
                    Err(TestError::Full | TestError::Refused(_)) if start.elapsed() < PATIENCE => {
                        sleep(PAUSE).await;
                    }
                    Err(TestError::Full | TestError::Refused(_)) => return (false, tries),
                    Err(error) => panic!("{error:?}"),
                }
            }
        }));
    }
    let (mut arrived, mut all_tries) = (0, 0);
    for visit in visits {
        let (ok, tries) = visit.await.unwrap();
        arrived += usize::from(ok);
        all_tries += tries;
    }
    (arrived, all_tries)
}

#[expect(clippy::print_stdout, reason = "the result of the measurement")]
async fn run(name: &str, desk: bool) -> (usize, usize) {
    // One connection serves one mailbox.
    let (public, card) = connect().await.create().await.unwrap();
    let (private, hidden) = connect().await.create().await.unwrap();
    let counts = Arc::new(Counts::default());
    let mut tasks: Vec<_> = (0..ATTACKERS)
        .map(|_| tokio::spawn(attack(card.clone(), counts.clone())))
        .collect();
    // The flood comes first.
    sleep(Duration::from_secs(2)).await;
    if desk {
        tasks.push(tokio::spawn(front_desk(public, hidden, counts.clone())));
    }
    let start = Instant::now();
    let (accepted, tries) = visitors(&card).await;
    let seconds = start.elapsed().as_secs_f64();
    counts.stop.store(true, Relaxed);
    for task in tasks {
        task.await.unwrap();
    }
    let mut owner = connect().await;
    let mut reached = 0;
    let mut next = owner.collect(&private).await.unwrap();
    while let Some(message) = next {
        assert_eq!(message.object.as_bytes()[0], REAL);
        reached += 1;
        next = owner.confirm(&private, &message.id).await.unwrap();
    }
    println!(
        "{name}: {accepted} of {VISITS} visitors got in with {tries} tries, {reached} reached \
         the private mailbox. Junk: {} taken, {} refused, in {seconds:.0} s",
        counts.junk_taken.load(Relaxed),
        counts.junk_refused.load(Relaxed),
    );
    assert_eq!(reached, counts.passed_on.load(Relaxed));
    (accepted, reached)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a flood of about a minute against our own server"]
async fn a_front_desk_keeps_a_public_mailbox_open() {
    let nobody = run("Nobody collects", false).await;
    assert_eq!(nobody, (0, 0));
    // Nothing that the server took from a visitor is lost.
    let near = run("Front desk beside the server", true).await;
    assert_eq!(near.0, near.1);
    assert!(near.0 > 0);
}

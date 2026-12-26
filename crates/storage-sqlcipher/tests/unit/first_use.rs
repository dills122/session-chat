//! Injected schedules for the first use of the library in a process.
//!
//! These prove the order this crate enforces. They do not reproduce the rare
//! refusal, whose cause is not confirmed.

use super::*;
use crate::{AuthorizationPolicy, OpenMode, SqlCipherStorage, VaultKey};
use std::{
    fs,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    process::Command,
    sync::{
        Barrier,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        mpsc,
    },
    time::Duration,
};
use test_private_dir::TestDatabase;

const CHILD: &str = "SESSION_CHAT_TEST_FIRST_USE_CHILD";
type Setup<'a> = &'a dyn Fn() -> Result<(), StoreError>;

fn key() -> VaultKey {
    VaultKey::new([0x73; 32]).expect("nonzero test key")
}

trait Order: Sync {
    fn admit(&self, setup: Setup<'_>) -> Result<(), StoreError>;
    /// Whether a caller arriving now could go ahead without waiting.
    fn would_admit(&self) -> bool;
}

impl Order for FirstUse {
    fn admit(&self, setup: Setup<'_>) -> Result<(), StoreError> {
        self.admit(setup)
    }
    fn would_admit(&self) -> bool {
        self.ready.get().is_some() || self.setup.try_lock().is_ok()
    }
}

/// Deliberately wrong. Reports ready before its setup has finished.
#[derive(Default)]
struct ReadyTooSoon(AtomicBool);

impl Order for ReadyTooSoon {
    fn admit(&self, setup: Setup<'_>) -> Result<(), StoreError> {
        if self.0.swap(true, SeqCst) {
            return Ok(());
        }
        setup()
    }
    fn would_admit(&self) -> bool {
        self.0.load(SeqCst)
    }
}

#[derive(Debug, Eq, PartialEq)]
struct Seen {
    /// The key step for a caller arriving during setup. `None` means it waits.
    during_setup: Option<bool>,
    first: bool,
    second: bool,
    setups: usize,
}

/// Holds the first caller inside setup until a second one has arrived. The key
/// step works only after setup ends, like the stage that was refused.
fn arrive_during_setup(order: &impl Order) -> Seen {
    let (keyed, setups) = (AtomicBool::new(false), AtomicUsize::new(0));
    let arrived = Barrier::new(2);
    let mut during_setup = None;
    let observed = Mutex::new(&mut during_setup);
    let count = || setups.fetch_add(1, SeqCst);
    let (first, second) = std::thread::scope(|scope| {
        let second = scope.spawn(|| {
            arrived.wait();
            let admitted = order.admit(&|| {
                count();
                Ok(())
            });
            admitted.is_ok() && keyed.load(SeqCst)
        });
        let admitted = order.admit(&|| {
            count();
            **observed.lock().expect("one writer") =
                order.would_admit().then(|| keyed.load(SeqCst));
            arrived.wait();
            keyed.store(true, SeqCst);
            Ok(())
        });
        let first = admitted.is_ok() && keyed.load(SeqCst);
        (first, second.join().expect("second caller returns"))
    });
    Seen {
        during_setup,
        first,
        second,
        setups: setups.into_inner(),
    }
}

#[test]
fn nobody_proceeds_until_the_first_setup_has_finished() {
    assert_eq!(
        arrive_during_setup(&FirstUse::new()),
        Seen {
            during_setup: None,
            first: true,
            second: true,
            setups: 1,
        }
    );
}

#[test]
fn the_schedule_catches_an_order_that_is_ready_too_soon() {
    let seen = arrive_during_setup(&ReadyTooSoon::default());
    assert_eq!(seen.during_setup, Some(false));
}

/// The thread schedule above reaches this only if the second caller looks before
/// the first finishes. Entering after that look makes the late case certain.
#[test]
fn a_caller_that_looked_too_early_does_not_repeat_setup() {
    let order = FirstUse::new();
    let setups = AtomicUsize::new(0);
    let setup = || {
        setups.fetch_add(1, SeqCst);
        Ok(())
    };
    order.admit_in_turn(setup).expect("first caller");
    assert_eq!(setups.load(SeqCst), 1, "the first turn runs setup");
    order.admit_in_turn(setup).expect("late caller");
    assert_eq!(setups.load(SeqCst), 1, "a late turn must not");
}

#[test]
fn failed_setup_admits_nobody_and_does_not_stick() {
    let order = FirstUse::new();
    assert!(matches!(
        order.admit(|| Err(StoreError::Rejected)),
        Err(StoreError::Rejected)
    ));
    assert!(order.ready.get().is_none());
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        order.admit(|| panic!("injected setup panic"))
    }));
    assert!(panicked.is_err());
    assert!(order.ready.get().is_none());

    // The next call is the caller's own. Nothing retried in between.
    let setups = AtomicUsize::new(0);
    let setup = || {
        setups.fetch_add(1, SeqCst);
        Ok(())
    };
    order.admit(setup).expect("a fresh call can work");
    order.admit(setup).expect("ready");
    assert_eq!(setups.into_inner(), 1);
}

#[test]
fn a_ready_process_takes_no_lock() {
    let order = FirstUse::new();
    order.admit(|| Ok(())).expect("ready");
    let (done, finished) = mpsc::channel();
    let admitted = std::thread::scope(|scope| {
        let held = order.setup.lock().expect("setup is not running");
        let order = &order;
        scope.spawn(move || done.send(order.admit(|| Err(StoreError::Rejected)).is_ok()));
        // The limit only turns a hang into a failure.
        let admitted = finished.recv_timeout(Duration::from_secs(30));
        drop(held);
        admitted
    });
    assert_eq!(admitted, Ok(true));
}

#[test]
fn failed_first_use_leaves_every_path_as_it_was() {
    let order = FirstUse::new();
    let attempt = |path: &Path, create| {
        SqlCipherStorage::open_after(
            || order.admit(|| Err(StoreError::Rejected)),
            path,
            key(),
            create,
            OpenMode::Default,
            AuthorizationPolicy::phase_one(),
        )
        .map(drop)
    };
    let new = TestDatabase::new("new");
    assert!(matches!(attempt(&new.0, true), Err(StoreError::Rejected)));
    assert_eq!(fs::read_dir(new.directory()).expect("listing").count(), 0);
    drop(SqlCipherStorage::create(&new.0, key()).expect("the same path still works"));

    let before = fs::read(&new.0).expect("store bytes");
    assert!(matches!(attempt(&new.0, false), Err(StoreError::Rejected)));
    assert_eq!(fs::read(&new.0).expect("store bytes"), before);
    drop(SqlCipherStorage::open(&new.0, key()).expect("the store still opens"));
}

/// Needs a process that has not used the library, so each case runs in its own.
#[test]
fn ordinary_create_and_open_both_wait_for_first_use() {
    let Some(case) = std::env::var_os(CHILD) else {
        for case in ["create", "open"] {
            let status = Command::new(std::env::current_exe().expect("test executable"))
                .args([
                    "--exact",
                    "first_use::tests::ordinary_create_and_open_both_wait_for_first_use",
                ])
                .env(CHILD, case)
                .status()
                .expect("child runs");
            assert!(status.success(), "{case}");
        }
        return;
    };
    let database = TestDatabase::new("cold");
    assert!(LIBRARY.ready.get().is_none(), "this process starts cold");
    let created = case == "create";
    let result = if created {
        SqlCipherStorage::create(&database.0, key())
    } else {
        SqlCipherStorage::open(&database.0, key())
    };
    // There is no store to open, and an open must not make one.
    assert_eq!(result.is_ok(), created);
    assert_eq!(database.0.exists(), created);
    assert!(LIBRARY.ready.get().is_some());
}

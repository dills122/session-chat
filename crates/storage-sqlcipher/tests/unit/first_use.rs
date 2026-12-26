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
const FINISHED: &str = "SESSION_CHAT_TEST_FIRST_USE_FINISHED";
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

/// Runs `test` again as `case` in a process that has not used the library.
///
/// A filter that matches nothing also exits with success, so the child must
/// leave a file to show that it reached the end.
fn run_cold(test: &str, case: &str, environment: &[(&str, &Path)]) {
    let scratch = TestDatabase::new("finished");
    let status = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", &format!("first_use::tests::{test}")])
        .env(CHILD, case)
        .env(FINISHED, &scratch.0)
        .envs(environment.iter().copied())
        .status()
        .expect("child runs");
    assert!(status.success(), "{case}");
    assert!(scratch.0.exists(), "{case}: the child ran no test");
}

fn finish_child() {
    let path = std::env::var_os(FINISHED).expect("set by the parent");
    fs::write(path, []).expect("child reports");
}

#[test]
fn ordinary_create_and_open_both_wait_for_first_use() {
    let Some(case) = std::env::var_os(CHILD) else {
        for case in ["create", "open"] {
            run_cold(
                "ordinary_create_and_open_both_wait_for_first_use",
                case,
                &[],
            );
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
    finish_child();
}

#[test]
fn only_a_keyed_connection_counts_as_a_working_cipher() {
    let connection = Connection::open_in_memory().expect("open");
    assert!(matches!(
        require_cipher(&connection),
        Err(StoreError::Rejected)
    ));
    connection
        .execute_batch(&key().raw_key_pragma())
        .expect("keyed");
    require_cipher(&connection).expect("cipher attached");
}

/// Makes SQLCipher's own setup fail for real. Its OpenSSL reads this file and
/// finds no such random generator, and the setup needs random bytes.
const NO_RANDOM: &str = "openssl_conf = init
[init]
random = random
[random]
random = SESSION-CHAT-NO-SUCH-GENERATOR
";

#[test]
fn a_library_that_opens_but_cannot_key_is_never_ready() {
    let Some(_) = std::env::var_os(CHILD) else {
        let config = TestDatabase::new("openssl-config");
        fs::write(&config.0, NO_RANDOM).expect("config written");
        run_cold(
            "a_library_that_opens_but_cannot_key_is_never_ready",
            "no-random",
            &[("OPENSSL_CONF", &config.0)],
        );
        return;
    };
    let database = TestDatabase::new("unready");
    // The library never repeats its setup, so a second call is refused as well.
    for attempt in 0..2 {
        for result in [
            SqlCipherStorage::create(&database.0, key()),
            SqlCipherStorage::open(&database.0, key()),
        ] {
            assert!(matches!(result, Err(StoreError::Rejected)), "{attempt}");
        }
        assert!(LIBRARY.ready.get().is_none(), "{attempt}");
        let left = fs::read_dir(database.directory()).expect("listing").count();
        assert_eq!(left, 0, "{attempt}: no file may be reserved");
    }
    // This is why an open alone proves nothing here.
    let connection = Connection::open_in_memory().expect("an open still works");
    assert!(connection.execute_batch(&key().raw_key_pragma()).is_err());
    finish_child();
}

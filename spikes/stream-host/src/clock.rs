//! The profile's one clock rule: a Unix clock guarded by an elapsed clock.

use crate::{Refused, Result};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Two raw clocks. `None` means the Unix clock is unavailable.
pub trait Source {
    fn unix(&mut self) -> Option<u64>;
    fn elapsed(&mut self) -> Duration;
}

/// One decision's time. `unix` starts waits, `guarded` is compared with ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    pub unix: u64,
    pub guarded: u64,
}

impl Now {
    /// Every end is exclusive. At equality it has ended.
    pub fn before(self, end: u64) -> bool {
        self.guarded < end
    }

    /// The fixed end of a wait that starts now.
    pub fn wait(self, seconds: u64) -> Result<u64> {
        self.unix.checked_add(seconds).ok_or(Refused)
    }
}

pub struct Clock<S> {
    source: S,
    anchor_unix: u64,
    anchor_elapsed: Duration,
    last_elapsed: Duration,
    unknown: bool,
}

impl<S: Source> Clock<S> {
    pub fn start(mut source: S) -> Result<Self> {
        let anchor_unix = source.unix().ok_or(Refused)?;
        let elapsed = source.elapsed();
        Ok(Self {
            source,
            anchor_unix,
            anchor_elapsed: elapsed,
            last_elapsed: elapsed,
            unknown: false,
        })
    }

    /// Reads both clocks. Once time is unknown it stays unknown.
    pub fn read(&mut self) -> Result<Now> {
        if self.unknown {
            return Err(Refused);
        }
        let now = self.guard();
        self.unknown = now.is_err();
        now
    }

    fn guard(&mut self) -> Result<Now> {
        let unix = self.source.unix().ok_or(Refused)?;
        let elapsed = self.source.elapsed();
        if elapsed < self.last_elapsed {
            return Err(Refused);
        }
        self.last_elapsed = elapsed;
        let passed = elapsed.checked_sub(self.anchor_elapsed).ok_or(Refused)?;
        let whole = passed
            .as_secs()
            .checked_add(u64::from(passed.subsec_nanos() > 0))
            .ok_or(Refused)?;
        let least = self.anchor_unix.checked_add(whole).ok_or(Refused)?;
        if unix.checked_add(2).ok_or(Refused)? < least {
            return Err(Refused);
        }
        if unix > least {
            self.anchor_unix = unix;
            self.anchor_elapsed = elapsed;
        }
        Ok(Now {
            unix,
            guarded: unix.max(least),
        })
    }
}

/// The operating system's clocks.
pub struct System {
    started: Instant,
}

impl System {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
        }
    }
}

impl Default for System {
    fn default() -> Self {
        Self::new()
    }
}

impl Source for System {
    fn unix(&mut self) -> Option<u64> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|since| since.as_secs())
    }
    fn elapsed(&mut self) -> Duration {
        self.started.elapsed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Replays (elapsed milliseconds, Unix seconds) pairs.
    struct Script(std::vec::IntoIter<(u64, Option<u64>)>, (u64, Option<u64>));
    impl Source for Script {
        fn unix(&mut self) -> Option<u64> {
            self.1 = self.0.next().expect("scripted reading");
            self.1.1
        }
        fn elapsed(&mut self) -> Duration {
            Duration::from_millis(self.1.0)
        }
    }

    fn clock(readings: &[(u64, Option<u64>)]) -> Clock<Script> {
        let mut all = vec![(0, Some(0))];
        all.extend_from_slice(readings);
        Clock::start(Script(all.into_iter(), (0, None))).expect("known start")
    }

    fn guarded(readings: &[(u64, u64)]) -> Vec<Option<u64>> {
        let scripted: Vec<_> = readings.iter().map(|&(m, u)| (m, Some(u))).collect();
        let mut clock = clock(&scripted);
        readings
            .iter()
            .map(|_| clock.read().ok().map(|now| now.guarded))
            .collect()
    }

    #[test]
    fn published_histories_give_the_published_results() {
        for (history, expected) in [
            (vec![(100_400, 100)], vec![Some(101)]),
            (vec![(200_000, 199)], vec![Some(200)]),
            (vec![(200_000, 170)], vec![None]),
            (vec![(200_000, 500)], vec![Some(500)]),
            (vec![(200_000, 500), (260_000, 498)], vec![Some(500), None]),
            (
                vec![(200_000, 1200), (201_000, 201)],
                vec![Some(1200), None],
            ),
            (
                vec![(100_000, 101), (160_000, 160)],
                vec![Some(101), Some(161)],
            ),
            (
                vec![(100_400, 100), (159_900, 160)],
                vec![Some(101), Some(160)],
            ),
        ] {
            assert_eq!(guarded(&history), expected, "{history:?}");
        }
    }

    #[test]
    fn two_seconds_behind_passes_and_three_refuses() {
        assert_eq!(guarded(&[(200_000, 198)]), [Some(200)]);
        assert_eq!(guarded(&[(200_000, 197)]), [None]);
    }

    #[test]
    fn unknown_time_is_final() {
        assert_eq!(guarded(&[(9_000, 5), (9_000, 9)]), [None, None]);
        let mut missing = clock(&[(1_000, None), (2_000, Some(2))]);
        assert_eq!(missing.read(), Err(Refused));
        assert_eq!(missing.read(), Err(Refused));
        let mut backwards = clock(&[(5_000, Some(5)), (4_999, Some(5)), (6_000, Some(6))]);
        assert!(backwards.read().is_ok());
        assert_eq!(backwards.read(), Err(Refused));
        assert_eq!(backwards.read(), Err(Refused));
    }

    #[test]
    fn an_end_is_exclusive_and_a_wait_starts_from_the_raw_clock() {
        let now = Now {
            unix: 99,
            guarded: 101,
        };
        assert!(now.before(102));
        assert!(!now.before(101));
        assert_eq!(now.wait(60), Ok(159));
        assert_eq!(
            Now {
                unix: u64::MAX,
                guarded: u64::MAX
            }
            .wait(1),
            Err(Refused)
        );
    }

    #[test]
    fn the_last_second_of_time_does_not_overflow() {
        struct Late;
        impl Source for Late {
            fn unix(&mut self) -> Option<u64> {
                Some(u64::MAX)
            }
            fn elapsed(&mut self) -> Duration {
                Duration::ZERO
            }
        }
        assert_eq!(Clock::start(Late).and_then(|mut c| c.read()), Err(Refused));
    }
}

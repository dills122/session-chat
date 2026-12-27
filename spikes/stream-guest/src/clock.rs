//! The "one clock rule" of the local stream profile.

use crate::{Refused, Result};
use std::time::{Duration, Instant, SystemTime};

/// `unix` is the raw Unix second. `now` never falls behind elapsed time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    pub unix: u64,
    pub now: u64,
}

struct Guard {
    anchor_unix: u64,
    anchor_elapsed: Duration,
    last: Duration,
    lost: bool,
}

impl Guard {
    fn new(unix: u64, elapsed: Duration) -> Self {
        Self {
            anchor_unix: unix,
            anchor_elapsed: elapsed,
            last: elapsed,
            lost: false,
        }
    }

    fn observe(&mut self, unix: Option<u64>, elapsed: Duration) -> Result<Reading> {
        let reading = self.advance(unix, elapsed);
        self.lost |= reading.is_err();
        reading
    }

    fn advance(&mut self, unix: Option<u64>, elapsed: Duration) -> Result<Reading> {
        let unix = unix.ok_or(Refused)?;
        if self.lost || elapsed < self.last {
            return Err(Refused);
        }
        self.last = elapsed;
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
        Ok(Reading {
            unix,
            now: unix.max(least),
        })
    }
}

pub struct Clock {
    origin: Instant,
    guard: Guard,
}

impl Clock {
    pub fn start() -> Result<Self> {
        let unix = unix_seconds().ok_or(Refused)?;
        Ok(Self {
            origin: Instant::now(),
            guard: Guard::new(unix, Duration::ZERO),
        })
    }

    pub fn read(&mut self) -> Result<Reading> {
        self.guard.observe(unix_seconds(), self.origin.elapsed())
    }

    /// Reads the clock and refuses at or after `end`.
    pub fn before(&mut self, end: u64) -> Result<Reading> {
        let reading = self.read()?;
        (reading.now < end).then_some(reading).ok_or(Refused)
    }
}

fn unix_seconds() -> Option<u64> {
    let since = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?;
    Some(since.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `(elapsed milliseconds, Unix)` pairs from (0, 0) and gives the last `now`.
    fn last(history: &[(u64, u64)]) -> Result<u64> {
        let mut guard = Guard::new(0, Duration::ZERO);
        let mut now = Err(Refused);
        for (elapsed, unix) in history {
            now = guard
                .observe(Some(*unix), Duration::from_millis(*elapsed))
                .map(|r| r.now);
        }
        now
    }

    #[test]
    fn published_clock_histories() {
        assert_eq!(last(&[(100_400, 100)]), Ok(101));
        assert_eq!(last(&[(200_000, 199)]), Ok(200));
        assert_eq!(last(&[(200_000, 170)]), Err(Refused));
        assert_eq!(last(&[(200_000, 500)]), Ok(500));
        assert_eq!(last(&[(200_000, 500), (260_000, 498)]), Err(Refused));
        assert_eq!(last(&[(200_000, 1_200), (201_000, 201)]), Err(Refused));
        assert_eq!(last(&[(100_000, 101), (160_000, 160)]), Ok(161));
        assert_eq!(last(&[(100_400, 100), (159_900, 160)]), Ok(160));
        // Exactly two seconds behind is the last accepted value.
        assert_eq!(last(&[(200_000, 198)]), Ok(200));
        assert_eq!(last(&[(200_000, 197)]), Err(Refused));
    }

    #[test]
    fn unknown_time_is_final() {
        for (unix, elapsed) in [(None, 2), (Some(1), 0), (Some(u64::MAX), 2)] {
            let mut guard = Guard::new(1, Duration::from_secs(1));
            assert_eq!(
                guard.observe(unix, Duration::from_secs(elapsed)),
                Err(Refused)
            );
            assert_eq!(guard.observe(Some(3), Duration::from_secs(3)), Err(Refused));
        }
    }
}

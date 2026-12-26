//! The Core's clocks (spine AD-30; Story 5.2, AC3).
//!
//! The **wall clock** says what time it is. Whoever administers the host, or the time server it
//! asks, can move it. The **monotonic clock** says how much time passed, and nobody can set it. It is
//! the standard library's `Instant`, `CLOCK_MONOTONIC` on Linux, read without unsafe code (D140).
//!
//! # What it can be made to do
//!
//! A time daemon that slews the clock changes the *rate* of `CLOCK_MONOTONIC`, and the wall clock follows
//! it, so the two agree and nothing is found. A hostile time server that keeps the daemon slewing
//! forward makes a security delay shorter by the rate the daemon allows. chrony allows 83 333 ppm unless
//! told otherwise: 24 hours then last 22 h 09, 48 hours 44 h 18, and 7 days end 12 h 55 early.
//! systemd-timesyncd hands the kernel up to 0.4 seconds at each poll, 32 seconds apart at the least,
//! which is 1.3 % at most: 24 hours then end 18 minutes early. chrony held to `maxslewrate 500` leaves
//! 43 seconds.
//!
//! `CLOCK_MONOTONIC_RAW` is not slewed, but neither the standard library nor a crate of this workspace
//! reads it without unsafe code. `CLOCK_BOOTTIME`, which `/proc/uptime` gives, is slewed as well. A
//! margin on the uptime would lengthen every honest delay by the same share, so there is none: the limit
//! is the time daemon's to set, on the host.
//!
//! # A host that sleeps
//!
//! `CLOCK_MONOTONIC` stands still while the host is suspended, unlike `CLOCK_BOOTTIME`. The durable
//! delays want that ([`deadlines`](crate::deadlines)): nobody can be told of a pending change, nor
//! veto it, through a host that sleeps. A [`ShortExpiry`] does not gain from it: a token lives longer
//! by the time the host slept, which the Core sees afterwards as a jump of the wall clock.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use vilicus_types::UtcMillis;

use crate::availability::{MonotonicClock, SystemClock};

/// Both clocks, read one right after the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockReading {
    /// The wall clock.
    pub wall: UtcMillis,
    /// The monotonic clock, from an origin of its own.
    pub monotonic: Duration,
}

/// What reads both clocks.
pub trait Clocks: Send + Sync {
    /// Both clocks, now.
    fn read(&self) -> ClockReading;
}

/// The clocks of the host.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostClocks {
    monotonic: SystemClock,
}

impl Clocks for HostClocks {
    fn read(&self) -> ClockReading {
        ClockReading {
            wall: wall_of(SystemTime::now()),
            monotonic: self.monotonic.now(),
        }
    }
}

/// `time` as the Core stores it. One outside the years it can store is taken for the nearest one it
/// can: such a clock is wrong, and is found to be.
fn wall_of(time: SystemTime) -> UtcMillis {
    let (since_epoch, nearest) = match time.duration_since(UNIX_EPOCH) {
        Ok(after) => (i64::try_from(after.as_millis()).ok(), UtcMillis::MAX),
        Err(before) => (
            i64::try_from(before.duration().as_millis())
                .ok()
                .map(|millis| -millis),
            UtcMillis::MIN,
        ),
    };
    since_epoch
        .and_then(|millis| UtcMillis::from_millis(millis).ok())
        .unwrap_or(nearest)
}

/// The end of something short: a token, a nonce, a pairing code (AD-30).
///
/// It is a moment of the monotonic clock, so a change of the wall clock neither revives it nor ends
/// it, and there is no way to make one from a wall-clock time or to store one: it dies with the
/// process, as what it limits does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortExpiry {
    ends: Duration,
}

impl ShortExpiry {
    /// The expiry of something that lives for `lifetime` from now.
    pub fn after(clock: &dyn MonotonicClock, lifetime: Duration) -> Self {
        Self {
            ends: clock.now().saturating_add(lifetime),
        }
    }

    /// True once the lifetime has passed. `clock` is the one the expiry was made on.
    pub fn is_over(self, clock: &dyn MonotonicClock) -> bool {
        clock.now() >= self.ends
    }
}

/// Clocks a test sets.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use std::sync::{Mutex, PoisonError};

    use super::{ClockReading, Clocks, Duration, MonotonicClock, UtcMillis};

    /// Clocks that move only when told to.
    #[derive(Debug)]
    pub struct SetClocks(Mutex<ClockReading>);

    impl SetClocks {
        /// Clocks at `wall`, the monotonic one at a moment of its own.
        pub fn at(wall: UtcMillis) -> Self {
            Self(Mutex::new(ClockReading {
                wall,
                monotonic: Duration::from_secs(5_000),
            }))
        }

        fn change(&self, change: impl FnOnce(&mut ClockReading)) {
            change(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner));
        }

        /// Time passes, on both clocks.
        pub fn pass(&self, time: Duration) {
            self.change(|reading| reading.monotonic += time);
            self.move_wall(i64::try_from(time.as_millis()).expect("a short time"));
        }

        /// The wall clock alone moves, by `millis`.
        pub fn move_wall(&self, millis: i64) {
            self.change(|reading| {
                reading.wall =
                    UtcMillis::from_millis(reading.wall.as_millis() + millis).expect("a time");
            });
        }

        /// The host restarts after `off`: the wall clock went on, the monotonic one starts again.
        pub fn restart_after(&self, off: Duration) {
            self.pass(off);
            self.change(|reading| reading.monotonic = Duration::from_secs(3));
        }
    }

    /// Other clocks, whose wall clock was moved.
    pub(crate) struct Moved {
        /// What they are made of.
        pub(crate) from: std::sync::Arc<dyn Clocks>,
        /// How far, forward or back.
        pub(crate) millis: i64,
    }

    impl Clocks for Moved {
        fn read(&self) -> ClockReading {
            let mut reading = self.from.read();
            let wall = reading.wall.as_millis() + self.millis;
            reading.wall = UtcMillis::from_millis(wall).expect("a time");
            reading
        }
    }

    impl Clocks for SetClocks {
        fn read(&self) -> ClockReading {
            *self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    impl MonotonicClock for SetClocks {
        fn now(&self) -> Duration {
            self.read().monotonic
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::SetClocks;
    use super::*;

    /// AC3: an expiry follows the monotonic clock, whichever way the wall clock goes.
    #[test]
    fn a_short_expiry_ignores_the_wall_clock() {
        const DAY: i64 = 24 * 60 * 60 * 1000;
        let clocks = SetClocks::at(UtcMillis::from_millis(1_800_000_000_000).expect("a time"));
        let lifetime = Duration::from_secs(600);
        let expiry = ShortExpiry::after(&clocks, lifetime);
        clocks.move_wall(DAY);
        assert!(!expiry.is_over(&clocks), "the wall clock went forward");
        clocks.pass(lifetime - Duration::from_millis(1));
        assert!(!expiry.is_over(&clocks));
        clocks.move_wall(-3 * DAY);
        clocks.pass(Duration::from_millis(1));
        assert!(expiry.is_over(&clocks), "the wall clock went back");
    }

    #[test]
    fn a_wall_clock_out_of_range_reads_as_the_nearest_time() {
        let years = |years: u64| Duration::from_secs(years * 366 * 24 * 60 * 60);
        assert_eq!(wall_of(UNIX_EPOCH).as_millis(), 0);
        assert_eq!(
            wall_of(UNIX_EPOCH - Duration::from_millis(5)).as_millis(),
            -5
        );
        assert_eq!(wall_of(UNIX_EPOCH + years(9_000)), UtcMillis::MAX);
        assert_eq!(wall_of(UNIX_EPOCH - years(3_000)), UtcMillis::MIN);
    }

    #[test]
    fn the_host_clocks_go_forward() {
        let clocks = HostClocks::default();
        let first = clocks.read();
        let second = clocks.read();
        assert!(second.monotonic >= first.monotonic);
        assert!(first.wall.as_millis() > 1_700_000_000_000, "{first:?}");
    }
}

//! What an action took, stage by stage, until its answer may leave (D116, D136; Story 5.1, AC6).
//!
//! An action's latency runs from its reception to the acknowledgement of its audit entry, whatever
//! its tier. The types hold the order: the outcome of a write is [`Unacknowledged`], which gives
//! nothing out before the audit writer acknowledged the entry, so no answer leaves early and none
//! goes uncounted. The first block below compiles; the second, which answers before the
//! acknowledgement, does not.
//!
//! ```
//! use vilicus_core::execution::{ActionLatencies, ActionTimer, TimedWrite};
//!
//! async fn answered(written: TimedWrite<u8>, latencies: &ActionLatencies) -> Result<u8, ()> {
//!     let action = ActionTimer::start().written(written);
//!     let (answer, _latency) = action.acknowledged(async |_| Ok::<_, ()>(()), latencies).await?;
//!     Ok(answer)
//! }
//! ```
//!
//! ```compile_fail,E0616
//! use vilicus_core::execution::{ActionLatencies, ActionTimer, TimedWrite};
//!
//! async fn answered(written: TimedWrite<u8>, latencies: &ActionLatencies) -> Result<u8, ()> {
//!     let action = ActionTimer::start().written(written);
//!     Ok(action.value)
//! }
//! ```

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::{TimedWrite, WriteTiming};
use crate::log;

/// The latency one action through the whole pipeline stays under at the 99th percentile on the
/// reference host (D116). An action above it is written to the log with its stages.
pub const ACTION_LATENCY_TARGET: Duration = Duration::from_millis(100);

/// A stage of an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Waiting for the file's writer thread.
    Queue,
    /// The call on the writer thread, its commits included.
    Write,
    /// The commits alone, a part of [`Stage::Write`]: a slow commit under a slow write is the
    /// storage's; a long [`Stage::Queue`] is not.
    Commit,
    /// From the request to append the audit entry to its acknowledgement.
    Audit,
    /// From the reception of the action to the acknowledgement, the stages above and the checks
    /// before them.
    Total,
}

impl Stage {
    /// Every stage, in the order an action goes through them.
    pub const ALL: [Self; 5] = [
        Self::Queue,
        Self::Write,
        Self::Commit,
        Self::Audit,
        Self::Total,
    ];
}

impl fmt::Display for Stage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Queue => "queue",
            Self::Write => "write",
            Self::Commit => "commit",
            Self::Audit => "audit",
            Self::Total => "total",
        })
    }
}

/// What one action took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionLatency {
    /// Its write.
    pub write: WriteTiming,
    /// The acknowledgement of its audit entry.
    pub audit: Duration,
    /// From its reception to that acknowledgement.
    pub total: Duration,
}

impl ActionLatency {
    /// The time of `stage`.
    pub fn stage(&self, stage: Stage) -> Duration {
        match stage {
            Stage::Queue => self.write.queued,
            Stage::Write => self.write.write,
            Stage::Commit => self.write.commits.duration,
            Stage::Audit => self.audit,
            Stage::Total => self.total,
        }
    }
}

impl fmt::Display for ActionLatency {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, stage) in Stage::ALL.into_iter().enumerate() {
            let gap = if index == 0 { "" } else { ", " };
            let millis = self.stage(stage).as_secs_f64() * 1000.0;
            write!(formatter, "{gap}{stage} {millis:.1} ms")?;
        }
        Ok(())
    }
}

/// The clock of one action, from its reception.
#[derive(Debug)]
pub struct ActionTimer {
    received: Instant,
}

impl ActionTimer {
    /// An action was received now.
    pub fn start() -> Self {
        Self {
            received: Instant::now(),
        }
    }

    /// The action's call ran on its file's writer.
    pub fn written<T>(self, write: TimedWrite<T>) -> Unacknowledged<T> {
        Unacknowledged {
            received: self.received,
            value: write.value,
            write: write.timing,
        }
    }
}

/// The outcome of an action whose audit entry is not acknowledged yet.
pub struct Unacknowledged<T> {
    received: Instant,
    value: T,
    write: WriteTiming,
}

impl<T> Unacknowledged<T> {
    /// Awaits `append`, which appends the audit entry of the outcome and resolves once the audit
    /// writer acknowledged it, records the action's latency in `latencies`, and gives the outcome
    /// out. An append that fails gives its error, and the outcome is not answered.
    pub async fn acknowledged<E>(
        self,
        append: impl AsyncFnOnce(&T) -> Result<(), E>,
        latencies: &ActionLatencies,
    ) -> Result<(T, ActionLatency), E> {
        let asked = Instant::now();
        append(&self.value).await?;
        let latency = ActionLatency {
            write: self.write,
            audit: asked.elapsed(),
            total: self.received.elapsed(),
        };
        latencies.record(&latency);
        Ok((self.value, latency))
    }
}

/// The upper bounds of the buckets, in milliseconds; one more bucket holds what is above the last.
const BUCKETS_MS: [u64; 12] = [1, 2, 5, 10, 20, 30, 50, 75, 100, 200, 500, 1000];

/// The latencies of one stage.
#[derive(Debug, Default)]
struct Histogram {
    buckets: [AtomicU64; BUCKETS_MS.len() + 1],
    max_us: AtomicU64,
}

impl Histogram {
    fn record(&self, duration: Duration) {
        let bucket = BUCKETS_MS
            .iter()
            .position(|bound| duration <= Duration::from_millis(*bound))
            .unwrap_or(BUCKETS_MS.len());
        self.buckets[bucket].fetch_add(1, Ordering::Relaxed);
        let micros = u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
        self.max_us.fetch_max(micros, Ordering::Relaxed);
    }

    fn max(&self) -> Duration {
        Duration::from_micros(self.max_us.load(Ordering::Relaxed))
    }

    fn percentile(&self, percent: u64) -> Option<Duration> {
        let counts: Vec<u64> = self
            .buckets
            .iter()
            .map(|bucket| bucket.load(Ordering::Relaxed))
            .collect();
        let total: u64 = counts.iter().sum();
        if total == 0 {
            return None;
        }
        let rank = (total * percent).div_ceil(100);
        let mut seen = 0;
        for (bound, count) in BUCKETS_MS.iter().zip(&counts) {
            seen += count;
            if seen >= rank {
                return Some(Duration::from_millis(*bound).min(self.max()));
            }
        }
        Some(self.max())
    }
}

/// The latencies of the actions of this process, by stage, since it started.
#[derive(Debug, Default)]
pub struct ActionLatencies {
    stages: [Histogram; Stage::ALL.len()],
}

impl ActionLatencies {
    /// Counts one action, and logs it with its stages when it is above
    /// [`ACTION_LATENCY_TARGET`].
    fn record(&self, latency: &ActionLatency) {
        for (stage, histogram) in Stage::ALL.into_iter().zip(&self.stages) {
            histogram.record(latency.stage(stage));
        }
        if latency.total > ACTION_LATENCY_TARGET {
            log::line(format_args!("slow action: {latency}"));
        }
    }

    fn histogram(&self, stage: Stage) -> &Histogram {
        &self.stages[stage as usize]
    }

    /// The latency of `stage` that `percent` percent of the actions stayed within, rounded up to a
    /// fixed step; `None` before the first action.
    pub fn percentile(&self, stage: Stage, percent: u64) -> Option<Duration> {
        self.histogram(stage).percentile(percent)
    }

    /// The longest `stage` of an action.
    pub fn max(&self, stage: Stage) -> Duration {
        self.histogram(stage).max()
    }
}

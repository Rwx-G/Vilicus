//! The way into the alert queue, from any thread of the Core.
//!
//! An alert is written to the log at once, then waits in memory for the writer of `core.db`, which is
//! woken and puts it into the queue. While that fails (a full disk, a `core.db` that is not open) it
//! goes on waiting, and is tried again at each turn of the main loop. So an alert that cannot be
//! written holds nothing back, and a process that ends before it could leaves the log line only. An
//! alert that must not be lost with what it is about is raised in the transaction of its cause
//! instead (`queue::raise`), as a suspension's is.

use std::fmt;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use super::Alert;
use super::queue::ALERT_QUEUE_MAX;
use crate::log;

type Wake = Box<dyn Fn() + Send + Sync>;

/// The alerts raised and not in the queue yet.
#[derive(Default)]
pub struct Alerts {
    waiting: Mutex<Vec<Alert>>,
    /// Wakes the writer of `core.db`, once it is open.
    wake: OnceLock<Wake>,
}

impl fmt::Debug for Alerts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Alerts")
            .field("waiting", &self.waiting().len())
            .finish_non_exhaustive()
    }
}

impl Alerts {
    fn waiting(&self) -> MutexGuard<'_, Vec<Alert>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Raises `alert`. It never waits and never fails.
    pub fn raise(&self, alert: impl Into<Alert>) {
        let alert = alert.into();
        log::line(format_args!("{alert}"));
        {
            let mut waiting = self.waiting();
            let is_full = u64::try_from(waiting.len()).is_ok_and(|len| len >= ALERT_QUEUE_MAX);
            if is_full && (!alert.is_security() || waiting.contains(&alert)) {
                log::line(format_args!(
                    "too many alerts wait for core.db: the last one is kept in this log only"
                ));
                return;
            }
            waiting.push(alert);
        }
        if let Some(wake) = self.wake.get() {
            wake();
        }
    }

    /// The writer of `core.db` is woken by `wake` from now on.
    pub(crate) fn written_by(&self, wake: Wake) {
        // `core.db` is opened once per process.
        let _ = self.wake.set(wake);
    }

    /// Hands the waiting alerts to `store`, and forgets them once it stored them all.
    pub(crate) fn drain<T, E>(&self, store: impl FnOnce(&[Alert]) -> Result<T, E>) -> Result<T, E> {
        let taken = self.waiting().clone();
        let stored = store(&taken)?;
        // Alerts raised meanwhile stand after them, and one thread alone drains.
        self.waiting().drain(..taken.len());
        Ok(stored)
    }

    /// The waiting alerts, which go on waiting.
    #[cfg(test)]
    pub(crate) fn raised(&self) -> Vec<Alert> {
        self.waiting().clone()
    }
}

//! The way into the alert queue, from any thread of the Core.
//!
//! An alert is written to the log at once, then waits in memory for the writer of `core.db`, which is
//! woken and puts it into the queue. While that fails (a full disk, a `core.db` that is not open) it
//! goes on waiting, and is tried again at each turn of the main loop. So an alert that cannot be
//! written holds nothing back, and a process that ends before it could leaves the log line only. An
//! alert that must not be lost with what it is about is raised in the transaction of its cause
//! instead (`queue::raise`), as a suspension's is.
//!
//! What waits follows the rules of the queue: one alert per cause, with its count, and a bound that
//! refuses none about security. What the bound refuses is counted, and told once the queue can be
//! written.

use std::fmt;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use vilicus_types::UtcMillis;

use super::queue::ALERT_QUEUE_MAX;
use super::{AdultsAlert, Alert, InstanceAdminAlert, Over};
use crate::log;

type Wake = Box<dyn Fn() + Send + Sync>;

/// The alerts the writer stores in one commit: a full queue is written in several.
const DRAIN_BATCH: usize = 100;

/// An alert that waits, and how many times it was raised.
#[derive(Clone, Debug)]
pub(crate) struct WaitingAlert {
    pub(crate) alert: Alert,
    pub(crate) times: u32,
}

#[derive(Default)]
struct Waiting {
    /// In the order they were first raised.
    alerts: Vec<WaitingAlert>,
    /// How many the bound refused.
    dropped: u32,
    /// What is over, each once.
    over: Vec<Over>,
}

/// The alerts raised and not in the queue yet.
#[derive(Default)]
pub struct Alerts {
    waiting: Mutex<Waiting>,
    /// Wakes the writer of `core.db`, once it is open.
    wake: OnceLock<Wake>,
}

impl fmt::Debug for Alerts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Alerts")
            .field("waiting", &self.waiting().alerts.len())
            .finish_non_exhaustive()
    }
}

impl Alerts {
    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Raises `alert`. It never waits and never fails.
    pub fn raise(&self, alert: impl Into<Alert>) {
        let alert = alert.into();
        log::line(format_args!("{alert}"));
        {
            let mut waiting = self.waiting();
            let is_full =
                u64::try_from(waiting.alerts.len()).is_ok_and(|len| len >= ALERT_QUEUE_MAX);
            if let Some(same) = waiting
                .alerts
                .iter_mut()
                .find(|one| one.alert.is_like(&alert))
            {
                same.times = same.times.saturating_add(1);
                same.alert = alert;
            } else if is_full && !alert.is_security() {
                waiting.dropped = waiting.dropped.saturating_add(1);
                log::line(format_args!(
                    "too many alerts wait for core.db: the last one is kept in this log only"
                ));
            } else {
                waiting.alerts.push(WaitingAlert { alert, times: 1 });
            }
        }
        if let Some(wake) = self.wake.get() {
            wake();
        }
    }

    /// Raises that the certificate of the instance, which ends at `not_after`, is within the lead time of its end:
    /// to the instance admin and to every adult (FR-65). Each certificate is one cause, however often this is
    /// called for it. [`Over::Certificates`] ends them.
    pub fn certificate_expiring(&self, not_after: UtcMillis) {
        self.raise(InstanceAdminAlert::CertificateExpiring { not_after });
        self.raise(AdultsAlert::CertificateExpiring { not_after });
    }

    /// What `over` names is over: its alerts say so once `core.db` has it.
    pub fn end(&self, over: Over) {
        {
            let mut waiting = self.waiting();
            if !waiting.over.contains(&over) {
                waiting.over.push(over);
            }
        }
        if let Some(wake) = self.wake.get() {
            wake();
        }
    }

    /// What is over and not in `core.db` yet.
    pub(crate) fn over(&self) -> Vec<Over> {
        self.waiting().over.clone()
    }

    /// `core.db` has that `over` is over.
    pub(crate) fn over_is_stored(&self, over: &[Over]) {
        self.waiting().over.retain(|one| !over.contains(one));
    }

    /// The writer of `core.db` is woken by `wake` from now on.
    pub(crate) fn written_by(&self, wake: Wake) {
        // `core.db` is opened once per process.
        let _ = self.wake.set(wake);
    }

    /// Hands the oldest waiting alerts to `store`, a bounded number of them, and forgets them once it
    /// stored them all; what was raised meanwhile goes on waiting.
    pub(crate) fn drain<T, E>(
        &self,
        store: impl FnOnce(&[WaitingAlert]) -> Result<T, E>,
    ) -> Result<T, E> {
        let (mut taken, dropped) = {
            let waiting = self.waiting();
            let batch = waiting.alerts.iter().take(DRAIN_BATCH);
            (batch.cloned().collect::<Vec<_>>(), waiting.dropped)
        };
        let batch = taken.len();
        if dropped > 0 {
            taken.push(WaitingAlert {
                alert: InstanceAdminAlert::AlertsDropped.into(),
                times: dropped,
            });
        }
        let stored = store(&taken)?;
        let mut waiting = self.waiting();
        // One thread alone drains, and what is raised meanwhile is counted in place or stands after.
        for (one, taken) in waiting.alerts.iter_mut().zip(&taken[..batch]) {
            one.times -= taken.times;
        }
        waiting.alerts.retain(|one| one.times > 0);
        waiting.dropped -= dropped;
        Ok(stored)
    }

    /// True while an alert waits, or what is over.
    pub(crate) fn is_waiting(&self) -> bool {
        let waiting = self.waiting();
        !waiting.alerts.is_empty() || waiting.dropped > 0 || !waiting.over.is_empty()
    }

    /// The waiting alerts, which go on waiting.
    #[cfg(test)]
    pub(crate) fn raised(&self) -> Vec<Alert> {
        let waiting = self.waiting();
        waiting.alerts.iter().map(|one| one.alert.clone()).collect()
    }

    /// How many times `alert` was raised, as far as it waits.
    #[cfg(test)]
    pub(crate) fn times_of(&self, alert: &Alert) -> u32 {
        let waiting = self.waiting();
        let same = waiting.alerts.iter().filter(|one| one.alert == *alert);
        same.map(|one| one.times).sum()
    }

    /// How many times the waiting alerts were raised, all together.
    #[cfg(test)]
    pub(crate) fn times_raised(&self) -> u32 {
        self.waiting().alerts.iter().map(|one| one.times).sum()
    }
}

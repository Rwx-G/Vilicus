//! The opening of `core.db`, tried again while the host is what prevents it: a full disk, a lock held by
//! another process, a file or a credential that cannot be read for now. A wrong key, a damaged or foreign
//! file or a missing one stays as it is until a human looks at it, and is tried once.
//!
//! The main loop says when an attempt is due, after a wait that doubles up to [`RETRY_WAIT_MAX`], and a
//! thread of its own makes it: opening reads the disk and waits for locks. Once the file is open the
//! instance admin is told, by the first alert it could take.
//!
//! One Core at a time has the data directory. SQLite lets two processes write one file, and a second Core
//! would end the deliveries, move the deadlines and save the clocks of the first. So a lock on the
//! directory comes before the first attempt, and the kernel releases it as the process ends. The lock on
//! the runtime directory ([`crate::sockets`]) does not replace it: that directory does not exist outside
//! systemd.

use std::fs::{File, TryLockError};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use tokio::runtime::Handle;
use vilicus_types::HANDLER_TIME_BUDGET;

use super::{CoreDb, CoreDbUnavailable, CorePaths, SpoolSize, check_wrappers};
use crate::alert::{Alerts, InstanceAdminAlert};
use crate::audit::ParameterHashes;
use crate::clock::Clocks;
use crate::execution::Threads;
use crate::log;

/// The wait before the first new attempt.
const RETRY_WAIT_FIRST: Duration = Duration::from_secs(1);

/// The longest wait between two attempts.
const RETRY_WAIT_MAX: Duration = Duration::from_secs(5 * 60);

/// What an attempt needs.
#[derive(Clone)]
struct Attempt {
    paths: CorePaths,
    clocks: Arc<dyn Clocks>,
}

#[derive(Default)]
enum State {
    /// Nothing is to be tried: it is open, or refused for good, or nobody asked for it.
    #[default]
    Settled,
    Waiting {
        attempt: Attempt,
        /// The wait this is.
        wait: Duration,
        /// Its end, on the monotonic clock.
        due: Duration,
    },
    Trying,
    /// The Core stops: a file opened from now on is closed at once.
    Stopped,
}

/// `core.db`, open or not yet.
pub(crate) struct Opening {
    /// Of the audit spool beside it.
    spool: SpoolSize,
    /// How long an operation waits for the writer to begin it.
    pub(super) begun_within: Duration,
    /// The data directory, locked for as long as this lives.
    data: OnceLock<File>,
    open: OnceLock<CoreDb>,
    /// Made under a key of the instance key, which the first attempt that reads it gives, open or not.
    hashes: ParameterHashes,
    state: Mutex<State>,
}

#[cfg(test)]
impl Default for Opening {
    fn default() -> Self {
        Self::patient(super::spool::tests::SMALL)
    }
}

impl Opening {
    /// Nothing is open. The audit spool will take as many entries as `spool` says.
    pub(crate) fn new(spool: SpoolSize) -> Self {
        Self {
            spool,
            begun_within: HANDLER_TIME_BUDGET,
            data: OnceLock::new(),
            open: OnceLock::new(),
            hashes: ParameterHashes::unkeyed(),
            state: Mutex::default(),
        }
    }

    /// The same, for a test that is not about a writer with too much to do: a stalled disk refuses it nothing.
    #[cfg(test)]
    pub(crate) fn patient(spool: SpoolSize) -> Self {
        Self {
            begun_within: crate::audit::tests::LONG,
            ..Self::new(spool)
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `core.db`, when it is open.
    pub(crate) fn get(&self) -> Option<&CoreDb> {
        self.open.get()
    }

    /// What stands for parameters in audit entries.
    pub(crate) fn parameter_hashes(&self) -> &ParameterHashes {
        &self.hashes
    }

    /// Opens it, once in the life of the process; a refusal that may pass is tried again
    /// ([`retry`](Self::retry)).
    pub(crate) fn open(
        &self,
        paths: &CorePaths,
        clocks: Arc<dyn Clocks>,
        alerts: &Arc<Alerts>,
        threads: &Threads,
    ) -> Result<(), CoreDbUnavailable> {
        {
            let mut state = self.state();
            if self.open.get().is_some() || !matches!(*state, State::Settled) {
                return Err(CoreDbUnavailable::AlreadyOpen);
            }
            *state = State::Trying;
        }
        let paths = paths.clone();
        self.attempt(Attempt { paths, clocks }, RETRY_WAIT_FIRST, alerts, threads)
            .map(drop)
    }

    /// One attempt, after which the next waits for `wait`. True when the file is open; false when the Core
    /// was told to stop meanwhile, and the file is closed again.
    fn attempt(
        &self,
        attempt: Attempt,
        wait: Duration,
        alerts: &Arc<Alerts>,
        threads: &Threads,
    ) -> Result<bool, CoreDbUnavailable> {
        let clocks = Arc::clone(&attempt.clocks);
        let opened = self.lock(&attempt.paths.data).and_then(|()| {
            let alerts = Arc::clone(alerts);
            CoreDb::open(
                &attempt.paths,
                clocks,
                alerts,
                self.spool,
                self.begun_within,
                threads,
                &self.hashes,
            )
        });
        let mut state = self.state();
        if matches!(*state, State::Stopped) {
            if let Ok(opened) = &opened {
                opened.stop();
            }
            return opened.map(|_| false);
        }
        match opened {
            Ok(opened) => {
                *state = State::Settled;
                self.open
                    .set(opened)
                    .map(|()| true)
                    .map_err(|_| CoreDbUnavailable::AlreadyOpen)
            }
            Err(reason) => {
                *state = if reason.may_pass() {
                    let due = attempt.clocks.read().monotonic.saturating_add(wait);
                    State::Waiting { attempt, wait, due }
                } else {
                    State::Settled
                };
                Err(reason)
            }
        }
    }

    /// Keeps every other Core off `data` from now on.
    fn lock(&self, data: &Path) -> Result<(), CoreDbUnavailable> {
        if self.data.get().is_some() {
            return Ok(());
        }
        let directory = File::open(data).map_err(CoreDbUnavailable::DataNotLocked)?;
        directory.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => CoreDbUnavailable::DataInUse(data.to_owned()),
            TryLockError::Error(error) => CoreDbUnavailable::DataNotLocked(error),
        })?;
        // One attempt runs at a time.
        let _ = self.data.set(directory);
        Ok(())
    }

    /// Tries again when an attempt is due, on one of `threads`; true when it is.
    pub(crate) fn retry(
        self: &Arc<Self>,
        alerts: &Arc<Alerts>,
        threads: &Threads,
        runtime: &Handle,
    ) -> bool {
        let mut state = self.state();
        let State::Waiting { attempt, wait, due } = &mut *state else {
            return false;
        };
        let now = attempt.clocks.read().monotonic;
        if now < *due {
            return false;
        }
        let next = wait.saturating_mul(2).min(RETRY_WAIT_MAX);
        let (again, opening) = (attempt.clone(), Arc::clone(self));
        let (alerts, of_writer) = (Arc::clone(alerts), threads.clone());
        let (data, runtime) = (attempt.paths.data.clone(), runtime.clone());
        let started = threads.spawn("core-db-open".to_owned(), move || {
            match opening.attempt(again, next, &alerts, &of_writer) {
                Ok(false) => {}
                Ok(true) => {
                    log::line(format_args!("core.db is open"));
                    alerts.raise(InstanceAdminAlert::CoreDbOpenedLate);
                    // Looked at as the Core started, without what `core.db` knows of it (D162).
                    runtime.block_on(check_wrappers(&data, opening.get(), &alerts));
                }
                Err(reason) if reason.may_pass() => {
                    log::line(format_args!("core.db is still not open: {reason}"));
                }
                Err(reason) => log::line(format_args!(
                    "core.db is not open and is not tried again: {reason}"
                )),
            }
        });
        match started {
            Ok(()) => {
                *state = State::Trying;
                true
            }
            Err(_) => {
                *wait = next;
                *due = now.saturating_add(next);
                false
            }
        }
    }

    /// Has the writer close the file, or an attempt under way close it as soon as it is open.
    pub(crate) fn stop(&self) {
        *self.state() = State::Stopped;
        if let Some(core_db) = self.get() {
            core_db.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::Instant;

    use super::*;
    use crate::audit::tests::LONG;
    use crate::clock::testing::SetClocks;
    use crate::core_db::tests::{new_paths, utc};
    use crate::core_db::{BesideNewCoreDb, create, store_of};
    use crate::record::tests::noon;

    /// An attempt that opens the file after the Core was told to stop closes it again.
    #[test]
    fn a_file_opened_as_the_core_stops_is_closed() {
        let paths = new_paths("opening-stopped");
        let clocks = Arc::new(SetClocks::at(noon()));
        create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &*clocks).expect("created");
        let opening = Opening::default();
        opening.stop();
        let threads = Threads::new();
        let attempt = Attempt { paths, clocks };
        let is_open = opening
            .attempt(attempt, RETRY_WAIT_FIRST, &Arc::default(), &threads)
            .expect("opened");
        assert!(!is_open);
        assert!(opening.get().is_none());
        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        runtime.block_on(async { threads.ended(Instant::now() + LONG).await });
        assert_eq!(threads.left(), 0, "its writer ended");
    }

    /// Second review: such an attempt tells nobody that the file is open.
    #[test]
    fn a_file_closed_as_the_core_stops_is_not_said_open() {
        let paths = new_paths("opening-stopped-late");
        let clocks = Arc::new(SetClocks::at(noon()));
        create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &*clocks).expect("created");
        let (opening, alerts) = (Arc::new(Opening::default()), Arc::new(Alerts::default()));
        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        let threads = Threads::new();
        let mut other = store_of(&paths);
        let began = other.transaction(|_| {
            // The attempt waits for the lock this transaction holds, until after the stop.
            *opening.state() = State::Waiting {
                attempt: Attempt {
                    paths: paths.clone(),
                    clocks: Arc::<SetClocks>::clone(&clocks),
                },
                wait: RETRY_WAIT_FIRST,
                due: Duration::ZERO,
            };
            let began = opening.retry(&alerts, &threads, runtime.handle());
            opening.stop();
            Ok::<_, vilicus_storage::Error>(began)
        });
        drop(other);
        assert!(began.expect("released"), "due");
        runtime.block_on(async { threads.ended(Instant::now() + LONG).await });
        assert_eq!(threads.left(), 0);
        assert!(alerts.raised().is_empty());
        let stored = store_of(&paths).transaction(|tables| tables.alerts());
        assert!(stored.expect("read").is_empty());
    }
}

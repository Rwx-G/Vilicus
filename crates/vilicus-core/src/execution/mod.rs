//! The execution model of the Core (spine AD-9, D128, D136; Story 5.1): where each kind of work
//! runs.
//!
//! - The **async runtime** waits: for sockets, timers, and the replies of the two below. Nothing
//!   that blocks runs on it.
//! - The **blocking pool** ([`BlockingPool`]) runs the Core's own work that takes the processor for
//!   long: Argon2id, HPKE, file copies, migrations, the opening of a partition's files. It has one
//!   permit fewer than the host's cores ([`pool_permits`]). Module code never runs on it: it may
//!   never return, and would keep the permit.
//! - One **writer thread** per open module file ([`FileWriter`]) owns the file's only write
//!   connection and runs, in arrival order, every call of module code on that file, inside the
//!   boundary of [`Boundary`](crate::boundary::Boundary).
//! - One **delivery thread** per partition being opened runs the event consumers due at its unlock,
//!   before the writers start, and ends then.
//!
//! An action (`Execution::act`) runs in a task of its own, from its write to its audit entry.
//!
//! `spikes/core-execution` (Story 1.15, E32) measured this model; the code here is the product's.
//!
//! Every thread this module makes has a stack of [`THREAD_STACK`] bytes. A panic of the Core, on
//! any of them, reaches the panic hook of D131, which wipes the keys and aborts, before anything
//! here sees it; a panic of module code stops at the boundary of its call (D151). The errors
//! [`PoolError::Panicked`] and [`WriterError::Panicked`] are what a process without that hook, a
//! test, gets instead.

use std::fmt;
use std::io;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::runtime::{Builder, Handle, Runtime};
use tokio::time::Instant;

use crate::alert::Alerts;
use crate::audit::{APPEND_SOCKET, Bounds, Trail};
use crate::availability::ModuleStates;
use crate::clock::Clocks;
use crate::core_db::{ClockTrust, CoreDb, CoreDbUnavailable, CorePaths, Opening, SpoolSize};
use crate::handlers::Handlers;

mod action;
pub(crate) mod commit_clock;
mod latency;
mod partition;
mod pool;
mod postman;
mod progress;
#[cfg(test)]
pub(crate) mod tests;
pub(crate) mod threads;
mod writer;

pub use action::{ActionError, Refusal};
pub use latency::{ACTION_LATENCY_TARGET, ActionLatencies, ActionLatency, ActionTimer, Stage};
use partition::Partitions;
pub use partition::{
    CloseReport, ClosedFile, OpenPartitionError, PartitionBringUp, PartitionClose,
    PartitionOpening, PartitionWriters,
};
pub use pool::{BlockingPool, DeriveError, PoolError};
pub(crate) use progress::{InProgress, Progress};
pub(crate) use threads::Threads;
pub use writer::{Commits, FileWriter, OpenFile, ScopeFile, TimedWrite, WriteTiming, WriterError};

/// Bytes of stack of every thread that may run a key operation or module code: the threads of the
/// runtime, of the blocking pool and of the writers. It is the size the standard library gives its
/// threads and the one the tests of the crates run on, stated here so that no environment variable
/// (`RUST_MIN_STACK`) and no default of a dependency changes it.
pub const THREAD_STACK: usize = 2 * 1024 * 1024;

// The scrub of a key operation (D154) overwrites this much stack below the call that ends it, so a
// thread's stack holds it many times over, whatever the depth the operation was called at.
const _: () = assert!(THREAD_STACK >= 16 * vilicus_crypto::STACK_SCRUB_LEN);

/// The permits of the blocking pool on a host of `cores` cores: one fewer, so that the runtime and
/// the writers keep a core, and at least one (D136). It bounds the cores the pool takes only because an Argon2id
/// derivation computes its lanes on its own thread (D129).
///
/// ```
/// use std::num::NonZeroUsize;
/// use vilicus_core::execution::pool_permits;
///
/// let permits = |cores| pool_permits(NonZeroUsize::new(cores).unwrap()).get();
/// assert_eq!(permits(4), 3, "the reference host");
/// assert_eq!((permits(1), permits(2)), (1, 1));
/// ```
pub fn pool_permits(cores: NonZeroUsize) -> NonZeroUsize {
    NonZeroUsize::new(cores.get() - 1).unwrap_or(NonZeroUsize::MIN)
}

/// The cores this process may use: the host's, or fewer when its CPU affinity or its control group's
/// quota says so.
fn cores() -> io::Result<NonZeroUsize> {
    std::thread::available_parallelism()
}

/// The execution model as one Core process holds it: the pool, what the writers share, and the
/// partitions, whose lives it owns.
pub struct Execution {
    runtime: Handle,
    workers: NonZeroUsize,
    pool: BlockingPool,
    handlers: Handlers,
    states: Arc<ModuleStates>,
    latencies: Arc<ActionLatencies>,
    partitions: Arc<Partitions>,
    alerts: Arc<Alerts>,
    core_db: Arc<Opening>,
    trail: Trail,
    threads: Threads,
    last: Mutex<Option<LastWork>>,
}

/// What is done at the end of the Core, once its last audit entries were sent.
type LastWork = Pin<Box<dyn Future<Output = ()> + Send>>;

impl fmt::Debug for Execution {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Execution")
            .field("pool", &self.pool)
            .finish_non_exhaustive()
    }
}

impl Execution {
    /// The async runtime and the execution model over it, for `cores` cores: that many runtime
    /// workers and [`pool_permits`] of them for the pool. The audit writer listens on `audit`, and is waited
    /// for as `bounds` says; the spool of its entries is that of `core_db`, which is not open yet.
    pub(crate) fn start(
        handlers: Handlers,
        states: Arc<ModuleStates>,
        cores: NonZeroUsize,
        audit: PathBuf,
        bounds: Bounds,
        core_db: Opening,
    ) -> io::Result<(Runtime, Self)> {
        let permits = pool_permits(cores);
        let runtime = Builder::new_multi_thread()
            .worker_threads(cores.get())
            .max_blocking_threads(permits.get())
            .thread_stack_size(THREAD_STACK)
            .thread_name("vilicus-core")
            .enable_io()
            .enable_time()
            .build()?;
        let threads = Threads::new();
        let alerts = Arc::new(Alerts::default());
        let core_db = Arc::new(core_db);
        let trail = Trail::start(
            runtime.handle(),
            audit,
            Arc::clone(&core_db),
            Arc::clone(&alerts),
            bounds,
        )?;
        let execution = Self {
            runtime: runtime.handle().clone(),
            workers: cores,
            pool: BlockingPool::new(runtime.handle().clone(), permits, threads.clone()),
            handlers,
            partitions: Arc::new(Partitions::new(
                Arc::clone(&states),
                Arc::clone(&alerts),
                trail.clone(),
            )),
            alerts,
            core_db,
            trail,
            states,
            latencies: Arc::new(ActionLatencies::default()),
            threads,
            last: Mutex::default(),
        };
        Ok((runtime, execution))
    }

    /// As [`start`](Self::start), for the cores this process may use and the audit writer of the host, or
    /// the one on `audit`, with a spool of `spool_entries`.
    pub(crate) fn start_on_host(
        handlers: Handlers,
        states: Arc<ModuleStates>,
        audit: Option<PathBuf>,
        spool_entries: u32,
    ) -> io::Result<(Runtime, Self)> {
        let audit = audit.unwrap_or_else(|| APPEND_SOCKET.into());
        let core_db = Opening::new(SpoolSize::of(spool_entries));
        Self::start(handlers, states, cores()?, audit, Bounds::CORE, core_db)
    }

    /// The threads that a test waits for as it ends.
    #[cfg(test)]
    pub(crate) fn threads_for_tests(&self) -> Threads {
        self.threads.clone()
    }

    /// How many threads the async runtime runs its tasks on.
    pub fn workers(&self) -> NonZeroUsize {
        self.workers
    }

    /// The blocking pool.
    pub fn pool(&self) -> &BlockingPool {
        &self.pool
    }

    /// The code of the registered modules.
    pub fn handlers(&self) -> Handlers {
        self.handlers
    }

    /// The availability state of every module file.
    pub fn states(&self) -> &Arc<ModuleStates> {
        &self.states
    }

    /// What the actions of this process took, stage by stage.
    pub fn latencies(&self) -> &Arc<ActionLatencies> {
        &self.latencies
    }

    /// Where the Core's components raise their alerts.
    pub fn alerts(&self) -> &Arc<Alerts> {
        &self.alerts
    }

    /// The way to the audit log.
    pub fn trail(&self) -> &Trail {
        &self.trail
    }

    /// Has the audit entries `core.db` holds sent for as long as the Core runs.
    pub(crate) fn send_core_entries(&self) {
        self.runtime.spawn(self.trail.clone().send_core_entries());
    }

    /// Has `work` done at the end, once the last audit entries were sent, if there is time.
    pub(crate) fn do_last(&self, work: impl Future<Output = ()> + Send + 'static) {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::pin(work));
    }

    /// `core.db`, when it is open.
    pub fn core_db(&self) -> Option<&CoreDb> {
        self.core_db.get()
    }

    /// Where `core.db` is once it is open, for what is made before.
    pub(crate) fn core_db_opening(&self) -> Arc<Opening> {
        Arc::clone(&self.core_db)
    }

    /// Whether the clocks of the host are trusted, which nothing says without `core.db`.
    pub fn clock_trust(&self) -> ClockTrust {
        self.core_db()
            .map_or(ClockTrust::Unknown, CoreDb::clock_trust)
    }

    /// Opens `core.db` at `paths`, on `clocks`: once in the life of the process. When it is refused,
    /// nothing takes its place; a refusal that [may pass](CoreDbUnavailable::may_pass) is tried again from
    /// the main loop.
    pub fn open_core_db(
        &self,
        paths: &CorePaths,
        clocks: Arc<dyn Clocks>,
    ) -> Result<(), CoreDbUnavailable> {
        self.core_db
            .open(paths, clocks, &self.alerts, &self.threads)
    }

    /// Has the deadlines looked at and the waiting alerts stored, or `core.db` opened when an attempt is
    /// due, on a thread of its own; true when such an attempt began. It waits for neither.
    pub(crate) fn turn_core_db(&self) -> bool {
        match self.core_db() {
            Some(core_db) => {
                core_db.tick();
                false
            }
            None => self
                .core_db
                .retry(&self.alerts, &self.threads, &self.runtime),
        }
    }

    /// Waits until no thread is left that may use a database and no job runs, at most until `deadline`.
    pub(crate) async fn threads_ended(&self, deadline: Instant) {
        self.threads.ended(deadline).await;
    }

    /// How many threads that may use a database are left, and how many jobs.
    pub(crate) fn threads_left(&self) -> usize {
        self.threads.left()
    }

    /// How many threads and jobs are at work.
    #[cfg(test)]
    pub(crate) fn threads_at_work(&self) -> usize {
        self.threads.at_work()
    }
}

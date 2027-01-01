//! One writer thread per open module file (AD-9): it owns the file's only write connection and the
//! read connections its calls read other modules' files on, and runs the jobs it is sent one at a
//! time, in arrival order.
//!
//! The async side sends a job and awaits its reply, so a handler that blocks holds back the later
//! jobs of its own file and nothing else. The queue is bounded: a caller waits for room without
//! holding a thread.
//!
//! The read connection of another module's file is opened by the thread at the first read of that
//! file, inside the call the availability states registered on it, so it is never opened under a
//! migration (D151), and kept until the writer closes.

use std::cell::OnceCell;
use std::fmt;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::mpsc::error::SendTimeoutError;
use tokio::sync::{Notify, mpsc, oneshot};
use vilicus_storage::{
    AuditIntentRow, CommitError, FileKeying, Handle, ModuleFile, Partition, Read, Write,
};
use vilicus_types::{HANDLER_TIME_BUDGET, Id, ModuleName};

use super::{Threads, commit_clock};
use crate::api::{ApiFiles, Apis};
use crate::audit::ParameterHashes;
use crate::availability::{Connection, ModuleStates};
use crate::boundary::Boundary;
use crate::log;
use crate::registry::Registry;

/// Jobs a writer keeps waiting beside the one it runs; a further caller waits for room.
/// `[ASSUMPTION]`, to be judged with the reference-host run of E32.
pub(super) const QUEUED_JOBS: usize = 64;

/// Entries the audit log took before the writer removes them from its file, in one commit for all. A crash
/// before it only has them sent again. `[ASSUMPTION]`.
pub(super) const RECORDED_AT_ONCE: usize = 32;

/// Entries read from the file at once.
const ENTRIES_PAGE: u32 = 64;

/// The audit entries of the file that the log has, and the file still.
type Recorded = Arc<Mutex<Vec<Id>>>;

type Job = Box<dyn FnOnce(&OpenFile<'_>) + Send>;

/// What a job works on: the write handle of the writer's file, and the boundary its calls of module
/// code run in.
pub struct OpenFile<'a> {
    /// The write handle.
    pub handle: &'a Handle<Write>,
    /// The boundary of AD-9, its typed reads served by this thread.
    pub boundary: Boundary<'a>,
}

/// A module file and what keys it, as the threads that open it share them.
#[derive(Clone)]
pub struct ScopeFile {
    /// The file.
    pub file: ModuleFile,
    /// Its key, kept in memory for as long as a writer that may read the file is open.
    pub key: Arc<dyn FileKeying + Send + Sync>,
}

impl fmt::Debug for ScopeFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("ScopeFile")
            .field(&self.file.file_name())
            .finish()
    }
}

/// The transactions one job committed and the time they took in `COMMIT`.
///
/// `COMMIT` appends the transaction to the write-ahead log and syncs it, and now and then moves the
/// log into the file, with syncs of its own. So its time is that of the syncs and of the writes around them:
/// an upper bound of the time in `fsync`, which SQLite does not report apart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Commits {
    /// How many: a `COMMIT` that failed is none.
    pub count: u32,
    /// Whether one failed, and may have left its transaction in the file all the same
    /// ([`CommitError::is_in_doubt`]).
    pub is_one_in_doubt: bool,
    /// The time in `COMMIT`, together, with that of those that failed.
    pub duration: Duration,
}

impl Commits {
    pub(super) const NONE: Self = Self {
        count: 0,
        is_one_in_doubt: false,
        duration: Duration::ZERO,
    };

    /// These, and one more that took `duration` and ended as `committed`.
    pub(super) fn and(self, duration: Duration, committed: &Result<(), CommitError>) -> Self {
        let is_in_doubt = matches!(committed, Err(failed) if failed.is_in_doubt);
        Self {
            count: self.count.saturating_add(u32::from(committed.is_ok())),
            is_one_in_doubt: self.is_one_in_doubt || is_in_doubt,
            duration: self.duration.saturating_add(duration),
        }
    }
}

/// Where the time of one job went.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteTiming {
    /// From the caller's request until the writer thread started the job.
    pub queued: Duration,
    /// The job on the writer thread, its commits included.
    pub write: Duration,
    /// The commits of its calls of module code.
    pub commits: Commits,
}

/// What a job returned, and where its time went.
#[derive(Debug)]
pub struct TimedWrite<T> {
    /// What the job returned.
    pub value: T,
    /// Where its time went.
    pub timing: WriteTiming,
}

/// Why a job gave no result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WriterError {
    /// The writer is closed, or closing: the job did not run.
    Closed,
    /// The writer's queue stayed full for [`HANDLER_TIME_BUDGET`]: the job did not run.
    Busy,
    /// The Core's code panicked in the job. The transaction it was in was rolled back; what the job
    /// committed before stays. The Core process aborts before this is returned (D131); a panic of
    /// module code never gives it (D151).
    Panicked,
}

impl fmt::Display for WriterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Closed => "the file's writer is closed",
            Self::Busy => "the file's writer has too many jobs waiting",
            Self::Panicked => "a job of the file's writer panicked",
        })
    }
}

impl std::error::Error for WriterError {}

/// The writer thread of one open module file.
#[derive(Debug)]
pub struct FileWriter {
    file: ModuleFile,
    /// `None` once the writer closes.
    queue: Mutex<Option<mpsc::Sender<Job>>>,
    /// The thread's last word, taken by whoever closes the writer.
    closed: Mutex<Option<oneshot::Receiver<Result<(), vilicus_storage::Error>>>>,
    recorded: Recorded,
    /// Told when the outbox of the file has something to deliver.
    mail: Notify,
}

/// What a job that was queued gives, once it ran.
type Queued<T> = oneshot::Receiver<TimedWrite<T>>;

/// Queues `job` for the thread that `queue` feeds.
async fn send_to<T: Send + 'static>(
    queue: &mpsc::Sender<Job>,
    requested: Instant,
    job: impl FnOnce(&OpenFile<'_>) -> T + Send + 'static,
) -> Result<Queued<T>, WriterError> {
    let (reply, result) = oneshot::channel();
    let timed: Job = Box::new(move |file| {
        let started = Instant::now();
        let value = job(file);
        let timing = WriteTiming {
            queued: started.duration_since(requested),
            write: started.elapsed(),
            commits: commit_clock::take(),
        };
        // The caller may have stopped waiting.
        let _ = reply.send(TimedWrite { value, timing });
    });
    queue
        .send_timeout(timed, HANDLER_TIME_BUDGET)
        .await
        .map_err(|error| match error {
            SendTimeoutError::Timeout(_) => WriterError::Busy,
            SendTimeoutError::Closed(_) => WriterError::Closed,
        })?;
    Ok(result)
}

/// Keeps the thread of a file at work until it is dropped, also once its writer was stopped: for a delivery, which has
/// to write how its attempt ended.
pub(super) struct Lease(mpsc::Sender<Job>);

impl Lease {
    /// As [`FileWriter::run`].
    pub(super) async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce(&OpenFile<'_>) -> T + Send + 'static,
    ) -> Result<TimedWrite<T>, WriterError> {
        let queued = send_to(&self.0, Instant::now(), job).await?;
        queued.await.map_err(|_| WriterError::Panicked)
    }
}

impl FileWriter {
    /// Starts the writer of `handle`'s file, which owns `handle` from now on. Its calls read the
    /// files of `scope` through the typed APIs of `registry`'s modules, and their entries have
    /// what `hashes` makes. `states` counts the
    /// handle's connection already, and is told when the thread, one of `threads`, closed it.
    pub(super) fn spawn(
        handle: Handle<Write>,
        scope: Vec<ScopeFile>,
        registry: Registry,
        states: Arc<ModuleStates>,
        hashes: ParameterHashes,
        threads: &Threads,
    ) -> io::Result<Self> {
        let file = handle.file().clone();
        let (queue, jobs) = mpsc::channel(QUEUED_JOBS);
        let (report, closed) = oneshot::channel();
        let recorded = Recorded::default();
        let of_thread = Arc::clone(&recorded);
        threads.spawn(format!("writer-{}", file.module()), move || {
            // Nobody may be waiting for the report any more.
            let _ = report.send(serve(
                handle, scope, registry, &states, &hashes, jobs, &of_thread,
            ));
        })?;
        Ok(Self {
            file,
            queue: Mutex::new(Some(queue)),
            closed: Mutex::new(Some(closed)),
            recorded,
            mail: Notify::new(),
        })
    }

    /// The writer's file.
    pub fn file(&self) -> &ModuleFile {
        &self.file
    }

    /// Runs `job` on the writer thread, after the jobs sent before it. Once it is queued it runs,
    /// also when the caller stops waiting for it. The wait for room in the queue is bounded by the
    /// time one call may take ([`WriterError::Busy`]).
    pub(crate) async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce(&OpenFile<'_>) -> T + Send + 'static,
    ) -> Result<TimedWrite<T>, WriterError> {
        let requested = Instant::now();
        let queue = self.queue().ok_or(WriterError::Closed)?;
        let queued = send_to(&queue, requested, job).await?;
        // Whoever waits for the job does not keep the thread from ending, also when nothing polls it.
        drop(queue);
        queued.await.map_err(|_| WriterError::Panicked)
    }

    /// How many jobs wait for the thread.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        let queue = self.queue().expect("open");
        queue.max_capacity() - queue.capacity()
    }

    fn queue(&self) -> Option<mpsc::Sender<Job>> {
        self.queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Keeps the thread at work for as long as the lease is held; `None` once the writer was stopped.
    pub(super) fn lease(&self) -> Option<Lease> {
        self.queue().map(Lease)
    }

    /// The outbox of the file has something to deliver.
    pub(crate) fn has_mail(&self) {
        self.mail.notify_one();
    }

    /// Returns once [`has_mail`](Self::has_mail) was said since the last time.
    pub(super) async fn mail(&self) {
        self.mail.notified().await;
    }

    /// The audit log has the entry `id` of the file, which is removed from it later, with others.
    pub(crate) fn recorded(&self, id: Id) {
        let is_due = {
            let mut recorded = self.recorded.lock().unwrap_or_else(PoisonError::into_inner);
            recorded.push(id);
            recorded.len() >= RECORDED_AT_ONCE
        };
        let queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if let (true, Some(queue)) = (is_due, &*queue) {
            let recorded = Arc::clone(&self.recorded);
            // With the queue full, the next entry does it, or the closing of the file.
            let _ = queue.try_send(Box::new(move |file| {
                forget_recorded(file.handle, &recorded)
            }));
        }
    }

    /// The audit entries of the file after position `after` that the log is not known to have, a page of
    /// them.
    pub(super) async fn owed_entries(
        &self,
        after: i64,
    ) -> Result<Result<Vec<AuditIntentRow>, vilicus_storage::Error>, WriterError> {
        let recorded = Arc::clone(&self.recorded);
        let page = self.run(move |file| {
            forget_recorded(file.handle, &recorded);
            file.handle.pending_audit_intents(after, ENTRIES_PAGE)
        });
        page.await.map(|page| page.value)
    }

    /// Takes no further job: the thread ends once it ran those it has, then closes its
    /// connections.
    pub(super) fn stop(&self) {
        self.queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }

    /// What the thread reports once it closed its connections; `None` when it was asked before.
    pub(super) fn take_closed(
        &self,
    ) -> Option<oneshot::Receiver<Result<(), vilicus_storage::Error>>> {
        self.closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

/// The writer thread: runs `jobs` until the writer is stopped, then closes every connection it
/// holds, the read ones first, and returns the first failure.
fn serve(
    handle: Handle<Write>,
    scope: Vec<ScopeFile>,
    registry: Registry,
    states: &Arc<ModuleStates>,
    hashes: &ParameterHashes,
    mut jobs: mpsc::Receiver<Job>,
    recorded: &Recorded,
) -> Result<(), vilicus_storage::Error> {
    let readers = Readers::new(scope, registry, Arc::clone(states));
    while let Some(job) = jobs.blocking_recv() {
        let file = OpenFile {
            handle: &handle,
            boundary: Boundary {
                states,
                budget: HANDLER_TIME_BUDGET,
                apis: Some(Apis {
                    registry,
                    files: &readers,
                }),
                hashes,
            },
        };
        if catch_unwind(AssertUnwindSafe(|| job(&file))).is_err() {
            log::line(format_args!(
                "{}: a job of the writer panicked; its open transaction was rolled back",
                handle.file().file_name()
            ));
        }
    }
    forget_recorded(&handle, recorded);
    let read = readers.close();
    let file = handle.file().clone();
    let written = handle.close();
    states.connections_closed(file.module(), file.partition(), Connection::Write);
    read.and(written)
}

/// Removes the entries of `recorded` from the file of `handle`. Those it could not remove are sent again at
/// the next unlock, and recorded once.
fn forget_recorded(handle: &Handle<Write>, recorded: &Recorded) {
    let recorded = std::mem::take(&mut *recorded.lock().unwrap_or_else(PoisonError::into_inner));
    if recorded.is_empty() {
        return;
    }
    if let Err(error) = handle.remove_audit_intents(&recorded) {
        log::line(format_args!(
            "{}: recorded audit entries stay in the file: {error}",
            handle.file().file_name()
        ));
    }
}

/// The read connections of one thread, each opened at the first read of its file.
pub(super) struct Readers {
    files: Vec<(ScopeFile, OnceCell<Handle<Read>>)>,
    registry: Registry,
    states: Arc<ModuleStates>,
}

impl Readers {
    pub(super) fn new(
        scope: Vec<ScopeFile>,
        registry: Registry,
        states: Arc<ModuleStates>,
    ) -> Self {
        Self {
            files: scope
                .into_iter()
                .map(|file| (file, OnceCell::new()))
                .collect(),
            registry,
            states,
        }
    }

    /// Closes the connections it opened, and returns the first failure once every one was closed.
    pub(super) fn close(self) -> Result<(), vilicus_storage::Error> {
        let mut first = Ok(());
        for (scope, reader) in self.files {
            if let Some(reader) = reader.into_inner() {
                let closed = reader.close();
                let file = &scope.file;
                self.states
                    .connections_closed(file.module(), file.partition(), Connection::Read);
                first = first.and(closed);
            }
        }
        first
    }
}

impl ApiFiles for Readers {
    fn reader(&self, module: &ModuleName, partition: Partition) -> Option<&Handle<Read>> {
        let (scope, reader) = self.files.iter().find(|(scope, _)| {
            scope.file.module() == module && scope.file.partition() == partition
        })?;
        if reader.get().is_none() {
            match self.registry.open::<Read>(&scope.file, &*scope.key) {
                Ok(opened) => {
                    self.states
                        .connections_opened(module, partition, Connection::Read);
                    let _ = reader.set(opened);
                }
                Err(error) => log::line(format_args!(
                    "{}: no read connection for the calls of another module: {error}",
                    scope.file.file_name()
                )),
            }
        }
        reader.get()
    }
}

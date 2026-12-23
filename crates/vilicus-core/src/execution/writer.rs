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
use tokio::sync::{mpsc, oneshot};
use vilicus_storage::{FileKeying, Handle, ModuleFile, Partition, Read, Write};
use vilicus_types::{HANDLER_TIME_BUDGET, ModuleName};

use super::progress::InProgress;
use super::{THREAD_STACK, commit_clock};
use crate::api::{ApiFiles, Apis};
use crate::availability::ModuleStates;
use crate::boundary::Boundary;
use crate::log;
use crate::registry::Registry;

/// Jobs a writer keeps waiting beside the one it runs; a further caller waits for room.
/// `[ASSUMPTION]`, to be judged with the reference-host run of E32.
pub(super) const QUEUED_JOBS: usize = 64;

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
    /// How many.
    pub count: u32,
    /// Their time in `COMMIT`, together.
    pub duration: Duration,
}

impl Commits {
    pub(super) const NONE: Self = Self {
        count: 0,
        duration: Duration::ZERO,
    };

    /// These, and one more that took `duration`.
    pub(super) fn and(self, duration: Duration) -> Self {
        Self {
            count: self.count.saturating_add(1),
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
}

impl FileWriter {
    /// Starts the writer of `handle`'s file, which owns `handle` from now on. Its calls read the
    /// files of `scope` through the typed APIs of `registry`'s modules. `states` counts the
    /// handle's connection already, and is told when the thread closed it; `running` counts the
    /// thread until then.
    pub(super) fn spawn(
        handle: Handle<Write>,
        scope: Vec<ScopeFile>,
        registry: Registry,
        states: Arc<ModuleStates>,
        running: InProgress,
    ) -> io::Result<Self> {
        let file = handle.file().clone();
        let (queue, jobs) = mpsc::channel(QUEUED_JOBS);
        let (report, closed) = oneshot::channel();
        std::thread::Builder::new()
            .name(format!("writer-{}", file.module()))
            .stack_size(THREAD_STACK)
            .spawn(move || {
                let _running = running;
                // Nobody may be waiting for the report any more.
                let _ = report.send(serve(handle, scope, registry, &states, jobs));
            })?;
        Ok(Self {
            file,
            queue: Mutex::new(Some(queue)),
            closed: Mutex::new(Some(closed)),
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
        let queue = self
            .queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(WriterError::Closed)?;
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
        drop(queue);
        result.await.map_err(|_| WriterError::Panicked)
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
    mut jobs: mpsc::Receiver<Job>,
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
            },
        };
        if catch_unwind(AssertUnwindSafe(|| job(&file))).is_err() {
            log::line(format_args!(
                "{}: a job of the writer panicked; its open transaction was rolled back",
                handle.file().file_name()
            ));
        }
    }
    let read = readers.close();
    let file = handle.file().clone();
    let written = handle.close();
    states.connections_closed(file.module(), file.partition());
    read.and(written)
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
                self.states
                    .connections_closed(scope.file.module(), scope.file.partition());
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
                    self.states.connections_opened(module, partition);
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

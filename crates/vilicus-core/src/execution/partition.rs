//! A partition's files from unlock to lock (AD-9, AD-54, D151): brought up on the blocking pool,
//! then each file handed to a writer thread of its own, until the partition is locked.
//!
//! During the bring-up the pool's thread is the only holder of the files, and it runs the outbox
//! deliveries, consumers' code included, before any writer exists. A delivery needs the write
//! connections of several files on one thread, which no thread has afterwards: what delivers the
//! events of a call committed later is not built (Story 5.1, Open points).

use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::{Instant, timeout_at};
use vilicus_storage::Partition;
use vilicus_types::{HANDLER_TIME_BUDGET, ModuleName};

use super::writer::Readers;
use super::{Execution, FileWriter, PoolError, ScopeFile};
use crate::api::Apis;
use crate::availability::{Generation, ModuleStates};
use crate::boundary::Boundary;
use crate::bus::LinkTable;
use crate::handlers::Handlers;
use crate::log;
use crate::record::Stamper;
use crate::registry::FileToMigrate;
use crate::startup::{BringUpError, BringUpReport, Delivery, Rekey, bring_up};

/// What a partition's bring-up needs, given to the pool's thread.
pub struct PartitionOpening {
    /// The unlock it acts for.
    pub generation: Generation,
    /// The partition's module files with their keys.
    pub files: Vec<ScopeFile>,
    /// The household's files a member's partition reads (AD-5); empty for another partition. The
    /// writers keep their keys until they close, so a member's partition is closed before the
    /// household's.
    pub household: Vec<ScopeFile>,
    /// The re-key of the files after a rotation.
    pub rekey: Box<dyn Rekey + Send>,
    /// The partition's link table.
    pub links: Box<dyn LinkTable + Send>,
    /// The time and the ids of the deliveries.
    pub stamper: Box<dyn Stamper + Send>,
}

/// Why a partition did not open.
#[derive(Debug)]
#[non_exhaustive]
pub enum OpenPartitionError {
    /// The files given are not the partition's.
    BringUp(BringUpError),
    /// A writer thread did not start: the partition is locked again.
    Thread(io::Error),
    /// The pool did not run the bring-up.
    Pool(PoolError),
}

impl fmt::Display for OpenPartitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BringUp(error) => write!(formatter, "{error}"),
            Self::Thread(error) => write!(formatter, "a writer thread did not start: {error}"),
            Self::Pool(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for OpenPartitionError {}

/// The writers of the ready files of one unlocked partition.
#[derive(Debug)]
pub struct PartitionWriters {
    generation: Generation,
    writers: Vec<FileWriter>,
}

impl PartitionWriters {
    /// The partition.
    pub fn partition(&self) -> Partition {
        self.generation.partition()
    }

    /// The writer of `module`'s file, when the file is open.
    pub fn writer(&self, module: &ModuleName) -> Option<&FileWriter> {
        self.writers
            .iter()
            .find(|writer| writer.file().module() == module)
    }
}

/// How one file closed.
#[derive(Debug)]
#[non_exhaustive]
pub enum ClosedFile {
    /// Its writer ended its jobs and closed its connections.
    Closed,
    /// Its writer ended, and a connection reported a failure as it closed.
    CloseFailed(vilicus_storage::Error),
    /// A job still ran at the bound. Its thread is left to end on its own and closes the file then;
    /// until it does, the file is neither re-keyed nor migrated (D151).
    Abandoned,
}

/// How each file of a partition closed.
pub type CloseReport = Vec<(ModuleName, ClosedFile)>;

impl Execution {
    /// Brings a partition up on the blocking pool ([`bring_up`]), then starts a writer thread for
    /// each file that serves. The partition's keys were derived and its files are `opening`
    /// ([`ModuleStates::unlock_partition`]).
    pub async fn open_partition(
        &self,
        opening: PartitionOpening,
    ) -> Result<(Arc<PartitionWriters>, BringUpReport), OpenPartitionError> {
        let handlers = self.handlers;
        let states = Arc::clone(&self.states);
        let (writers, report) = self
            .pool
            .run(move || open(opening, handlers, &states))
            .await
            .map_err(OpenPartitionError::Pool)??;
        let writers = Arc::new(writers);
        self.partitions().push(Arc::clone(&writers));
        Ok((writers, report))
    }

    /// Locks `writers`' partition and closes its files: every file is `locked` at once, so a job
    /// still queued that calls module code is answered `module_unavailable`; the job each writer
    /// runs ends its transaction; then the connections close. What is not closed within `bound` is
    /// abandoned. A partition unlocked again since `writers` were opened stays unlocked.
    pub async fn close_partition(
        &self,
        writers: &Arc<PartitionWriters>,
        bound: Duration,
    ) -> CloseReport {
        self.partitions().retain(|open| !Arc::ptr_eq(open, writers));
        if self.states.is_current(writers.generation) {
            self.states.lock_partition(writers.partition());
        }
        for writer in &writers.writers {
            writer.stop();
        }
        let deadline = Instant::now() + bound;
        let mut report = CloseReport::new();
        for writer in &writers.writers {
            // Closed twice: the first caller has the report.
            let Some(closed) = writer.take_closed() else {
                continue;
            };
            let outcome = match timeout_at(deadline, closed).await {
                Ok(Ok(Ok(()))) => ClosedFile::Closed,
                Ok(Ok(Err(error))) => ClosedFile::CloseFailed(error),
                Ok(Err(_)) | Err(_) => ClosedFile::Abandoned,
            };
            match &outcome {
                ClosedFile::Closed => {}
                ClosedFile::CloseFailed(error) => log::line(format_args!(
                    "{}: closed with a failure: {error}",
                    writer.file().file_name()
                )),
                ClosedFile::Abandoned => log::line(format_args!(
                    "{}: a call still runs; its file closes when the call ends",
                    writer.file().file_name()
                )),
            }
            report.push((writer.file().module().clone(), outcome));
        }
        report
    }
}

/// The bring-up and the start of the writers, on a thread of the pool.
fn open(
    opening: PartitionOpening,
    handlers: Handlers,
    states: &Arc<ModuleStates>,
) -> Result<(PartitionWriters, BringUpReport), OpenPartitionError> {
    let PartitionOpening {
        generation,
        files,
        household,
        mut rekey,
        mut links,
        mut stamper,
    } = opening;
    let registry = handlers.registry();
    let targets: Vec<FileToMigrate<'_>> = files
        .iter()
        .map(|scope| FileToMigrate {
            file: &scope.file,
            key: &*scope.key,
            verified_backup: None,
        })
        .collect();
    let household_readers = Readers::new(household.clone(), registry, Arc::clone(states));
    let mut code = handlers;
    let brought_up = bring_up(
        &registry,
        &Boundary {
            states,
            budget: HANDLER_TIME_BUDGET,
            apis: Some(Apis {
                registry,
                files: &household_readers,
            }),
        },
        generation,
        &targets,
        &mut *rekey,
        Delivery {
            code: &mut code,
            links: &mut *links,
            stamper: &mut *stamper,
        },
    );
    if let Err(error) = household_readers.close() {
        log::line(format_args!(
            "a household file read by a bring-up closed with a failure: {error}"
        ));
    }
    let (open, report) = brought_up.map_err(OpenPartitionError::BringUp)?;
    let mut scope = files;
    scope.extend(household);
    let mut handles = open.into_write_handles().into_iter();
    let mut writers = Vec::new();
    while let Some(handle) = handles.next() {
        let file = handle.file().clone();
        match FileWriter::spawn(handle, scope.clone(), registry, Arc::clone(states)) {
            Ok(writer) => writers.push(writer),
            Err(error) => {
                // The writers already started close their files as they are dropped, and so do the
                // handles left.
                if states.is_current(generation) {
                    states.lock_partition(generation.partition());
                }
                states.connections_closed(file.module(), file.partition());
                for handle in handles {
                    states.connections_closed(handle.file().module(), handle.file().partition());
                }
                return Err(OpenPartitionError::Thread(error));
            }
        }
    }
    Ok((
        PartitionWriters {
            generation,
            writers,
        },
        report,
    ))
}

//! A partition's files from unlock to lock (AD-9, AD-54, D151), and the one owner of that life.
//!
//! [`Partitions`] holds each partition's life in one table, under one lock, with the generation of
//! its unlock: `Opening`, then `Open`, then `Closing`, then gone. Opening, closing and locking a
//! partition are changes of that table, so none of them acts on a later life than its own, and a
//! partition has one life at a time. An unlock during a life is refused.
//!
//! An opening has two steps, neither of them the caller's, who may leave:
//!
//! 1. on the blocking pool, the files are re-keyed, migrated and opened: the Core's own work;
//! 2. on a thread of the opening's own, the outbox of each file is delivered, then each file is
//!    handed to its writer, and the partition is `Open` if it was not locked meanwhile.
//!
//! The second step runs event consumers, which are module code and may never return, so it holds no
//! permit of the pool: another member's unlock goes on. A partition has one life, so there is at
//! most one such thread per partition. A consumer past its budget is reported with its partition;
//! the partition is locked, since that thread holds its files, and is refused until it returns.
//! The thread keeps the keys of its files, and a household file the consumer read stays open on it:
//! once the household's partition closed, that file is not served again before the consumer returns.
//!
//! A delivery needs the write connections of several files on one thread, which no thread has once
//! the writers are started: what delivers the events of a call committed later is not built (Story
//! 5.1, Open points).

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::sync::{Notify, oneshot, watch};
use tokio::time::{Instant, sleep, timeout_at};
use vilicus_module_api::{Consumer, Event, ModuleDeclaration, Records, WriteError};
use vilicus_proto::audit::AuditError;
use vilicus_storage::Partition;
use vilicus_types::{HANDLER_TIME_BUDGET, ModuleName};

use super::progress::InProgress;
use super::writer::Readers;
use super::{Execution, FileWriter, PoolError, ScopeFile, Threads, WriterError};
use crate::alert::{Alerts, DeclaredName, InstanceAdminAlert};
use crate::api::Apis;
use crate::audit::{OwedEntry, Trail, Unrecorded};
use crate::availability::{Fault, Generation, ModuleStates};
use crate::boundary::Boundary;
use crate::bus::{ConsumerCode, LinkTable};
use crate::handlers::Handlers;
use crate::log;
use crate::record::Stamper;
use crate::registry::{FileToMigrate, Registry};
use crate::sockets::race::first;
use crate::startup::{
    BringUpError, BringUpReport, Delivery, PartitionFiles, Rekey, deliver_outboxes, open_files,
};

/// How long [`Execution::do_last`] has. `[ASSUMPTION]`.
const LAST_BOUND: Duration = Duration::from_secs(3);

/// What a partition's opening needs, once its keys are derived.
pub struct PartitionOpening {
    /// The partition.
    pub partition: Partition,
    /// Its module files with their keys.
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
    /// The partition is open, opening or closing: nothing changed.
    InUse,
    /// The files given are not the partition's.
    BringUp(BringUpError),
    /// A thread did not start: the partition is locked again.
    Thread(io::Error),
    /// The Core did not run the opening to its end.
    Pool(PoolError),
    /// The partition was locked while it opened.
    Locked,
    /// An event consumer still ran past its time budget, and its module is faulted. The partition is
    /// locked, and refused as [`InUse`](Self::InUse) until the consumer returns.
    StuckConsumer {
        /// The partition.
        partition: Partition,
        /// The consumer, `<module>.<consumer>`.
        consumer: String,
    },
}

impl fmt::Display for OpenPartitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InUse => formatter.write_str("the partition is open, opening or closing"),
            Self::BringUp(error) => write!(formatter, "{error}"),
            Self::Thread(error) => write!(formatter, "a thread did not start: {error}"),
            Self::Pool(error) => write!(formatter, "{error}"),
            Self::Locked => formatter.write_str("the partition was locked while it opened"),
            Self::StuckConsumer {
                partition,
                consumer,
            } => write!(
                formatter,
                "{partition}: the consumer {consumer} still runs past its time budget; the \
                 partition is locked until it returns, and a restart of the Core runs it again"
            ),
        }
    }
}

impl std::error::Error for OpenPartitionError {}

/// The writers of the ready files of one unlocked partition.
#[derive(Debug)]
pub struct PartitionWriters {
    partition: Partition,
    writers: Vec<FileWriter>,
    /// Told when a file holds an audit entry that could not be sent, and when the writers stop.
    owed: Notify,
}

impl PartitionWriters {
    /// The partition.
    pub fn partition(&self) -> Partition {
        self.partition
    }

    /// The writer of `module`'s file, when the file is open.
    pub fn writer(&self, module: &ModuleName) -> Option<&FileWriter> {
        self.writers
            .iter()
            .find(|writer| writer.file().module() == module)
    }

    /// The writer of each file that is open.
    pub(crate) fn each(&self) -> impl Iterator<Item = &FileWriter> {
        self.writers.iter()
    }

    fn stop(&self) {
        for writer in &self.writers {
            writer.stop();
        }
        self.owed.notify_one();
    }

    /// A file holds an audit entry that could not be sent.
    pub(crate) fn owe_entries(&self) {
        self.owed.notify_one();
    }

    /// Sends the audit entries the files hold: those of the event consumers of the opening, and of the
    /// writes an earlier process committed and did not live to have recorded (Story 6.2, AC6). It then waits
    /// for those of an action that could not be sent, until the partition closes. Nothing waits for it.
    async fn send_owed_entries(self: Arc<Self>, trail: Trail, alerts: Arc<Alerts>) {
        loop {
            let mut is_done = true;
            for writer in &self.writers {
                match send_entries_of(writer, &trail, &alerts).await {
                    Sent::All => {}
                    Sent::Some => is_done = false,
                    Sent::Closed => return,
                }
            }
            if is_done {
                self.owed.notified().await;
            } else {
                first(self.owed.notified(), sleep(trail.owed_pause())).await;
            }
        }
    }
}

/// How far the entries of a file were sent.
enum Sent {
    All,
    /// The audit writer takes none now.
    Some,
    /// The file closed.
    Closed,
}

async fn send_entries_of(writer: &FileWriter, trail: &Trail, alerts: &Alerts) -> Sent {
    let mut after = 0;
    loop {
        let page = match writer.owed_entries(after).await {
            Err(WriterError::Closed) => return Sent::Closed,
            // Later: what was not read is not known to be sent.
            Err(WriterError::Busy | WriterError::Panicked) => return Sent::Some,
            Ok(Ok(page)) => page,
            Ok(Err(error)) => {
                log::line(format_args!(
                    "{}: its audit entries cannot be read: {error}",
                    writer.file().file_name()
                ));
                return Sent::Some;
            }
        };
        let Some(last) = page.last() else {
            return Sent::All;
        };
        after = last.seq;
        for row in &page {
            let Some(owed) = OwedEntry::from_stored(&row.entry) else {
                alerts.raise(InstanceAdminAlert::malformed_outbox_row(
                    writer.file(),
                    row.seq,
                ));
                continue;
            };
            match trail.append_from_file(&owed).await {
                Ok(()) => writer.recorded(row.id),
                // It stays, and does not hold the next ones back.
                Err(Unrecorded::Refused(AuditError::Conflict)) => {}
                Err(_) => return Sent::Some,
            }
        }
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

/// How a partition closed.
#[derive(Debug)]
pub struct CloseReport {
    /// Each file, for whoever closed the open partition; empty for whoever found it closed, closing
    /// or opening.
    pub files: Vec<(ModuleName, ClosedFile)>,
    /// True when the partition's life ended within the bound: it can be opened again, but for the
    /// files `files` says are [`Abandoned`](ClosedFile::Abandoned).
    pub ended: bool,
}

type Opened = Result<(Arc<PartitionWriters>, BringUpReport), OpenPartitionError>;

/// Where a partition's life stands.
enum Stage {
    /// Its files are brought up, or its events delivered.
    Opening {
        /// Whoever asked for it, answered once.
        reply: oneshot::Sender<Opened>,
    },
    /// Its writers take jobs.
    Open(Arc<PartitionWriters>),
    /// It is locked; its threads end.
    Closing,
}

struct Life {
    generation: Generation,
    stage: Stage,
    consumer: RunningConsumer,
}

#[derive(Default)]
struct Table {
    /// The Core stops: no life and no action starts any more.
    stopping: bool,
    lives: HashMap<Partition, Life>,
}

/// The owner of every partition's life.
pub(super) struct Partitions {
    table: Mutex<Table>,
    /// Told at each end of a life.
    ended: watch::Sender<()>,
    states: Arc<ModuleStates>,
    alerts: Arc<Alerts>,
    trail: Trail,
}

impl Partitions {
    pub(super) fn new(states: Arc<ModuleStates>, alerts: Arc<Alerts>, trail: Trail) -> Self {
        Self {
            table: Mutex::new(Table::default()),
            ended: watch::Sender::new(()),
            states,
            alerts,
            trail,
        }
    }

    /// The table, whatever a thread that panicked left: each change is one step.
    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts a life of `partition`: its files are `opening` at once (FR-11).
    fn begin(
        self: &Arc<Self>,
        registry: &Registry,
        partition: Partition,
        reply: oneshot::Sender<Opened>,
    ) -> Result<Opening, OpenPartitionError> {
        let mut table = self.table();
        if table.stopping {
            return Err(OpenPartitionError::Pool(PoolError::Stopping));
        }
        if table.lives.contains_key(&partition) {
            return Err(OpenPartitionError::InUse);
        }
        let generation = self.states.unlock_partition(registry, partition);
        let consumer = RunningConsumer::default();
        table.lives.insert(
            partition,
            Life {
                generation,
                stage: Stage::Opening { reply },
                consumer: consumer.clone(),
            },
        );
        Ok(Opening {
            owner: Arc::clone(self),
            generation,
            consumer,
            failure: None,
            serves: false,
        })
    }

    /// The life `generation` started serves through `writers`, unless it was locked meanwhile: then
    /// nothing changes and false is returned.
    fn serve(
        &self,
        generation: Generation,
        writers: &Arc<PartitionWriters>,
        report: BringUpReport,
    ) -> bool {
        let mut table = self.table();
        let Some(life) = table.lives.get_mut(&generation.partition()) else {
            return false;
        };
        if !matches!(life.stage, Stage::Opening { .. }) || !self.states.is_current(generation) {
            return false;
        }
        let opening = std::mem::replace(&mut life.stage, Stage::Open(Arc::clone(writers)));
        if let Stage::Opening { reply } = opening {
            // Whoever asked may have left: the partition is open all the same.
            let _ = reply.send(Ok((Arc::clone(writers), report)));
        }
        true
    }

    /// Ends the life `generation` started: its threads hold nothing any more. An opening is answered
    /// with `failure`.
    fn end(&self, generation: Generation, failure: OpenPartitionError) {
        let life = {
            let mut table = self.table();
            self.states.lock_if_current(generation);
            table.lives.remove(&generation.partition())
        };
        self.ended.send_replace(());
        if let Some(Life {
            stage: Stage::Opening { reply },
            ..
        }) = life
        {
            let _ = reply.send(Err(failure));
        }
    }

    /// Locks `partition`, whatever its stage. Returns its life's generation, and its writers,
    /// stopped, when it was open: whoever gets them waits for their end, then ends the life.
    fn begin_close(
        &self,
        partition: Partition,
    ) -> Option<(Generation, Option<Arc<PartitionWriters>>)> {
        let mut table = self.table();
        let life = table.lives.get_mut(&partition)?;
        self.states.lock_if_current(life.generation);
        let writers = match std::mem::replace(&mut life.stage, Stage::Closing) {
            Stage::Opening { reply } => {
                let _ = reply.send(Err(OpenPartitionError::Locked));
                None
            }
            Stage::Open(writers) => {
                writers.stop();
                Some(writers)
            }
            Stage::Closing => None,
        };
        Some((life.generation, writers))
    }

    /// Waits until the life `generation` started ended; false when it did not at `deadline`.
    async fn ended(&self, generation: Generation, deadline: Instant) -> bool {
        let mut ended = self.ended.subscribe();
        let gone = async {
            while self
                .table()
                .lives
                .get(&generation.partition())
                .is_some_and(|life| life.generation == generation)
            {
                // The sender is `self`'s.
                let _ = ended.changed().await;
            }
        };
        timeout_at(deadline, gone).await.is_ok()
    }

    /// Refuses every later opening and action, and locks every partition. Returns the members'
    /// partitions, then the others.
    fn refuse(&self) -> [Vec<Partition>; 2] {
        let mut table = self.table();
        table.stopping = true;
        for life in table.lives.values() {
            self.states.lock_if_current(life.generation);
        }
        let (members, others) = table
            .lives
            .keys()
            .partition(|partition| matches!(partition, Partition::Member(_)));
        [members, others]
    }

    /// An action starts, which the end of the process waits for; true when the Core stops, and it is to be
    /// refused.
    pub(super) fn begin_action(&self) -> (InProgress, bool) {
        let table = self.table();
        (self.trail.begin(), table.stopping)
    }

    /// `module` ran past its budget in `partition`: when that was a consumer of an opening, the
    /// opening is given up. Its thread ends the life once the consumer returns.
    fn overdue(&self, module: &ModuleName, partition: Partition) {
        let mut table = self.table();
        let Some(life) = table.lives.get_mut(&partition) else {
            return;
        };
        let Some((module, consumer)) = life.consumer.of(module) else {
            return;
        };
        let consumer = DeclaredName::consumer(module, consumer);
        self.states.lock_if_current(life.generation);
        let stuck = OpenPartitionError::StuckConsumer {
            partition,
            consumer: consumer.to_string(),
        };
        self.alerts.raise(InstanceAdminAlert::ConsumerStuck {
            module: ModuleName::from_static(module.name),
            partition,
            consumer,
        });
        if let Stage::Opening { reply } = std::mem::replace(&mut life.stage, Stage::Closing) {
            let _ = reply.send(Err(stuck));
        }
    }
}

/// A life being opened, held by the job that opens it. Dropped before it serves, it ends the life:
/// so a job the pool refuses, or one that panics, leaves nothing behind.
struct Opening {
    owner: Arc<Partitions>,
    generation: Generation,
    consumer: RunningConsumer,
    failure: Option<OpenPartitionError>,
    serves: bool,
}

impl Opening {
    fn fail(mut self, failure: OpenPartitionError) {
        self.failure = Some(failure);
    }
}

impl Drop for Opening {
    fn drop(&mut self) {
        if !self.serves {
            let failure = self.failure.take().unwrap_or(OpenPartitionError::Pool(
                if std::thread::panicking() {
                    PoolError::Panicked
                } else {
                    PoolError::Stopping
                },
            ));
            self.owner.end(self.generation, failure);
        }
    }
}

/// The consumer an opening runs now, which its thread writes and the main loop reads.
#[derive(Clone, Default)]
struct RunningConsumer(Arc<Mutex<Option<DeclaredConsumer>>>);

type DeclaredConsumer = (&'static ModuleDeclaration, &'static Consumer);

impl RunningConsumer {
    fn set(&self, running: Option<DeclaredConsumer>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = running;
    }

    /// The running consumer and its module, when that is `module`.
    fn of(&self, module: &ModuleName) -> Option<DeclaredConsumer> {
        let running = *self.0.lock().unwrap_or_else(PoisonError::into_inner);
        running.filter(|(running, _)| running.name == module.as_str())
    }
}

/// The consumers' code, which tells which one runs.
struct Watched {
    code: Handlers,
    running: RunningConsumer,
}

impl ConsumerCode for Watched {
    fn consume(
        &mut self,
        module: &'static ModuleDeclaration,
        consumer: &'static Consumer,
        event: &Event<'_>,
        records: &mut dyn Records,
    ) -> Result<(), WriteError> {
        self.running.set(Some((module, consumer)));
        let consumed = self.code.consume(module, consumer, event, records);
        self.running.set(None);
        consumed
    }
}

/// An opening in progress. Dropped, the opening goes on.
#[derive(Debug)]
pub struct PartitionBringUp(oneshot::Receiver<Opened>);

impl PartitionBringUp {
    /// The partition's writers and what the bring-up did, once the partition serves.
    pub async fn finished(self) -> Opened {
        self.0
            .await
            .unwrap_or(Err(OpenPartitionError::Pool(PoolError::Stopping)))
    }
}

/// A closing in progress. Dropped, the closing goes on.
pub struct PartitionClose {
    owner: Arc<Partitions>,
    deadline: Instant,
    /// The life that closes; `None` when the partition had none.
    generation: Option<Generation>,
    report: oneshot::Receiver<Vec<(ModuleName, ClosedFile)>>,
}

impl PartitionClose {
    /// Waits for the partition's threads, within the bound of the closing.
    pub async fn finished(self) -> CloseReport {
        // Answered by the task that waits for the writers; dropped when there is none.
        let files = self.report.await.unwrap_or_default();
        let ended = match self.generation {
            Some(generation) => self.owner.ended(generation, self.deadline).await,
            None => true,
        };
        CloseReport { files, ended }
    }
}

impl Execution {
    /// Unlocks a partition whose keys were derived and opens its files in the background: the unlock
    /// is complete when this returns (FR-11), and the partition serves once
    /// [`PartitionBringUp::finished`] says so, whether or not anybody waits for it. Refused while
    /// the partition is open, opening or closing.
    pub fn open_partition(
        &self,
        opening: PartitionOpening,
    ) -> Result<PartitionBringUp, OpenPartitionError> {
        let (reply, opened) = oneshot::channel();
        let handlers = self.handlers;
        let life = self
            .partitions
            .begin(&handlers.registry(), opening.partition, reply)?;
        let (pool, threads) = (self.pool.clone(), self.threads.clone());
        let runtime = self.runtime.clone();
        self.runtime.spawn(async move {
            // The job answers for itself. One that does not run drops `life`, which answers.
            let _ = pool
                .run(move || open(life, opening, handlers, &threads, runtime))
                .await;
        });
        Ok(PartitionBringUp(opened))
    }

    /// The writers of `partition`, when it is open.
    pub fn writers(&self, partition: Partition) -> Option<Arc<PartitionWriters>> {
        match &self.partitions.table().lives.get(&partition)?.stage {
            Stage::Open(writers) => Some(Arc::clone(writers)),
            Stage::Opening { .. } | Stage::Closing => None,
        }
    }

    /// The writers of every partition that is open.
    pub(crate) fn open_writers(&self) -> Vec<Arc<PartitionWriters>> {
        let table = self.partitions.table();
        let open = table.lives.values().filter_map(|life| match &life.stage {
            Stage::Open(writers) => Some(Arc::clone(writers)),
            Stage::Opening { .. } | Stage::Closing => None,
        });
        open.collect()
    }

    /// Locks `partition` and closes its files: every file is `locked` when this returns, so a job
    /// still queued that calls module code is answered `module_unavailable`; the job each writer
    /// runs ends its transaction; then the connections close, whether or not anybody waits for it.
    /// What is not closed within `bound` is abandoned. An opening is given up, and ends once its own
    /// thread sees the lock.
    pub fn close_partition(&self, partition: Partition, bound: Duration) -> PartitionClose {
        let deadline = Instant::now() + bound;
        let (report, reported) = oneshot::channel();
        let closing = self.partitions.begin_close(partition);
        let generation = closing.as_ref().map(|(generation, _)| *generation);
        if let Some((generation, Some(writers))) = closing {
            let owner = Arc::clone(&self.partitions);
            self.runtime.spawn(async move {
                let files = closed(&writers, deadline).await;
                owner.end(generation, OpenPartitionError::Locked);
                let _ = report.send(files);
            });
        }
        PartitionClose {
            owner: Arc::clone(&self.partitions),
            deadline,
            generation,
            report: reported,
        }
    }

    /// Faults every module whose code runs past its budget (D151), gives up an opening whose
    /// consumer is one of them, and raises the alerts. The main loop calls it at each turn.
    pub fn expire_overdue(&self) {
        for alert in self.states.expire_overdue() {
            if let InstanceAdminAlert::ModuleFaulted {
                module,
                partition,
                fault: Fault::TimeBudget,
                ..
            } = &alert
            {
                self.partitions.overdue(module, *partition);
            }
            self.alerts.raise(alert);
        }
    }

    /// The Core stops: no job, opening or action starts any more; every partition is locked at once
    /// and closed, the members' first; then the actions in progress append their audit entries, and those that wait in
    /// memory are sent. All
    /// within `bound`. `core.db` is told to close after them, so that it takes the alerts of the rest. What was given to
    /// [`do_last`](Self::do_last) is then done, for at most [`LAST_BOUND`] of what `bound` left.
    pub(crate) async fn stop(&self, bound: Duration) {
        let deadline = Instant::now() + bound;
        self.pool.stop();
        for partitions in self.partitions.refuse() {
            let left = deadline.saturating_duration_since(Instant::now());
            let closes: Vec<PartitionClose> = partitions
                .into_iter()
                .map(|partition| self.close_partition(partition, left))
                .collect();
            for close in closes {
                close.finished().await;
            }
        }
        let actions = self.trail.actions();
        if !actions.none(deadline).await {
            log::line(format_args!(
                "{} actions did not end: their audit entries may be missing",
                actions.count()
            ));
        }
        self.trail.settle(deadline).await;
        self.core_db.stop();
        let last = self
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(last) = last {
            // What does not end takes nothing from the rest of the end: `core.db` closes beside it.
            let _ = timeout_at(deadline.min(Instant::now() + LAST_BOUND), last).await;
        }
        if let Some(core_db) = self.core_db.get() {
            core_db.sink_seal().forget();
        }
    }
}

/// How each file of `writers`, which were stopped, closed until `deadline`.
async fn closed(writers: &PartitionWriters, deadline: Instant) -> Vec<(ModuleName, ClosedFile)> {
    let mut report = Vec::new();
    for writer in &writers.writers {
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

/// What the second step of an opening works on.
struct Delivering {
    life: Opening,
    open: PartitionFiles,
    report: BringUpReport,
    scope: Vec<ScopeFile>,
    household: Vec<ScopeFile>,
    links: Box<dyn LinkTable + Send>,
    stamper: Box<dyn Stamper + Send>,
}

/// The first step of an opening, on a thread of the pool: no module code runs in it. The thread of
/// the second step is started first, so that one the host refuses leaves no file open.
fn open(
    life: Opening,
    opening: PartitionOpening,
    handlers: Handlers,
    threads: &Threads,
    runtime: Handle,
) {
    let PartitionOpening {
        partition: _,
        files,
        household,
        mut rekey,
        links,
        stamper,
    } = opening;
    let (next, given) = mpsc::channel::<Delivering>();
    let of_writers = threads.clone();
    let started = threads.spawn("delivery".to_owned(), move || {
        if let Ok(delivering) = given.recv() {
            deliver(delivering, handlers, &of_writers, &runtime);
        }
    });
    if let Err(error) = started {
        return life.fail(OpenPartitionError::Thread(error));
    }
    let targets: Vec<FileToMigrate<'_>> = files
        .iter()
        .map(|scope| FileToMigrate {
            file: &scope.file,
            key: &*scope.key,
            verified_backup: None,
        })
        .collect();
    match open_files(
        &handlers.registry(),
        &life.owner.states,
        life.generation,
        &targets,
        &mut *rekey,
    ) {
        Err(error) => life.fail(OpenPartitionError::BringUp(error)),
        Ok((open, report)) => {
            let delivering = Delivering {
                life,
                open,
                report,
                scope: files,
                household,
                links,
                stamper,
            };
            // The thread waits for it; it could only have ended by a panic, which aborts (D131).
            let _ = next.send(delivering);
        }
    }
}

/// The second step of an opening, on its own thread: delivers the outboxes, starts the writers and
/// has the partition serve, or closes everything when it was locked meanwhile.
fn deliver(delivering: Delivering, handlers: Handlers, threads: &Threads, runtime: &Handle) {
    let Delivering {
        mut life,
        open,
        mut report,
        mut scope,
        household,
        mut links,
        mut stamper,
    } = delivering;
    let states = Arc::clone(&life.owner.states);
    let hashes = life.owner.trail.parameter_hashes().clone();
    let registry = handlers.registry();
    let household_readers = Readers::new(household.clone(), registry, Arc::clone(&states));
    let mut code = Watched {
        code: handlers,
        running: life.consumer.clone(),
    };
    deliver_outboxes(
        &registry,
        &Boundary {
            states: &states,
            budget: HANDLER_TIME_BUDGET,
            apis: Some(Apis {
                registry,
                files: &household_readers,
            }),
            hashes: &hashes,
        },
        life.generation,
        &open,
        Delivery {
            code: &mut code,
            links: &mut *links,
            stamper: &mut *stamper,
        },
        &mut report,
    );
    for alert in &report.alerts {
        life.owner.alerts.raise(alert.clone());
    }
    if let Err(error) = household_readers.close() {
        log::line(format_args!(
            "a household file read by a bring-up closed with a failure: {error}"
        ));
    }
    scope.extend(household);
    let mut writers = PartitionWriters {
        partition: life.generation.partition(),
        writers: Vec::new(),
        owed: Notify::new(),
    };
    let mut handles = open.into_write_handles().into_iter();
    let mut failure = None;
    for handle in handles.by_ref() {
        let file = handle.file().clone();
        match FileWriter::spawn(
            handle,
            scope.clone(),
            registry,
            Arc::clone(&states),
            hashes.clone(),
            threads,
        ) {
            Ok(writer) => writers.writers.push(writer),
            Err(error) => {
                // The thread that did not start gave its handle up.
                states.connections_closed(file.module(), file.partition());
                failure = Some(error);
                break;
            }
        }
    }
    for handle in handles {
        let file = handle.file().clone();
        // The opening failed: the handle goes, whatever its close reports.
        let _ = handle.close();
        states.connections_closed(file.module(), file.partition());
    }
    let writers = Arc::new(writers);
    if failure.is_none() && life.owner.serve(life.generation, &writers, report) {
        life.serves = true;
        let sending =
            writers.send_owed_entries(life.owner.trail.clone(), Arc::clone(&life.owner.alerts));
        runtime.spawn(sending);
        return;
    }
    writers.stop();
    for writer in &writers.writers {
        // No job was ever sent: each writer closes its file and ends.
        if let Some(closed) = writer.take_closed() {
            let _ = closed.blocking_recv();
        }
    }
    life.fail(failure.map_or(OpenPartitionError::Locked, OpenPartitionError::Thread));
}

//! Story 5.1: the bounded pool and the order of its two bounds (AC5), one writer thread per file
//! whose blocked handler delays nothing else (AC2), faults contained on the writer thread (AD-9),
//! the lock of a partition, and the stages of an action's latency (AC6).

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::task::Poll;
use std::time::{Duration, Instant};

use tokio::runtime::Runtime;
use tokio::time::sleep;
use vilicus_crypto::testing::take_deepest_stack_use;
use vilicus_crypto::{
    Argon2idParams, CheckedCost, CryptoError, MemberDek, PartitionRoot, STACK_SCRUB_LEN,
    STACK_SCRUB_MARGIN, admit_derivation, derive_passphrase_kek,
};
use vilicus_module_api::{
    Confirmation, Consumer, ConsumerHandler, DataType, Event, Field, FieldKind, MatrixRow,
    ModuleCode, ModuleDeclaration, Query, Records, Structured, Table, Tier, Tool, ToolCall,
    ToolHandler, Topic, Value, WriteError,
};
use vilicus_proto::SocketKind;
use vilicus_proto::audit::{AuditEntry, AuditError, AuditOutcome};
use vilicus_proto::message::{FIRST_VERSION, PEER_PROTOCOL, ProtocolVersion, Request};
use vilicus_storage::{AuditIntent, CallKey, KeyEpoch, ModuleFile, Partition};
use vilicus_types::{
    ARGON2ID_QUEUE_WAIT, AvailabilityState, CallId, ClientError, ClientFacingError, ErrorCode,
    HANDLER_TIME_BUDGET, Id, ModuleName, Principal, RetryClass, Source, Taint, UtcMillis,
};

use super::threads::tests::Joined;
use super::writer::QUEUED_JOBS;
use super::*;
use crate::alert::{Alert, DeclaredName, InstanceAdminAlert, Intruder, SocketName};
use crate::audit::tests::{
    Mode, PATIENT, SHORT, SPOOLING, STALLED, Writer, audited, hash_of, hash_of_none, instance_key,
    owed,
};
use crate::audit::{Audited, Bounds, OwedEntry, Standing, Unrecorded};
use crate::availability::{Fault, MonotonicClock};
use crate::boundary::HandlerError;
use crate::bus::{Link, LinkTable};
use crate::clock::testing::SetClocks;
use crate::core_db::Opening;
use crate::core_db::tests::{new_paths, utc};
use crate::core_db::{BesideNewCoreDb, create};
use crate::keys::{HeldFileKey, create_file};
use crate::record::tests::{KEY, create_sql, noon, scratch_dir};
use crate::record::tests_call::ella;
use crate::record::{Authority, Call, CallResult, Consumed, Invocation, RecordError, Stamper};
use crate::registry::{Registry, frozen};
use crate::sockets::tests::{Ask, Client, make_peer, peers_in, scratch};
use crate::sockets::{
    Connection, ControlGroup, Limits, PeerUnit, Service, Sockets, Stop, UnitCgroups,
};
use crate::startup::{BringUpReport, FileOutcome, NothingToRekey, Rekey};

const EPOCH: KeyEpoch = KeyEpoch {
    partition_root_version: 1,
    generation: 0,
};

/// Far above what any step of these tests takes, so that a hang fails instead of lasting.
const LONG: Duration = Duration::from_secs(30);

const TITLE: &[Field] = &[Field {
    name: "title",
    kind: FieldKind::FreeText { max_len: 200 },
    optional: false,
}];

const TASKS: &[Table] = &[Table {
    name: "tasks",
    data_types: &[DataType::Meals],
    fields: TITLE,
    elevation_exempt: false,
}];

const NOTES: &[Table] = &[Table {
    name: "notes",
    data_types: &[DataType::Meals],
    fields: TITLE,
    elevation_exempt: false,
}];

/// `notes` offers its titles to `tasks`.
const TITLES: &[Query] = &[Query {
    name: "note",
    table: "notes",
    fields: &["title"],
    callers: &["tasks"],
}];

const ADD: Tool = Tool {
    name: "add",
    arguments: TITLE,
    tier: Tier::ReversibleWrite,
    network_effect: false,
    exception_class: None,
    confirmation: Confirmation::None,
    crosses_partitions: false,
    undo_handler: None,
    matrix_row: MatrixRow {
        section: "2",
        action: "Create or edit a task",
    },
};

const ADD_NOTE: Tool = Tool {
    matrix_row: MatrixRow {
        section: "3",
        action: "Create or edit a note",
    },
    ..ADD
};

const ADDED: &str = "notes.note.added";

/// `notes` tells `tasks` of the notes its tool `announce` adds.
const TOPICS: &[Topic] = &[Topic {
    name: ADDED,
    version: 1,
    consumers: &["tasks"],
}];

const CONSUMERS: &[Consumer] = &[Consumer {
    name: "react",
    topic: ADDED,
}];

/// Adds a note and emits an event about it, whose payload is the title.
const ANNOUNCE: Tool = Tool {
    name: "announce",
    ..ADD_NOTE
};

/// Adds the note of `title`, derived from the note `of`.
const DERIVE: Tool = Tool {
    name: "derive",
    arguments: &[
        TITLE[0],
        Field {
            name: "of",
            kind: FieldKind::Structured(Structured::Uuid),
            optional: false,
        },
    ],
    ..ADD_NOTE
};

/// Gives a page of the notes, those of `title` alone if it is given.
const LIST: Tool = Tool {
    name: "list",
    arguments: &[
        Field {
            optional: true,
            ..TITLE[0]
        },
        Field {
            name: "after",
            kind: FieldKind::Structured(Structured::Uuid),
            optional: true,
        },
    ],
    tier: Tier::Read,
    matrix_row: MatrixRow {
        section: "3",
        action: "Read notes",
    },
    ..ADD_NOTE
};

/// Gives the note `of`, which another module has.
const SEE_NOTE: Tool = Tool {
    name: "see_note",
    arguments: &[DERIVE.arguments[1]],
    tier: Tier::Read,
    matrix_row: MatrixRow {
        section: "2",
        action: "Read tasks",
    },
    ..ADD
};

/// Adds a note and asks to link it to the task whose id its title is, or else to one that is not there.
const LINK: Tool = Tool {
    name: "link",
    ..ADD_NOTE
};

/// Writes, waits at the gate of its title if the test made one, and panics.
const CRASH: Tool = Tool {
    name: "crash",
    ..ADD
};

/// Writes, then blocks until its gate opens.
const BLOCK: Tool = Tool {
    name: "block",
    ..ADD
};

fn title_of(call: &ToolCall<'_>) -> Value {
    call.argument("title").cloned().unwrap_or(Value::Null)
}

fn add_task(call: &ToolCall<'_>, records: &mut dyn Records) -> Result<(), WriteError> {
    records.insert("tasks", &[("title", title_of(call))], &[])?;
    Ok(())
}

fn crash(call: &ToolCall<'_>, records: &mut dyn Records) -> Result<(), WriteError> {
    add_task(call, records)?;
    if let Value::Text(title) = title_of(call) {
        wait_at_gate(&title);
    }
    panic!("the module's code fails");
}

/// The title of the call it blocks, what says that the call started, and what lets it go on.
type Gate = (String, mpsc::Sender<()>, mpsc::Receiver<()>);

/// The gates of the blocked calls, by their title: a call says it started, then waits.
static GATES: Mutex<Vec<Gate>> = Mutex::new(Vec::new());

fn block(call: &ToolCall<'_>, records: &mut dyn Records) -> Result<(), WriteError> {
    add_task(call, records)?;
    if let Value::Text(title) = title_of(call) {
        assert!(wait_at_gate(&title), "a gate");
    }
    Ok(())
}

/// Says that the call titled `title` started, then waits for its gate. False when it has none.
fn wait_at_gate(title: &str) -> bool {
    let (_, started, open) = {
        let mut gates = GATES.lock().expect("gates");
        let Some(index) = gates.iter().position(|(name, _, _)| name == title) else {
            return false;
        };
        gates.remove(index)
    };
    started.send(()).expect("the test waits");
    // The test opens the gate, or ended.
    let _ = open.recv();
    true
}

/// What the title of an event begins with that has its consumer read the note whose id follows.
pub(crate) const SEES: &str = "sees ";

/// The consumer of `tasks`: waits at the gate of the event's title, if the test made one, and adds a task of that title,
/// or of that of the note it [`SEES`].
fn react(event: &Event<'_>, records: &mut dyn Records) -> Result<(), WriteError> {
    let title = std::str::from_utf8(event.payload).expect("a title");
    assert_ne!(title, "breaks its consumer");
    wait_at_gate(title);
    if title.starts_with("is refused") {
        return Err(WriteError::Failed);
    }
    let title = match title.strip_prefix(SEES) {
        Some(of) => {
            let of = Id::parse(of).expect("an id");
            let note = records.read("notes", "note", of)?;
            note.field("title").expect("declared").clone()
        }
        None => Value::Text(title.to_owned()),
    };
    records.insert("tasks", &[("title", title)], &[])?;
    Ok(())
}

/// A gate for the blocked call titled `title`: what tells it started, and what opens it.
pub(crate) fn gate(title: &str) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (started, has_started) = mpsc::channel();
    let (open, opened) = mpsc::channel();
    GATES
        .lock()
        .expect("gates")
        .push((title.to_owned(), started, opened));
    (has_started, open)
}

const TASK_CODE: ModuleCode = ModuleCode {
    module: "tasks",
    tools: &[
        ToolHandler {
            tool: "add",
            run: add_task,
        },
        ToolHandler {
            tool: "crash",
            run: crash,
        },
        ToolHandler {
            tool: "block",
            run: block,
        },
        ToolHandler {
            tool: "see_note",
            run: see_note,
        },
    ],
    undo_handlers: &[],
    consumers: &[ConsumerHandler {
        consumer: "react",
        consume: react,
    }],
};

fn add_note(call: &ToolCall<'_>, records: &mut dyn Records) -> Result<(), WriteError> {
    records.insert("notes", &[("title", title_of(call))], &[])?;
    Ok(())
}

fn announce(call: &ToolCall<'_>, records: &mut dyn Records) -> Result<(), WriteError> {
    let title = title_of(call);
    let note = records.insert("notes", &[("title", title.clone())], &[])?;
    let Value::Text(title) = title else {
        return Ok(());
    };
    records.emit(ADDED, note.id, title.as_bytes())?;
    Ok(())
}

fn link(call: &ToolCall<'_>, records: &mut dyn Records) -> Result<(), WriteError> {
    let note = records.insert("notes", &[("title", title_of(call))], &[])?;
    let target = match title_of(call) {
        Value::Text(title) => Id::parse(&title).ok(),
        _ => None,
    };
    records.request_link(note.id, "tasks", target.unwrap_or_else(ella))?;
    Ok(())
}

fn id_in(call: &ToolCall<'_>, name: &str) -> Option<Id> {
    let Some(Value::Blob(id)) = call.argument(name) else {
        return None;
    };
    Id::from_bytes(id.as_slice().try_into().ok()?).ok()
}

fn derive(call: &ToolCall<'_>, records: &mut dyn Records) -> Result<(), WriteError> {
    let of = id_in(call, "of").ok_or(WriteError::Failed)?;
    records.insert("notes", &[("title", title_of(call))], &[of])?;
    Ok(())
}

fn list(call: &ToolCall<'_>, records: &mut dyn Records) -> Result<(), WriteError> {
    let title = call.argument("title").map(|title| ("title", title.clone()));
    let found = records.find("notes", title.as_slice(), id_in(call, "after"))?;
    for note in &found.records {
        records.give(note.id)?;
    }
    Ok(())
}

fn see_note(call: &ToolCall<'_>, records: &mut dyn Records) -> Result<(), WriteError> {
    let of = id_in(call, "of").ok_or(WriteError::Failed)?;
    let note = records.read("notes", "note", of)?;
    records.give(note.id)
}

const NOTE_CODE: ModuleCode = ModuleCode {
    module: "notes",
    tools: &[
        ToolHandler {
            tool: "add",
            run: add_note,
        },
        ToolHandler {
            tool: "announce",
            run: announce,
        },
        ToolHandler {
            tool: "derive",
            run: derive,
        },
        ToolHandler {
            tool: "link",
            run: link,
        },
        ToolHandler {
            tool: "list",
            run: list,
        },
    ],
    undo_handlers: &[],
    consumers: &[],
};

fn declare(
    name: &'static str,
    tables: &'static [Table],
    matrix_sections: &'static [&'static str],
    tools: &'static [Tool],
) -> ModuleDeclaration {
    let create: String = tables.iter().map(create_sql).collect::<Vec<_>>().join("\n");
    ModuleDeclaration {
        name,
        tables,
        fts5_tables: &[],
        migrations: vec![frozen(create.leak())].leak(),
        matrix_sections,
        tools,
        topics: &[],
        consumers: &[],
        queries: &[],
    }
}

/// The code of two modules.
pub(crate) fn handlers() -> Handlers {
    let tasks = ModuleDeclaration {
        consumers: CONSUMERS,
        ..declare("tasks", TASKS, &["2"], &[ADD, CRASH, BLOCK, SEE_NOTE])
    };
    let notes = ModuleDeclaration {
        topics: TOPICS,
        queries: TITLES,
        ..declare(
            "notes",
            NOTES,
            &["3"],
            &[ADD_NOTE, ANNOUNCE, DERIVE, LINK, LIST],
        )
    };
    let modules: Vec<&'static ModuleDeclaration> =
        vec![Box::leak(Box::new(tasks)), Box::leak(Box::new(notes))];
    let registry = Registry::new(modules.leak()).expect("a valid registry");
    Handlers::new(registry, &[&TASK_CODE, &NOTE_CODE]).expect("the code binds")
}

/// A monotonic clock that moves when the test says so, in milliseconds: no call outlives its time
/// budget before, whatever the host's load.
#[derive(Default)]
struct HandClock(AtomicU64);

impl HandClock {
    fn advance(&self, by: Duration) {
        let by = by.as_millis().try_into().expect("in range");
        self.0.fetch_add(by, Ordering::SeqCst);
    }
}

impl MonotonicClock for HandClock {
    fn now(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::SeqCst))
    }
}

fn still_states() -> Arc<ModuleStates> {
    Arc::new(ModuleStates::with_clock(Arc::new(HandClock::default())))
}

struct NoLinks;

impl LinkTable for NoLinks {
    fn register(&mut self, _: &Link) -> Result<(), vilicus_storage::Error> {
        Ok(())
    }
}

fn permits(count: usize) -> NonZeroUsize {
    NonZeroUsize::new(count).expect("not zero")
}

/// A pool of `count` permits and the runtime it runs on, which has threads to spare: only the
/// permits bound the jobs, not the runtime's own limit, which the Core sets to the same number.
fn pool(count: usize) -> (Runtime, BlockingPool) {
    let runtime = Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(count + 8)
        .thread_stack_size(THREAD_STACK)
        .enable_time()
        .build()
        .expect("runtime");
    let pool = BlockingPool::new(runtime.handle().clone(), permits(count), Threads::new());
    (runtime, pool)
}

/// New files of the two modules in `partition`, under `directory`.
pub(crate) fn new_files(directory: &Path, partition: Partition) -> Vec<ScopeFile> {
    ["tasks", "notes"]
        .map(|module| {
            let file = ModuleFile::new(directory, ModuleName::from_static(module), partition);
            vilicus_storage::create(&file, &KEY, EPOCH)
                .expect("create")
                .close()
                .expect("close");
            ScopeFile {
                file,
                key: Arc::new(KEY),
            }
        })
        .to_vec()
}

pub(crate) fn opening(files: &[ScopeFile]) -> PartitionOpening {
    PartitionOpening {
        partition: files[0].file.partition(),
        files: files.to_vec(),
        household: Vec::new(),
        rekey: Box::new(NothingToRekey),
        links: Box::new(NoLinks),
        stamper: Box::new(UniqueIds),
    }
}

/// One instance: its execution model, and new files of its two modules in one partition.
struct Instance {
    runtime: Runtime,
    execution: Arc<Execution>,
    clock: Arc<HandClock>,
    files: Vec<ScopeFile>,
    writer: Writer,
    _threads: Joined,
}

impl Instance {
    fn new(label: &str) -> Self {
        Self::on_cores(4, new_files(&scratch_dir(label), Partition::Household))
    }

    fn on_cores(cores: usize, files: Vec<ScopeFile>) -> Self {
        Self::with(cores, files, Writer::new(), PATIENT)
    }

    /// One whose audit writer is `writer`, waited for as `bounds` says.
    fn with(cores: usize, files: Vec<ScopeFile>, writer: Writer, bounds: Bounds) -> Self {
        let clock = Arc::new(HandClock::default());
        let states = Arc::new(ModuleStates::with_clock(Arc::<HandClock>::clone(&clock)));
        let (runtime, execution) = Execution::start(
            handlers(),
            states,
            permits(cores),
            writer.socket.clone(),
            bounds,
            Opening::default(),
        )
        .expect("started");
        let hashes = execution.trail().parameter_hashes();
        hashes.key_from(&instance_key()).expect("keyed");
        Self {
            runtime,
            _threads: Joined::of(&execution.threads),
            execution: Arc::new(execution),
            clock,
            files,
            writer,
        }
    }

    /// The action that calls `tool` with `title` on `writers`, as the pipeline will.
    fn act(
        &self,
        writers: &Arc<PartitionWriters>,
        tool: &'static str,
        title: &str,
    ) -> impl Future<Output = Acted> + Send + 'static {
        let (execution, writers) = (Arc::clone(&self.execution), Arc::clone(writers));
        let job = asked_call(execution.handlers(), tool, title);
        async move {
            let asked = (own_action(), invocation());
            execution
                .act(ActionTimer::start(), &writers, &name("tasks"), asked, job)
                .await
        }
    }

    /// What the audit log says of each entry, in its order.
    fn outcomes(&self, count: usize) -> Vec<AuditOutcome> {
        let entries = self.writer.wait_for(count);
        assert_eq!(entries.len(), count, "{entries:?}");
        entries.into_iter().map(|entry| entry.outcome).collect()
    }

    fn partition(&self) -> Partition {
        self.files[0].file.partition()
    }

    fn begin(&self) -> Result<PartitionBringUp, OpenPartitionError> {
        self.execution.open_partition(opening(&self.files))
    }

    fn open(&self) -> (Arc<PartitionWriters>, BringUpReport) {
        let begun = self.begin().expect("begun");
        self.runtime.block_on(begun.finished()).expect("opened")
    }

    /// The alerts raised so far.
    fn raised(&self) -> Vec<Alert> {
        self.execution.alerts().raised()
    }

    fn state(&self, module: &str) -> AvailabilityState {
        self.execution
            .states()
            .state(&name(module), self.partition())
    }

    fn close(&self, bound: Duration) -> CloseReport {
        let closing = self.execution.close_partition(self.partition(), bound);
        self.runtime.block_on(closing.finished())
    }

    /// Opens the file of `notes` alone, so that no event of it reaches its consumer.
    fn open_the_emitter(&self) -> Arc<PartitionWriters> {
        let begun = self.execution.open_partition(opening(&self.files[1..]));
        let begun = begun.expect("begun").finished();
        self.runtime.block_on(begun).expect("opened").0
    }

    /// Leaves an event for the consumer of `tasks` in the partition, which is closed again.
    fn leave_an_event(&self, title: &str) {
        let writers = self.open_the_emitter();
        let announced = call(
            &writers,
            self.execution.handlers(),
            "notes",
            "announce",
            title,
        );
        let written = self.runtime.block_on(announced).expect("ran").value;
        assert!(matches!(written, Ok(CallResult::Committed(_))));
        assert!(self.close(LONG).ended);
    }

    /// Opens the partition, whose consumer in `tasks` waits at the gate of `title` for an event left there. Returns what
    /// opens the gate.
    fn open_with_a_waiting_consumer(
        &self,
        title: &str,
    ) -> (Arc<PartitionWriters>, mpsc::Sender<()>) {
        self.leave_an_event(title);
        let (started, gate) = gate(title);
        let (writers, _) = self.open();
        started.recv_timeout(LONG).expect("the consumer runs");
        (writers, gate)
    }

    /// Begins to open the partition, which waits until what is returned with it is told to go on.
    fn begin_and_hold(&self) -> (PartitionBringUp, mpsc::Sender<()>) {
        let (began, has_begun) = mpsc::channel();
        let (go_on, goes_on) = mpsc::channel();
        let opening = PartitionOpening {
            rekey: Box::new(HeldRekey {
                began,
                goes_on: Some(goes_on),
            }),
            ..opening(&self.files)
        };
        let begun = self.execution.open_partition(opening).expect("begun");
        has_begun.recv_timeout(LONG).expect("it opens");
        (begun, go_on)
    }
}

/// Holds the opening of a partition at its first file.
struct HeldRekey {
    began: mpsc::Sender<()>,
    goes_on: Option<mpsc::Receiver<()>>,
}

impl Rekey for HeldRekey {
    fn pending(&mut self, _: &ModuleFile) -> bool {
        if let Some(goes_on) = self.goes_on.take() {
            self.began.send(()).expect("the test waits");
            // The test says so, or ended.
            let _ = goes_on.recv();
        }
        false
    }

    fn rekey(&mut self, _: &ModuleFile) -> Result<(), vilicus_storage::Error> {
        Ok(())
    }
}

/// Waits for `condition`, which another thread makes true.
fn until(condition: impl Fn() -> bool) {
    let deadline = Instant::now() + LONG;
    while !condition() {
        assert!(Instant::now() < deadline, "it never came true");
        std::thread::yield_now();
    }
}

/// Polls `future` once, on `runtime`: what its first steps do is done when this returns.
pub(crate) fn begun<F: Future>(runtime: &Runtime, future: F) -> Pin<Box<F>> {
    let mut future = Box::pin(future);
    runtime.block_on(std::future::poll_fn(|context| {
        assert!(future.as_mut().poll(context).is_pending());
        Poll::Ready(())
    }));
    future
}

fn name(module: &str) -> ModuleName {
    ModuleName::parse(module).expect("a module name")
}

static NEXT_ID: AtomicU32 = AtomicU32::new(0);

pub(crate) type Outcome = Result<CallResult<()>, HandlerError>;

/// What `Execution::act` gives.
type Acted = Result<(CallResult<()>, ActionLatency), ActionError<()>>;

/// The job of an action that calls `tool`: the call it makes is the one the action is given.
fn asked_call(
    handlers: Handlers,
    tool: &'static str,
    title: &str,
) -> impl FnOnce(&OpenFile<'_>, &Call, &Invocation) -> Outcome + Send + 'static {
    let title = title.to_owned();
    move |file, call, invocation| {
        handlers.call_tool(
            &file.boundary,
            file.handle,
            tool,
            &[("title", Value::Text(title))],
            call,
            invocation,
            &mut UniqueIds,
        )
    }
}

/// The job that calls `tool`, as the pipeline will.
fn tool_call(
    handlers: Handlers,
    tool: &'static str,
    title: &str,
) -> impl FnOnce(&OpenFile<'_>) -> Outcome + Send + 'static {
    let title = title.to_owned();
    move |file| {
        handlers.call_tool(
            &file.boundary,
            file.handle,
            tool,
            &[("title", Value::Text(title))],
            &own_action(),
            &invocation(),
            &mut UniqueIds,
        )
    }
}

/// Calls `tool` on the writer of `module`.
pub(crate) async fn call(
    writers: &PartitionWriters,
    handlers: Handlers,
    module: &str,
    tool: &'static str,
    title: &str,
) -> Result<TimedWrite<Outcome>, WriterError> {
    let writer = writers.writer(&name(module)).expect("an open file");
    writer.run(tool_call(handlers, tool, title)).await
}

fn own_action() -> Call {
    Call {
        principal: Principal::Member,
        source: Source::Member(ella()),
        session: Taint::Trusted,
        consumed: Consumed::NOTHING,
        authority: Authority::OwnAction { member: ella() },
        read: Vec::new(),
        implicit_inputs: Vec::new(),
    }
}

/// Random bits never given twice in this test process, for the ids of calls and records.
fn unique_random() -> [u8; 10] {
    let mut random = [0x5a; 10];
    random[6..].copy_from_slice(&NEXT_ID.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    random
}

/// The stamps of one call: a fixed time, and ids of their own whatever thread the call runs on.
struct UniqueIds;

impl Stamper for UniqueIds {
    fn now(&mut self) -> UtcMillis {
        noon()
    }

    fn id_random(&mut self) -> [u8; 10] {
        unique_random()
    }
}

/// A call id of its own for each call: an id seen before would answer the earlier call's result.
fn invocation() -> Invocation {
    Invocation {
        audited: audited(),
        call_id: CallId::from(Id::new_v7(noon(), unique_random()).expect("after the epoch")),
        request_hash: None,
        delivery: None,
    }
}

/// The titles of `module`'s records, read on its writer.
pub(crate) async fn titles(writers: &PartitionWriters, module: &'static str) -> Vec<String> {
    let writer = writers.writer(&name(module)).expect("an open file");
    writer
        .run(move |file| {
            file.handle
                .query_values(&format!("SELECT title FROM {module} ORDER BY rowid"), &[])
                .expect("read")
                .into_iter()
                .map(|row| match &row[0] {
                    vilicus_storage::SqlValue::Text(title) => title.clone(),
                    other => panic!("{other:?}"),
                })
                .collect()
        })
        .await
        .expect("run")
        .value
}

// The pool (AC5)

#[test]
fn the_pool_has_a_permit_fewer_than_the_cores_and_at_least_one() {
    for (cores, expected) in [(1, 1), (2, 1), (3, 2), (4, 3), (16, 15)] {
        assert_eq!(pool_permits(permits(cores)), permits(expected));
        let (runtime, execution) = Execution::start(
            handlers(),
            still_states(),
            permits(cores),
            Writer::new().socket,
            PATIENT,
            Opening::default(),
        )
        .expect("started");
        assert_eq!(execution.pool().size(), permits(expected));
        assert_eq!(execution.workers(), permits(cores));
        runtime.shutdown_background();
    }
}

/// AC5: with more jobs than permits, the jobs running never exceed them, and all run.
#[test]
fn no_more_jobs_run_at_once_than_the_pool_has_permits() {
    let (runtime, pool) = pool(3);
    let running = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let jobs: Vec<_> = (0..12)
        .map(|_| {
            let (pool, running, most) = (pool.clone(), Arc::clone(&running), Arc::clone(&most));
            runtime.spawn(async move {
                pool.run(move || {
                    most.fetch_max(running.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(30));
                    running.fetch_sub(1, Ordering::SeqCst);
                })
                .await
            })
        })
        .collect();
    for job in jobs {
        runtime.block_on(job).expect("joined").expect("ran");
    }
    assert_eq!(most.load(Ordering::SeqCst), 3);
}

/// A caller that stops waiting does not give the permit back before the job ends.
#[test]
fn an_abandoned_job_keeps_its_permit_until_it_ends() {
    let (runtime, pool) = pool(1);
    let (started, has_started) = mpsc::channel();
    let (open, opened) = mpsc::channel::<()>();
    let first = runtime.spawn({
        let pool = pool.clone();
        async move {
            pool.run(move || {
                started.send(()).expect("the test waits");
                let _ = opened.recv();
            })
            .await
        }
    });
    has_started.recv_timeout(LONG).expect("started");
    first.abort();
    assert!(runtime.block_on(first).expect_err("aborted").is_cancelled());
    let second = async { timeout_in(Duration::from_millis(100), pool.run(|| ())).await };
    assert!(runtime.block_on(second).is_none(), "the permit is held");
    open.send(()).expect("the job waits");
    let third = async { timeout_in(LONG, pool.run(|| ())).await };
    assert_eq!(runtime.block_on(third), Some(Ok(())));
}

async fn timeout_in<T>(bound: Duration, work: impl Future<Output = T>) -> Option<T> {
    tokio::time::timeout(bound, work).await.ok()
}

/// A panicking job gives its error and its permit back. In the Core process, the hook of D131
/// aborts first.
#[test]
fn a_panicking_job_gives_its_permit_back() {
    let (runtime, pool) = pool(1);
    let panicked = runtime.block_on(pool.run(|| panic!("the job fails")));
    assert_eq!(panicked, Err(PoolError::Panicked));
    assert_eq!(runtime.block_on(pool.run(|| 7)), Ok(7));
}

#[test]
fn a_stopped_pool_refuses_jobs() {
    let (runtime, pool) = pool(1);
    pool.stop();
    assert_eq!(runtime.block_on(pool.run(|| ())), Err(PoolError::Stopping));
}

fn floor() -> CheckedCost {
    let (memory_kib, passes) = vilicus_types::ARGON2ID_FLOOR_OPTIONS[1];
    CheckedCost::new(Argon2idParams {
        memory_kib,
        passes,
        lanes: 1,
    })
    .expect("the floor")
}

/// AC5, D128: with the pool full, a derivation is admitted by the limiter and then waits for a
/// permit; the other way round, a permit holder would wait for the limiter. On one permit, both
/// admitted derivations run, one after the other.
#[test]
fn two_admitted_derivations_run_one_after_the_other_on_a_single_permit() {
    let _alone = crate::keys::tests::derives_alone();
    let (runtime, pool) = pool(1);
    let running = Arc::new(AtomicUsize::new(0));
    let (started, has_started) = mpsc::channel();
    let (open, opened) = mpsc::channel::<()>();
    let opened = Arc::new(Mutex::new(opened));
    // The limiter admits in the order of the requests: these two come before the third.
    let context = runtime.enter();
    let admissions = [(); 2].map(|()| admit_derivation(&floor(), sleep));
    drop(context);
    let derivations: Vec<_> = admissions
        .into_iter()
        .map(|admission| {
            let (pool, running) = (pool.clone(), Arc::clone(&running));
            let (started, opened) = (started.clone(), Arc::clone(&opened));
            runtime.spawn(async move {
                pool.derive(admission, move |permit| {
                    assert_eq!(running.fetch_add(1, Ordering::SeqCst), 0, "one at a time");
                    started.send(()).expect("the test waits");
                    let _ = opened.lock().expect("gate").recv();
                    running.fetch_sub(1, Ordering::SeqCst);
                    drop(permit);
                })
                .await
            })
        })
        .collect();
    has_started.recv_timeout(LONG).expect("the first started");
    // Both hold an admission: a third is refused by the limiter, not by the pool.
    let third = runtime.block_on(async {
        let admission = admit_derivation(&floor(), |_| sleep(Duration::from_millis(200)));
        pool.derive(admission, |_| ()).await
    });
    assert!(matches!(
        third,
        Err(DeriveError::NotAdmitted(CryptoError::Argon2idBusy))
    ));
    assert!(
        has_started.try_recv().is_err(),
        "the second waits for the permit"
    );
    for _ in 0..2 {
        open.send(()).expect("a derivation waits");
    }
    for derivation in derivations {
        runtime.block_on(derivation).expect("joined").expect("ran");
    }
}

/// D128: the four seconds cover both waits. Here the limiter's turn comes after half of them, and the
/// pool's permit never: the refusal, retryable, comes at their end, and the admission is given up.
#[test]
fn a_derivation_without_a_permit_in_time_is_refused_and_gives_its_admission_up() {
    let _alone = crate::keys::tests::derives_alone();
    let (runtime, pool) = pool(1);
    let (open, opened) = mpsc::channel::<()>();
    let held = begun(&runtime, pool.run(move || opened.recv()));
    let admit = || runtime.block_on(async { admit_derivation(&floor(), sleep).await });
    let admitted = [admit().expect("admitted"), admit().expect("admitted")];
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(ARGON2ID_QUEUE_WAIT / 2);
        drop(admitted);
    });
    let asked = Instant::now();
    let refused = runtime.block_on(async {
        let derivation = pool.derive(admit_derivation(&floor(), sleep), |_| ());
        timeout_in(LONG, derivation).await.expect("bounded")
    });
    let waited = asked.elapsed();
    assert!(matches!(
        refused,
        Err(DeriveError::NotAdmitted(CryptoError::Argon2idBusy))
    ));
    assert!(waited >= ARGON2ID_QUEUE_WAIT, "{waited:?}");
    assert!(waited < ARGON2ID_QUEUE_WAIT * 3 / 2, "{waited:?}");
    releaser.join().expect("released");
    let both = [admit(), admit()];
    assert!(both.iter().all(Result::is_ok), "the admission was kept");
    drop(both);
    open.send(()).expect("the job waits");
    runtime.block_on(held).expect("ran").expect("opened");
}

/// The process's locked memory, in KiB.
fn locked_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .expect("status")
        .lines()
        .find_map(|line| line.strip_prefix("VmLck:"))
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .expect("VmLck")
}

/// A derivation waiting for the pool holds no Argon2id memory: with two admitted on one permit, the
/// process never locks more than one working memory. The derivations are real, at the floor. The test
/// runs in a process of its own, since it reads the locked memory of the whole process, where the
/// other tests derive too.
#[test]
#[ignore = "locks Argon2id working memory at the floor"]
fn a_derivation_waiting_for_a_permit_holds_no_working_memory() {
    const ALONE: &str = "VILICUS_TEST_ALONE";
    if std::env::var_os(ALONE).is_none() {
        let name = std::thread::current().name().expect("a test").to_owned();
        let output = std::process::Command::new(std::env::current_exe().expect("this test"))
            .args(["--exact", &name, "--ignored"])
            .env(ALONE, "1")
            .output()
            .expect("started");
        let report = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{report}");
        assert!(report.contains("1 passed"), "{report}");
        return;
    }
    let _alone = crate::keys::tests::derives_alone();
    crate::keys::tests::key_memory();
    let (runtime, pool) = pool(1);
    let memory = u64::from(floor().params().memory_kib);
    let before = locked_kib();
    let derivations: Vec<_> = (0..2)
        .map(|_| {
            let pool = pool.clone();
            runtime.spawn(async move {
                pool.derive(admit_derivation(&floor(), sleep), |permit| {
                    derive_passphrase_kek(permit, &floor(), "a passphrase".chars(), &[7; 16])
                        .map(|_| ())
                })
                .await
            })
        })
        .collect();
    let mut most = 0;
    while !derivations
        .iter()
        .all(|derivation| derivation.is_finished())
    {
        most = most.max(locked_kib().saturating_sub(before));
        std::thread::sleep(Duration::from_millis(1));
    }
    for derivation in derivations {
        runtime
            .block_on(derivation)
            .expect("joined")
            .expect("ran")
            .expect("derived");
    }
    assert!(
        most >= memory,
        "a working memory was seen: {most} of {memory} KiB"
    );
    assert!(
        most < 2 * memory,
        "never two at once: {most} of {memory} KiB"
    );
}

// The writers (AC2)

/// Two files, two threads, neither of them the runtime's: a call commits once, with its times, and
/// the connection that wrote it has `synchronous = FULL` (AC6).
#[test]
fn each_open_file_has_a_writer_thread_of_its_own() {
    let instance = Instance::new("writers");
    let (writers, report) = instance.open();
    assert!(
        report
            .files
            .iter()
            .all(|(_, outcome)| matches!(outcome, FileOutcome::Ready)),
        "{report:?}"
    );
    let handlers = instance.execution.handlers();
    instance.runtime.block_on(async {
        let mut threads = Vec::new();
        for module in ["tasks", "notes"] {
            let written = call(&writers, handlers, module, "add", module)
                .await
                .expect("ran");
            assert!(matches!(written.value, Ok(CallResult::Committed(_))));
            assert_eq!(written.timing.commits.count, 1);
            assert!(written.timing.commits.duration > Duration::ZERO);
            assert!(written.timing.commits.duration <= written.timing.write);
            assert_eq!(titles(&writers, module).await, [module]);
            let writer = writers.writer(&name(module)).expect("open");
            for _ in 0..3 {
                let seen = writer
                    .run(|file| {
                        let thread = std::thread::current();
                        let full = file.handle.settings().synchronous;
                        (thread.id(), thread.name().map(str::to_owned), full)
                    })
                    .await
                    .expect("ran");
                assert_eq!(seen.timing.commits, Commits::default());
                threads.push((module, seen.value));
            }
        }
        for (module, (id, thread, synchronous)) in &threads {
            assert_eq!(*thread, Some(format!("writer-{module}")));
            assert_eq!(*synchronous, 2, "FULL");
            for (other, (other_id, _, _)) in &threads {
                assert_eq!(module == other, id == other_id);
            }
        }
    });
}

/// AC2: while a handler blocks its writer, an unrelated async request and a call on another file
/// are answered, the first within the bound of D116, and the blocked file's next call waits.
#[test]
fn a_blocked_handler_delays_only_its_own_file() {
    let instance = Instance::new("blocked");
    let (writers, _) = instance.open();
    let handlers = instance.execution.handlers();
    let (started, open) = gate("blocked handler");
    let blocked = instance.runtime.spawn({
        let writers = Arc::clone(&writers);
        async move { call(&writers, handlers, "tasks", "block", "blocked handler").await }
    });
    started.recv_timeout(LONG).expect("the handler runs");
    let queued = instance.runtime.spawn({
        let writers = Arc::clone(&writers);
        async move { call(&writers, handlers, "tasks", "add", "queued").await }
    });
    let mut delays = Vec::new();
    for _ in 0..51 {
        let asked = Instant::now();
        instance
            .runtime
            .block_on(instance.runtime.spawn(async { sleep(TICK).await }))
            .expect("answered");
        delays.push(asked.elapsed());
    }
    delays.sort();
    // The median, since a loaded host delays any one of them.
    assert!(delays[25] < ACTION_LATENCY_TARGET, "{delays:?}");
    let other = instance
        .runtime
        .block_on(async {
            timeout_in(LONG, call(&writers, handlers, "notes", "add", "other")).await
        })
        .expect("another file is served")
        .expect("ran");
    assert!(matches!(other.value, Ok(CallResult::Committed(_))));
    assert!(!queued.is_finished(), "the blocked file's calls wait");
    open.send(()).expect("the handler waits");
    for task in [blocked, queued] {
        let written = instance.runtime.block_on(task).expect("joined");
        let value = written.expect("ran").value;
        assert!(matches!(value, Ok(CallResult::Committed(_))), "{value:?}");
    }
}

const TICK: Duration = Duration::from_millis(1);

/// AD-9, D151: a panic of module code on its writer thread faults that module only; the thread goes
/// on, and the other file serves.
#[test]
fn a_module_panic_on_a_writer_faults_that_module_only() {
    let instance = Instance::new("module-panic");
    let (writers, _) = instance.open();
    let handlers = instance.execution.handlers();
    instance.runtime.block_on(async {
        let crashed = call(&writers, handlers, "tasks", "crash", "lost")
            .await
            .expect("the boundary caught it");
        assert!(
            matches!(crashed.value, Err(HandlerError::Faulted { .. })),
            "{:?}",
            crashed.value
        );
        assert_eq!(crashed.timing.commits.count, 0);
        let next = call(&writers, handlers, "tasks", "add", "refused")
            .await
            .expect("the writer goes on");
        assert!(matches!(next.value, Err(HandlerError::Unavailable(_))));
        let other = call(&writers, handlers, "notes", "add", "kept")
            .await
            .expect("ran");
        assert!(matches!(other.value, Ok(CallResult::Committed(_))));
        assert!(titles(&writers, "tasks").await.is_empty(), "rolled back");
    });
    let states = instance.execution.states();
    assert_eq!(
        states.fault(&name("tasks"), Partition::Household),
        Some(Fault::Panicked)
    );
    assert_eq!(instance.state("notes"), AvailabilityState::Ready);
}

/// A panic of the Core in a job is an error for its caller, and the writer runs the next job. In
/// the Core process, the hook of D131 aborts first.
#[test]
fn a_core_panic_in_a_job_ends_that_job_only() {
    let instance = Instance::new("core-panic");
    let (writers, _) = instance.open();
    let writer = writers.writer(&name("tasks")).expect("open");
    instance.runtime.block_on(async {
        let panicked = writer.run(|_| -> () { panic!("the Core fails") }).await;
        assert_eq!(panicked.expect_err("panicked"), WriterError::Panicked);
        assert_eq!(writer.run(|_| 7).await.expect("ran").value, 7);
    });
}

/// The wait for room in the queue of a blocked writer is bounded; the jobs in the queue still run.
#[test]
fn a_job_without_room_in_the_queue_is_refused_in_time() {
    let instance = Instance::new("queue-full");
    let (writers, _) = instance.open();
    let (open, opened) = mpsc::channel::<()>();
    let writer = writers.writer(&name("tasks")).expect("open");
    let (started, has_started) = mpsc::channel();
    let blocking = begun(
        &instance.runtime,
        writer.run(move |_| {
            started.send(()).expect("the test waits");
            opened.recv()
        }),
    );
    has_started.recv_timeout(LONG).expect("the job runs");
    let queued: Vec<_> = (0..QUEUED_JOBS)
        .map(|_| begun(&instance.runtime, writer.run(|_| ())))
        .collect();
    let refused = instance
        .runtime
        .block_on(async { timeout_in(LONG, writer.run(|_| ())).await })
        .expect("bounded");
    assert_eq!(refused.expect_err("no room"), WriterError::Busy);
    open.send(()).expect("the job waits");
    let first = instance.runtime.block_on(blocking).expect("ran");
    first.value.expect("opened");
    for job in queued {
        instance.runtime.block_on(job).expect("ran");
    }
}

/// A typed read of another module opens its file on the writer's own thread, at the first read.
#[test]
fn a_call_reads_another_module_on_its_own_thread() {
    let instance = Instance::new("cross-read");
    let (writers, _) = instance.open();
    let handlers = instance.execution.handlers();
    instance.runtime.block_on(async {
        call(&writers, handlers, "notes", "add", "read me")
            .await
            .expect("ran")
            .value
            .expect("committed");
        let note = writers
            .writer(&name("notes"))
            .expect("open")
            .run(|file| {
                let rows = file.handle.query_values("SELECT id FROM notes", &[]);
                match &rows.expect("read")[0][0] {
                    vilicus_storage::SqlValue::Blob(id) => {
                        Id::from_bytes(id.as_slice().try_into().expect("16 bytes")).expect("an id")
                    }
                    other => panic!("{other:?}"),
                }
            })
            .await
            .expect("ran")
            .value;
        for _ in 0..2 {
            let read = writers
                .writer(&name("tasks"))
                .expect("open")
                .run(move |file| {
                    let tasks = handlers.registry().module(&name("tasks")).expect("tasks");
                    file.boundary.run(
                        file.handle,
                        tasks,
                        &own_action(),
                        &invocation(),
                        &mut UniqueIds,
                        |records| records.read("notes", "note", note),
                    )
                })
                .await
                .expect("ran")
                .value
                .expect("the read is served");
            let CallResult::Committed(outcome) = read else {
                panic!("{read:?}");
            };
            assert_eq!(
                outcome.value.fields,
                [("title", Value::Text("read me".into()))]
            );
        }
    });
    // Every connection is counted, so the next unlock may migrate every file.
    let closed = instance.close(LONG);
    assert!(closed.ended);
    assert!(
        closed
            .files
            .iter()
            .all(|(_, file)| matches!(file, ClosedFile::Closed)),
        "{closed:?}"
    );
    let (_, report) = instance.open();
    assert!(
        report
            .files
            .iter()
            .all(|(_, outcome)| matches!(outcome, FileOutcome::Ready)),
        "{report:?}"
    );
}

/// The lock of a partition: the running call commits, a queued one is answered
/// `module_unavailable`, the files close, and what comes later is refused.
#[test]
fn closing_a_partition_ends_the_running_call_and_refuses_the_queued_ones() {
    let instance = Instance::new("close");
    let (writers, _) = instance.open();
    let handlers = instance.execution.handlers();
    let (started, open) = gate("running at the lock");
    let running = instance.runtime.spawn({
        let writers = Arc::clone(&writers);
        async move { call(&writers, handlers, "tasks", "block", "running at the lock").await }
    });
    started.recv_timeout(LONG).expect("the handler runs");
    // Given to the writer before the lock.
    let queued = begun(
        &instance.runtime,
        call(&writers, handlers, "tasks", "add", "queued"),
    );
    let closing = instance
        .execution
        .close_partition(Partition::Household, LONG);
    assert_eq!(instance.state("tasks"), AvailabilityState::Locked);
    open.send(()).expect("the handler waits");
    let report = instance.runtime.block_on(closing.finished());
    assert!(report.ended);
    let report = report.files;
    assert!(
        report
            .iter()
            .all(|(_, file)| matches!(file, ClosedFile::Closed)),
        "{report:?}"
    );
    assert_eq!(report.len(), 2);
    let running = instance.runtime.block_on(running).expect("joined");
    assert!(matches!(
        running.expect("ran").value,
        Ok(CallResult::Committed(_))
    ));
    let queued = instance.runtime.block_on(queued);
    assert!(matches!(
        queued.expect("ran").value,
        Err(HandlerError::Unavailable(_))
    ));
    assert_eq!(instance.state("tasks"), AvailabilityState::Locked);
    let late = instance.runtime.block_on(async {
        let writer = writers.writer(&name("tasks")).expect("kept");
        writer.run(|_| ()).await
    });
    assert_eq!(late.expect_err("closed"), WriterError::Closed);
    assert!(instance.close(LONG).files.is_empty(), "closed once");

    let (writers, _) = instance.open();
    let kept = instance.runtime.block_on(titles(&writers, "tasks"));
    assert_eq!(kept, ["running at the lock"]);
}

/// A call that outlives the bound is left to end alone: until then its file is not opened again,
/// and afterwards it is.
#[test]
fn a_call_that_outlives_the_bound_keeps_its_file_from_the_next_unlock() {
    let instance = Instance::new("abandoned");
    let (writers, _) = instance.open();
    let handlers = instance.execution.handlers();
    let (started, open) = gate("too long");
    let running = instance.runtime.spawn({
        let writers = Arc::clone(&writers);
        async move { call(&writers, handlers, "tasks", "block", "too long").await }
    });
    started.recv_timeout(LONG).expect("the handler runs");
    let asked = Instant::now();
    let report = instance.close(Duration::from_millis(200));
    assert!(asked.elapsed() < LONG, "the wait is bounded");
    let of = |report: &CloseReport, module: &str| {
        report
            .files
            .iter()
            .find(|(file, _)| file.as_str() == module)
            .map(|(_, outcome)| matches!(outcome, ClosedFile::Abandoned))
    };
    assert_eq!(of(&report, "tasks"), Some(true), "{report:?}");
    assert_eq!(of(&report, "notes"), Some(false), "{report:?}");

    let (second, report) = instance.open();
    assert!(second.writer(&name("tasks")).is_none(), "{report:?}");
    assert!(second.writer(&name("notes")).is_some(), "{report:?}");
    instance.close(LONG);

    open.send(()).expect("the handler waits");
    instance
        .runtime
        .block_on(running)
        .expect("joined")
        .expect("ran")
        .value
        .expect("committed");
    let deadline = Instant::now() + LONG;
    loop {
        let (third, _) = instance.open();
        if third.writer(&name("tasks")).is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "the file is served again");
        instance.close(LONG);
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The end of the process: every open partition closes, no thread is left, and nothing starts any
/// more.
#[test]
fn the_end_of_the_process_closes_every_partition() {
    let instance = Instance::new("close-all");
    let (writers, _) = instance.open();
    instance.runtime.block_on(instance.execution.stop(LONG));
    assert!(instance.execution.writers(Partition::Household).is_none());
    assert_eq!(instance.state("tasks"), AvailabilityState::Locked);
    let late = instance.runtime.block_on(async {
        writers
            .writer(&name("tasks"))
            .expect("kept")
            .run(|_| ())
            .await
    });
    assert_eq!(late.expect_err("closed"), WriterError::Closed);
    let ended = tokio::time::Instant::now() + LONG;
    instance
        .runtime
        .block_on(instance.execution.threads_ended(ended));
    assert_eq!(instance.execution.threads_left(), 0);
    assert!(matches!(
        instance.begin(),
        Err(OpenPartitionError::Pool(PoolError::Stopping))
    ));
}

// The life of a partition

/// One life at a time: an open partition is not opened again under its writers.
#[test]
fn an_open_partition_is_refused_a_second_opening() {
    let instance = Instance::new("open-twice");
    let (writers, _) = instance.open();
    assert!(matches!(instance.begin(), Err(OpenPartitionError::InUse)));
    assert_eq!(instance.state("tasks"), AvailabilityState::Ready);
    let current = instance.execution.writers(Partition::Household);
    assert!(Arc::ptr_eq(&current.expect("open"), &writers));
}

/// The opening goes on without its caller, and the partition is the owner's to close.
#[test]
fn an_opening_whose_caller_left_serves_and_is_closed() {
    let instance = Instance::new("caller-left");
    let (opening, gate) = instance.begin_and_hold();
    drop(opening);
    gate.send(()).expect("the consumer waits");
    until(|| instance.execution.writers(Partition::Household).is_some());
    assert_eq!(instance.state("tasks"), AvailabilityState::Ready);
    let report = instance.close(LONG);
    assert_eq!(report.files.len(), 2);
    assert!(report.ended);
}

/// A lock that comes while the partition opens wins: it never serves, whatever its thread does
/// after, and it is opened again only once that thread gave its files back.
#[test]
fn a_partition_locked_while_it_opens_does_not_serve() {
    let instance = Instance::new("lock-while-opening");
    let (opening, gate) = instance.begin_and_hold();
    let closing = instance
        .execution
        .close_partition(Partition::Household, LONG);
    assert!(matches!(
        instance.runtime.block_on(opening.finished()),
        Err(OpenPartitionError::Locked)
    ));
    assert!(matches!(instance.begin(), Err(OpenPartitionError::InUse)));
    gate.send(()).expect("the consumer waits");
    assert!(instance.runtime.block_on(closing.finished()).ended);
    assert!(instance.execution.writers(Partition::Household).is_none());
    assert_eq!(instance.state("tasks"), AvailabilityState::Locked);
    let (_, report) = instance.open();
    assert!(
        report
            .files
            .iter()
            .all(|(_, outcome)| matches!(outcome, FileOutcome::Ready)),
        "{report:?}"
    );
}

/// The end of the process waits for a partition that opens: its files are closed when it returns.
#[test]
fn the_end_waits_for_a_partition_that_opens() {
    let instance = Instance::new("stop-while-opening");
    let (opening, gate) = instance.begin_and_hold();
    let stop = begun(&instance.runtime, instance.execution.stop(LONG));
    assert!(matches!(
        instance.runtime.block_on(opening.finished()),
        Err(OpenPartitionError::Locked)
    ));
    gate.send(()).expect("the consumer waits");
    instance.runtime.block_on(stop);
    assert!(instance.close(Duration::ZERO).ended, "its life ended");
}

/// A bring-up the pool refuses, or that is refused before it starts, leaves no life behind.
#[test]
fn a_refused_opening_leaves_the_partition_locked_and_free() {
    let instance = Instance::new("refused-opening");
    let twice = vec![instance.files[0].clone(), instance.files[0].clone()];
    let refused = instance
        .execution
        .open_partition(opening(&twice))
        .expect("begun");
    assert!(matches!(
        instance.runtime.block_on(refused.finished()),
        Err(OpenPartitionError::BringUp(_))
    ));
    assert_eq!(instance.state("tasks"), AvailabilityState::Locked);
    instance.open();
    instance.close(LONG);
    instance.execution.pool().stop();
    let refused = instance.begin().expect("begun");
    assert!(matches!(
        instance.runtime.block_on(refused.finished()),
        Err(OpenPartitionError::Pool(PoolError::Stopping))
    ));
    assert_eq!(instance.state("tasks"), AvailabilityState::Locked);
}

// Actions (AC6)

/// An action goes on to its audit entry when its caller leaves during its write.
#[test]
fn an_action_whose_caller_left_is_audited() {
    let instance = Instance::new("action-caller-left");
    let (writers, _) = instance.open();
    let (started, open) = gate("caller left the action");
    let acting = instance.act(&writers, "block", "caller left the action");
    let action = instance.runtime.spawn(acting);
    started.recv_timeout(LONG).expect("the handler runs");
    action.abort();
    assert!(
        instance
            .runtime
            .block_on(action)
            .expect_err("left")
            .is_cancelled()
    );
    assert!(instance.writer.entries().is_empty());
    open.send(()).expect("the handler waits");
    assert_eq!(instance.outcomes(1), [AuditOutcome::Done]);
}

/// The end of the process waits for the audit entry of an action whose write is committed, and takes
/// no new action, whose refusal has its entry too (AC5).
#[test]
fn the_end_waits_for_the_audit_entry_of_an_action() {
    let instance = Instance::new("action-stop");
    let (writers, _) = instance.open();
    instance.writer.set(Mode::Holds);
    let acting = instance.act(&writers, "add", "stopped before its entry");
    let action = instance.runtime.spawn(acting);
    instance.writer.wait_sent(1);
    let mut stop = begun(&instance.runtime, instance.execution.stop(LONG));
    // Every file is closed long before, and the end still waits.
    until(|| instance.execution.threads_at_work() == 0);
    let late = instance
        .runtime
        .spawn(instance.act(&writers, "add", "too late"));
    let early = instance
        .runtime
        .block_on(async { timeout_in(Duration::from_millis(50), &mut stop).await });
    assert!(early.is_none(), "the entry is not acknowledged");
    assert!(!action.is_finished(), "nor the action answered");
    until(|| instance.execution.trail().actions().count() == 2);
    instance.writer.set(Mode::Records);
    instance.runtime.block_on(stop);
    let outcomes = instance.outcomes(2);
    assert_eq!(outcomes, [AuditOutcome::Done, refused("core.stopping")]);
    let (answer, _) = instance
        .runtime
        .block_on(action)
        .expect("ran")
        .expect("answered");
    assert!(matches!(answer, CallResult::Committed(_)));
    let late = instance.runtime.block_on(late).expect("ran");
    assert!(matches!(late, Err(ActionError::Refused(Refusal::Stopping))));
}

fn refused(code: &'static str) -> AuditOutcome {
    AuditOutcome::Refused(ErrorCode::from_static(code))
}

/// AC2: a write, its repetition, and a refusal of each kind that lets the module serve on leave one entry each,
/// with the principal, the outcome and what was changed; the repetition did nothing, and has none.
#[test]
fn every_action_has_one_entry_with_its_outcome() {
    let instance = Instance::new("action-entries");
    let (writers, _) = instance.open();
    let act = |title: &str| {
        instance
            .runtime
            .block_on(instance.act(&writers, "add", title))
    };
    let (done, latency) = act("done").expect("done");
    assert!(latency.audit > Duration::ZERO);
    let CallResult::Committed(done) = done else {
        panic!("a new call")
    };
    let invalid = act(&"long".repeat(100));
    assert!(matches!(
        invalid,
        Err(ActionError::Refused(Refusal::Call(HandlerError::Refused(
            RecordError::Invalid { .. }
        ))))
    ));
    let absent = instance.runtime.block_on(instance.execution.act(
        ActionTimer::start(),
        &writers,
        &ModuleName::from_static("absent"),
        (own_action(), invocation()),
        asked_call(instance.execution.handlers(), "add", "nowhere"),
    ));
    assert!(matches!(
        absent,
        Err(ActionError::Refused(Refusal::NotOpen))
    ));
    let entries = instance.writer.wait_for(3);
    assert_eq!(entries.len(), 3);
    for entry in &entries {
        assert_eq!(entry.principal, Principal::Member);
        assert_eq!(entry.member, Some(ella()));
        assert_eq!(&entry.action, audited().action());
        assert_eq!(entry.tier, Tier::ReversibleWrite);
    }
    assert_eq!(entries[0], *done.entry.entry());
    assert_eq!(entries[0].identifiers.as_slice(), [done.changes[0].id]);
    let outcomes: Vec<_> = entries.into_iter().map(|entry| entry.outcome).collect();
    let expected = [
        AuditOutcome::Done,
        refused("record.invalid"),
        refused("module.not_open"),
    ];
    assert_eq!(outcomes, expected);
}

/// A call asked again is answered with the first one's result, and the log keeps one entry; the second asking
/// has the entry of the first recorded when that was not (AC6).
#[test]
fn an_action_asked_again_has_the_entry_of_the_first_recorded() {
    let files = new_files(&scratch_dir("action-again"), Partition::Household);
    let instance = Instance::with(4, files, Writer::new(), SHORT);
    let (writers, _) = instance.open();
    let asked = (own_action(), invocation());
    let act = || {
        let job = asked_call(instance.execution.handlers(), "add", "twice");
        let (timer, tasks) = (ActionTimer::start(), name("tasks"));
        let acting = instance
            .execution
            .act(timer, &writers, &tasks, asked.clone(), job);
        instance.runtime.block_on(acting)
    };
    // The writer has it, and the Core does not know.
    instance.writer.set(Mode::RecordsUnsaid);
    assert!(matches!(
        act(),
        Err(ActionError::Unaudited {
            outcome: Ok(CallResult::Committed(_)),
            error: Unrecorded::Away
        })
    ));
    instance.writer.set(Mode::Records);
    // The owed entry is sent again, which tells that the log takes entries.
    until(|| {
        instance
            .runtime
            .block_on(
                instance
                    .execution
                    .trail
                    .ready(Tier::HumanOnly, Standing::Ordinary),
            )
            .is_ok()
    });
    for _ in 0..2 {
        let (answer, _) = act().expect("answered");
        assert!(matches!(answer, CallResult::Deduplicated(_)));
    }
    assert_eq!(instance.outcomes(1), [AuditOutcome::Done]);
    let titles = instance.runtime.block_on(titles(&writers, "tasks"));
    assert_eq!(titles, ["twice"]);
}

/// AC5: an entry that is not recorded comes with the outcome of its call, which says whether a write is
/// committed, and so does what is said of it.
#[test]
fn an_unaudited_action_gives_its_outcome() {
    let unaudited = |label: &str, title: &str| {
        let instance = Instance::new(label);
        let (writers, _) = instance.open();
        // Well until the call ran.
        instance.writer.set(Mode::Refuses(AuditError::NotRecorded));
        let error = instance
            .runtime
            .block_on(instance.act(&writers, "add", title))
            .expect_err("not audited");
        let said = error.to_string();
        let kept = instance.runtime.block_on(titles(&writers, "tasks"));
        // Whoever reads it knows whether to ask again.
        assert_eq!(said.contains("was not done"), kept.is_empty(), "{said}");
        assert_eq!(
            said.contains("not to be asked for again"),
            !kept.is_empty(),
            "{said}"
        );
        match error {
            ActionError::Unaudited { outcome, error } => {
                assert_eq!(error, Unrecorded::Refused(AuditError::NotRecorded));
                (outcome, kept)
            }
            other => panic!("{other:?}"),
        }
    };
    let (committed, kept) = unaudited("action-unaudited", "committed");
    assert!(matches!(committed, Ok(CallResult::Committed(_))));
    assert_eq!(kept, ["committed"]);
    let (refused, kept) = unaudited("action-refused", &"long".repeat(100));
    assert!(matches!(
        refused,
        Err(Refusal::Call(HandlerError::Refused(
            RecordError::Invalid { .. }
        )))
    ));
    assert!(kept.is_empty());
}

/// Without an open `core.db` there is no spool: while the writer is away no write runs, the refusal may be tried
/// again, and it is taken once the writer is back.
#[test]
fn no_write_runs_while_the_audit_writer_is_away() {
    for away in [Mode::Leaves, Mode::Silent] {
        let files = new_files(&scratch_dir("action-away"), Partition::Household);
        let instance = Instance::with(4, files, Writer::new(), SHORT);
        let (writers, _) = instance.open();
        instance.writer.set(away);
        let begun = Instant::now();
        let answer = instance
            .runtime
            .block_on(instance.act(&writers, "add", "never"));
        assert!(begun.elapsed() < LONG);
        let Err(ActionError::Unaudited {
            outcome: Err(Refusal::Audit(error)),
            ..
        }) = answer
        else {
            panic!("{answer:?}")
        };
        assert_eq!(error, Unrecorded::Away);
        assert_eq!(error.retry_class(), RetryClass::Retryable);
        // A file is read and written meanwhile, whatever the writer does.
        assert!(
            instance
                .runtime
                .block_on(titles(&writers, "tasks"))
                .is_empty()
        );
        let raised = InstanceAdminAlert::AuditWriterAway.into();
        let count = |alerts: &[Alert]| alerts.iter().filter(|alert| **alert == raised).count();
        assert_eq!(count(&instance.raised()), 1, "told once");
        instance.writer.set(Mode::Records);
        until(|| {
            instance
                .runtime
                .block_on(instance.act(&writers, "add", "now"))
                .is_ok()
        });
        let last = instance.writer.entries().pop().expect("an entry");
        assert_eq!(last.outcome, AuditOutcome::Done);
    }
}

/// Review M1: a writer that runs without a log it can write takes no entry, and answers. Not one write runs,
/// the first after the start included.
#[test]
fn no_write_runs_while_the_writer_has_no_log() {
    for error in [AuditError::NoKey, AuditError::NoLog, AuditError::Damaged] {
        let instance = Instance::new("action-no-log");
        let (writers, _) = instance.open();
        instance.writer.set(Mode::Refuses(error));
        for _ in 0..3 {
            let act = instance.act(&writers, "add", "never");
            let answer = instance.runtime.block_on(act);
            let Err(ActionError::Unaudited {
                outcome: Err(Refusal::Audit(refused)),
                ..
            }) = answer
            else {
                panic!("{answer:?}")
            };
            assert_eq!(refused, Unrecorded::Refused(error));
        }
        let kept = instance.runtime.block_on(titles(&writers, "tasks"));
        assert!(kept.is_empty(), "{kept:?}");
        // The log is put back: the check finds it, and nothing else has to happen first.
        instance.writer.set(Mode::Records);
        let act = instance.act(&writers, "add", "now");
        instance.runtime.block_on(act).expect("done");
    }
}

/// Review M1 and N2: a log that is there and takes an entry too slowly, or none, passes the check. The write that
/// finds it has its entry owed, and no other begins until the log took an entry.
#[test]
fn one_write_at_most_runs_on_a_log_that_takes_no_entry() {
    for ill in [
        Mode::Slow(2 * SHORT.append),
        Mode::Refuses(AuditError::NotRecorded),
        Mode::LeavesAtEntries,
    ] {
        let files = new_files(&scratch_dir("action-slow-log"), Partition::Household);
        let instance = Instance::with(4, files, Writer::new(), SHORT);
        let (writers, _) = instance.open();
        instance.writer.set(ill);
        for number in 0..5 {
            let act = instance.act(&writers, "add", &format!("title {number}"));
            let answer = instance.runtime.block_on(act);
            assert!(
                matches!(answer, Err(ActionError::Unaudited { .. })),
                "{answer:?}"
            );
        }
        let kept = instance.runtime.block_on(titles(&writers, "tasks"));
        assert_eq!(kept, ["title 0"], "{ill:?}");
        instance.writer.set(Mode::Records);
        until(|| {
            instance
                .runtime
                .block_on(instance.act(&writers, "add", "after"))
                .is_ok()
        });
        until(|| instance.runtime.block_on(owed_in(&writers, "tasks")) == 0);
    }
}

impl Instance {
    /// One with an open `core.db`, so with a spool, and a writer it does not wait for long.
    fn with_a_spool(label: &str) -> Self {
        Self::with_a_spool_within(label, SPOOLING)
    }

    fn with_a_spool_within(label: &str, bounds: Bounds) -> Self {
        let files = new_files(&scratch_dir(label), Partition::Household);
        let instance = Self::with(4, files, Writer::new(), bounds);
        let paths = new_paths(&format!("{label}-core"));
        let clocks = Arc::new(SetClocks::at(noon()));
        create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &*clocks).expect("created");
        let core_db = instance.execution.core_db_opening();
        core_db
            .open(
                &paths,
                clocks,
                instance.execution.alerts(),
                &instance.execution.threads,
            )
            .expect("opened");
        instance
    }

    /// As [`act`](Self::act), for an action of `tier`.
    fn act_of(
        &self,
        writers: &Arc<PartitionWriters>,
        tier: Tier,
        (tool, title): (&'static str, &str),
    ) -> impl Future<Output = Acted> + Send + 'static {
        let (execution, writers) = (Arc::clone(&self.execution), Arc::clone(writers));
        let job = asked_call(execution.handlers(), tool, title);
        let action = vilicus_types::ActionName::from_static("test.act");
        let audited = Audited::new(action, tier, &true).expect("hashed");
        let asked = Invocation {
            audited,
            ..invocation()
        };
        async move {
            let timer = ActionTimer::start();
            let tasks = name("tasks");
            execution
                .act(timer, &writers, &tasks, (own_action(), asked), job)
                .await
        }
    }

    fn spooled(&self) -> u64 {
        let state = self.execution.core_db().expect("open").spool_state();
        self.runtime.block_on(state).expect("a spool").waiting
    }
}

/// Story 6.3, AC1, AC3 and AC4: while the writer is away, a write that can be undone runs and its entry waits
/// in the spool, and nowhere else; any other is refused with a refusal that may be tried again; and so is every
/// write once the spool is full, until the writer is back.
#[test]
fn a_write_runs_or_not_by_its_tier_while_the_audit_writer_is_away() {
    let instance = Instance::with_a_spool("spool-tiers");
    let (writers, _) = instance.open();
    instance.writer.set(Mode::Leaves);
    instance.writer.hang_up();
    let act = |tier, title: &str| {
        let acting = instance.act_of(&writers, tier, ("add", title));
        instance.runtime.block_on(acting)
    };
    let refused = |answer: Acted| match answer {
        Err(
            ActionError::Refused(Refusal::Audit(error))
            | ActionError::Unaudited {
                outcome: Err(Refusal::Audit(error)),
                ..
            },
        ) => {
            assert_eq!(error.retry_class(), RetryClass::Retryable);
            error
        }
        other => panic!("{other:?}"),
    };
    let mut done = Vec::new();
    // Each round leaves the entry of a write and those of two refusals, while these have room: they stop no write.
    for title in ["first", "second", "third", "fourth"] {
        act(Tier::ReversibleWrite, title).expect("done");
        done.push(title);
        for tier in [Tier::Irreversible, Tier::HumanOnly] {
            assert_eq!(refused(act(tier, "never")), Unrecorded::Away);
        }
    }
    assert_eq!(instance.runtime.block_on(owed_in(&writers, "tasks")), 0);
    assert_eq!(instance.spooled(), 4 + 2);
    assert_eq!(
        refused(act(Tier::ReversibleWrite, "never")),
        Unrecorded::SpoolFull
    );
    // A read leaves an entry in the file as well: repeated ones do not make it grow.
    for _ in 0..3 {
        assert_eq!(refused(act(Tier::Read, "never")), Unrecorded::SpoolFull);
    }
    assert_eq!(instance.runtime.block_on(owed_in(&writers, "tasks")), 0);
    assert_eq!(instance.runtime.block_on(titles(&writers, "tasks")), done);
    instance.writer.set(Mode::Records);
    until(|| instance.spooled() == 0);
    act(Tier::ReversibleWrite, "fifth").expect("done");
    until(|| act(Tier::HumanOnly, "sixth").is_ok());
    let outcomes: Vec<_> = instance
        .writer
        .entries()
        .into_iter()
        .map(|entry| entry.outcome)
        .collect();
    let away = AuditOutcome::Refused(Unrecorded::Away.code());
    let round = [AuditOutcome::Done, away.clone(), away];
    assert_eq!(outcomes[..3], round);
    assert_eq!(outcomes[3..7], [const { AuditOutcome::Done }; 4]);
    assert_eq!(outcomes.last(), Some(&AuditOutcome::Done));
}

/// The writer leaves while the handler runs: what needs the log is told that its entry is not known to be there,
/// with an outcome that stands; its entry waits in the spool all the same, and is recorded once.
#[test]
fn a_writer_that_leaves_meanwhile_is_told_to_what_needs_the_log() {
    for (tier, needs_the_log) in [
        (Tier::ReversibleWrite, false),
        (Tier::Irreversible, true),
        (Tier::HumanOnly, true),
    ] {
        let label = &format!("spool-leaves-{needs_the_log}-{}", tier as u8);
        let instance = Instance::with_a_spool(label);
        let (writers, _) = instance.open();
        let (started, open) = gate(label);
        let acting = instance.act_of(&writers, tier, ("block", label));
        let action = instance.runtime.spawn(acting);
        started.recv_timeout(LONG).expect("the handler runs");
        instance.writer.set(Mode::RecordsUnsaid);
        open.send(()).expect("the handler waits");
        let committed = match instance.runtime.block_on(action).expect("ran") {
            Ok((result, _)) => (result, false),
            Err(ActionError::Unaudited {
                outcome: Ok(result),
                error,
            }) => {
                assert_eq!(error, Unrecorded::Away);
                (result, true)
            }
            other => panic!("{other:?}"),
        };
        assert!(matches!(committed, (CallResult::Committed(_), told) if told == needs_the_log));
        assert_eq!(instance.runtime.block_on(owed_in(&writers, "tasks")), 0);
        instance.writer.set(Mode::Records);
        until(|| instance.spooled() == 0);
        assert_eq!(instance.outcomes(1), [AuditOutcome::Done]);
    }
}

/// AC6: whatever moment the Core ends at between the commit of a write and the removal of its entry from the
/// file, the entry is recorded once: at the next unlock, and not again at the one after.
#[test]
fn a_write_without_its_entry_has_it_once_at_the_next_unlock() {
    for (label, ends) in [
        // Before the entry was sent, and after it was recorded without a word.
        ("unlock-unsent", Mode::Leaves),
        ("unlock-unsaid", Mode::RecordsUnsaid),
        ("unlock-refused", Mode::Refuses(AuditError::NotRecorded)),
    ] {
        let files = new_files(&scratch_dir(label), Partition::Household);
        let writer = Writer::new();
        {
            let instance = Instance::with(4, files.clone(), writer.clone(), SHORT);
            let (writers, _) = instance.open();
            let (started, open) = gate(label);
            let acting = instance.act(&writers, "block", label);
            let action = instance.runtime.spawn(acting);
            started.recv_timeout(LONG).expect("the handler runs");
            writer.set(ends);
            open.send(()).expect("the handler waits");
            let answer = instance.runtime.block_on(action).expect("ran");
            assert!(matches!(
                answer,
                Err(ActionError::Unaudited {
                    outcome: Ok(CallResult::Committed(_)),
                    ..
                })
            ));
            instance.close(LONG);
        }
        writer.set(Mode::Records);
        for _ in 0..2 {
            let instance = Instance::with(4, files.clone(), writer.clone(), PATIENT);
            let (writers, _) = instance.open();
            let entries = writer.wait_for(1);
            assert_eq!(entries.len(), 1, "{label}: {entries:?}");
            assert_eq!(entries[0].outcome, AuditOutcome::Done);
            until(|| instance.runtime.block_on(owed_in(&writers, "tasks")) == 0);
            instance.close(LONG);
        }
        assert_eq!(writer.entries().len(), 1, "{label}");
    }
}

/// How many audit entries `module`'s file holds that the log is not known to have.
async fn owed_in(writers: &PartitionWriters, module: &str) -> usize {
    let writer = writers.writer(&name(module)).expect("an open file");
    let owed = writer.owed_entries(0).await.expect("open");
    owed.expect("read").len()
}

/// Another entry under the id of one of the file is not "already recorded": it stays, the instance admin is
/// told, and the next one is recorded all the same.
#[test]
fn an_entry_in_conflict_stays_and_holds_no_other_back() {
    let instance = Instance::new("action-conflict");
    let (writers, _) = instance.open();
    instance.writer.set(Mode::Refuses(AuditError::Conflict));
    let answer = instance
        .runtime
        .block_on(instance.act(&writers, "add", "in conflict"));
    assert!(matches!(
        answer,
        Err(ActionError::Unaudited {
            outcome: Ok(CallResult::Committed(_)),
            error: Unrecorded::Refused(AuditError::Conflict)
        })
    ));
    let raised = InstanceAdminAlert::AuditEntryRefused.into();
    assert!(instance.raised().contains(&raised));
    assert_eq!(instance.runtime.block_on(owed_in(&writers, "tasks")), 1);
    // Told about one entry, the Core goes on writing.
    let next = instance
        .runtime
        .block_on(instance.act(&writers, "add", "the next"));
    assert!(matches!(
        next,
        Err(ActionError::Unaudited { outcome: Ok(_), .. })
    ));
    // The log has another entry under the id of the first: only the second can be sent.
    let owed = instance.runtime.block_on(async {
        let writer = writers.writer(&name("tasks")).expect("an open file");
        writer.owed_entries(0).await.expect("open").expect("read")
    });
    let first = OwedEntry::from_stored(&owed[0].entry).expect("an entry");
    instance.writer.plant(AuditEntry {
        outcome: AuditOutcome::Unknown,
        ..first.entry().clone()
    });
    instance.writer.set(Mode::Records);
    drop(writers);
    instance.close(LONG);
    let (writers, _) = instance.open();
    assert_eq!(instance.writer.wait_for(2)[1].id, owed[1].id);
    until(|| instance.runtime.block_on(owed_in(&writers, "tasks")) == 1);
}

/// A row that holds no entry is told to the instance admin, and does not hold the next ones back.
#[test]
fn an_entry_that_cannot_be_read_holds_no_other_back() {
    let instance = Instance::new("action-unreadable");
    let (writers, _) = instance.open();
    let writer = writers.writer(&name("tasks")).expect("an open file");
    let planted = instance.runtime.block_on(writer.run(|file| {
        let call = own_action();
        file.handle.execute_batch("BEGIN IMMEDIATE")?;
        file.handle.append_audit_intent(&AuditIntent {
            call: CallKey {
                principal: call.principal,
                source: &call.source,
                call_id: invocation().call_id,
            },
            id: owed(1).entry().id,
            action: "tasks.add",
            entry: b"no entry",
            created_at: noon(),
        })?;
        file.handle.execute_batch("COMMIT")
    }));
    planted.expect("ran").value.expect("planted");
    instance.writer.set(Mode::Refuses(AuditError::NotRecorded));
    let act = instance.act(&writers, "add", "after it");
    let answer = instance.runtime.block_on(act);
    assert!(matches!(answer, Err(ActionError::Unaudited { .. })));
    instance.writer.set(Mode::Records);
    assert_eq!(instance.writer.wait_for(1).len(), 1);
    until(|| instance.runtime.block_on(owed_in(&writers, "tasks")) == 1);
    let is_told = |alert: &Alert| {
        matches!(
            alert,
            Alert::InstanceAdmin(InstanceAdminAlert::MalformedOutboxRow { .. })
        )
    };
    assert!(instance.raised().iter().any(is_told));
}

/// A file whose writer has no time to say what it owes is asked again.
#[test]
fn the_entries_of_a_busy_file_are_sent_later() {
    let instance = Instance::new("action-busy");
    let (writers, _) = instance.open();
    instance.writer.set(Mode::Refuses(AuditError::NotRecorded));
    let act = instance.act(&writers, "add", "owed");
    let answer = instance.runtime.block_on(act);
    assert!(matches!(answer, Err(ActionError::Unaudited { .. })));
    let writer = writers.writer(&name("tasks")).expect("an open file");
    let (open, opened) = mpsc::channel::<()>();
    let (started, has_started) = mpsc::channel();
    let blocking = begun(
        &instance.runtime,
        writer.run(move |_| {
            started.send(()).expect("the test waits");
            opened.recv()
        }),
    );
    has_started.recv_timeout(LONG).expect("the job runs");
    let queued: Vec<_> = (0..QUEUED_JOBS)
        .map(|_| begun(&instance.runtime, writer.run(|_| ())))
        .collect();
    // Asked meanwhile, again and again, the file has no room for longer than the wait for it.
    for _ in 0..2 {
        let refused = instance.runtime.block_on(writer.run(|_| ()));
        assert_eq!(refused.expect_err("no room"), WriterError::Busy);
    }
    instance.writer.set(Mode::Records);
    open.send(()).expect("the job waits");
    let first = instance.runtime.block_on(blocking).expect("ran");
    first.value.expect("opened");
    for job in queued {
        // One of them may have been the file's own question.
        let _ = instance.runtime.block_on(job);
    }
    assert_eq!(instance.writer.wait_for(1).len(), 1);
}

/// AC2: the reaction to an event has its entry, under the event principal and the name of its consumer, once
/// the partition serves; so has the attempt that fails.
#[test]
fn a_reaction_to_an_event_has_its_entry() {
    let instance = Instance::new("consumer-entry");
    let writers = instance.open_the_emitter();
    let handlers = instance.execution.handlers();
    for title in ["reacts", "breaks its consumer"] {
        let announced = instance
            .runtime
            .block_on(call(&writers, handlers, "notes", "announce", title));
        announced.expect("ran").value.expect("committed");
    }
    instance.close(LONG);
    instance.open();
    let entries = instance.writer.wait_for(4);
    let reactions: Vec<_> = entries
        .iter()
        .filter(|entry| entry.principal == Principal::Event)
        .collect();
    assert_eq!(reactions.len(), 2, "{entries:?}");
    let outcome = |number: usize| reactions[number].outcome.clone();
    assert_eq!(outcome(0), AuditOutcome::Done);
    let panicked = AuditOutcome::Failed(ErrorCode::from_static("module.panicked"));
    assert_eq!(outcome(1), panicked);
    for reaction in reactions {
        assert_eq!(reaction.action.as_str(), "tasks.react");
        assert_eq!(reaction.tier, Tier::ReversibleWrite);
    }
}

/// An action on a module that cannot serve is refused at once, though its writer is blocked by the
/// call that never returned (AC5: with its entry).
#[test]
fn an_action_on_a_module_that_cannot_serve_is_refused_at_once() {
    let instance = Instance::new("action-unavailable");
    let (writers, _) = instance.open();
    let handlers = instance.execution.handlers();
    let (started, open) = gate("faulted by its budget");
    let stuck = begun(
        &instance.runtime,
        call(
            &writers,
            handlers,
            "tasks",
            "block",
            "faulted by its budget",
        ),
    );
    started.recv_timeout(LONG).expect("the handler runs");
    instance
        .clock
        .advance(HANDLER_TIME_BUDGET + Duration::from_millis(1));
    instance.execution.expire_overdue();
    let action = instance.act(&writers, "add", "refused");
    let answer = instance
        .runtime
        .block_on(async { timeout_in(LONG, action).await });
    assert!(matches!(
        answer,
        Some(Err(ActionError::Refused(Refusal::Unavailable(_))))
    ));
    assert_eq!(instance.outcomes(1), [refused("module_unavailable")]);
    open.send(()).expect("the handler waits");
    let ended = instance.runtime.block_on(stuck).expect("ran").value;
    assert!(ended.is_err(), "past its budget: {ended:?}");
}

// Actions asked over a socket (Story 5.3, AC9)

/// A service as the pipeline will be: a write goes through `Execution::act`, and what `act` refuses is
/// answered `module_unavailable`.
struct Writes {
    execution: Arc<Execution>,
    writers: Arc<PartitionWriters>,
}

impl Service for Writes {
    type Request = Ask;
    type Reply = String;
    const PROTOCOL: &'static str = PEER_PROTOCOL;
    const VERSIONS: &'static [ProtocolVersion] = &[FIRST_VERSION];
    const KIND: SocketKind = SocketKind::Control;

    async fn handle(
        &self,
        _: &Arc<Connection>,
        request: Request<Ask>,
    ) -> Result<String, ClientError> {
        let title = request.body.0;
        let job = asked_call(self.execution.handlers(), "block", &title);
        let asked = (own_action(), invocation());
        let tasks = name("tasks");
        let action = self
            .execution
            .act(ActionTimer::start(), &self.writers, &tasks, asked, job);
        match action.await {
            Ok(_) => Ok(title),
            Err(ActionError::Refused(Refusal::Unavailable(refused))) => {
                Err(refused.to_client_error())
            }
            Err(other) => panic!("{other:?}"),
        }
    }
}

/// An instance whose `tasks` one unit writes over its socket, with this process in the unit.
fn written_over_a_socket(label: &str) -> (Instance, Arc<PartitionWriters>, PathBuf) {
    struct ThisProcess(PathBuf);
    impl UnitCgroups for ThisProcess {
        fn control_group<'a>(&'a self, _: &'a PeerUnit) -> ControlGroup<'a> {
            let group = self.0.to_str().expect("UTF-8").to_owned();
            Box::pin(async { Ok(group) })
        }
    }
    let instance = Instance::new(label);
    let (writers, _) = instance.open();
    let service = Writes {
        execution: Arc::clone(&instance.execution),
        writers: Arc::clone(&writers),
    };
    let directory = scratch();
    let group = directory.join("group");
    std::fs::create_dir(&group).expect("made");
    let own = format!("{}\n", std::process::id());
    std::fs::write(group.join("cgroup.procs"), own).expect("written");
    let runtime = instance.runtime.handle().clone();
    let trail = crate::audit::tests::recording(&runtime);
    make_peer(&directory, SOCKET_UNIT);
    let sockets = Sockets::open(
        runtime,
        &directory,
        peers_in(&directory),
        Stop::default(),
        Limits::CORE,
        Arc::default(),
        trail,
    )
    .expect("open")
    .with_cgroup_root("/".into());
    let unit = PeerUnit::parse(SOCKET_UNIT).expect("a unit");
    sockets
        .listen_peer(unit, Arc::new(ThisProcess(group)), Arc::new(service))
        .expect("listening");
    let path = directory.join(SOCKET_UNIT).join("core.sock");
    (instance, writers, path)
}

const SOCKET_UNIT: &str = "vilicus-gateway.service";

fn asking(path: &Path, title: &str) -> Client {
    let mut client = Client::connect(path);
    client.greet(SOCKET_UNIT);
    client.ask(1, title);
    client
}

/// A client that leaves while the handler of its write runs leaves the write and its audit entry whole.
#[test]
fn a_client_that_leaves_during_its_write_leaves_it_written_and_audited() {
    const TITLE: &str = "left over a socket";
    let (instance, writers, path) = written_over_a_socket("socket-client-left");
    let (started, open) = gate(TITLE);
    let client = asking(&path, TITLE);
    started.recv_timeout(LONG).expect("the handler runs");
    drop(client);
    // The Core saw the end before the handler goes on: the first place is free for as many clients as
    // there are places.
    let _all: Vec<Client> = (0..Limits::CORE.connections)
        .map(|_| {
            let mut client = Client::connect(&path);
            client.greet(SOCKET_UNIT);
            client
        })
        .collect();
    assert!(instance.writer.entries().is_empty());
    open.send(()).expect("the handler waits");
    assert_eq!(instance.outcomes(1), [AuditOutcome::Done]);
    let titles = instance.runtime.block_on(titles(&writers, "tasks"));
    assert_eq!(titles, [TITLE]);
}

/// Once a handler that never returns put its module out of service, a client is refused at once.
#[test]
fn a_client_of_a_module_that_cannot_serve_is_refused_at_once() {
    const STUCK: &str = "stuck over a socket";
    let (instance, _writers, path) = written_over_a_socket("socket-unavailable");
    let (started, open) = gate(STUCK);
    let _stuck = asking(&path, STUCK);
    started.recv_timeout(LONG).expect("the handler runs");
    let over = HANDLER_TIME_BUDGET + Duration::from_millis(1);
    instance.clock.advance(over);
    instance.execution.expire_overdue();
    let error = asking(&path, "refused")
        .answer()
        .result
        .expect_err("the module cannot serve");
    assert_eq!(error.code.as_str(), "module_unavailable");
    open.send(()).expect("the handler waits");
}

// Key operations on the threads of the model (D154)

/// The stack a key operation of this thread used, held to what its scrub covers.
fn scrubbed_depth() -> usize {
    let depth = take_deepest_stack_use().expect("a key operation ran on this thread");
    assert!(depth + STACK_SCRUB_MARGIN <= STACK_SCRUB_LEN, "{depth}");
    depth
}

/// D154: files keyed from a member's DEK open on a thread of the pool, then on their writer for a
/// read, and the scrub covers the stack each key operation used there. The threads have the stack
/// this module gives them.
#[test]
fn key_operations_on_pool_and_writer_threads_stay_within_the_scrub() {
    crate::keys::tests::key_memory();
    let directory: PathBuf = scratch_dir("keyed");
    let dek = MemberDek::generate(ella(), 1).expect("dek");
    let keyed = |module: &'static str, directory: &Path| {
        let module = ModuleName::from_static(module);
        let file = ModuleFile::new(directory, module.clone(), Partition::Member(ella()));
        let key = dek.file_key(&module, 0).expect("file key");
        create_file(&file, &key)
            .expect("create")
            .close()
            .expect("close");
        let key = Arc::new(HeldFileKey::for_file(key, &file).expect("its file"));
        ScopeFile { file, key }
    };
    let instance = Instance::on_cores(
        4,
        vec![keyed("tasks", &directory), keyed("notes", &directory)],
    );
    let (writers, _) = instance.open();
    let notes = instance.files[1].clone();
    let reopen = move || {
        take_deepest_stack_use();
        vilicus_storage::open::<vilicus_storage::Read>(&notes.file, &*notes.key)
            .expect("open")
            .close()
            .expect("close");
        scrubbed_depth()
    };
    let depths = instance.runtime.block_on(async {
        let writer = writers.writer(&name("tasks")).expect("open");
        let on_writer = writer.run({
            let reopen = reopen.clone();
            move |_| reopen()
        });
        [
            on_writer.await.expect("ran").value,
            instance.execution.pool().run(reopen).await.expect("ran"),
        ]
    });
    assert!(depths.iter().all(|depth| *depth > 0));
}

/// A key of another file is refused before a writer could use it.
#[test]
fn a_held_key_is_its_file_s() {
    crate::keys::tests::key_memory();
    let dek = MemberDek::generate(ella(), 1).expect("dek");
    let key = dek.file_key(&name("notes"), 0).expect("file key");
    let file = ModuleFile::new("", name("tasks"), Partition::Member(ella()));
    assert!(matches!(
        HeldFileKey::for_file(key, &file),
        Err(crate::keys::KeyError::OtherModule)
    ));
}

// The latency of an action (AC6)

/// AC6: the time of the acknowledgement counts.
#[test]
fn an_action_is_counted_with_its_audit_acknowledgement() {
    let latencies = ActionLatencies::default();
    assert_eq!(latencies.percentile(Stage::Total, 99), None);
    let timing = WriteTiming {
        queued: Duration::from_millis(3),
        write: Duration::from_millis(9),
        commits: Commits {
            count: 1,
            is_one_in_doubt: false,
            duration: Duration::from_millis(7),
        },
    };
    let (timer, audit) = (ActionTimer::start(), Duration::from_millis(60));
    let latency = timer.acknowledged(timing, audit, &latencies);
    assert_eq!((latency.write, latency.audit), (timing, audit));
    assert_eq!(latencies.max(Stage::Commit), Duration::from_millis(7));
    assert_eq!(latencies.max(Stage::Queue), Duration::from_millis(3));
    assert_eq!(latencies.max(Stage::Audit), audit);
}

/// Gate E32-4: a stalled commit is told from a long queue, in the stages and in the log.
#[test]
fn a_storage_stall_is_told_from_queueing() {
    let latencies = ActionLatencies::default();
    let slow = Duration::from_millis(329);
    let stalled = WriteTiming {
        queued: Duration::from_millis(1),
        write: slow,
        commits: Commits {
            count: 1,
            is_one_in_doubt: false,
            duration: slow,
        },
    };
    // Received long enough ago to be above the target, as such an action is.
    let action = ActionTimer::start();
    std::thread::sleep(ACTION_LATENCY_TARGET + Duration::from_millis(5));
    action.acknowledged(stalled, Duration::ZERO, &latencies);
    assert_eq!(latencies.max(Stage::Commit), slow);
    assert!(latencies.max(Stage::Queue) < Duration::from_millis(2));
    assert!(
        crate::log::captured::lines()
            .iter()
            .any(|line| line.contains("slow action: queue 1.0 ms, write 329.0 ms, commit 329.0 ms"))
    );
}

/// A percentile is that of the actions counted, rounded up to a step, never above the longest.
#[test]
fn a_percentile_is_rounded_up_to_its_step() {
    let latencies = ActionLatencies::default();
    for millis in (1..=99).map(|_| 4).chain([400]) {
        let timing = WriteTiming {
            write: Duration::from_millis(millis),
            ..WriteTiming::default()
        };
        ActionTimer::start().acknowledged(timing, Duration::ZERO, &latencies);
    }
    let percentile = |percent| latencies.percentile(Stage::Write, percent);
    assert_eq!(percentile(50), Some(Duration::from_millis(5)));
    assert_eq!(percentile(99), Some(Duration::from_millis(5)));
    assert_eq!(percentile(100), Some(Duration::from_millis(400)));
}

mod audit;
mod delivery;

/// A typed refusal of the record API keeps the writer serving: nothing is committed.
#[test]
fn a_refused_write_commits_nothing() {
    let instance = Instance::new("refused");
    let (writers, _) = instance.open();
    let handlers = instance.execution.handlers();
    let refused = instance
        .runtime
        .block_on(call(
            &writers,
            handlers,
            "tasks",
            "add",
            &"long".repeat(100),
        ))
        .expect("ran");
    assert!(
        matches!(
            refused.value,
            Err(HandlerError::Refused(RecordError::Invalid { .. }))
        ),
        "{:?}",
        refused.value
    );
    assert_eq!(refused.timing.commits.count, 0);
}

/// D173, point 8: the end of the Core has what waits in memory recorded, the last refusal of an action included.
#[test]
fn a_core_that_stops_has_what_waits_in_memory_recorded() {
    let instance = Instance::with_a_spool_within("held-at-the-stop", STALLED);
    let (writers, _) = instance.open();
    let act = || {
        let acting = instance.act_of(&writers, Tier::HumanOnly, ("add", "once"));
        instance.runtime.block_on(acting)
    };
    until(|| {
        let ready = instance
            .execution
            .trail()
            .ready(Tier::HumanOnly, Standing::Ordinary);
        instance.runtime.block_on(ready).is_ok()
    });
    let done = instance.writer.entries().len();
    instance.writer.set(Mode::Leaves);
    instance.writer.hang_up();
    let stall = instance.execution.core_db().expect("open").hold();
    for _ in 0..2 {
        act().expect_err("refused");
    }
    let trail = instance.execution.trail();
    trail.intruder_refused(&SocketName::Admin, Intruder::NotRoot, |_| ());
    instance.writer.set(Mode::Records);
    let begun = Instant::now();
    instance.runtime.block_on(instance.execution.stop(LONG));
    assert!(begun.elapsed() < LONG / 2, "it waits for no action");
    // Not a moment later: the process ends there.
    assert_eq!(instance.writer.entries().len(), done + 3);
    let mut outcomes = instance.outcomes(done + 3).split_off(done);
    outcomes.pop();
    let away = AuditOutcome::Refused(Unrecorded::Away.code());
    assert_eq!(outcomes, [away.clone(), away]);
    drop(stall);
}

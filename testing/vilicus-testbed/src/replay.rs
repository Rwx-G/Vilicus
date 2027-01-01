//! An event of the reference module that its consumer keeps failing, and that root has it take once it is mended (Story
//! 11.5): the Core with its own `core.db`, module files, audit log and command, but for the CLI and its socket. The
//! consumer is that of the reference module, behind a fault that this gate ends as an upgrade would.
//! `tests/stop.rs` reads what this process prints.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use vilicus_core::boundary::HandlerError;
use vilicus_core::execution::{Execution, OpenFile, PartitionOpening, ScopeFile};
use vilicus_core::handlers::Handlers;
use vilicus_core::process::{StartError, root_at, run_with};
use vilicus_core::record::{Authority, Call, CallResult, Consumed, Invocation};
use vilicus_core::startup::NothingToRekey;
use vilicus_core::testing::{
    Host, KeyEpoch, ModuleFile, Partition, TestKeyText, core_paths, create_module_file,
    sqlcipher_key_text,
};
use vilicus_mod_reference::{REFERENCE, REFERENCE_CODE, TALLIES};
use vilicus_module_api::{ConsumerHandler, Event, ModuleCode, Records, Value, WriteError};
use vilicus_proto::admin::{AdminReply, AdminRequest};
use vilicus_proto::health::DeadLetters;
use vilicus_types::{EVENT_DELIVERY_ATTEMPTS, Id, Principal, Source, Taint, Tier};

use crate::reader::READER_CODE;
use crate::registry::REGISTRY;
use crate::stop::{NoLinks, Stamps, act_as, modules};

const KEY: TestKeyText = sqlcipher_key_text([0x4c; 32]);
const EPOCH: KeyEpoch = KeyEpoch {
    partition_root_version: 1,
    generation: 0,
};

const LONG: Duration = Duration::from_secs(30);

static IS_MENDED: AtomicBool = AtomicBool::new(false);

/// Whether the consumer ends the process on the event of the first item, instead of failing on each.
static ENDS_THE_PROCESS: AtomicBool = AtomicBool::new(false);

const FIRST_QUANTITY: i64 = 3;

/// The consumer of the reference module, once it is mended.
fn faulty(event: &Event<'_>, records: &mut dyn Records) -> Result<(), WriteError> {
    if ENDS_THE_PROCESS.load(Ordering::SeqCst) {
        if event.payload == FIRST_QUANTITY.to_be_bytes() {
            std::process::abort();
        }
    } else if !IS_MENDED.load(Ordering::SeqCst) {
        return Err(WriteError::Failed);
    }
    (REFERENCE_CODE.consumers[0].consume)(event, records)
}

const FAULTY_CODE: ModuleCode = ModuleCode {
    consumers: &[ConsumerHandler {
        consumer: REFERENCE_CODE.consumers[0].consumer,
        consume: faulty,
    }],
    ..REFERENCE_CODE
};

const HANDLERS: Handlers = match Handlers::new(REGISTRY, &[&FAULTY_CODE, &READER_CODE]) {
    Ok(handlers) => handlers,
    Err(error) => panic!("{}", error.rule()),
};

/// Has this process end with a panic of the gate: `tests/stop.rs` waits for the next line, which does not come then.
struct EndsWithAPanic;

impl Drop for EndsWithAPanic {
    fn drop(&mut self) {
        if std::thread::panicking() {
            std::process::abort();
        }
    }
}

/// Runs the Core over new files in `directory`, until SIGTERM. Its entries go to the audit writer that listens on
/// `audit`.
pub(crate) fn run(directory: &str, audit: &str) -> Result<(), StartError> {
    let directory = PathBuf::from(directory);
    let paths = core_paths(&directory);
    let audit = Some(PathBuf::from(audit));
    run_with(
        HANDLERS,
        paths.clone(),
        audit,
        move |execution| async move {
            let _ends = EndsWithAPanic;
            let host = root_at(&execution, &paths);
            replay(&host, &execution, &directory).await;
        },
    )
}

async fn replay(host: &Host, execution: &Execution, directory: &Path) {
    let files = new_files(directory);
    open(execution, &files).await;
    add_item(execution, FIRST_QUANTITY).await;
    wait_for_attempts(execution, 1).await;
    add_item(execution, 4).await;
    for attempt in 2..=EVENT_DELIVERY_ATTEMPTS {
        lock(execution).await;
        open(execution, &files).await;
        wait_for_attempts(execution, attempt).await;
    }
    // The first event has every attempt behind it, and the second one begins with them.
    let letters = waiting(host).await;
    println!(
        "waiting: {}, tallies: {}",
        letters.count,
        tallies(execution).await
    );
    let first = letters.oldest[0].id.expect("shown at a terminal");
    println!("id: {first}");
    println!("replay: {}", answer(host, first).await);
    IS_MENDED.store(true, Ordering::SeqCst);
    lock(execution).await;
    open(execution, &files).await;
    wait_for_tallies(execution, 1).await;
    println!("the later one: {}", tallies(execution).await);
    println!("replay: {}", answer(host, first).await);
    println!("replay: {}", answer(host, first).await);
    lock(execution).await;
    open(execution, &files).await;
    let letters = waiting(host).await;
    println!(
        "waiting: {}, tallies: {}",
        letters.count,
        tallies(execution).await
    );
}

/// Runs the Core over the files in `directory`, which the first run makes, with an event whose consumer ends the process,
/// until SIGTERM (Story 10.3). Once the event is a dead letter another item is added, whose event is delivered.
pub(crate) fn run_ending(directory: &str, audit: &str) -> Result<(), StartError> {
    ENDS_THE_PROCESS.store(true, Ordering::SeqCst);
    let directory = PathBuf::from(directory);
    let paths = core_paths(&directory);
    let audit = Some(PathBuf::from(audit));
    run_with(
        HANDLERS,
        paths.clone(),
        audit,
        move |execution| async move {
            let _ends = EndsWithAPanic;
            let host = root_at(&execution, &paths);
            let is_first = files_in(&directory).all(|file| !file.path().exists());
            if is_first {
                open(&execution, &new_files(&directory)).await;
                add_item(&execution, FIRST_QUANTITY).await;
            } else {
                open(&execution, &files_there(&directory)).await;
            }
            while waiting(&host).await.count == 0 {
                std::thread::sleep(LOOK_AGAIN);
            }
            add_item(&execution, 4).await;
            wait_for_tallies(&execution, 1).await;
            println!("the later one is delivered");
        },
    )
}

/// It holds a worker of the runtime: the testbed has nowhere else to wait.
const LOOK_AGAIN: Duration = Duration::from_millis(10);

fn files_in(directory: &Path) -> impl Iterator<Item = ModuleFile> {
    modules().map(move |module| ModuleFile::new(directory, module, Partition::Household))
}

/// The files that [`new_files`] made in `directory`.
fn files_there(directory: &Path) -> Vec<ScopeFile> {
    let of = |file| ScopeFile {
        file,
        key: Arc::new(KEY),
    };
    files_in(directory).map(of).collect()
}

/// An empty file of each module in the shared partition, in `directory`.
pub(crate) fn new_files(directory: &Path) -> Vec<ScopeFile> {
    for file in files_in(directory) {
        create_module_file(&file, &KEY, EPOCH).expect("created");
    }
    files_there(directory)
}

pub(crate) async fn open(execution: &Execution, files: &[ScopeFile]) {
    let opening = PartitionOpening {
        partition: Partition::Household,
        files: files.to_vec(),
        household: Vec::new(),
        rekey: Box::new(NothingToRekey),
        links: Box::new(NoLinks),
        stamper: Box::new(stamps()),
    };
    let begun = execution.open_partition(opening).expect("begun");
    begun.finished().await.expect("opened");
}

async fn lock(execution: &Execution) {
    let closing = execution.close_partition(Partition::Household, LONG);
    assert!(closing.finished().await.ended);
}

/// Waits until `attempts` to deliver the first event to the consumer have failed.
async fn wait_for_attempts(execution: &Execution, attempts: u32) {
    let consumer = format!(
        "{}.{}",
        REFERENCE.name, REFERENCE_CODE.consumers[0].consumer
    );
    let has_failed = |attempts_of: Option<(u32, bool)>| {
        attempts_of.is_some_and(|(made, runs)| made >= attempts && !runs)
    };
    loop {
        let consumer = consumer.clone();
        let found = on_file(execution, move |file| {
            let events = file.handle.outbox_events().expect("read");
            let delivery = file.handle.delivery(events[0].id, &consumer);
            let delivery = delivery.expect("read");
            delivery.map(|one| (one.attempts, one.state.as_str() == "started"))
        });
        if has_failed(found.await) {
            return;
        }
        std::thread::sleep(LOOK_AGAIN);
    }
}

/// Waits until the consumer counted `count` items.
async fn wait_for_tallies(execution: &Execution, count: usize) {
    while tallies(execution).await < count {
        std::thread::sleep(LOOK_AGAIN);
    }
}

/// Has a member add an item of `quantity`, whose event is delivered at once.
async fn add_item(execution: &Execution, quantity: i64) {
    let add = move |file: &OpenFile<'_>, call: &Call, invocation: &Invocation| {
        let arguments = [
            ("title", Value::Text("kept".into())),
            ("quantity", Value::Integer(quantity)),
        ];
        HANDLERS.call_tool(
            &file.boundary,
            file.handle,
            "add_item",
            &arguments,
            call,
            invocation,
            &mut stamps(),
        )
    };
    act(execution, Tier::ReversibleWrite, add).await;
}

/// How many items the consumer counted, each once.
async fn tallies(execution: &Execution) -> usize {
    on_file(execution, |file| {
        let sql = format!("SELECT item FROM {}", TALLIES.name);
        file.handle.query_values(&sql, &[]).expect("read").len()
    })
    .await
}

/// What `read` finds in the file of the reference module.
async fn on_file<T: Send + 'static>(
    execution: &Execution,
    read: impl FnOnce(&OpenFile<'_>) -> T + Send + 'static,
) -> T {
    let (given, taken) = std::sync::mpsc::channel();
    let job = move |file: &OpenFile<'_>, call: &Call, invocation: &Invocation| {
        given.send(read(file)).expect("it is waited for");
        let nothing = |_: &mut dyn Records| Ok(());
        file.boundary.run(
            file.handle,
            &REFERENCE,
            call,
            invocation,
            &mut stamps(),
            nothing,
        )
    };
    act(execution, Tier::Read, job).await;
    taken.recv().expect("read")
}

/// Runs `job` as the action of a member of its own.
async fn act(
    execution: &Execution,
    tier: Tier,
    job: impl FnOnce(&OpenFile<'_>, &Call, &Invocation) -> Result<CallResult<()>, HandlerError>
    + Send
    + 'static,
) {
    let writers = execution.writers(Partition::Household).expect("open");
    let member = stamps().id();
    let call = Call {
        principal: Principal::Member,
        source: Source::Member(member),
        session: Taint::Trusted,
        consumed: Consumed::NOTHING,
        authority: Authority::OwnAction { member },
        read: Vec::new(),
        implicit_inputs: Vec::new(),
    };
    act_as(execution, &writers, call, tier, job).await;
}

/// Ids that nothing else in this process has.
fn stamps() -> Stamps {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    Stamps(NEXT.fetch_add(1_000, Ordering::Relaxed))
}

async fn waiting(host: &Host) -> DeadLetters {
    let is_at_terminal = true;
    match host.ask(AdminRequest::Health { is_at_terminal }).await {
        Ok(AdminReply::Health(health)) => health.dead_letters.expect("asked"),
        other => panic!("{other:?}"),
    }
}

/// What root is answered.
async fn answer(host: &Host, dead_letter: Id) -> String {
    match host.ask(AdminRequest::EventReplay { dead_letter }).await {
        Ok(AdminReply::EventReplayed) => "done".to_owned(),
        Ok(other) => panic!("{other:?}"),
        Err(refused) => refused.to_string(),
    }
}

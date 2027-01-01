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

/// The consumer of the reference module, once it is mended.
fn faulty(event: &Event<'_>, records: &mut dyn Records) -> Result<(), WriteError> {
    if !IS_MENDED.load(Ordering::SeqCst) {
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
    let files: Vec<ScopeFile> = modules()
        .map(|module| {
            let file = ModuleFile::new(directory, module, Partition::Household);
            create_module_file(&file, &KEY, EPOCH).expect("created");
            let key = Arc::new(KEY);
            ScopeFile { file, key }
        })
        .collect();
    open(execution, &files).await;
    for quantity in [3, 4] {
        add_item(execution, quantity).await;
    }
    for _ in 0..EVENT_DELIVERY_ATTEMPTS {
        lock(execution).await;
        open(execution, &files).await;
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

async fn open(execution: &Execution, files: &[ScopeFile]) {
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

/// Has a member add an item of `quantity`, whose event waits for the next opening.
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
    let (given, taken) = std::sync::mpsc::channel();
    let count = move |file: &OpenFile<'_>, call: &Call, invocation: &Invocation| {
        let sql = format!("SELECT item FROM {}", TALLIES.name);
        let rows = file.handle.query_values(&sql, &[]).expect("read");
        given.send(rows.len()).expect("it is waited for");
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
    act(execution, Tier::Read, count).await;
    taken.recv().expect("counted")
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

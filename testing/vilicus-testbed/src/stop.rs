//! The Core stopped while a call of module code runs (Story 5.1): SIGTERM wipes its keys at once.
//! A call that ends still commits, and its audit entry is acknowledged, before the files close and the
//! process ends in order, with an alert raised after the wipe stored in `core.db`, if there is one; one
//! that never ends has the process abort. `tests/stop.rs` sends the
//! signal and reads what this process prints.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use vilicus_core::alert::InstanceAdminAlert;
use vilicus_core::audit::{Audited, ParameterHashes};
use vilicus_core::boundary::HandlerError;
use vilicus_core::bus::{Link, LinkTable};
use vilicus_core::execution::{
    ActionTimer, Execution, OpenFile, PartitionOpening, PartitionWriters, ScopeFile,
};
use vilicus_core::process::{StartError, run_with};
use vilicus_core::record::{Authority, Call, CallResult, Consumed, Invocation, Stamper};
use vilicus_core::startup::NothingToRekey;
use vilicus_core::testing::{
    KeyEpoch, ModuleFile, Partition, StorageError, TestKeyText, core_paths, create_keyed_file,
    create_module_file, sqlcipher_key_text,
};
use vilicus_mod_reference::REFERENCE;
use vilicus_module_api::{Records, Value};
use vilicus_types::{
    ActionName, CallId, Id, ModuleName, Principal, Source, Taint, Tier, UtcMillis,
};

use crate::registry::{HANDLERS, REGISTRY};

/// How long the call runs once it wrote.
#[derive(Clone, Copy)]
pub(crate) enum CallLength {
    /// The signal comes meanwhile, and the end waits for it.
    Short,
    /// Longer than the process.
    Endless,
}

impl CallLength {
    fn duration(self) -> Duration {
        match self {
            Self::Short => Duration::from_secs(2),
            Self::Endless => Duration::from_secs(24 * 60 * 60),
        }
    }
}

/// Runs the Core over new files in `directory`, with one call running, until SIGTERM. Its entry goes to the
/// audit writer that listens on `audit`. Without one the call is a read, by its tier: a host that may have no audit
/// writer lets no other begin.
pub(crate) fn run(
    directory: &str,
    length: CallLength,
    audit: Option<&str>,
) -> Result<(), StartError> {
    let directory = PathBuf::from(directory);
    let tier = match audit {
        Some(_) => Tier::ReversibleWrite,
        None => Tier::Read,
    };
    let paths = core_paths(&directory);
    run_with(
        HANDLERS,
        paths,
        audit.map(PathBuf::from),
        move |execution| call(execution, directory, length, tier),
    )
}

/// Runs the Core over the files of `directory`, until it is stopped: files of a fixed key, which outlive this
/// process. When they are new, one call writes to them, and its entry goes to the audit writer that listens on
/// `audit`. The next process unlocks them again (Story 6.2, AC6).
pub(crate) fn unlock(directory: &str, audit: &str) -> Result<(), StartError> {
    let directory = PathBuf::from(directory);
    let paths = core_paths(&directory);
    let audit = Some(PathBuf::from(audit));
    run_with(HANDLERS, paths, audit, move |execution| async move {
        let member =
            Id::from_bytes(*b"\x01\x7f\x22\xe2\x79\xb0\x7c\xc3\x98\xc4\xdc\x0c\x0c\x07\x39\x00")
                .expect("an id");
        let mut are_new = false;
        let files = modules()
            .map(|module| {
                let file = ModuleFile::new(&directory, module, Partition::Member(member));
                if !file.path().exists() {
                    are_new = true;
                    create_module_file(&file, &KEY, EPOCH).expect("created");
                }
                ScopeFile {
                    file,
                    key: Arc::new(KEY),
                }
            })
            .collect();
        let writers = opened(&execution, member, files).await;
        println!("unlocked");
        if are_new {
            let mut stamps = Stamps::of(&execution, 300);
            let write = move |file: &OpenFile<'_>, call: &Call, invocation: &Invocation| {
                add(file, call, invocation, &mut stamps, || {})
            };
            act(&execution, &writers, member, Tier::ReversibleWrite, write).await;
        }
    })
}

const KEY: TestKeyText = sqlcipher_key_text([0x4b; 32]);
const EPOCH: KeyEpoch = KeyEpoch {
    partition_root_version: 1,
    generation: 0,
};

fn modules() -> impl Iterator<Item = ModuleName> {
    let modules = REGISTRY.modules().iter();
    modules.map(|module| ModuleName::from_static(module.name))
}

async fn opened(execution: &Execution, member: Id, files: Vec<ScopeFile>) -> Arc<PartitionWriters> {
    let opening = PartitionOpening {
        partition: Partition::Member(member),
        files,
        household: Vec::new(),
        rekey: Box::new(NothingToRekey),
        links: Box::new(NoLinks),
        stamper: Box::new(Stamps::of(execution, 100)),
    };
    let begun = execution.open_partition(opening).expect("begun");
    begun.finished().await.expect("opened").0
}

async fn call(execution: Arc<Execution>, directory: PathBuf, length: CallLength, tier: Tier) {
    let mut stamps = Stamps::of(&execution, 0);
    let member = Id::new_v7(stamps.now(), stamps.id_random()).expect("after the epoch");
    let files: Vec<_> = modules()
        .map(|module| create_keyed_file(&directory, module, member).expect("created"))
        .collect();
    let writers = opened(&execution, member, files.clone()).await;
    let alerts = Arc::clone(execution.alerts());
    let mut stamps = Stamps::of(&execution, 300);
    let job = move |file: &OpenFile<'_>, call: &Call, invocation: &Invocation| {
        let result = add(file, call, invocation, &mut stamps, || {
            println!("the call runs");
            std::thread::sleep(length.duration());
        });
        // On the writer, whose end the process waits for: the line is out before it.
        alerts.raise(InstanceAdminAlert::CoreDbOpenedLate);
        let keys_wiped = matches!(
            files[0].key.lend_key_text(&mut |_| Ok(())),
            Err(StorageError::KeyUnavailable)
        );
        let committed = matches!(result, Ok(CallResult::Committed(_)));
        println!("committed: {committed}, keys wiped: {keys_wiped}");
        result
    };
    act(&execution, &writers, member, tier, job).await;
}

/// Runs `job` as an action of `member` on the reference module. How it ended is in the audit log.
async fn act(
    execution: &Execution,
    writers: &Arc<PartitionWriters>,
    member: Id,
    tier: Tier,
    job: impl FnOnce(&OpenFile<'_>, &Call, &Invocation) -> Result<CallResult<()>, HandlerError>
    + Send
    + 'static,
) {
    let mut stamps = Stamps::of(execution, 200);
    let action = ActionName::from_static("testbed.act");
    let invocation = Invocation {
        audited: Audited::new(action, tier, &"kept".to_owned()).expect("hashed"),
        call_id: CallId::from(
            Id::new_v7(stamps.now(), stamps.id_random()).expect("after the epoch"),
        ),
        request_hash: None,
        delivery: None,
    };
    let own_action = Call {
        principal: Principal::Member,
        source: Source::Member(member),
        session: Taint::Trusted,
        consumed: Consumed::NOTHING,
        authority: Authority::OwnAction { member },
        read: Vec::new(),
        implicit_inputs: Vec::new(),
    };
    let module = ModuleName::from_static(REFERENCE.name);
    let asked = (own_action, invocation);
    let acting = execution.act(ActionTimer::start(), writers, &module, asked, job);
    if let Err(error) = acting.await {
        println!("not answered: {error}");
    }
}

/// Adds one record, then does `meanwhile` inside the call.
fn add(
    file: &OpenFile<'_>,
    call: &Call,
    invocation: &Invocation,
    stamps: &mut Stamps,
    meanwhile: impl FnOnce(),
) -> Result<CallResult<()>, HandlerError> {
    let write = |records: &mut dyn Records| {
        let fields = [
            ("title", Value::Text("kept".into())),
            ("status", Value::Text("open".into())),
            ("quantity", Value::Integer(1)),
        ];
        records.insert("items", &fields, &[])?;
        meanwhile();
        Ok(())
    };
    file.boundary
        .run(file.handle, &REFERENCE, call, invocation, stamps, write)
}

struct NoLinks;

impl LinkTable for NoLinks {
    fn register(&mut self, _: &Link) -> Result<(), StorageError> {
        Ok(())
    }
}

struct Stamps(u32, ParameterHashes);

impl Stamps {
    /// Those of the running Core, whose ids begin after `first`.
    fn of(execution: &Execution, first: u32) -> Self {
        Self(first, execution.trail().parameter_hashes().clone())
    }
}

impl Stamper for Stamps {
    fn now(&mut self) -> UtcMillis {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("after");
        UtcMillis::from_millis(now.as_millis().try_into().expect("in range")).expect("in range")
    }

    fn id_random(&mut self) -> [u8; 10] {
        self.0 += 1;
        let mut random = [0x3c; 10];
        random[6..].copy_from_slice(&self.0.to_be_bytes());
        random
    }

    fn parameter_hashes(&self) -> ParameterHashes {
        self.1.clone()
    }
}

//! The Core stopped while a call of module code runs (Story 5.1): SIGTERM wipes its keys at once,
//! and the call still commits before the files close. `tests/stop.rs` sends the signal and reads
//! what this process prints.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use vilicus_core::bus::{Link, LinkTable};
use vilicus_core::execution::{Execution, PartitionOpening};
use vilicus_core::process::{StartError, run_with};
use vilicus_core::record::{Authority, Call, CallResult, Consumed, Invocation, Stamper};
use vilicus_core::startup::NothingToRekey;
use vilicus_core::testing::{Partition, StorageError, create_keyed_file};
use vilicus_mod_reference::REFERENCE;
use vilicus_module_api::Value;
use vilicus_types::{CallId, Id, ModuleName, Principal, Source, Taint, UtcMillis};

use crate::registry::{HANDLERS, REGISTRY};

/// How long the call runs once it wrote: the signal comes meanwhile, and the end waits for it.
const CALL: Duration = Duration::from_secs(2);

/// Runs the Core over new files in `directory`, with one call running, until SIGTERM.
pub(crate) fn run(directory: &str) -> Result<(), StartError> {
    let directory = PathBuf::from(directory);
    run_with(HANDLERS, |execution| call(execution, directory))
}

async fn call(execution: Arc<Execution>, directory: PathBuf) {
    let mut stamps = Stamps(0);
    let member = Id::new_v7(stamps.now(), stamps.id_random()).expect("after the epoch");
    let files: Vec<_> = REGISTRY
        .modules()
        .iter()
        .map(|module| {
            create_keyed_file(&directory, ModuleName::from_static(module.name), member)
                .expect("created")
        })
        .collect();
    let opening = PartitionOpening {
        generation: execution
            .states()
            .unlock_partition(&REGISTRY, Partition::Member(member)),
        files: files.clone(),
        household: Vec::new(),
        rekey: Box::new(NothingToRekey),
        links: Box::new(NoLinks),
        stamper: Box::new(Stamps(100)),
    };
    let (writers, _) = execution.open_partition(opening).await.expect("opened");
    let writer = writers
        .writer(&ModuleName::from_static(REFERENCE.name))
        .expect("an open file");
    let written = writer
        .run(move |file| {
            let mut stamps = Stamps(200);
            let invocation = Invocation {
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
            file.boundary.run(
                file.handle,
                &REFERENCE,
                &own_action,
                &invocation,
                &mut stamps,
                |records| {
                    let fields = [
                        ("title", Value::Text("kept".into())),
                        ("status", Value::Text("open".into())),
                        ("quantity", Value::Integer(1)),
                    ];
                    records.insert("items", &fields, &[])?;
                    println!("the call runs");
                    std::thread::sleep(CALL);
                    Ok(())
                },
            )
        })
        .await
        .expect("ran");
    let keys_wiped = matches!(
        files[0].key.lend_key_text(&mut |_| Ok(())),
        Err(StorageError::KeyUnavailable)
    );
    let committed = matches!(written.value, Ok(CallResult::Committed(_)));
    println!("committed: {committed}, keys wiped: {keys_wiped}");
}

struct NoLinks;

impl LinkTable for NoLinks {
    fn register(&mut self, _: &Link) -> Result<(), StorageError> {
        Ok(())
    }
}

struct Stamps(u32);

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
}

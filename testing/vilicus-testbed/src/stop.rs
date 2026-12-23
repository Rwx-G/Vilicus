//! The Core stopped while a call of module code runs (Story 5.1): SIGTERM wipes its keys at once.
//! A call that ends still commits, and its audit entry is asked for, before the files close and the
//! process ends in order, with an alert raised after the wipe stored in `core.db`, if there is one; one
//! that never ends has the process abort. `tests/stop.rs` sends the
//! signal and reads what this process prints.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use vilicus_core::alert::InstanceAdminAlert;
use vilicus_core::bus::{Link, LinkTable};
use vilicus_core::execution::{ActionTimer, Execution, OpenFile, PartitionOpening};
use vilicus_core::process::{StartError, run_with};
use vilicus_core::record::{Authority, Call, CallResult, Consumed, Invocation, Stamper};
use vilicus_core::startup::NothingToRekey;
use vilicus_core::testing::{Partition, StorageError, core_paths, create_keyed_file};
use vilicus_mod_reference::REFERENCE;
use vilicus_module_api::Value;
use vilicus_types::{CallId, Id, ModuleName, Principal, Source, Taint, UtcMillis};

use crate::audit::Audit;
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

/// Runs the Core over new files in `directory`, with one call running, until SIGTERM. The entry of the call
/// goes to the audit writer that listens on `audit`, if one does, on a connection made before the call.
pub(crate) fn run(
    directory: &str,
    length: CallLength,
    audit: Option<&str>,
) -> Result<(), StartError> {
    let directory = PathBuf::from(directory);
    let audit = audit.map(str::to_owned);
    run_with(HANDLERS, core_paths(&directory), move |execution| {
        call(execution, directory, length, audit)
    })
}

async fn call(
    execution: Arc<Execution>,
    directory: PathBuf,
    length: CallLength,
    audit: Option<String>,
) {
    // The writer looks for this process in the cgroup of the Core, which a retry gives time to know.
    let mut audit = audit.map(|socket| {
        let mut left = 50;
        loop {
            match Audit::connect(&socket) {
                Ok(audit) => break audit,
                Err(error) if left == 0 => panic!("the audit writer: {error}"),
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
            left -= 1;
        }
    });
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
        partition: Partition::Member(member),
        files: files.clone(),
        household: Vec::new(),
        rekey: Box::new(NothingToRekey),
        links: Box::new(NoLinks),
        stamper: Box::new(Stamps(100)),
    };
    let begun = execution.open_partition(opening).expect("begun");
    let (writers, _) = begun.finished().await.expect("opened");
    let module = ModuleName::from_static(REFERENCE.name);
    let job = move |file: &OpenFile<'_>| {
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
                std::thread::sleep(length.duration());
                Ok(())
            },
        )
    };
    // The end of the process waits for this entry, so the line is out before it.
    let alerts = Arc::clone(execution.alerts());
    let append = async move |outcome| {
        alerts.raise(InstanceAdminAlert::CoreDbOpenedLate);
        let keys_wiped = matches!(
            files[0].key.lend_key_text(&mut |_| Ok(())),
            Err(StorageError::KeyUnavailable)
        );
        let committed = matches!(outcome, Ok(CallResult::Committed(_)));
        println!("committed: {committed}, keys wiped: {keys_wiped}");
        if let Some(audit) = &mut audit {
            println!(
                "entry: {}",
                audit.record().unwrap_or_else(|error| error.to_string())
            );
        }
        Ok::<_, (_, StorageError)>(outcome)
    };
    let (answer, _) = execution
        .act(ActionTimer::start(), &writers, &module, job, append)
        .await
        .expect("answered");
    answer.expect("committed");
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

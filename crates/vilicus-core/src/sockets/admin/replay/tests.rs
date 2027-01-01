//! Story 11.5 over a Core with two modules: `notes` emits, and `tasks` keeps failing until its test mends it. That of the
//! reference module is in the testbed.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Mutex, mpsc};

use tokio::runtime::Runtime;
use vilicus_module_api::{
    Confirmation, ConsumerHandler, DataType, Event as BusEvent, Field, FieldKind, MatrixRow,
    ModuleCode, Records, Table, Tier, Tool, ToolCall, ToolHandler, Topic, Value, WriteError,
};
use vilicus_proto::admin::AdminRequest;
use vilicus_proto::audit::{AuditEntry, AuditIdentifiers};
use vilicus_proto::health::{DeadLetters, PartitionKind};
use vilicus_storage::{
    DeliveryState, Handle, KeyEpoch, MemberRow, ModuleFile, Partition, SqlValue, Write,
};
use vilicus_types::{
    ClientFacingError as _, EVENT_DELIVERY_ATTEMPTS, Language, Principal, TimeZoneName,
};

use super::*;
use crate::alert::{Alert, InstanceAdminAlert};
use crate::audit::Bounds;
use crate::audit::tests::{Mode, PATIENT, SPOOLING, Writer, hash_of, instance_key};
use crate::availability::ModuleStates;
use crate::bootstrap::Bootstrap;
use crate::bus::{Link, LinkTable};
use crate::clock::Clocks;
use crate::clock::testing::SetClocks;
use crate::core_db::tests::new_paths;
use crate::core_db::{BesideNewCoreDb, Opening, create};
use crate::execution::threads::tests::Joined;
use crate::execution::{PartitionOpening, ScopeFile};
use crate::handlers::Handlers;
use crate::log::tests::leaked;
use crate::record::tests::{KEY, create_sql, noon, raw_connection, scratch_dir};
use crate::record::tests_call::{ella, own_action};
use crate::record::{CallResult, Invocation};
use crate::registry::frozen;
use crate::startup::NothingToRekey;

const LONG: Duration = Duration::from_secs(120);

const TITLE: &[Field] = &[Field {
    name: "title",
    kind: FieldKind::FreeText { max_len: 200 },
    optional: false,
}];

const fn table(name: &'static str) -> Table {
    Table {
        name,
        data_types: &[DataType::Meals],
        fields: TITLE,
        elevation_exempt: false,
    }
}

const TASKS: &[Table] = &[table("tasks")];
const NOTES: &[Table] = &[table("notes")];

const ADDED: &str = "notes.note.added";

const ANNOUNCE: Tool = Tool {
    name: "announce",
    arguments: TITLE,
    tier: Tier::ReversibleWrite,
    network_effect: false,
    exception_class: None,
    confirmation: Confirmation::None,
    crosses_partitions: false,
    undo_handler: None,
    matrix_row: MatrixRow {
        section: "3",
        action: "Create or edit a note",
    },
};

fn announce(call: &ToolCall<'_>, records: &mut dyn Records) -> Result<(), WriteError> {
    let title = call.argument("title").cloned().unwrap_or(Value::Null);
    let note = records.insert("notes", &[("title", title.clone())], &[])?;
    if let Value::Text(title) = title {
        records.emit(ADDED, note.id, title.as_bytes())?;
    }
    Ok(())
}

/// The titles that `tasks` fails on.
static BROKEN: Mutex<Option<HashSet<String>>> = Mutex::new(None);

/// Those of them on which it panics.
static PANICS: Mutex<Vec<&str>> = Mutex::new(Vec::new());

/// What the consumer waits for on one title, once it says that it runs.
type Gate = (String, mpsc::Sender<()>, mpsc::Receiver<()>);
static GATES: Mutex<Vec<Gate>> = Mutex::new(Vec::new());

fn set_broken(title: &str, is_broken: bool) {
    let mut broken = BROKEN.lock().expect("held");
    let broken = broken.get_or_insert_default();
    if is_broken {
        broken.insert(title.to_owned());
    } else {
        broken.remove(title);
    }
}

fn react(event: &BusEvent<'_>, records: &mut dyn Records) -> Result<(), WriteError> {
    let title = std::str::from_utf8(event.payload).expect("a title");
    let is_broken = {
        let broken = BROKEN.lock().expect("held");
        broken.as_ref().is_some_and(|broken| broken.contains(title))
    };
    records.insert("tasks", &[("title", Value::Text(title.into()))], &[])?;
    if is_broken {
        let panics = PANICS.lock().expect("held").contains(&title);
        assert!(!panics, "the code of the module fails");
        return Err(WriteError::Failed);
    }
    let gate = {
        let mut gates = GATES.lock().expect("held");
        let at = gates.iter().position(|(of, ..)| of == title);
        at.map(|at| gates.remove(at))
    };
    if let Some((_, started, open)) = gate {
        started.send(()).expect("the test waits");
        let _ = open.recv();
    }
    Ok(())
}

fn declared(name: &'static str, tables: &'static [Table]) -> ModuleDeclaration {
    let sql: String = tables.iter().map(create_sql).collect();
    ModuleDeclaration {
        name,
        tables,
        fts5_tables: &[],
        migrations: vec![frozen(sql.leak())].leak(),
        matrix_sections: &["3"],
        tools: &[],
        topics: &[],
        consumers: &[],
        queries: &[],
    }
}

fn handlers() -> Handlers {
    const TASK_CODE: &ModuleCode = &ModuleCode {
        module: "tasks",
        tools: &[],
        undo_handlers: &[],
        consumers: &[ConsumerHandler {
            consumer: "react",
            consume: react,
        }],
    };
    const NOTE_CODE: &ModuleCode = &ModuleCode {
        module: "notes",
        tools: &[ToolHandler {
            tool: "announce",
            run: announce,
        }],
        undo_handlers: &[],
        consumers: &[],
    };
    let tasks = ModuleDeclaration {
        matrix_sections: &[],
        consumers: &[Consumer {
            name: "react",
            topic: ADDED,
        }],
        ..declared("tasks", TASKS)
    };
    let notes = ModuleDeclaration {
        tools: &[ANNOUNCE],
        topics: &[Topic {
            name: ADDED,
            version: 1,
            consumers: &["tasks"],
        }],
        ..declared("notes", NOTES)
    };
    let modules: Vec<&'static ModuleDeclaration> =
        vec![Box::leak(Box::new(tasks)), Box::leak(Box::new(notes))];
    let registry = Registry::new(modules.leak()).expect("a valid registry");
    Handlers::new(registry, &[TASK_CODE, NOTE_CODE]).expect("the code binds")
}

struct NoLinks;

impl LinkTable for NoLinks {
    fn register(&mut self, _: &Link) -> Result<(), Error> {
        Ok(())
    }
}

fn name(module: &'static str) -> ModuleName {
    ModuleName::from_static(module)
}

/// A Core whose household partition the test opens and closes.
struct Core {
    service: AdminService,
    execution: Arc<Execution>,
    files: Vec<ScopeFile>,
    writer: Writer,
    runtime: Runtime,
    _threads: Joined,
}

impl Core {
    fn new(label: &str) -> Self {
        Self::with(label, PATIENT)
    }

    fn with(label: &str, bounds: Bounds) -> Self {
        crate::keys::tests::key_memory();
        let writer = Writer::new();
        let (runtime, execution) = Execution::start(
            handlers(),
            Arc::new(ModuleStates::new()),
            std::num::NonZeroUsize::new(3).expect("three"),
            writer.socket.clone(),
            bounds,
            Opening::default(),
        )
        .expect("started");
        let hashes = execution.trail().parameter_hashes();
        hashes.key_from(&instance_key()).expect("keyed");
        let paths = new_paths(&format!("replay-{label}-core"));
        let clocks = Arc::new(SetClocks::at(noon()));
        let zone = TimeZoneName::parse("UTC").expect("a name");
        create(&paths, &zone, BesideNewCoreDb::NewWrappers, &*clocks).expect("created");
        let threads = execution.threads_for_tests();
        let on: Arc<dyn Clocks> = clocks;
        let core_db = execution.core_db_opening();
        core_db
            .open(&paths, Arc::clone(&on), execution.alerts(), &threads)
            .expect("opened");
        let trail = execution.trail().clone();
        let data: PathBuf = paths.data.clone();
        let bootstrap = Bootstrap::new(Arc::clone(&core_db), trail.clone(), paths.data, on);
        let names = crate::bootstrap::name::tests::over(bootstrap, &trail);
        let execution = Arc::new(execution);
        names.access.household().is_of(&execution, &data);
        let directory = scratch_dir(&format!("replay-{label}"));
        let files = ["tasks", "notes"].map(|module| {
            let file = ModuleFile::new(&directory, name(module), Partition::Household);
            let epoch = KeyEpoch {
                partition_root_version: 1,
                generation: 0,
            };
            let made = vilicus_storage::create(&file, &KEY, epoch).expect("created");
            made.close().expect("closed");
            let key = Arc::new(KEY);
            ScopeFile { file, key }
        });
        Self {
            service: AdminService::new(core_db, trail, names),
            files: files.to_vec(),
            writer,
            runtime,
            _threads: Joined::of(&threads),
            execution,
        }
    }

    fn open(&self) -> Arc<PartitionWriters> {
        let opening = PartitionOpening {
            partition: Partition::Household,
            files: self.files.clone(),
            household: Vec::new(),
            rekey: Box::new(NothingToRekey),
            links: Box::new(NoLinks),
            stamper: self.service.names.access.household().stamper(),
        };
        let begun = self.execution.open_partition(opening).expect("begun");
        self.runtime.block_on(begun.finished()).expect("opened").0
    }

    fn close(&self) {
        let closing = self.execution.close_partition(Partition::Household, LONG);
        assert!(self.runtime.block_on(closing.finished()).ended);
    }

    /// What `job` gives on the file of `module`.
    fn on<T: Send + 'static>(
        &self,
        module: &'static str,
        job: impl FnOnce(&Handle<Write>) -> T + Send + 'static,
    ) -> T {
        let writers = self.execution.writers(Partition::Household).expect("open");
        let writer = writers.writer(&name(module)).expect("open");
        let run = writer.run(move |file| job(file.handle));
        self.runtime.block_on(run).expect("ran").value
    }

    /// Adds a note, whose event is delivered as that of any call.
    fn announce(&self, title: &str) {
        let mut stamper = self.service.names.access.household().stamper();
        let title = Value::Text(title.into());
        let handlers = self.execution.handlers();
        let writers = self.execution.writers(Partition::Household).expect("open");
        let writer = writers.writer(&name("notes")).expect("open");
        let run = writer.run(move |file| {
            let call_id = Id::new_v7(noon(), stamper.id_random()).expect("an id");
            let invocation = Invocation {
                audited: crate::audit::tests::audited(),
                call_id: call_id.into(),
                request_hash: None,
                delivery: None,
            };
            handlers.call_tool(
                &file.boundary,
                file.handle,
                "announce",
                &[("title", title)],
                &own_action(ella()),
                &invocation,
                &mut *stamper,
            )
        });
        let announced = self.runtime.block_on(run).expect("ran").value;
        assert!(matches!(announced, Ok(CallResult::Committed(_))));
        writer.has_mail();
    }

    /// Has `tasks` fail on the event of `title` until it is a dead letter, whose id it gives. The partition is open.
    fn dead_letter(&self, title: &str) -> Id {
        set_broken(title, true);
        self.open();
        self.announce(title);
        // The note makes one attempt, and each opening another. The next one would come long after.
        let read = || self.on("notes", |file| file.waiting_dead_letters(9).expect("read"));
        let attempts = || {
            self.on("notes", |file| {
                let events = file.outbox_events().expect("read");
                let last = events.last().expect("announced").id;
                let delivery = file.delivery(last, "tasks.react").expect("read");
                delivery.map_or(0, |one| match one.state {
                    DeliveryState::Started => 0,
                    _ => one.attempts,
                })
            })
        };
        until(|| attempts() == 1);
        while read().1 == 0 {
            let before = attempts();
            self.close();
            self.open();
            until(|| attempts() > before);
        }
        let (waiting, count) = read();
        assert_eq!((waiting.len(), count), (1, 1));
        assert_eq!(waiting[0].attempts, EVENT_DELIVERY_ATTEMPTS);
        assert_eq!(self.tasks(), Vec::<String>::new());
        waiting[0].id
    }

    fn replay(&self, dead_letter: Id) -> Result<AdminReply, AdminRefused> {
        let request = AdminRequest::EventReplay { dead_letter };
        self.runtime.block_on(self.service.answer(request))
    }

    /// The effects of the consumer.
    fn tasks(&self) -> Vec<String> {
        self.on("tasks", |file| {
            let rows = file.query_values("SELECT title FROM tasks ORDER BY rowid", &[]);
            let title = |row: Vec<SqlValue>| match row.into_iter().next() {
                Some(SqlValue::Text(title)) => title,
                other => panic!("{other:?}"),
            };
            rows.expect("read").into_iter().map(title).collect()
        })
    }

    /// Whether the consumer has the event of `letter`, how its delivery stands, and whether the letter is marked.
    fn stands(&self, letter: Id) -> (bool, DeliveryState, bool) {
        let (event, state, is_marked) = self.on("notes", move |file| {
            let letter = file.dead_letter(letter).expect("read").expect("there");
            let delivery = file.delivery(letter.event, &letter.consumer);
            let state = delivery.expect("read").expect("there").state;
            (letter.event, state, letter.replayed_at.is_some())
        });
        let is_consumed = self.on("tasks", move |file| file.is_consumed(event, "react"));
        (is_consumed.expect("read"), state, is_marked)
    }

    /// The entries of the command, once there are `count` of them.
    fn entries(&self, count: usize) -> Vec<AuditEntry> {
        let is_its = |entry: &AuditEntry| entry.action.as_str() == "events.replay";
        let entries = || {
            let all = self.writer.entries().into_iter();
            all.filter(is_its).collect::<Vec<_>>()
        };
        let begun = std::time::Instant::now();
        while entries().len() < count {
            assert!(begun.elapsed() < LONG, "{:?}", entries());
            std::thread::sleep(Duration::from_millis(5));
        }
        let entries = entries();
        assert_eq!(entries.len(), count, "{entries:?}");
        entries
    }

    /// How many entries of the consumer's calls the audit writer has.
    fn reactions(&self) -> usize {
        let entries = self.writer.entries();
        let is_its = |entry: &&AuditEntry| entry.principal == Principal::Event;
        entries.iter().filter(is_its).count()
    }

    /// What a replay does until the consumer has the event.
    fn deliver(&self, letter: Id, within: Duration) -> Result<(), AdminRefused> {
        self.runtime.block_on(async {
            let found = self.service.find(&self.execution, letter).await?;
            let registry = self.execution.handlers().registry();
            let (emitter, receiver) =
                receiver(&registry, &found.module, &found.event, &found.consumer).expect("one");
            let (writers, event) = (found.writers, found.event);
            self.service
                .deliver(&self.execution, &writers, emitter, receiver, event, within)
                .await
        })
    }

    fn told(&self, is_at_terminal: bool) -> DeadLetters {
        let asked = self.service.answer(AdminRequest::Health { is_at_terminal });
        match self.runtime.block_on(asked) {
            Ok(AdminReply::Health(health)) => health.dead_letters.expect("asked"),
            other => panic!("{other:?}"),
        }
    }

    fn has_a_member(&self) {
        let member = MemberRow {
            id: ella(),
            name: "Ella".to_owned(),
            language: Language::ALL[0],
            enrolled_at: noon(),
        };
        let core_db = self.service.core_db.get().expect("open");
        let kept = core_db.passkeys(move |tables| tables.insert_member(&member));
        assert!(self.runtime.block_on(kept).expect("stored"));
    }
}

/// The titles of the events are secrets of these tests: none of them is in the entries or in the log.
fn says_nothing_of(entries: &[AuditEntry], title: &str) {
    for entry in entries {
        let bytes = vilicus_proto::wire::encode(entry).expect("encoded");
        let text = String::from_utf8_lossy(&bytes);
        assert_eq!(leaked(&text, title.as_bytes()), None);
        assert_eq!(leaked(&format!("{entry:?}"), title.as_bytes()), None);
    }
    for line in crate::log::captured::lines() {
        assert_eq!(leaked(&line, title.as_bytes()), None, "{line}");
    }
}

/// The attempts of the bus on an event that became a dead letter.
const ATTEMPTS: usize = EVENT_DELIVERY_ATTEMPTS as usize;

const WAITS: (bool, DeliveryState, bool) = (false, DeliveryState::DeadLetter, false);
const REPLAYED: (bool, DeliveryState, bool) = (true, DeliveryState::Delivered, true);

/// AC1, AC4: the consumer that is mended has the event once, and the entry names the dead letter and nothing of the event.
#[test]
fn an_event_is_delivered_once_and_its_dead_letter_marked() {
    const TITLE: &str = "quince for the doctor";
    let core = Core::new("once");
    let letter = core.dead_letter(TITLE);
    assert_eq!(core.stands(letter), WAITS);
    let told = core.told(true);
    assert_eq!((told.count, told.unasked, told.oldest.len()), (1, 0, 1));
    let one = &told.oldest[0];
    assert_eq!(
        (one.id, one.partition),
        (Some(letter), PartitionKind::Household)
    );
    assert_eq!(
        (one.module.as_str(), one.consumer.as_str()),
        ("notes", "tasks.react")
    );
    assert_eq!(leaked(&format!("{told:?}"), TITLE.as_bytes()), None);
    assert!(one.failed_at.is_some());
    // Elsewhere neither the id nor the time, which say when somebody unlocked.
    let elsewhere = core.told(false);
    assert_eq!((elsewhere.count, elsewhere.oldest.len()), (1, 1));
    let same = &elsewhere.oldest[0];
    assert_eq!((same.id, same.failed_at), (None, None));
    assert_eq!((&same.module, &same.consumer), (&one.module, &one.consumer));

    set_broken(TITLE, false);
    assert_eq!(core.replay(letter), Ok(AdminReply::EventReplayed));
    assert_eq!(core.tasks(), [TITLE]);
    assert_eq!(core.stands(letter), REPLAYED);
    assert_eq!(core.told(true).count, 0);

    // AC3: another one changes nothing.
    assert_eq!(core.replay(letter), Err(AdminRefused::AlreadyReplayed));
    core.close();
    core.open();
    assert_eq!(core.tasks(), [TITLE]);
    assert_eq!(core.stands(letter), REPLAYED);

    let entries = core.entries(2);
    let request = AdminRequest::EventReplay {
        dead_letter: letter,
    };
    for entry in &entries {
        assert_eq!(
            entry.identifiers,
            AuditIdentifiers::new(vec![letter]).expect("one")
        );
        assert_eq!(entry.parameters, hash_of(entry.id, &request));
        assert_eq!(entry.tier, Tier::HumanOnly);
    }
    assert_eq!(entries[0].outcome, AuditOutcome::Done);
    let code = AdminRefused::AlreadyReplayed.code();
    assert_eq!(entries[1].outcome, AuditOutcome::Refused(code));
    says_nothing_of(&core.writer.entries(), TITLE);
}

/// AC2: the later event of the same file went ahead, and the earlier one comes after it with one effect.
#[test]
fn an_event_is_delivered_after_the_later_ones() {
    let core = Core::new("order");
    let letter = core.dead_letter("the first");
    core.announce("the second");
    until(|| core.tasks() == ["the second"]);
    set_broken("the first", false);
    assert_eq!(core.replay(letter), Ok(AdminReply::EventReplayed));
    assert_eq!(core.tasks(), ["the second", "the first"]);
}

/// AC3, AC4: what is refused changes nothing, and has its entry with the id and the reason.
#[test]
fn what_no_open_file_has_is_refused_with_its_reason() {
    let core = Core::new("refused");
    let letter = core.dead_letter("in a locked partition");
    set_broken("in a locked partition", false);
    let unknown = ella();
    assert_eq!(core.replay(unknown), Err(AdminRefused::DeadLetterUnknown));
    core.has_a_member();
    // The member is locked, so what they have is not known.
    assert_eq!(core.replay(unknown), Err(AdminRefused::DeadLetterLocked));
    core.close();
    assert_eq!(core.replay(letter), Err(AdminRefused::DeadLetterLocked));
    core.open();
    assert_eq!(core.stands(letter), WAITS);
    assert_eq!(core.tasks(), Vec::<String>::new());
    // It stayed, and is replayed once its partition is unlocked.
    assert_eq!(core.replay(letter), Ok(AdminReply::EventReplayed));
    let entries = core.entries(4);
    let refused = |of: AdminRefused| AuditOutcome::Refused(of.code());
    let expected = [
        (unknown, refused(AdminRefused::DeadLetterUnknown)),
        (unknown, refused(AdminRefused::DeadLetterLocked)),
        (letter, refused(AdminRefused::DeadLetterLocked)),
        (letter, AuditOutcome::Done),
    ];
    for (entry, (id, outcome)) in entries.iter().zip(expected) {
        assert_eq!(
            entry.identifiers,
            AuditIdentifiers::new(vec![id]).expect("one")
        );
        assert_eq!(entry.outcome, outcome);
    }
}

/// A module file that is not in use may have the dead letter: it is not said to be unknown.
#[test]
fn a_module_that_panics_at_a_replay_is_out_of_use_and_its_event_stays() {
    const TITLE: &str = "the module panics";
    let core = Core::new("panics");
    let letter = core.dead_letter(TITLE);
    PANICS.lock().expect("held").push(TITLE);
    assert_eq!(core.replay(letter), Err(AdminRefused::ReplayFailed));
    assert_eq!(core.stands(letter), WAITS);
    // It is faulted until the Core starts again, however often the partition is unlocked.
    for _ in 0..2 {
        assert_eq!(core.replay(letter), Err(AdminRefused::ConsumerNotReady));
        let other = core.replay(ella());
        assert_eq!(other, Err(AdminRefused::DeadLetterNotLookedAt));
        core.close();
        core.open();
    }
    assert_eq!(core.stands(letter), WAITS);
    assert_eq!(core.tasks(), Vec::<String>::new());
}

/// AC3: that a dead letter was replayed is the answer also while its consumer is out of use. The other one would have root
/// restart the target for nothing.
#[test]
fn a_replayed_dead_letter_is_told_as_such_while_its_consumer_is_out_of_use() {
    const PANICS_ON: &str = "panics after the replay";
    let core = Core::new("replayed-faulted");
    let letter = core.dead_letter("replayed before the fault");
    set_broken("replayed before the fault", false);
    assert_eq!(core.replay(letter), Ok(AdminReply::EventReplayed));
    set_broken(PANICS_ON, true);
    PANICS.lock().expect("held").push(PANICS_ON);
    core.announce(PANICS_ON);
    let states = core.execution.states();
    let of_consumer = || states.state(&name("tasks"), Partition::Household);
    until(|| of_consumer() == AvailabilityState::Faulted);
    assert_eq!(core.replay(letter), Err(AdminRefused::AlreadyReplayed));
    assert_eq!(core.stands(letter), REPLAYED);
}

/// A consumer that still fails leaves the event where it was, however often it is tried.
#[test]
fn a_consumer_that_fails_again_leaves_the_dead_letter() {
    let core = Core::new("again");
    let letter = core.dead_letter("still broken");
    let of_letter = move |file: &Handle<Write>| file.dead_letter(letter).expect("read");
    let before = core.on("notes", of_letter);
    for _ in 0..2 {
        assert_eq!(core.replay(letter), Err(AdminRefused::ReplayFailed));
        assert_eq!(core.stands(letter), WAITS);
        assert_eq!(core.on("notes", of_letter), before);
        assert_eq!(core.tasks(), Vec::<String>::new());
    }
    let failed = AuditOutcome::Failed(AdminRefused::ReplayFailed.code());
    for entry in core.entries(2) {
        assert_eq!(entry.outcome, failed);
    }
    set_broken("still broken", false);
    assert_eq!(core.replay(letter), Ok(AdminReply::EventReplayed));
}

/// AC1: the effect is committed and the Core ends before the dead letter says so. The next replay notes it, and has no
/// second effect.
#[test]
fn a_crash_between_the_effect_and_the_mark_is_made_good_by_another_replay() {
    let core = Core::new("crash");
    let letter = core.dead_letter("cut short");
    set_broken("cut short", false);
    assert_eq!(core.deliver(letter, LONG), Ok(()));
    let between = (true, DeliveryState::DeadLetter, false);
    assert_eq!(core.stands(letter), between);
    core.close();
    core.open();
    assert_eq!(core.stands(letter), between, "no opening delivers it");
    assert_eq!(core.replay(letter), Ok(AdminReply::EventReplayed));
    assert_eq!(core.stands(letter), REPLAYED);
    assert_eq!(core.tasks(), ["cut short"]);
}

/// Two replays at the same time have one effect, and one of them says that it was the other.
#[test]
fn two_replays_at_the_same_time_have_one_effect() {
    let core = Core::new("two");
    let letter = core.dead_letter("asked twice");
    set_broken("asked twice", false);
    // Both found it: the one that is behind marks nothing.
    assert_eq!(core.deliver(letter, LONG), Ok(()));
    assert_eq!(core.replay(letter), Ok(AdminReply::EventReplayed));
    let writers = core.execution.writers(Partition::Household).expect("open");
    let owed = crate::audit::tests::owed(1);
    let notes = name("notes");
    let marked = mark(&writers, &notes, letter, &owed, LONG);
    let marked = core.runtime.block_on(marked);
    assert_eq!(marked, Err(AdminRefused::AlreadyReplayed));
    assert_eq!(core.tasks(), ["asked twice"]);

    let core = Core::new("two-at-once");
    let letter = core.dead_letter("asked at once");
    set_broken("asked at once", false);
    let replay = || {
        let service = core.service.clone();
        core.runtime.spawn(async move {
            let request = AdminRequest::EventReplay {
                dead_letter: letter,
            };
            service.answer(request).await
        })
    };
    let asked = [replay(), replay(), replay()];
    let answers = asked.map(|one| core.runtime.block_on(one).expect("ran"));
    let is_done = |answer: &&Result<_, _>| **answer == Ok(AdminReply::EventReplayed);
    assert_eq!(answers.iter().filter(is_done).count(), 1, "{answers:?}");
    let is_late = |answer: &&Result<_, _>| **answer == Err(AdminRefused::AlreadyReplayed);
    assert_eq!(answers.iter().filter(is_late).count(), 2, "{answers:?}");
    assert_eq!(core.tasks(), ["asked at once"]);
    assert_eq!(core.stands(letter), REPLAYED);
}

/// The partition is locked after the effect: that is said, and not that nothing was done.
#[test]
fn a_lock_before_the_mark_is_told_apart_from_a_failure() {
    let core = Core::new("lock");
    let letter = core.dead_letter("locked meanwhile");
    set_broken("locked meanwhile", false);
    let writers = core.execution.writers(Partition::Household).expect("open");
    assert_eq!(core.deliver(letter, LONG), Ok(()));
    core.close();
    let owed = crate::audit::tests::owed(1);
    let notes = name("notes");
    let marked = mark(&writers, &notes, letter, &owed, LONG);
    let marked = core.runtime.block_on(marked);
    assert_eq!(marked, Err(AdminRefused::ReplayNotNoted));
}

/// A consumer that does not end is not waited for, and what it did meanwhile counts once.
#[test]
fn a_consumer_that_hangs_is_not_waited_for() {
    const TITLE: &str = "takes its time";
    let core = Core::new("hangs");
    let letter = core.dead_letter(TITLE);
    set_broken(TITLE, false);
    let (started, has_started) = mpsc::channel();
    let (open, opened) = mpsc::channel();
    let gate = (TITLE.to_owned(), started, opened);
    GATES.lock().expect("held").push(gate);
    let within = Duration::from_millis(1);
    assert_eq!(
        core.deliver(letter, within),
        Err(AdminRefused::ReplayUnknown)
    );
    has_started.recv_timeout(LONG).expect("it runs");
    // The file of the consumer says nothing meanwhile, and that is told; the other one does.
    let told = core.told(true);
    assert_eq!((told.count, told.unasked), (1, 1));
    open.send(()).expect("it waits");
    assert_eq!(core.replay(letter), Ok(AdminReply::EventReplayed));
    assert_eq!(core.tasks(), [TITLE]);
}

/// No replay runs that would have no entry, and one that is noted while the log is away says so.
#[test]
fn a_replay_has_its_entry_or_does_nothing() {
    let core = Core::with("away", SPOOLING);
    let letter = core.dead_letter("without a log");
    set_broken("without a log", false);
    core.writer.set(Mode::Leaves);
    assert_eq!(core.replay(letter), Err(AdminRefused::NotRecorded));
    assert_eq!(core.stands(letter), WAITS);
    assert_eq!(core.tasks(), Vec::<String>::new());
}

/// An event whose consumer is gone from the code, and one that does not decode, stay where they are.
#[test]
fn an_event_that_nobody_can_be_given_is_refused() {
    let core = Core::new("nobody");
    let letter = core.dead_letter("for nobody");
    set_broken("for nobody", false);
    let gone = Id::new_v7(noon(), [9; 10]).expect("an id");
    core.on("notes", move |file| {
        let event = file
            .dead_letter(letter)
            .expect("read")
            .expect("there")
            .event;
        file.dead_letter_delivery(event, "tasks.gone", noon(), gone)
            .expect("written");
    });
    assert_eq!(core.replay(gone), Err(AdminRefused::NoConsumer));
    assert_eq!(core.told(true).count, 2);
    let file = core.files[1].file.clone();
    // Its call cannot be made any more, and then its row cannot be read either.
    for damage in ["provenance = x'00'", "version = NULL"] {
        let damaged = raw_connection(&file).execute_batch(&format!("UPDATE _outbox SET {damage}"));
        damaged.expect("damaged");
        let refused = core.replay(letter);
        assert_eq!(refused, Err(AdminRefused::EventMalformed), "{damage}");
        assert_eq!(core.stands(letter), WAITS, "{damage}");
    }
    assert_eq!(core.tasks(), Vec::<String>::new());
}

/// The consumer panics once nobody waits for it any more: the instance admin is told all the same that the module is out
/// of use, and the entry of the reaction is sent.
#[test]
fn what_a_consumer_leaves_is_told_when_nobody_waits() {
    const TITLE: &str = "panics late";
    let core = Core::new("late");
    let letter = core.dead_letter(TITLE);
    let until = |what: &dyn Fn() -> bool, of: &str| {
        let begun = std::time::Instant::now();
        while !what() {
            assert!(begun.elapsed() < LONG, "{of}");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    until(&|| core.reactions() == ATTEMPTS, "the attempts of the bus");
    PANICS.lock().expect("held").push(TITLE);
    let (began, has_begun) = mpsc::channel();
    let (open, opened) = mpsc::channel::<()>();
    let writers = core.execution.writers(Partition::Household).expect("open");
    let busy = core.runtime.spawn(async move {
        let writer = writers.writer(&name("tasks")).expect("open");
        let held = writer.run(move |_| {
            began.send(()).expect("the test waits");
            let _ = opened.recv();
        });
        held.await.map(drop)
    });
    has_begun.recv_timeout(LONG).expect("busy");
    let within = Duration::from_millis(50);
    assert_eq!(
        core.deliver(letter, within),
        Err(AdminRefused::ReplayUnknown)
    );
    open.send(()).expect("it waits");
    core.runtime.block_on(busy).expect("ran").expect("ran");
    let is_told = || {
        let raised = core.execution.alerts().raised();
        let stored = {
            let core_db = core.service.core_db.get().expect("open");
            let kept = core_db.passkeys(|tables| tables.alerts());
            core.runtime.block_on(kept).expect("read")
        };
        let mut kinds = stored.iter().map(|alert| alert.kind.as_str());
        let is_fault = |alert: &Alert| {
            matches!(
                alert,
                Alert::InstanceAdmin(InstanceAdminAlert::ModuleFaulted { .. })
            )
        };
        raised.iter().any(is_fault) || kinds.any(|kind| kind == "module_faulted")
    };
    until(&is_told, "the alert");
    until(
        &|| core.reactions() == ATTEMPTS + 1,
        "the entry of the reaction",
    );
    assert_eq!(core.stands(letter), WAITS);
}

/// The mark is made once nobody waits for it any more: the entry that it left in the file is sent.
#[test]
fn a_mark_that_comes_late_has_its_entry_sent() {
    let core = Core::new("late-mark");
    let letter = core.dead_letter("marked late");
    set_broken("marked late", false);
    assert_eq!(core.deliver(letter, LONG), Ok(()));
    until(|| core.reactions() == ATTEMPTS + 1);
    // What sends the entries of the files comes to rest: it would find that of the mark by itself if it still ran.
    std::thread::sleep(Duration::from_millis(300));
    let (began, has_begun) = mpsc::channel();
    let (open, opened) = mpsc::channel::<()>();
    let writers = core.execution.writers(Partition::Household).expect("open");
    let of = Arc::clone(&writers);
    let busy = core.runtime.spawn(async move {
        let writer = of.writer(&name("notes")).expect("open");
        let held = writer.run(move |_| {
            began.send(()).expect("the test waits");
            let _ = opened.recv();
        });
        held.await.map(drop)
    });
    has_begun.recv_timeout(LONG).expect("busy");
    let (owed, notes) = (crate::audit::tests::owed(1), name("notes"));
    let marked = mark(&writers, &notes, letter, &owed, Duration::from_millis(50));
    assert_eq!(
        core.runtime.block_on(marked),
        Err(AdminRefused::ReplayUnknown)
    );
    open.send(()).expect("it waits");
    core.runtime.block_on(busy).expect("ran").expect("ran");
    let begun = std::time::Instant::now();
    while !core
        .writer
        .entries()
        .iter()
        .any(|entry| entry.id == owed.entry().id)
    {
        assert!(begun.elapsed() < LONG, "the entry is not sent");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(core.stands(letter), REPLAYED);
}

/// A partition that is closed is not looked at, also when no member is locked.
#[test]
fn a_closed_partition_is_not_taken_for_one_that_has_nothing() {
    let core = Core::new("closed");
    let letter = core.dead_letter("behind a closed door");
    core.close();
    assert_eq!(core.replay(letter), Err(AdminRefused::DeadLetterLocked));
}

/// Waits for `condition`, which the delivery of an event makes true.
fn until(condition: impl Fn() -> bool) {
    let begun = std::time::Instant::now();
    while !condition() {
        assert!(begun.elapsed() < LONG, "it never came true");
        std::thread::sleep(Duration::from_millis(5));
    }
}

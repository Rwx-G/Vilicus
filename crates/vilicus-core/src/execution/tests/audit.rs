//! Story 6.2, AC2 to AC4 over a whole Core: one entry for each kind of thing it records, and no secret in
//! any entry or line of the log.

use vilicus_proto::admin::{AdminReply, AdminRequest};
use vilicus_proto::audit::AuditEntry;
use vilicus_types::TimeZoneName;

use super::*;
use crate::audit::{Audited, Authentication, Event as Recorded};
use crate::clock::testing::SetClocks;
use crate::core_db::tests::new_paths;
use crate::core_db::{BesideNewCoreDb, create};
use crate::deadlines::StartDeadline;
use crate::log::tests::leaked;
use crate::recovery::RecoveryRefused;
use crate::sockets::admin::AdminService;
use crate::unlock::UnlockRefused;

/// Declares the kinds with the list of all of them.
macro_rules! kinds {
    ($($kind:ident),+ $(,)?) => {
        /// What the Core records, told apart by what makes it.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Kind { $($kind),+ }

        impl Kind {
            const ALL: &'static [Self] = &[$(Self::$kind),+];
        }
    };
}

kinds!(
    Action,
    Refusal,
    Reaction,
    ClockState,
    ClockAcknowledge,
    InstanceCreation,
    Unlock,
    Recovery,
);

/// A new variant of an event, of a request of the CLI or of an authentication does not compile here until it
/// has its kind, and a new kind not until [`Core::cause`] makes it happen.
fn kind(event: &Recorded<'_>, request: Option<&AdminRequest>) -> Kind {
    match event {
        Recorded::Call { call, outcome, .. } => match (call.principal, outcome) {
            (Principal::Event, _) => Kind::Reaction,
            (_, AuditOutcome::Done) => Kind::Action,
            _ => Kind::Refusal,
        },
        Recorded::Command { .. } => match request {
            Some(AdminRequest::ClockState) => Kind::ClockState,
            Some(AdminRequest::ClockAcknowledge { .. }) => Kind::ClockAcknowledge,
            None => Kind::InstanceCreation,
        },
        Recorded::Authentication { how, .. } => match how {
            Authentication::Unlock => Kind::Unlock,
            Authentication::Recovery => Kind::Recovery,
        },
    }
}

const _: fn(&Recorded<'_>, Option<&AdminRequest>) -> Kind = kind;

/// A Core with a household partition and `core.db`, all of whose entries go to one writer.
struct Core {
    instance: Instance,
    writers: Arc<PartitionWriters>,
    clocks: Arc<SetClocks>,
    admin: AdminService,
}

impl Core {
    fn new(label: &str) -> Self {
        let instance = Instance::new(label);
        let (writers, _) = instance.open();
        let paths = new_paths(&format!("{label}-core"));
        let clocks = Arc::new(SetClocks::at(noon()));
        let zone = TimeZoneName::parse("UTC").expect("a name");
        create(&paths, &zone, BesideNewCoreDb::NewWrappers, &*clocks).expect("created");
        let core_db = instance.execution.core_db_opening();
        let on = Arc::<SetClocks>::clone(&clocks);
        let alerts = Arc::new(Alerts::default());
        core_db.open(&paths, on, &alerts, ()).expect("opened");
        let admin = AdminService::new(core_db, instance.execution.trail().clone());
        Self {
            instance,
            writers,
            clocks,
            admin,
        }
    }

    fn wait<T>(&self, future: impl Future<Output = T>) -> T {
        self.instance.runtime.block_on(future)
    }

    /// Makes `kind` happen once, and gives the action its entry is to name.
    fn cause(&self, kind: Kind) -> &'static str {
        let trail = self.instance.execution.trail();
        match kind {
            Kind::Action => {
                let acting = self.instance.act(&self.writers, "add", "an action");
                self.wait(acting).expect("done");
                "test.act"
            }
            Kind::Refusal => {
                let too_long = "long".repeat(100);
                let acting = self.instance.act(&self.writers, "add", &too_long);
                self.wait(acting).expect_err("refused");
                "test.act"
            }
            Kind::Reaction => {
                // Written before the partition opens again, which delivers it.
                let handlers = self.instance.execution.handlers();
                let announced = call(&self.writers, handlers, "notes", "announce", "an event");
                let announced = self.wait(announced).expect("ran").value.expect("done");
                assert!(matches!(announced, CallResult::Committed(_)));
                self.instance.close(LONG);
                self.instance.open();
                // The entry of the call that announced comes with it, and is not what is counted.
                self.instance.writer.wait_for(2);
                self.instance.writer.forget(audited().action().as_str());
                "tasks.react"
            }
            Kind::ClockState => {
                let asked = self.admin.answer(AdminRequest::ClockState);
                self.wait(asked).expect("answered");
                "clock.state"
            }
            Kind::ClockAcknowledge => {
                let core_db = self.instance.execution.core_db_opening();
                let veto = StartDeadline::AdultVeto { change: ella() };
                let started = core_db.get().expect("open").start_deadline(veto);
                self.wait(started).expect("started");
                self.clocks.move_wall(48 * 60 * 60 * 1000);
                let state = self.wait(self.admin.answer(AdminRequest::ClockState));
                let Ok(AdminReply::ClockState(state)) = state else {
                    panic!("{state:?}")
                };
                self.instance.writer.forget("clock.state");
                let shown = state.suspension.expect("the clock jumped");
                let acknowledge = AdminRequest::ClockAcknowledge {
                    suspension: shown.id,
                    last_doubt: shown.last_doubt,
                };
                self.wait(self.admin.answer(acknowledge)).expect("done");
                "clock.acknowledge"
            }
            Kind::InstanceCreation => {
                self.instance.execution.send_core_entries();
                "instance.create"
            }
            Kind::Unlock => {
                let unlocked = self.wait(trail.unlocked(ella(), Ok(7)));
                assert!(matches!(unlocked, Ok(7)));
                "member.unlock"
            }
            Kind::Recovery => {
                let refused = Err::<(), _>(RecoveryRefused::WrongSecret);
                let recovered = self.wait(trail.recovered(ella(), refused));
                assert!(matches!(recovered, Err(RecoveryRefused::WrongSecret)));
                "member.recover"
            }
        }
    }
}

/// AC2, AC3: each kind of thing the Core records has one entry, with its principal.
#[test]
fn each_kind_of_event_has_one_entry() {
    for kind in Kind::ALL {
        let core = Core::new(&format!("kind-{kind:?}").to_lowercase());
        let action = core.cause(*kind);
        let writer = &core.instance.writer;
        let is_there = |entry: &AuditEntry| entry.action.as_str() == action;
        until(|| writer.entries().iter().any(is_there));
        // Time for a second one.
        std::thread::sleep(Duration::from_millis(50));
        let entries = writer.entries();
        assert_eq!(entries.len(), 1, "{kind:?}: {entries:?}");
        assert_eq!(entries[0].action.as_str(), action, "{kind:?}");
        let principal = match kind {
            Kind::Action | Kind::Refusal | Kind::Unlock | Kind::Recovery => Principal::Member,
            Kind::Reaction => Principal::Event,
            Kind::ClockState | Kind::ClockAcknowledge | Kind::InstanceCreation => Principal::Cli,
        };
        assert_eq!(entries[0].principal, principal, "{kind:?}");
    }
}

/// AC3: an unlock that failed says why, and the entry of a passphrase says nothing of it.
#[test]
fn an_unlock_is_recorded_with_its_outcome() {
    let core = Core::new("unlock-entries");
    let trail = core.instance.execution.trail();
    let wrong = Err::<(), _>(UnlockRefused::WrongPassphrase);
    let unlocked = core.wait(trail.unlocked(ella(), wrong));
    assert!(matches!(unlocked, Err(UnlockRefused::WrongPassphrase)));
    let done = core.wait(trail.unlocked(ella(), Ok(())));
    assert!(done.is_ok());
    let entries = core.instance.writer.wait_for(2);
    assert_eq!(entries[0].outcome, refused("unlock.wrong_passphrase"));
    assert_eq!(entries[1].outcome, AuditOutcome::Done);
    for entry in &entries {
        assert_eq!((entry.member, entry.tier), (Some(ella()), Tier::HumanOnly));
        assert_eq!(entry.parameters, entries[0].parameters);
    }
}

/// A member unlocks while the writer is away: the unlock is neither refused nor held longer than the bound.
#[test]
fn an_unlock_goes_on_while_the_writer_is_away() {
    let files = new_files(&scratch_dir("unlock-away"), Partition::Household);
    let instance = Instance::with(4, files, Writer::new(), SHORT);
    instance.writer.set(Mode::Silent);
    let begun = Instant::now();
    let trail = instance.execution.trail();
    let unlocked = instance.runtime.block_on(trail.unlocked(ella(), Ok(7)));
    assert!(matches!(unlocked, Ok(7)));
    assert!(begun.elapsed() < LONG);
}

/// Review L2: a job that commits, then gives an error, has the one entry of what it committed, and nobody is
/// told that it was refused.
#[test]
fn an_action_that_fails_after_it_committed_is_not_recorded_as_refused() {
    let instance = Instance::new("action-late-error");
    let (writers, _) = instance.open();
    let job = asked_call(instance.execution.handlers(), "add", "committed");
    let tasks = name("tasks");
    let acting = instance.execution.act(
        ActionTimer::start(),
        &writers,
        &tasks,
        (own_action(), invocation()),
        move |file: &OpenFile<'_>, call: &Call, invocation: &Invocation| {
            job(file, call, invocation)?;
            Err::<CallResult<()>, _>(HandlerError::UnknownHandler)
        },
    );
    let answer = instance.runtime.block_on(acting);
    assert!(matches!(answer, Err(ActionError::Unknown)), "{answer:?}");
    let entries = instance.writer.wait_for(1);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(instance.writer.entries(), entries);
    assert_eq!(entries[0].outcome, AuditOutcome::Done);
}

/// Review L6: a call asked again is committed, also when the entry the first left cannot be read.
#[test]
fn a_repeated_call_whose_entry_is_unreadable_is_still_committed() {
    let instance = Instance::new("action-again-unreadable");
    let (writers, _) = instance.open();
    let asked = (own_action(), invocation());
    let act = || {
        let job = asked_call(instance.execution.handlers(), "add", "once");
        let (timer, tasks) = (ActionTimer::start(), name("tasks"));
        let asked = asked.clone();
        let acting = instance.execution.act(timer, &writers, &tasks, asked, job);
        instance.runtime.block_on(acting)
    };
    instance.writer.set(Mode::Refuses(AuditError::Conflict));
    act().expect_err("not audited");
    let file = instance.files.iter().map(|scope| &scope.file);
    let mut file = file.filter(|file| file.module() == &name("tasks"));
    crate::record::tests::raw_connection(file.next().expect("a file"))
        .execute_batch("UPDATE _outbox SET payload = x'00' WHERE kind = 'audit'")
        .expect("damaged");
    let answer = act();
    let Err(ActionError::Unaudited { outcome, error }) = answer else {
        panic!("{answer:?}")
    };
    assert!(matches!(outcome, Ok(CallResult::Deduplicated(_))));
    assert_eq!(error, Unrecorded::Unreadable);
}

/// AC4: what a client typed, a passphrase given at the wrong prompt among it, is in no entry and no line of
/// the log, whether its action was done, refused, answered without its entry or failed.
#[test]
fn no_seeded_secret_is_in_an_entry_or_a_line() {
    const SEEDS: [&str; 4] = [
        "seeded: correct horse battery staple",
        "SEED1-ABCDE-FGHJK-MNPQR",
        "vlc_seeded_token_0123456789",
        "seeded content of a record",
    ];
    let core = Core::new("seeded-entries");
    let (writer, trail) = (&core.instance.writer, core.instance.execution.trail());
    let act = |seed: &str, title: &str| {
        let parameters = seed.to_owned();
        let action = audited().action().clone();
        let asked = Audited::new(action, Tier::ReversibleWrite, &parameters).expect("hashed");
        let asked = Invocation {
            audited: asked,
            ..invocation()
        };
        core.wait(core.instance.execution.act(
            ActionTimer::start(),
            &core.writers,
            &name("tasks"),
            (own_action(), asked),
            asked_call(core.instance.execution.handlers(), "add", title),
        ))
    };
    for seed in SEEDS {
        act(seed, seed).expect("done");
        act(seed, &seed.repeat(20)).expect_err("too long");
        // The one thing that depends on what was typed, as AD-13 has it.
        let encoded = vilicus_proto::CanonicalBytes::encode(&seed.to_owned()).expect("encoded");
        let hash = vilicus_crypto::sha256(encoded.as_bytes());
        for entry in writer.entries().iter().rev().take(2) {
            assert_eq!(entry.parameters.0, hash);
        }
    }
    for seed in SEEDS {
        // Without its entry, which the log then names.
        writer.set(Mode::Records);
        core.wait(trail.append(&owed(1))).expect("recorded");
        writer.set(Mode::Refuses(AuditError::NotRecorded));
        act(seed, seed).expect_err("not audited");
    }
    let entries = writer.entries();
    let lines = crate::log::captured::lines().concat();
    for seed in SEEDS {
        assert_eq!(leaked(&lines, seed.as_bytes()), None);
        for entry in &entries {
            let sent = vilicus_proto::CanonicalBytes::encode(entry).expect("encoded");
            assert!(
                !sent
                    .as_bytes()
                    .windows(seed.len())
                    .any(|part| part == seed.as_bytes())
            );
            assert_eq!(leaked(&format!("{entry:?}"), seed.as_bytes()), None);
        }
    }
}

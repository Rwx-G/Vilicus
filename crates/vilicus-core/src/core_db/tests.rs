//! Story 5.2: `core.db` in the running Core: what refuses it, its writer, and what is left after a
//! stop.

use std::fs;
use std::sync::atomic::AtomicU32;
use std::sync::mpsc::channel;

use tokio::runtime::Runtime;
use vilicus_storage::{ClockRow, Error};
use vilicus_types::{
    ADULT_VETO_DELAY, AlertDeliveryState, HANDLER_TIME_BUDGET, Partition, SuspensionCause,
};

pub(crate) use super::spool::tests::SMALL;
use super::*;
use crate::alert::{InstanceAdminAlert, Over};
use crate::audit::ParameterHashes;
use crate::audit::tests::{LONG, owed};
use crate::clock::testing::SetClocks;
use crate::execution::threads::tests::Joined;
use crate::keys::tests::key_memory;
use crate::record::tests::{noon, scratch_dir};
use crate::record::tests_call::{ella, noe};

const HOUR: Duration = Duration::from_secs(60 * 60);
const HOUR_MILLIS: i64 = 60 * 60 * 1000;

pub(crate) fn utc() -> TimeZoneName {
    TimeZoneName::parse("UTC").expect("a name")
}

/// A data directory with an instance key, and no `core.db`.
pub(crate) fn new_paths(label: &str) -> CorePaths {
    key_memory();
    let data = scratch_dir(label);
    let instance_key = data.join("instance-key");
    fs::write(&instance_key, [0x42; 32]).expect("written");
    CorePaths { instance_key, data }
}

/// What seals the rows of a test's `core.db`: the product's, of a fixed instance key.
pub(crate) fn seal() -> Box<dyn RowSeal> {
    static MADE: AtomicU32 = AtomicU32::new(0);
    let made = MADE.fetch_add(1, Ordering::Relaxed);
    keys_at(&new_paths(&format!("core-seal-{made}")))
        .expect("the keys")
        .1
}

impl CoreDb {
    /// Runs `job` on the writer's thread.
    pub(crate) async fn on_its_thread(&self, job: impl FnOnce() + Send + 'static) {
        let job = |_: &mut Keeper| {
            job();
            Ok(())
        };
        self.run(job).await.expect("open");
    }
}

/// A Core with its `core.db`, on clocks the test sets.
pub(crate) struct Core {
    runtime: Runtime,
    paths: CorePaths,
    clocks: Arc<SetClocks>,
    alerts: Arc<Alerts>,
    pub(crate) db: CoreDb,
    /// The writer's.
    threads: Joined,
}

fn runtime() -> Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime")
}

impl Core {
    pub(crate) fn new(label: &str, beside: BesideNewCoreDb) -> Self {
        let paths = new_paths(label);
        let clocks = SetClocks::at(noon());
        create(&paths, &utc(), beside, &clocks).expect("created");
        Self::on(paths, Arc::new(clocks), Arc::new(Alerts::default()))
    }

    fn on(paths: CorePaths, clocks: Arc<SetClocks>, alerts: Arc<Alerts>) -> Self {
        let threads = Joined::new();
        let on: Arc<dyn Clocks> = Arc::<SetClocks>::clone(&clocks);
        let db = CoreDb::open(
            &paths,
            on,
            Arc::clone(&alerts),
            SMALL,
            LONG,
            &threads,
            &ParameterHashes::unkeyed(),
        )
        .expect("opened");
        Self {
            runtime: runtime(),
            paths,
            clocks,
            alerts,
            threads,
            db,
        }
    }

    pub(crate) fn wait<T>(&self, future: impl Future<Output = T>) -> T {
        self.runtime.block_on(future)
    }

    fn stop(&self) {
        self.db.stop();
        self.wait(async { self.threads.ended(Instant::now() + LONG).await });
        assert_eq!(self.threads.left(), 0, "the writer ended");
    }

    /// Stops the Core and starts it again on the same file and clocks.
    fn restart(self) -> Self {
        self.stop();
        Self::on(self.paths, self.clocks, Arc::new(Alerts::default()))
    }

    /// `time` passes, then a turn, which every later job comes after.
    fn pass(&self, time: Duration) {
        self.clocks.pass(time);
        self.db.tick();
    }

    /// Acknowledges the suspension `id` as the clocks stand.
    fn acknowledge(&self, id: SuspensionId, by: Acknowledger) -> Result<(), CoreDbError> {
        let last_doubt = self.wait(self.db.clock_state()).expect("read").last_doubt;
        self.wait(self.db.acknowledge_suspension(id, last_doubt, by, owed(1)))
            .map(drop)
    }

    fn veto(&self) -> DeadlineId {
        self.wait(self.db.start_deadline(StartDeadline::AdultVeto {
            change: ella(),
            by: ella(),
        }))
        .expect("started")
    }

    fn deadlines(&self) -> Vec<Deadline> {
        self.wait(self.db.deadlines()).expect("read")
    }

    fn queued(&self) -> Vec<QueuedAlert> {
        self.wait(self.db.alerts()).expect("read")
    }
}

fn faulted() -> InstanceAdminAlert {
    InstanceAdminAlert::ModuleFaulted {
        module: vilicus_types::ModuleName::from_static("tasks"),
        partition: Partition::Household,
        fault: crate::availability::Fault::Panicked,
    }
}

fn open_at(paths: &CorePaths) -> CoreDbUnavailable {
    let clocks = Arc::new(SetClocks::at(noon()));
    CoreDb::open(
        paths,
        clocks,
        Arc::new(Alerts::default()),
        SMALL,
        LONG,
        &Threads::new(),
        &ParameterHashes::unkeyed(),
    )
    .expect_err("refused")
}

/// AC1: a `core.db` that is missing, damaged, empty or under another key is refused with its reason,
/// and stays as it is.
#[test]
fn a_core_db_that_cannot_be_opened_is_never_replaced() {
    let paths = new_paths("core-refused");
    let file = paths.data.join(vilicus_storage::CORE_FILE_NAME);
    assert!(matches!(
        open_at(&paths),
        CoreDbUnavailable::Refused(Error::CoreDbMissing(_))
    ));
    assert!(!file.exists());

    let clocks = SetClocks::at(noon());
    create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &clocks).expect("created");
    let whole = fs::read(&file).expect("read");

    fs::write(&paths.instance_key, [0x43; 32]).expect("another key");
    assert!(matches!(
        open_at(&paths),
        CoreDbUnavailable::Refused(Error::WrongKey)
    ));
    assert_eq!(fs::read(&file).expect("read"), whole);

    fs::remove_file(&paths.instance_key).expect("removed");
    assert!(matches!(
        open_at(&paths),
        CoreDbUnavailable::NoInstanceKey(_)
    ));
    assert_eq!(fs::read(&file).expect("read"), whole);

    fs::write(&paths.instance_key, [0x42; 32]).expect("the key");
    for damaged in [vec![], vec![0x5a; whole.len()]] {
        fs::write(&file, &damaged).expect("damaged");
        assert!(matches!(open_at(&paths), CoreDbUnavailable::Refused(_)));
        assert_eq!(fs::read(&file).expect("read"), damaged);
        let refused = create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &clocks);
        assert!(matches!(
            refused,
            Err(CoreDbUnavailable::Refused(Error::AlreadyExists(_)))
        ));
        assert_eq!(fs::read(&file).expect("read"), damaged);
    }
}

#[test]
fn a_deadline_is_cancelled_before_its_end_and_settled_after() {
    let core = Core::new("core-deadline", BesideNewCoreDb::NewWrappers);
    let veto = core.veto();
    assert!(matches!(
        core.wait(core.db.start_deadline(StartDeadline::AdultVeto {
            change: ella(),
            by: ella()
        })),
        Err(CoreDbError::DeadlineExists)
    ));
    assert!(matches!(
        core.wait(core.db.settle_deadline(veto)),
        Err(CoreDbError::DeadlinePending)
    ));
    let cancelled = core.wait(core.db.cancel_deadline(veto)).expect("cancelled");
    assert_eq!(cancelled.subject, ella());
    assert!(matches!(
        core.wait(core.db.cancel_deadline(veto)),
        Err(CoreDbError::UnknownDeadline)
    ));

    let veto = core.veto();
    core.pass(ADULT_VETO_DELAY);
    assert!(core.deadlines()[0].is_over);
    assert!(matches!(
        core.wait(core.db.cancel_deadline(veto)),
        Err(CoreDbError::DeadlineOver)
    ));
    core.wait(core.db.settle_deadline(veto)).expect("settled");
    assert!(core.deadlines().is_empty());

    let next = core.veto();
    let of = |id| core.wait(core.db.deadline(id)).expect("read");
    assert_eq!(of(veto), None, "a later one is not taken for it");
    assert_eq!(of(next).map(|deadline| deadline.id), Some(next));
}

/// Review L7: the two deadlines of a recovery are stored together or not at all, and go together.
#[test]
fn a_recovery_has_both_its_deadlines_or_none() {
    let core = Core::new("core-recovery", BesideNewCoreDb::NewWrappers);
    let start = |member| core.wait(core.db.start_recovery(member));
    let first = start(ella()).expect("started");
    assert_eq!(core.deadlines().len(), 2);
    assert!(matches!(start(ella()), Err(CoreDbError::DeadlineExists)));

    // Only the cap of another recovery is left: the wait stored before it is not kept.
    let other = start(noe()).expect("started");
    core.wait(core.db.cancel_deadline(other.wait))
        .expect("cancelled");
    assert!(matches!(start(noe()), Err(CoreDbError::DeadlineExists)));
    assert_eq!(core.deadlines().len(), 3);
    assert!(matches!(
        core.wait(core.db.close_recovery(other)),
        Err(CoreDbError::UnknownDeadline)
    ));
    assert_eq!(core.deadlines().len(), 3);

    core.pass(vilicus_types::RECOVERY_WAIT);
    core.wait(core.db.close_recovery(first))
        .expect("one is over, one is not");
    assert_eq!(core.deadlines().len(), 1);
    start(ella()).expect("again");
}

/// AC4: the suspension is known at once to whoever asks, and ends with its acknowledgement alone.
#[test]
fn a_suspension_lasts_until_it_is_acknowledged() {
    let core = Core::new("core-suspended", BesideNewCoreDb::NewWrappers);
    assert!(core.db.clock_trust().is_trusted());
    let veto = core.veto();
    core.clocks.move_wall(48 * HOUR_MILLIS);
    core.pass(ADULT_VETO_DELAY);
    let suspension = core
        .wait(core.db.suspension())
        .expect("read")
        .expect("it lasts");
    assert_eq!(suspension.cause, SuspensionCause::ClockJump);
    assert!(core.db.clock_trust() == ClockTrust::Suspended);

    let core = core.restart();
    assert!(
        core.db.clock_trust() == ClockTrust::Suspended,
        "from the opening"
    );
    assert!(!core.deadlines()[0].is_over);
    let by = Acknowledger::Adult(noe());
    let another = SuspensionId::from_i64(suspension.id.as_i64() + 1);
    assert!(matches!(
        core.acknowledge(another, by),
        Err(CoreDbError::NotSuspended)
    ));
    assert!(core.db.clock_trust() == ClockTrust::Suspended);
    core.acknowledge(suspension.id, by).expect("acknowledged");
    assert!(core.db.clock_trust().is_trusted());
    let kept = core.wait(core.db.suspensions()).expect("read");
    assert_eq!(kept[0].acknowledged.map(|(_, by)| by), Some(by));
    core.pass(Duration::ZERO);
    assert_eq!(
        (core.deadlines()[0].id, core.deadlines()[0].is_over),
        (veto, true)
    );
}

/// A seal that finds no MAC right, or fails to give one as a full disk would, once told so.
#[derive(Clone)]
struct Doubting {
    seal: Arc<Mutex<Box<dyn RowSeal>>>,
    is_mixed: Arc<AtomicBool>,
    is_full: Arc<AtomicBool>,
}

impl RowSeal for Doubting {
    fn seal(&self, rows: &[&[u8]]) -> vilicus_storage::Result<Vec<u8>> {
        if self.is_full.load(Ordering::SeqCst) {
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull).into());
        }
        self.seal.lock().expect("held").seal(rows)
    }

    fn verify(&self, stored: &[u8], rows: &[&[u8]]) -> vilicus_storage::Result<bool> {
        Ok(!self.is_mixed.load(Ordering::SeqCst)
            && self.seal.lock().expect("held").verify(stored, rows)?)
    }
}

impl Doubting {
    /// The writer of a new file under such a seal, the seal, and the flag of the suspension.
    fn keeper(label: &str, clocks: &Arc<SetClocks>) -> (Keeper, Self, Arc<AtomicBool>) {
        let paths = new_paths(label);
        create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &**clocks).expect("created");
        let (key, seal) = keys_at(&paths).expect("the keys");
        let spool_key = instance_key_at(&paths).and_then(|instance| {
            let spool_key = instance.audit_spool_key();
            spool_key.map_err(CoreDbUnavailable::NoInstanceKey)
        });
        let spool = Spool::new(paths.data.clone(), spool_key.expect("a key"), SMALL);
        let doubting = Self {
            seal: Arc::new(Mutex::new(seal)),
            is_mixed: Arc::default(),
            is_full: Arc::default(),
        };
        let store = vilicus_storage::open_core(&paths.data, &key, Box::new(doubting.clone()))
            .expect("opened");
        let suspended = Arc::new(AtomicBool::new(true));
        let on: Arc<dyn Clocks> = Arc::<SetClocks>::clone(clocks);
        let keeper = Keeper::resume(store, on, Arc::default(), Arc::clone(&suspended), spool)
            .expect("resumed");
        assert!(!suspended.load(Ordering::SeqCst));
        (keeper, doubting, suspended)
    }
}

/// The disk of a [`Keeper`], which the test fills.
pub(crate) struct Disk(Doubting);

impl Disk {
    pub(crate) fn fill(&self, is_full: bool) {
        self.0.is_full.store(is_full, Ordering::SeqCst);
    }
}

pub(in crate::core_db) fn keeper_on_a_disk(label: &str, clocks: &Arc<SetClocks>) -> (Keeper, Disk) {
    let (keeper, seal, _) = Doubting::keeper(label, clocks);
    (keeper, Disk(seal))
}

/// Review I1: a delay whose clocks come to disagree counts as suspended although it cannot be written.
/// The wall clock moved by less than a jump: most of the difference is from the time the Core was stopped.
#[test]
fn a_disagreement_that_cannot_be_written_suspends() {
    let clocks = Arc::new(SetClocks::at(noon()));
    let (mut keeper, seal, suspended) = Doubting::keeper("core-disagree-full", &clocks);
    let change = StartDeadline::AdultVeto {
        change: ella(),
        by: ella(),
    };
    keeper.start_deadline(change).expect("started");
    clocks.restart_after(vilicus_types::DELAY_DISAGREEMENT_THRESHOLD - Duration::from_secs(1));
    let row = keeper
        .store
        .transaction(|tables| tables.clock())
        .expect("read");
    keeper.time = Timekeeper::resume(row, clocks.read(), 0);
    keeper.turn(false);
    assert!(!suspended.load(Ordering::SeqCst), "within the threshold");
    clocks.move_wall(2_000);
    seal.is_full.store(true, Ordering::SeqCst);
    keeper.turn(false);
    assert!(keeper.is_failing);
    assert!(suspended.load(Ordering::SeqCst));
}

/// Review I3: a second doubt that appears before an acknowledgement is told, not erased by it. The clock it
/// left was shown to nobody (Story 5.6, review L2), so nothing is acknowledged before it is.
#[test]
fn a_doubt_just_before_an_acknowledgement_is_told() {
    let core = Core::new("core-second-doubt", BesideNewCoreDb::NewWrappers);
    core.veto();
    core.clocks.move_wall(HOUR_MILLIS);
    core.db.tick();
    let shown = core.wait(core.db.clock_state()).expect("read");
    let id = shown.suspension.expect("it lasts").id;
    core.clocks.move_wall(HOUR_MILLIS);
    let by = Acknowledger::InstanceAdmin;
    let refused = core.wait(
        core.db
            .acknowledge_suspension(id, shown.last_doubt, by, owed(1)),
    );
    assert!(
        matches!(refused, Err(CoreDbError::DoubtedAgain)),
        "{refused:?}"
    );
    assert!(core.db.clock_trust() == ClockTrust::Suspended);
    assert!(
        core.wait(core.db.suspensions()).expect("read")[0]
            .acknowledged
            .is_none()
    );
    let told = Alert::from(AdultsAlert::SecurityDelaysSuspended {
        cause: SuspensionCause::ClockJump,
    });
    let queued = core.queued();
    let times = queued.iter().find(|one| one.alert == told);
    assert_eq!(times.expect("told").times, 2);
    core.acknowledge(id, by).expect("as it is shown now");
    assert!(core.db.clock_trust().is_trusted());
}

/// The CLI asks on a connection of its own each time, so another Core may answer the second one. Neither saw
/// a doubt itself here: the suspension is from before both, and their clocks start from the same moment, as
/// those of the host do for each Core.
#[test]
fn a_state_shown_by_the_core_before_is_not_acknowledged() {
    let core = Core::new("core-shown-before", BesideNewCoreDb::NewWrappers);
    core.veto();
    core.clocks.move_wall(HOUR_MILLIS);
    let again = |core: Core| {
        core.wait(core.db.clock_state()).expect("read");
        core.clocks.restart_after(Duration::from_millis(1));
        core.restart()
    };
    let core = again(core);
    let shown = core.wait(core.db.clock_state()).expect("read");
    let id = shown.suspension.expect("it lasts").id;
    let core = again(core);
    let by = Acknowledger::InstanceAdmin;
    let refused = core.wait(
        core.db
            .acknowledge_suspension(id, shown.last_doubt, by, owed(1)),
    );
    assert!(
        matches!(refused, Err(CoreDbError::DoubtedAgain)),
        "{refused:?}"
    );
    core.acknowledge(id, by).expect("as it is shown now");
}

/// Review M1: a deadline is ended by its id, and those beside it stay.
#[test]
fn a_deadline_is_ended_by_its_id_among_others() {
    let core = Core::new("core-by-id", BesideNewCoreDb::NewWrappers);
    let first = core.veto();
    let window = |member| StartDeadline::UnlockWindow {
        member,
        length: UnlockWindowLength::new(HOUR).expect("in bounds"),
    };
    let ellas = core
        .wait(core.db.start_deadline(window(ella())))
        .expect("started");
    let noes = core
        .wait(core.db.start_deadline(window(noe())))
        .expect("started");
    let cancelled = core.wait(core.db.cancel_deadline(noes)).expect("pending");
    assert_eq!((cancelled.id, cancelled.subject), (noes, noe()));
    let left: Vec<_> = core.deadlines().iter().map(|one| one.id).collect();
    assert_eq!(left, [first, ellas]);
}

/// Review L3: a file found mixed while it is open says nothing of the clocks any more.
#[test]
fn a_file_found_mixed_while_open_is_not_trusted() {
    let clocks = Arc::new(SetClocks::at(noon()));
    let (mut keeper, seal, suspended) = Doubting::keeper("core-mixed", &clocks);
    seal.is_mixed.store(true, Ordering::SeqCst);
    keeper.turn(false);
    assert!(suspended.load(Ordering::SeqCst));
}

/// Review L5: a doubt older than a delay does not hold it, since starting one looks at the clocks first.
#[test]
fn a_delay_is_not_held_by_a_doubt_from_before_it() {
    let core = Core::new("core-doubt-before", BesideNewCoreDb::NewWrappers);
    core.clocks.move_wall(48 * HOUR_MILLIS);
    core.veto();
    core.pass(ADULT_VETO_DELAY - Duration::from_millis(1));
    assert!(!core.deadlines()[0].is_over);
    assert!(core.db.clock_trust().is_trusted());
    core.pass(Duration::from_millis(1));
    assert!(core.deadlines()[0].is_over);
}

/// Review M2: an expiry is over for whoever asks before any turn wrote it, and is settled as such.
#[test]
fn an_expiry_is_over_before_it_is_written() {
    let core = Core::new("core-expiry", BesideNewCoreDb::NewWrappers);
    let window = StartDeadline::UnlockWindow {
        member: ella(),
        length: UnlockWindowLength::new(HOUR).expect("in bounds"),
    };
    let window = core.wait(core.db.start_deadline(window)).expect("started");
    core.clocks.pass(HOUR);
    assert!(core.deadlines()[0].is_over);
    assert!(matches!(
        core.wait(core.db.cancel_deadline(window)),
        Err(CoreDbError::DeadlineOver)
    ));
    core.wait(core.db.settle_deadline(window)).expect("settled");
}

/// A doubt that cannot be written suspends all the same; nothing ends meanwhile, and the next turn
/// that can write records it.
#[test]
fn a_doubt_that_cannot_be_written_suspends() {
    let core = Core::new("core-unwritable", BesideNewCoreDb::NewWrappers);
    core.veto();
    let mut other = store_of(&core.paths);
    other
        .transaction(|_| {
            core.clocks.move_wall(48 * HOUR_MILLIS);
            core.alerts.raise(faulted());
            // It waits for the lock this transaction holds, and gives up.
            let refused = core.wait(core.db.run(|keeper| Ok(keeper.try_turn(false))));
            assert!(refused.expect("ran").is_err());
            assert!(core.db.clock_trust() == ClockTrust::Suspended);
            assert_eq!(core.alerts.raised(), [faulted().into()]);
            Ok::<_, Error>(())
        })
        .expect("released");
    drop(other);
    core.db.tick();
    assert_eq!(core.wait(core.db.suspensions()).expect("read").len(), 1);
    assert_eq!(core.queued().len(), 2);
    assert!(core.alerts.raised().is_empty());
    assert!(!core.deadlines()[0].is_over);
}

/// Second review: a doubt a reading or a cancellation of a deadline is the first to see counts from that
/// moment, not from the next turn.
#[test]
fn a_doubt_seen_by_any_operation_counts_at_once() {
    for reads in [true, false] {
        let core = Core::new("core-doubt-seen", BesideNewCoreDb::NewWrappers);
        let veto = core.veto();
        core.clocks.move_wall(48 * HOUR_MILLIS);
        if reads {
            core.wait(core.db.deadlines()).expect("read");
        } else {
            core.wait(core.db.cancel_deadline(veto)).expect("cancelled");
        }
        assert_eq!(core.db.clock_trust(), ClockTrust::Suspended, "{reads}");
    }
}

/// The alerts raised before `core.db` was open, while it is, and as the Core stops are all in the
/// queue at the next start.
#[test]
fn every_alert_raised_is_in_the_queue_after_a_stop() {
    let paths = new_paths("core-alerts");
    let clocks = SetClocks::at(noon());
    create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &clocks).expect("created");
    let alerts = Arc::new(Alerts::default());
    alerts.raise(faulted());
    let core = Core::on(paths, Arc::new(clocks), alerts);
    assert!(core.alerts.raised().is_empty(), "stored by the opening");
    core.alerts.raise(AdultsAlert::WrappersRefused);
    assert_eq!(core.queued().len(), 2, "the writer was woken");

    let (id, admin) = (core.queued()[0].id, AlertRecipient::InstanceAdmin);
    core.wait(core.db.address_alert(id, vec![admin]))
        .expect("addressed");
    let attempt = core.wait(core.db.begin_delivery(id, admin)).expect("begun");
    assert!(!attempt.may_repeat);
    let core = core.restart();
    assert_eq!(core.queued().len(), 2);
    assert_eq!(
        core.queued()[0].deliveries[0].state,
        AlertDeliveryState::Interrupted
    );
    let attempt = core.wait(core.db.begin_delivery(id, admin)).expect("begun");
    assert!(attempt.may_repeat);
    let delivered = AttemptOutcome::Delivered;
    core.wait(core.db.finish_delivery(id, admin, delivered))
        .expect("ended");
    assert!(matches!(
        core.wait(core.db.finish_delivery(id, admin, delivered)),
        Err(CoreDbError::Delivery(DeliveryRefused::WrongState))
    ));
}

/// Review L6: more alerts than one turn takes are all stored by the stop.
#[test]
fn every_alert_that_waits_is_stored_by_the_stop() {
    let paths = new_paths("core-many-alerts");
    let clocks = Arc::new(SetClocks::at(noon()));
    create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &*clocks).expect("created");
    let alerts = Arc::new(Alerts::default());
    for number in 0..250_u8 {
        let member = Id::new_v7(noon(), [number; 10]).expect("an id");
        let check = crate::alert::MemberKeyCheck::Commitment;
        alerts.raise(AdultsAlert::MemberKeyRefused { member, check });
    }
    let core = Core::on(paths, clocks, alerts).restart();
    assert_eq!(core.queued().len(), 250);
}

/// Review I5: an alert this version does not know, as a later one may have left, keeps the file open and
/// the others in the queue.
#[test]
fn an_alert_of_no_known_kind_refuses_nothing() {
    let core = Core::new("core-unknown-alert", BesideNewCoreDb::NewWrappers);
    core.alerts.raise(faulted());
    core.wait(core.db.read(|tables| {
        let later = vilicus_storage::NewAlert {
            audience: vilicus_types::AlertAudience::EveryAdult,
            kind: "of_a_later_version",
            parameters: "",
            cause: "",
            is_security: true,
        };
        tables.insert_alert(&later, 1, noon())
    }))
    .expect("written");
    let core = core.restart();
    assert_eq!(core.queued().len(), 1);
    assert!(core.db.clock_trust().is_trusted());
}

/// A stop in order saves the uptime to the moment, then nothing more runs.
#[test]
fn a_stop_saves_the_uptime() {
    let core = Core::new("core-stop", BesideNewCoreDb::NewWrappers);
    core.clocks.pass(Duration::from_secs(7));
    core.stop();
    assert!(matches!(
        core.wait(core.db.deadlines()),
        Err(CoreDbError::Closed)
    ));
    let mut store = store_of(&core.paths);
    let clock = store.transaction(|tables| tables.clock()).expect("read");
    let expected = ClockRow {
        uptime: 7_000,
        wall_seen: core.clocks.read().wall,
    };
    assert_eq!(clock, expected);
}

#[test]
fn a_job_that_panics_stops_no_other() {
    let core = Core::new("core-panic", BesideNewCoreDb::NewWrappers);
    let panicked: Result<(), _> = core.wait(core.db.run(|_| panic!("a test")));
    assert!(matches!(panicked, Err(CoreDbError::Panicked)));
    core.veto();
}

/// A queue that stays full refuses an operation, says so, and loses no alert.
#[test]
fn a_busy_writer_refuses_an_operation_and_keeps_every_alert() {
    let mut core = Core::new("core-busy", BesideNewCoreDb::NewWrappers);
    assert_eq!(Opening::new(SMALL).begun_within, HANDLER_TIME_BUDGET);
    core.db.begun_within = Duration::ZERO;
    let (release, released) = channel::<()>();
    let (started, has_started) = channel::<()>();
    let queue = core.db.queue().expect("open");
    let blocking: Job = Box::new(move |_| {
        started.send(()).expect("the test waits");
        // Released by the drop of its sender.
        let _ = released.recv();
    });
    assert!(queue.try_send(blocking).is_ok());
    has_started.recv().expect("it runs");
    for _ in 0..QUEUED_JOBS {
        assert!(queue.try_send(Box::new(|_| {})).is_ok());
    }
    core.alerts.raise(faulted());
    core.db.tick();
    let veto = StartDeadline::AdultVeto {
        change: ella(),
        by: ella(),
    };
    let refused = core.wait(core.db.start_deadline(veto));
    assert!(matches!(refused, Err(CoreDbError::Busy)));
    assert_eq!(core.alerts.raised(), [faulted().into()]);
    drop((release, queue));
    core.stop();
    assert!(core.alerts.raised().is_empty(), "stored");
}

/// Review L6: with room in the queue but a writer that does not get to it, an operation is refused as
/// well, and does not run afterwards; one that was begun is waited for.
#[test]
fn an_operation_that_was_not_begun_in_time_never_runs() {
    let mut core = Core::new("core-not-begun", BesideNewCoreDb::NewWrappers);
    core.db.begun_within = Duration::ZERO;
    let (release, released) = channel::<()>();
    let (started, has_started) = channel::<()>();
    let queue = core.db.queue().expect("open");
    let blocking: Job = Box::new(move |_| {
        started.send(()).expect("the test waits");
        let _ = released.recv();
    });
    assert!(queue.try_send(blocking).is_ok());
    has_started.recv().expect("it runs");
    let veto = StartDeadline::AdultVeto {
        change: ella(),
        by: ella(),
    };
    let refused = core.wait(core.db.start_deadline(veto));
    assert!(matches!(refused, Err(CoreDbError::Busy)));
    drop((release, queue));

    let begun = AtomicBool::new(true);
    let (reply, result) = oneshot::channel();
    let ended = core.wait(async {
        // Runs once this task waits, on the one thread of this runtime.
        tokio::spawn(async move { reply.send(Ok(7)) });
        ended(result, Instant::now(), &begun).await
    });
    assert!(matches!(ended, Ok(7)));
    core.stop();
    let mut store = store_of(&core.paths);
    let kept = store
        .transaction(|tables| tables.deadlines())
        .expect("read");
    assert!(kept.is_empty(), "the refused start did not run");
}

/// AC1: the time zone and the runtime policy, which has a value before anybody set one.
#[test]
fn the_time_zone_and_the_policy_are_kept() {
    let core = Core::new("core-policy", BesideNewCoreDb::NewWrappers);
    assert_eq!(core.wait(core.db.time_zone()).expect("read"), utc());
    let policy = core.wait(core.db.policy()).expect("read");
    let proposed = policy.proposed_unlock_window;
    assert_eq!(proposed.as_duration(), UNLOCK_WINDOW_DEFAULT);

    let paris = TimeZoneName::parse("Europe/Paris").expect("a name");
    let policy = RuntimePolicy {
        proposed_unlock_window: UnlockWindowLength::new(HOUR).expect("in bounds"),
    };
    core.wait(core.db.set_time_zone(paris.clone()))
        .expect("written");
    core.wait(core.db.set_policy(policy)).expect("written");
    let core = core.restart();
    assert_eq!(core.wait(core.db.time_zone()).expect("read"), paris);
    assert_eq!(core.wait(core.db.policy()).expect("read"), policy);
}

/// What a crash at this moment leaves on the disk, opened by the next process on the clocks of `core`.
fn after_a_crash_of(core: &Core, step: usize) -> Core {
    let mut paths = new_paths(&format!("core-crash-{step}"));
    paths.instance_key.clone_from(&core.paths.instance_key);
    for name in ["core.db", "core.db-wal"] {
        fs::copy(core.paths.data.join(name), paths.data.join(name)).expect("copied");
    }
    let clocks = Arc::new(SetClocks::at(core.clocks.read().wall));
    Core::on(paths, clocks, Arc::new(Alerts::default()))
}

/// A crash between each two writes of the Core leaves a file of one moment, with the deadlines, the
/// suspension, the alerts and the counter of the last one, and brings no delay closer to its end.
#[test]
fn a_crash_between_any_two_writes_leaves_the_last_one() {
    let core = Core::new("core-crash", BesideNewCoreDb::NewWrappers);
    let half = ADULT_VETO_DELAY / 2;
    let intended = Mutex::new(None);
    let steps: [&dyn Fn(); 11] = [
        &|| {
            core.veto();
        },
        &|| core.pass(half),
        &|| {
            core.wait(core.db.start_recovery(noe())).expect("started");
        },
        &|| core.alerts.raise(faulted()),
        &|| {
            let next = core.wait(core.db.intend_wrapper_write(0)).expect("next");
            *intended.lock().expect("held") = Some(next);
        },
        &|| {
            let mut next = intended.lock().expect("held").take().expect("intended");
            core.wait(core.db.confirm_wrapper_write(&mut next))
                .expect("confirmed");
        },
        &|| {
            core.clocks.move_wall(48 * HOUR_MILLIS);
            core.db.tick();
        },
        &|| {
            let window = StartDeadline::UnlockWindow {
                member: ella(),
                length: UnlockWindowLength::new(HOUR).expect("in bounds"),
            };
            core.wait(core.db.start_deadline(window)).expect("started");
        },
        &|| {
            let open = core.wait(core.db.suspension()).expect("read");
            let by = Acknowledger::InstanceAdmin;
            core.acknowledge(open.expect("it lasts").id, by)
                .expect("acknowledged");
        },
        &|| core.pass(half - Duration::from_millis(1)),
        &|| {
            let veto = core.deadlines()[0].id;
            core.wait(core.db.cancel_deadline(veto)).expect("cancelled");
        },
    ];
    for (step, write) in steps.iter().enumerate() {
        write();
        let counter = |core: &Core| core.wait(core.db.read(|tables| tables.wrapper_counter()));
        let (deadlines, alerts) = (core.deadlines(), core.queued());
        let next = after_a_crash_of(&core, step);
        assert_eq!(next.deadlines(), deadlines, "{step}");
        assert_eq!(next.queued(), alerts, "{step}");
        assert_eq!(next.db.clock_trust(), core.db.clock_trust(), "{step}");
        assert_eq!(
            counter(&next).expect("read"),
            counter(&core).expect("read"),
            "{step}"
        );
        let is_over = |deadline: &Deadline| deadline.kind.is_security_delay() && deadline.is_over;
        assert!(!deadlines.iter().any(is_over), "{step}");
    }
}

/// D155: the copy of the counter follows each write of `wrappers.db`, and every way the two can
/// differ at an opening has its alert, or its refusal.
#[test]
fn the_wrapper_counter_is_intended_then_confirmed() {
    let core = Core::new("core-counter", BesideNewCoreDb::NewWrappers);
    let copy = || {
        let row = core.wait(core.db.read(|tables| tables.wrapper_counter()));
        row.expect("read").confirmed
    };
    let adults = || -> Vec<Alert> { core.queued().into_iter().map(|one| one.alert).collect() };
    assert_eq!(copy(), Some(0));
    let mut intended = core.wait(core.db.intend_wrapper_write(0)).expect("next");
    assert_eq!(copy(), Some(0), "not before it is confirmed");
    core.wait(core.db.confirm_wrapper_write(&mut intended))
        .expect("confirmed");
    assert_eq!(copy(), Some(1));
    for counter in [0, 2] {
        assert!(matches!(
            core.wait(core.db.intend_wrapper_write(counter)),
            Err(CoreDbError::WrapperCounter)
        ));
    }

    let settle = |counter| settle(&core, counter);
    settle(1).expect("they agree");
    // Written, and the Core ended before it confirmed.
    drop(core.wait(core.db.intend_wrapper_write(1)).expect("next"));
    settle(2).expect("the intended write");
    assert_eq!((copy(), adults()), (Some(2), vec![]));

    drop(core.wait(core.db.intend_wrapper_write(2)).expect("next"));
    settle(2).expect("not written, or put back");
    let mut expected = vec![Alert::from(AdultsAlert::WrapperWriteMissing)];
    assert_eq!((copy(), adults()), (Some(2), expected.clone()));
    settle(2).expect("settled");
    assert_eq!(core.queued()[0].times, 1, "said once");

    settle(9).expect("further than any write known here");
    expected.push(AdultsAlert::CoreDbBehind.into());
    assert_eq!((copy(), adults()), (Some(9), expected.clone()));
    // Story 11.1: `vilicus status` has both, beside the queue.
    let health = core
        .wait(core.db.health(Duration::ZERO, |_| false))
        .expect("read");
    let found = health.counter_findings.iter().map(|one| one.finding);
    let both = [CounterFinding::CoreDbBehind, CounterFinding::WriteMissing];
    assert_eq!(found.collect::<Vec<_>>(), both);

    assert!(matches!(settle(8), Err(CoreDbError::WrapperCounter)));
    assert_eq!((copy(), adults()), (Some(9), expected));
}

/// A cross-check of a `wrappers.db` verified at `counter`, with nothing in between.
fn settle(core: &Core, counter: u64) -> Result<(), CoreDbError> {
    core.wait(async {
        let copy = core.db.wrapper_counter().await?;
        core.db.settle_counter(copy, counter).await
    })
}

/// Second review, N3: what was verified before another write is compared with nothing: it is no older
/// file put back, and that write is not missing, however it ended.
#[test]
fn a_set_verified_before_another_write_is_verified_again() {
    let core = Core::new("core-counter-stale", BesideNewCoreDb::NewWrappers);
    let copy = || core.wait(core.db.wrapper_counter()).expect("read");
    let settled = |copy, counter| core.wait(core.db.settle_counter(copy, counter));
    let read = copy();
    assert_eq!(read.counter(), Some(0));
    let mut write = core.wait(core.db.intend_wrapper_write(0)).expect("next");
    core.wait(core.db.confirm_wrapper_write(&mut write))
        .expect("confirmed");
    assert!(matches!(settled(read, 0), Err(CoreDbError::VerifyAgain)));
    assert_eq!(copy().counter(), Some(1));
    settled(copy(), 1).expect("they agree");

    let read = copy();
    drop(core.wait(core.db.intend_wrapper_write(1)).expect("next"));
    assert!(matches!(settled(read, 1), Err(CoreDbError::VerifyAgain)));
    settled(copy(), 2).expect("it was written");
    assert_eq!(copy().counter(), Some(2));
    assert!(core.queued().is_empty(), "no false alert");
}

/// Second review: a write whose end could not be recorded is still intended, and its end is recorded by
/// the next try.
#[test]
fn a_refused_end_of_a_write_is_tried_again() {
    let core = Core::new("core-counter-again", BesideNewCoreDb::NewWrappers);
    let mut write = core.wait(core.db.intend_wrapper_write(0)).expect("next");
    let mut other = store_of(&core.paths);
    other
        .transaction(|_| {
            // It waits for the lock this transaction holds, and gives up.
            let refused = core.wait(core.db.withdraw_wrapper_write(&mut write));
            assert!(matches!(refused, Err(CoreDbError::Storage(_))));
            Ok::<_, Error>(())
        })
        .expect("released");
    drop(other);
    core.wait(core.db.withdraw_wrapper_write(&mut write))
        .expect("withdrawn");
    // `write` is still held, and keeps nobody waiting once it has ended.
    settle(&core, 0).expect("they agree");
    assert!(core.queued().is_empty(), "no write is missing");
}

/// Review L4: while a write is under way nothing else touches the counter, a refused write leaves no
/// trace, and an intent whose end nobody knows is settled before the next.
#[test]
fn the_steps_of_the_counter_never_overlap() {
    let core = Core::new("core-counter-steps", BesideNewCoreDb::NewWrappers);
    let row = || {
        core.wait(core.db.read(|tables| tables.wrapper_counter()))
            .expect("read")
    };
    let of = |confirmed, intended| WrapperCounterRow {
        confirmed: Some(confirmed),
        intended,
    };

    // A reading and a second write that ask while a write is under way get their turn after it.
    let mut first = core.wait(core.db.intend_wrapper_write(0)).expect("next");
    let copy = core.wait(async {
        let copy = core.db.wrapper_counter();
        tokio::pin!(copy);
        let early = std::future::poll_fn(|context| {
            std::task::Poll::Ready(copy.as_mut().poll(context).is_ready())
        });
        assert!(!early.await, "it waits");
        core.db
            .confirm_wrapper_write(&mut first)
            .await
            .expect("confirmed");
        copy.await.expect("read")
    });
    core.wait(core.db.settle_counter(copy, 1))
        .expect("they agree");
    assert_eq!(row(), of(1, None));
    assert!(core.queued().is_empty(), "no false alert");
    assert!(matches!(
        core.wait(core.db.intend_wrapper_write(0)),
        Err(CoreDbError::WrapperCounter)
    ));

    let mut refused = core.wait(core.db.intend_wrapper_write(1)).expect("next");
    core.wait(core.db.withdraw_wrapper_write(&mut refused))
        .expect("withdrawn");
    settle(&core, 1).expect("they agree");
    assert_eq!(row(), of(1, None));
    assert!(core.queued().is_empty(), "no write is missing");

    drop(core.wait(core.db.intend_wrapper_write(1)).expect("next"));
    assert_eq!(row(), of(1, Some(2)));
    assert!(matches!(
        core.wait(core.db.intend_wrapper_write(1)),
        Err(CoreDbError::WrapperCounter)
    ));
    settle(&core, 2).expect("it was written");
    assert_eq!(row(), of(2, None));

    // A write whose intent is gone from the file confirms nothing.
    let mut stale = core.wait(core.db.intend_wrapper_write(2)).expect("next");
    core.wait(
        core.db
            .read(move |tables| tables.set_wrapper_counter(of(7, None))),
    )
    .expect("written");
    assert!(matches!(
        core.wait(core.db.confirm_wrapper_write(&mut stale)),
        Err(CoreDbError::WrapperCounter)
    ));
    assert_eq!(row(), of(7, None));
}

#[test]
fn a_new_core_db_beside_old_wrappers_says_they_were_not_checked() {
    let core = Core::new("core-replaced", BesideNewCoreDb::ExistingWrappers);
    let copy = || core.wait(core.db.wrapper_counter()).expect("read");
    assert_eq!(copy().counter(), None);
    assert!(matches!(
        core.wait(core.db.intend_wrapper_write(0)),
        Err(CoreDbError::WrapperCounter)
    ));
    settle(&core, 12).expect("settled");
    assert_eq!(
        core.queued()[0].alert,
        AdultsAlert::WrappersUnchecked.into()
    );
    assert_eq!(copy().counter(), Some(12));
}

/// D162: the version is kept over a restart and never lowered; a member it holds none of is told as a
/// `core.db` that was lost.
#[test]
fn the_household_key_version_a_member_confirmed_is_kept() {
    let core = Core::new("core-versions", BesideNewCoreDb::NewWrappers);
    let last = |core: &Core, member| {
        core.wait(core.db.last_confirmed_version(member))
            .expect("read")
    };
    assert_eq!(last(&core, ella()), LastConfirmedVersion::CoreDbLost);
    for version in [3, 2] {
        core.wait(core.db.raise_confirmed_version(ella(), version))
            .expect("written");
    }
    let core = core.restart();
    assert_eq!(last(&core, ella()), LastConfirmedVersion::Known(3));
    assert_eq!(last(&core, noe()), LastConfirmedVersion::CoreDbLost);

    core.wait(core.db.replace_confirmed_version(ella(), 1))
        .expect("written");
    assert_eq!(last(&core, ella()), LastConfirmedVersion::Known(1));
}

/// D162: what is said of `wrappers.db` at the start.
#[test]
fn wrappers_refused_or_missing_at_the_start_are_told() {
    let core = Core::new("core-wrappers", BesideNewCoreDb::NewWrappers);
    let file = core.paths.data.join("wrappers.db");
    let told = |core_db: Option<&CoreDb>| {
        let alerts = Alerts::default();
        core.wait(check_wrappers(&core.paths.data, core_db, &alerts));
        alerts.raised()
    };
    let missing = [Alert::from(AdultsAlert::WrappersMissing)];
    let refused = [Alert::from(AdultsAlert::WrappersRefused)];
    assert!(told(Some(&core.db)).is_empty(), "a new household");

    drop(Wrappers::create(&core.paths.data).expect("created"));
    assert!(told(Some(&core.db)).is_empty());
    let mut intended = core.wait(core.db.intend_wrapper_write(0)).expect("next");
    fs::remove_file(&file).expect("removed");
    assert_eq!(told(Some(&core.db)), missing, "a write was intended");
    core.wait(core.db.confirm_wrapper_write(&mut intended))
        .expect("confirmed");
    assert_eq!(told(Some(&core.db)), missing);
    assert!(told(None).is_empty(), "nothing is known without core.db");
    drop(Wrappers::create(&core.paths.data).expect("created"));
    assert_eq!(
        told(Some(&core.db)),
        refused,
        "an older one, as every unlock"
    );

    fs::write(&file, [0x5a; 4096]).expect("written");
    for core_db in [Some(&core.db), None] {
        assert_eq!(told(core_db), refused);
    }
}

/// Story 11.1: `vilicus status` has the same look whenever it asks.
#[test]
fn how_wrappers_are_is_told_whenever_it_is_asked() {
    let core = Core::new("core-wrappers-now", BesideNewCoreDb::NewWrappers);
    let data = &core.paths.data;
    let file = data.join("wrappers.db");
    let look = |core_db: Option<&CoreDb>| core.wait(wrappers_state(data, core_db));
    let now = |core_db: Option<&CoreDb>| look(core_db).map(|(state, _)| state);
    assert_eq!(now(Some(&core.db)), Some(WrappersState::NoneYet));
    drop(Wrappers::create(data).expect("created"));
    assert_eq!(now(Some(&core.db)), Some(WrappersState::Opens));
    assert_eq!(now(None), None, "nobody knows how old it may be");
    let mut intended = core.wait(core.db.intend_wrapper_write(0)).expect("next");
    let on_its_way = now(Some(&core.db));
    assert_eq!(on_its_way, Some(WrappersState::Opens), "it is not written");
    core.wait(core.db.confirm_wrapper_write(&mut intended))
        .expect("confirmed");
    let (state, why) = look(Some(&core.db)).expect("known");
    assert_eq!(state, WrappersState::Older, "the file has no such write");
    assert!(matches!(
        why,
        Some(KeyError::RolledBack {
            wrappers: 0,
            core: 1
        })
    ));
    fs::remove_file(&file).expect("removed");
    assert_eq!(now(Some(&core.db)), Some(WrappersState::Missing));
    assert_eq!(now(None), None, "nobody knows whether there was one");
    fs::write(&file, [0x5a; 4096]).expect("written");
    assert_eq!(now(Some(&core.db)), Some(WrappersState::Refused));
    fs::remove_file(&file).expect("removed");
    fs::create_dir(&file).expect("made");
    assert_eq!(now(Some(&core.db)), Some(WrappersState::Unreadable));
}

pub(crate) fn end_of_a_log(sequence: u64) -> AuditReceipt {
    AuditReceipt {
        log: ella(),
        position: AuditPosition {
            sequence,
            hash: AuditHash([7; vilicus_proto::audit::AUDIT_HASH_LEN]),
        },
    }
}

/// The place that the audit writer gave goes with the save of everything else. One that has no place in `core.db`,
/// which the socket refuses already, takes nothing with it.
#[test]
fn a_place_that_cannot_be_kept_fails_no_save() {
    let core = Core::new("core-huge-place", BesideNewCoreDb::NewWrappers);
    core.wait(core.db.note_audit_end(end_of_a_log(4), None))
        .expect("kept");
    core.db.audit_end_moved(end_of_a_log(u64::MAX));
    core.alerts.raise(faulted());
    core.pass(crate::deadlines::SAVE_INTERVAL);
    assert_eq!(core.queued().len(), 1);
    assert!(core.db.clock_trust().is_trusted());
    core.db.audit_end_moved(end_of_a_log(u64::MAX));
    core.wait(core.db.entry_recorded(noe())).expect("written");
    let kept = core.wait(core.db.audit_end()).expect("read");
    assert_eq!(kept, Some(end_of_a_log(4)));
    core.db.audit_end_moved(end_of_a_log(5));
    core.pass(crate::deadlines::SAVE_INTERVAL);
    let kept = core.wait(core.db.audit_end()).expect("read");
    assert_eq!(kept, Some(end_of_a_log(5)));
}

fn end_lost(entries_before: u64, entries_now: u64) -> Alert {
    let lost = InstanceAdminAlert::AuditEndLost {
        entries_before,
        entries_now,
    };
    lost.into()
}

impl Core {
    fn lose(&self, before: u64, now: u64) {
        self.wait(self.db.note_audit_end(end_of_a_log(now), Some(before)))
            .expect("kept");
    }

    fn losses(&self) -> Vec<AuditLossRow> {
        self.wait(self.db.show_audit_losses()).expect("read")
    }

    /// The losses of the only kind there is.
    fn loss(&self) -> Option<AuditLossRow> {
        let mut losses = self.losses();
        assert!(losses.len() <= 1, "{losses:?}");
        losses.pop()
    }

    fn acknowledge_losses(&self, marks: &[u64]) -> Result<bool, CoreDbError> {
        self.wait(self.db.acknowledge_audit_losses(marks.to_vec(), owed(1)))
    }

    fn acknowledge_loss(&self, mark: u64) -> Result<bool, CoreDbError> {
        self.acknowledge_losses(&[mark])
    }

    /// Another log takes the entries.
    fn replace_log(&self, log: Id) {
        self.wait(self.db.note_audit_log(log)).expect("kept");
    }

    /// What each alert there is tells, and how many times it was raised.
    fn all_told(&self) -> Vec<(Alert, u32)> {
        let queued = self.queued().into_iter();
        queued.map(|one| (one.alert, one.times)).collect()
    }

    /// What the one alert there is tells, and how many times it was raised.
    fn told_lost(&self) -> (Alert, u32) {
        let queued = self.queued();
        assert_eq!(queued.len(), 1, "{queued:?}");
        (queued[0].alert.clone(), queued[0].times)
    }

    /// The instance admin has every alert there is.
    fn deliver_all(&self) {
        let admin = AlertRecipient::InstanceAdmin;
        for queued in self.queued() {
            self.wait(self.db.address_alert(queued.id, vec![admin]))
                .expect("addressed");
            self.wait(self.db.begin_delivery(queued.id, admin))
                .expect("begun");
            let done = AttemptOutcome::Delivered;
            self.wait(self.db.finish_delivery(queued.id, admin, done))
                .expect("ended");
        }
    }
}

const MOMENT: Duration = Duration::from_millis(1);

/// D178: whether anybody had it or not, the alert of a lost end comes back once in the interval, on its one row,
/// until it is acknowledged.
#[test]
fn a_lost_end_is_told_again_until_it_is_acknowledged() {
    let core = Core::new("core-loss-again", BesideNewCoreDb::NewWrappers);
    core.lose(9, 4);
    assert_eq!(core.told_lost(), (end_lost(9, 4), 1));
    core.deliver_all();
    core.pass(LOSS_TOLD_AGAIN - MOMENT);
    assert_eq!(core.told_lost().1, 1, "a moment is missing");
    for times in 2..=4 {
        core.pass(if times == 2 { MOMENT } else { LOSS_TOLD_AGAIN });
        assert_eq!(core.told_lost(), (end_lost(9, 4), times));
        core.pass(HOUR);
        assert_eq!(core.told_lost().1, times);
        let deliveries = &core.queued()[0].deliveries;
        assert!(deliveries.is_empty(), "to be sent once more");
        core.deliver_all();
    }
    let loss = core.loss().expect("not acknowledged");
    assert_eq!((loss.times, loss.first_seen_at), (1, noon()));
    core.acknowledge_loss(loss.mark).expect("acknowledged");
    assert_eq!(core.loss(), None);
    core.pass(3 * LOSS_TOLD_AGAIN);
    assert_eq!(core.told_lost().1, 4, "no more");
}

/// A Core that starts tells it when it is due and not at each start, however long it was stopped.
#[test]
fn a_lost_end_outlives_the_core_and_is_told_once_in_the_interval_by_its_starts() {
    let mut core = Core::new("core-loss-starts", BesideNewCoreDb::NewWrappers);
    core.lose(9, 4);
    let loss = core.loss();
    for _ in 0..3 {
        core = core.restart();
        assert_eq!(core.told_lost().1, 1);
        assert_eq!(core.loss(), loss);
    }
    for times in 2..=3 {
        core.stop();
        core.clocks.pass(5 * LOSS_TOLD_AGAIN);
        core = Core::on(core.paths, core.clocks, Arc::new(Alerts::default()));
        assert_eq!(core.told_lost(), (end_lost(9, 4), times));
        core = core.restart();
        assert_eq!(core.told_lost().1, times);
    }
    core.acknowledge_loss(loss.expect("kept").mark)
        .expect("the same loss");
    core.clocks.pass(LOSS_TOLD_AGAIN);
    core = core.restart();
    assert_eq!((core.loss(), core.told_lost().1), (None, 3));
}

/// A clock that was years ahead as the loss was told does not silence it for years once it is right.
#[test]
fn a_clock_that_was_wrong_does_not_silence_a_lost_end() {
    let core = Core::new("core-loss-clock", BesideNewCoreDb::NewWrappers);
    let year = 365 * 24 * HOUR_MILLIS;
    core.clocks.move_wall(year);
    core.db.tick();
    core.lose(9, 4);
    let times = || {
        let mut queued = core.queued();
        queued.retain(|queued| queued.alert == end_lost(9, 4));
        queued[0].times
    };
    assert_eq!(times(), 1);
    core.clocks.move_wall(-year);
    core.db.tick();
    assert_eq!(times(), 2);
    core.db.tick();
    assert_eq!(times(), 2);
    core.pass(LOSS_TOLD_AGAIN);
    assert_eq!(times(), 3);
}

/// Story 11.9: whoever puts the clock back each hour, over restarts too, silences neither the reminder of a lost end
/// nor the news of a further one.
#[test]
fn a_clock_that_is_put_back_each_hour_does_not_silence_a_lost_end() {
    let mut core = Core::new("core-loss-put-back", BesideNewCoreDb::NewWrappers);
    core.lose(9, 4);
    let times = |core: &Core| {
        let mut queued = core.queued();
        queued.retain(|queued| queued.alert == end_lost(9, 4));
        queued[0].times
    };
    for hour in 1..=23 {
        core.pass(HOUR);
        core.clocks.move_wall(-HOUR_MILLIS);
        core.db.tick();
        core = core.restart();
        assert_eq!(times(&core), 1, "{hour}");
    }
    core.lose(5, 4);
    assert_eq!(times(&core), 2, "a further one");
    for told in [2, 3] {
        assert_eq!(times(&core), told);
        for _ in 0..24 {
            core.pass(HOUR);
            core.clocks.move_wall(-HOUR_MILLIS);
            core.db.tick();
        }
    }
    assert_eq!(times(&core), 4);
}

/// What is lost after it was shown waits in its place, as a loss of its own that is told at once. Where the Core does
/// not know the two apart, as after a restart, nothing is acknowledged.
#[test]
fn an_acknowledgement_covers_what_was_shown_alone() {
    let core = Core::new("core-loss-more", BesideNewCoreDb::NewWrappers);
    let nothing = core.acknowledge_loss(1);
    assert!(matches!(nothing, Err(CoreDbError::NothingLost)));
    core.lose(500, 3);
    let shown = core.loss().expect("lost");
    core.pass(MOMENT);
    core.lose(9, 8);
    let first_since = core.clocks.read().wall;
    core.pass(MOMENT);
    core.lose(7, 5);
    assert_eq!(core.told_lost(), (end_lost(500, 3), 1));
    assert!(core.acknowledge_loss(shown.mark).expect("as shown"));
    let again = core.acknowledge_loss(shown.mark);
    assert!(matches!(again, Err(CoreDbError::LostAgain)), "once");
    assert_eq!(core.told_lost(), (end_lost(7, 5), 2));
    let since = core.loss().expect("lost since");
    assert_eq!((since.entries_before, since.entries_now), (Some(7), 5));
    assert_eq!((since.times, since.first_seen_at), (2, first_since));
    assert_eq!(since.last_seen_at, core.clocks.read().wall);
    core.lose(4, 3);
    let since = core.loss().expect("lost since");
    assert_eq!((since.times, since.first_seen_at), (3, first_since));

    let core = core.restart();
    assert!(!core.acknowledge_loss(since.mark).expect("nothing since"));
    assert_eq!(core.loss(), None);

    core.lose(6, 5);
    let shown = core.loss().expect("a new one");
    assert_eq!(shown.times, 1);
    let core = core.restart();
    core.lose(5, 4);
    let refused = core.acknowledge_loss(shown.mark);
    assert!(matches!(refused, Err(CoreDbError::LostAgain)));
    assert_eq!(core.loss().map(|loss| loss.times), Some(2));
}

/// The review of D178, R2-2: a writer that loses its end again and again has the alert delivered once an hour at
/// most, and root can end it all the same.
#[test]
fn a_flapping_log_is_told_once_an_hour_and_can_be_acknowledged() {
    let core = Core::new("core-loss-flapping", BesideNewCoreDb::NewWrappers);
    let flap = || (0..20).for_each(|_| core.lose(5, 4));
    flap();
    core.lose(500, 3);
    assert_eq!(core.told_lost(), (end_lost(5, 4), 1));
    core.pass(FURTHER_LOSS_TOLD - MOMENT);
    flap();
    assert_eq!(core.told_lost().1, 1, "a moment is missing");
    core.pass(MOMENT);
    assert_eq!(core.told_lost(), (end_lost(500, 3), 2), "the largest");
    core.pass(LOSS_TOLD_AGAIN - MOMENT);
    assert_eq!(core.told_lost().1, 2, "there was none since");
    core.pass(MOMENT);
    assert_eq!(core.told_lost().1, 3);

    for shown in [41, 20, 20] {
        let loss = core.loss().expect("lost");
        assert_eq!(loss.times, shown);
        flap();
        assert!(core.acknowledge_loss(loss.mark).expect("as shown"));
    }
    core.loss().expect("shown before the others came");
    flap();
    let last = core.loss().expect("lost");
    assert_eq!(last.times, 40);
    assert!(!core.acknowledge_loss(last.mark).expect("as shown"));
    assert_eq!(core.loss(), None);
}

fn replaced(entries_before: Option<u64>, logs: u32) -> Alert {
    let replaced = InstanceAdminAlert::AuditLogReplaced {
        entries_before,
        logs,
    };
    replaced.into()
}

/// The end of the log `log`, with `count` entries.
fn end_of(log: Id, count: u64) -> AuditReceipt {
    AuditReceipt {
        log,
        ..end_of_a_log(count)
    }
}

/// The largest lost end is that of an older copy that grew: how many of its entries are gone is not known (R2-3).
#[test]
fn the_largest_loss_is_the_one_that_is_kept() {
    let core = Core::new("core-loss-largest", BesideNewCoreDb::NewWrappers);
    for (times, (before, now), expected) in [
        (1, (500, 3), (500, 3)),
        (2, (400, 3), (500, 3)),
        (3, (50, 63), (50, 63)),
        (4, (900, 1), (50, 63)),
        (5, (60, 60), (60, 60)),
    ] {
        core.lose(before, now);
        let loss = core.loss().expect("lost");
        assert_eq!((loss.is_replaced, loss.times), (false, times));
        assert_eq!(
            (loss.entries_before, loss.entries_now),
            (Some(expected.0), expected.1)
        );
    }
    assert_eq!(core.told_lost(), (end_lost(500, 3), 1), "one in the hour");
}

/// Of logs that were replaced the largest is kept as well, whether the count of another one is known or not. Two of
/// them are told as two, since root that began one new log explains one.
#[test]
fn the_largest_replaced_log_is_the_one_that_is_kept() {
    let core = Core::new("core-loss-logs", BesideNewCoreDb::NewWrappers);
    core.wait(core.db.note_audit_end(end_of_a_log(9), None))
        .expect("kept");
    for (times, log) in [(1, noe()), (2, ella()), (3, noe())] {
        core.replace_log(log);
        let loss = core.loss().expect("replaced");
        assert_eq!((loss.is_replaced, loss.times), (true, times));
        assert_eq!(loss.entries_before, Some(9));
    }
    let (one, three) = (replaced(Some(9), 1), replaced(Some(9), 3));
    assert_eq!(core.told_lost(), (one.clone(), 1), "one in the hour");
    core.pass(FURTHER_LOSS_TOLD);
    assert_eq!(core.told_lost(), (three.clone(), 2));
    for (alert, is_expected) in [(one, true), (three, false)] {
        let text = alert.to_string();
        assert_eq!(text.contains("what to expect"), is_expected, "{text}");
        for part in [
            "had 9 entries at least",
            "`new-log`",
            "`vilicus audit acknowledge`",
        ] {
            assert!(text.contains(part), "{text}");
        }
    }
}

#[test]
fn a_log_that_was_replaced_is_told_again_until_it_is_acknowledged() {
    let core = Core::new("core-loss-replaced", BesideNewCoreDb::NewWrappers);
    core.wait(core.db.note_audit_end(end_of_a_log(9), None))
        .expect("kept");
    assert_eq!(core.loss(), None, "the first log replaces none");
    core.replace_log(noe());
    for times in 1..=3 {
        assert_eq!(core.told_lost(), (replaced(Some(9), 1), times));
        core.deliver_all();
        core.pass(LOSS_TOLD_AGAIN);
    }
    let mark = core.loss().expect("lost").mark;
    assert!(!core.acknowledge_loss(mark).expect("as shown"));
    core.pass(2 * LOSS_TOLD_AGAIN);
    assert_eq!(core.told_lost().1, 4, "no more");
}

/// The review of D178, R3-1: root begins a new log with the permit and leaves its alert. Three days later the end of
/// that log is cut. That is told as a cut, at once and each day, beside the log that was to be expected.
#[test]
fn a_cut_after_a_new_log_is_told_as_a_cut() {
    let core = Core::new("core-loss-kinds", BesideNewCoreDb::NewWrappers);
    core.wait(core.db.note_audit_end(end_of_a_log(9), None))
        .expect("kept");
    core.replace_log(noe());
    core.pass(3 * LOSS_TOLD_AGAIN);
    let new_log = |times| (replaced(Some(9), 1), times);
    assert_eq!(core.all_told(), [new_log(2)]);
    core.wait(core.db.note_audit_end(end_of(noe(), 5_000), None))
        .expect("kept");
    core.pass(MOMENT);
    let cut_at = core.clocks.read().wall;
    core.wait(core.db.note_audit_end(end_of(noe(), 1), Some(5_000)))
        .expect("kept");
    let cut = |times| (end_lost(5_000, 1), times);
    assert_eq!(core.all_told(), [new_log(2), cut(1)], "at once");
    let losses = core.losses();
    let kinds: Vec<_> = losses
        .iter()
        .map(|row| {
            assert_eq!(row.times, 1);
            (row.is_replaced, row.entries_before, row.first_seen_at)
        })
        .collect();
    let expected = [(false, Some(5_000), cut_at), (true, Some(9), noon())];
    assert_eq!(kinds, expected);

    // Each comes back a day after it was told itself.
    core.pass(LOSS_TOLD_AGAIN - MOMENT);
    assert_eq!(core.all_told(), [new_log(3), cut(1)]);
    core.pass(MOMENT);
    assert_eq!(core.all_told(), [new_log(3), cut(2)]);
}

/// The other way round it is the same: a log is replaced after its end was cut.
#[test]
fn a_new_log_after_a_cut_is_told_at_once() {
    let core = Core::new("core-loss-kinds-back", BesideNewCoreDb::NewWrappers);
    core.lose(9, 4);
    core.replace_log(noe());
    let told = core.all_told();
    assert_eq!(told, [(end_lost(9, 4), 1), (replaced(Some(4), 1), 1)]);
}

/// A log may be replaced and cut before `core.db` can be told of either. Both are noted then, and each is acknowledged
/// for itself.
#[test]
fn a_new_log_and_its_cut_that_are_learned_at_once_are_both_told() {
    let core = Core::new("core-loss-kinds-at-once", BesideNewCoreDb::NewWrappers);
    core.wait(core.db.note_audit_end(end_of_a_log(9), None))
        .expect("kept");
    let replace_and_cut = |log, before, now| {
        core.wait(core.db.note_audit_end(end_of(log, now), Some(before)))
            .expect("kept");
    };
    replace_and_cut(noe(), 7, 3);
    let told = [(replaced(Some(9), 1), 1), (end_lost(7, 3), 1)];
    assert_eq!(core.all_told(), told);
    let shown = core.losses();
    let kinds: Vec<_> = shown
        .iter()
        .map(|row| (row.is_replaced, row.entries_before, row.times))
        .collect();
    assert_eq!(kinds, [(false, Some(7), 1), (true, Some(9), 1)]);

    replace_and_cut(ella(), 6, 2);
    let marks: Vec<_> = shown.iter().map(|row| row.mark).collect();
    assert!(core.acknowledge_losses(&marks).expect("as shown"));
    let since = core.losses();
    let kinds: Vec<_> = since
        .iter()
        .map(|row| (row.is_replaced, row.entries_before, row.times))
        .collect();
    assert_eq!(kinds, [(false, Some(6), 1), (true, Some(3), 1)]);
    assert!(core.acknowledge_loss(since[0].mark).expect("one waits"));
    assert!(!core.acknowledge_loss(since[1].mark).expect("the last one"));
    assert_eq!(core.losses(), []);
}

/// Root acknowledges the kinds it was shown, each up to what it was shown: a kind that came since waits, with a
/// restart in between too, and so does one more of a kind that was shown. A mark that is not known refuses all.
#[test]
fn an_acknowledgement_covers_the_kinds_that_were_shown() {
    let core = Core::new("core-loss-kinds-shown", BesideNewCoreDb::NewWrappers);
    core.lose(9, 4);
    let cut = core.loss().expect("lost").mark;
    core.replace_log(noe());
    assert!(core.acknowledge_loss(cut).expect("as shown"));
    let new_log = core.loss().expect("the other kind waits");
    assert!(new_log.is_replaced);

    let lose = |before, now| {
        let noted = core.db.note_audit_end(end_of(noe(), now), Some(before));
        core.wait(noted).expect("kept");
    };
    lose(8, 7);
    let marks: Vec<_> = core.losses().iter().map(|row| row.mark).collect();
    assert_eq!(marks.len(), 2);
    for refused in [
        vec![],
        vec![marks[0], marks[0]],
        vec![marks[0], marks[1], marks[1] ^ 1],
    ] {
        let refused = core.acknowledge_losses(&refused);
        assert!(
            matches!(refused, Err(CoreDbError::LostAgain)),
            "{refused:?}"
        );
    }
    assert_eq!(core.losses().len(), 2, "nothing was removed");
    lose(6, 5);
    assert!(core.acknowledge_losses(&marks).expect("as shown"));
    let since = core.loss().expect("lost since");
    assert_eq!((since.is_replaced, since.entries_before), (false, Some(6)));

    core.replace_log(ella());
    let core = core.restart();
    assert!(core.acknowledge_loss(since.mark).expect("as shown"));
    let last = core.loss().expect("the other kind waits");
    assert!(last.is_replaced);
    assert!(!core.acknowledge_loss(last.mark).expect("as shown"));
    let nothing = core.acknowledge_loss(last.mark);
    assert!(matches!(nothing, Err(CoreDbError::NothingLost)));
}

/// The acknowledgement and its audit entry are one commit.
#[test]
fn an_acknowledged_loss_owes_its_entry() {
    let core = Core::new("core-loss-entry", BesideNewCoreDb::NewWrappers);
    core.lose(9, 4);
    let owed_now = || core.wait(core.db.owed_entries()).expect("read").0.len();
    let before = owed_now();
    let mark = core.loss().expect("lost").mark;
    assert!(core.acknowledge_loss(mark ^ 1).is_err());
    assert_eq!(owed_now(), before);
    core.acknowledge_loss(mark).expect("acknowledged");
    assert_eq!(owed_now(), before + 1);
}

/// What is over reaches the queue, after the alerts it ends that waited with it.
#[test]
fn what_is_over_is_stored_with_the_alerts() {
    let core = Core::new("core-over", BesideNewCoreDb::NewWrappers);
    core.alerts.raise(InstanceAdminAlert::GatewaySocketMissing);
    core.alerts.end(Over::GatewaySocketMissing);
    core.db.tick();
    let queued = core.queued();
    assert_eq!(queued.len(), 1);
    assert!(queued[0].over_at.is_some());
    assert!(!core.alerts.is_waiting());
}

/// A reminder that cannot be written is not said, and comes once it can be.
#[test]
fn a_reminder_is_in_the_journal_once_it_is_written() {
    const ENTRIES: u64 = 52_377;
    let core = Core::new("core-loss-journal", BesideNewCoreDb::NewWrappers);
    core.lose(ENTRIES, 4);
    let said = || {
        let lines = log::captured::lines();
        let text = format!(
            "not acknowledged yet: alert to the instance admin: the audit log had {ENTRIES} entries"
        );
        lines.iter().filter(|line| line.contains(&text)).count()
    };
    let mut other = store_of(&core.paths);
    other
        .transaction(|_| {
            core.pass(LOSS_TOLD_AGAIN);
            assert!(core.wait(core.db.clock_state()).is_err(), "locked");
            Ok::<_, Error>(())
        })
        .expect("released");
    drop(other);
    assert_eq!(said(), 0);
    core.db.tick();
    assert_eq!(core.told_lost().1, 2);
    assert_eq!(said(), 1);
}

/// The log of the operator has the loss once it is committed, not at each attempt.
#[test]
fn a_lost_end_is_in_the_journal_once_it_is_written() {
    const ENTRIES: u64 = 41_178;
    let core = Core::new("core-lost-journal", BesideNewCoreDb::NewWrappers);
    let note = |lost| core.wait(core.db.note_audit_end(end_of_a_log(4), lost));
    note(None).expect("kept");
    let said = || {
        let lines = log::captured::lines();
        let text = format!("had {ENTRIES} entries");
        lines.iter().filter(|line| line.contains(&text)).count()
    };
    let mut other = store_of(&core.paths);
    other
        .transaction(|_| {
            assert!(note(Some(ENTRIES)).is_err(), "locked");
            Ok::<_, Error>(())
        })
        .expect("released");
    drop(other);
    assert_eq!(said(), 0);
    note(Some(ENTRIES)).expect("written");
    assert_eq!(said(), 1);
}

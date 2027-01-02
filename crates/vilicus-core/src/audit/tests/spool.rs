//! Story 6.3: the trail over its spool, while the writer is away, comes back and leaves again.

use std::fs;
use std::sync::mpsc::channel;
use std::time::Instant;

use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
use vilicus_storage::AUDIT_SPOOL_FILE_NAME;

use super::*;
use crate::alert::{Alert, InstanceAdminAlert, Intruder, SocketName};
use crate::clock::Clocks;
use crate::clock::testing::SetClocks;
use crate::core_db::tests::{SMALL, new_paths, utc};
use crate::core_db::{BesideNewCoreDb, CorePaths, SpoolRefused, SpoolSize, create};
use crate::execution::threads::tests::Joined;
use crate::record::tests::noon;
use crate::record::tests_call::ella;
use crate::recovery::RecoveryRefused;
use crate::sockets::tests::runtime;

const ORDINARY: Standing = Standing::Ordinary;

/// How many entries of what changes nothing wait in a [`SMALL`] spool.
const READS: u64 = 4;

/// A trail with an open `core.db`, to a writer of the test.
pub(super) struct Core {
    pub(super) runtime: Runtime,
    pub(super) paths: CorePaths,
    pub(super) core_db: Arc<Opening>,
    pub(super) writer: Writer,
    pub(super) trail: Trail,
    pub(super) clocks: Arc<SetClocks>,
    alerts: Arc<Alerts>,
    threads: Joined,
}

impl Core {
    pub(super) fn new(label: &str, bounds: Bounds) -> Self {
        let paths = new_paths(label);
        let clocks = SetClocks::at(noon());
        create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &clocks).expect("created");
        Self::on(paths, Writer::new(), bounds)
    }

    pub(super) fn on(paths: CorePaths, writer: Writer, bounds: Bounds) -> Self {
        Self::of_size(paths, writer, bounds, SMALL)
    }

    fn of_size(paths: CorePaths, writer: Writer, bounds: Bounds, size: SpoolSize) -> Self {
        Self::opened_after(paths, writer, bounds, size, |_| ())
    }

    /// Does `meanwhile` between the start of the trail and the opening of `core.db`.
    pub(super) fn opened_after(
        paths: CorePaths,
        writer: Writer,
        bounds: Bounds,
        size: SpoolSize,
        meanwhile: impl FnOnce(&Writer),
    ) -> Self {
        let runtime = runtime();
        let core_db = Arc::new(Opening::patient(size));
        let (trail, alerts) = trail_to(runtime.handle(), &writer, Arc::clone(&core_db), bounds);
        meanwhile(&writer);
        let threads = Joined::new();
        let clocks = Arc::new(SetClocks::at(noon()));
        let on: Arc<dyn Clocks> = Arc::<SetClocks>::clone(&clocks);
        core_db
            .open(&paths, on, &Arc::default(), &threads)
            .expect("opened");
        Self {
            runtime,
            paths,
            core_db,
            threads,
            writer,
            trail,
            clocks,
            alerts,
        }
    }

    /// Ends the Core as a crash of its process would, `core.db` closed or not.
    pub(super) fn end(self) -> (CorePaths, Writer) {
        self.runtime.shutdown_background();
        self.core_db.stop();
        let deadline = tokio::time::Instant::now() + LONG;
        runtime().block_on(self.threads.ended(deadline));
        assert_eq!(self.threads.left(), 0, "it is closed");
        // The lock on the directory goes with the last who has it, a task that the runtime is ending perhaps.
        drop(self.trail);
        until(|| Arc::strong_count(&self.core_db) == 1);
        (self.paths, self.writer)
    }

    pub(super) fn append(&self, number: u8) -> Result<Kept, Unrecorded> {
        self.runtime
            .block_on(self.trail.append(&owed(number), ORDINARY))
    }

    /// The same, which goes on while the test does something else.
    pub(super) fn appending(&self, number: u8) -> JoinHandle<Result<Kept, Unrecorded>> {
        let trail = self.trail.clone();
        let appending = async move { trail.append(&owed(number), ORDINARY).await };
        self.runtime.spawn(appending)
    }

    pub(super) fn ready(&self, tier: Tier, standing: Standing) -> Result<(), Unrecorded> {
        self.runtime.block_on(self.trail.ready(tier, standing))
    }

    /// The writer is away, and the Core knows.
    pub(super) fn lose_the_writer(&self) {
        self.writer.set(Mode::Leaves);
        self.writer.hang_up();
        assert_eq!(self.append(0), Ok(Kept::Spooled));
    }

    /// Returns once the link has nothing to do before the next entry: `core.db` has what the comparison found, which it
    /// may be slow to write.
    pub(super) fn settled(&self) {
        self.writer.wait_compared(0);
        until(|| self.kept().is_some() && self.ready(Tier::HumanOnly, ORDINARY).is_ok());
    }

    /// How many times the instance admin was told of `alert`.
    pub(super) fn told(&self, alert: InstanceAdminAlert) -> u32 {
        self.alerts.times_of(&Alert::from(alert))
    }

    pub(super) fn waiting(&self) -> u64 {
        let core_db = self.core_db.get().expect("open");
        let state = self.runtime.block_on(core_db.spool_state());
        state.expect("a spool").waiting
    }
}

pub(super) fn until(condition: impl Fn() -> bool) {
    let deadline = Instant::now() + LONG;
    while !condition() {
        assert!(Instant::now() < deadline, "it never came true");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Story 10.1, AC4: a refusal has its entry also while the writer is away, and whoever asked for it hears so: the hour
/// in which the next ones have none begins there.
#[test]
fn a_refused_intruder_waits_in_the_spool() {
    let core = Core::new("trail-intruder", SPOOLING);
    core.lose_the_writer();
    let before = core.waiting();
    let (tell, told) = channel();
    let ended = move |is_kept| tell.send(is_kept).expect("heard");
    core.trail
        .intruder_refused(&SocketName::Admin, Intruder::NotRoot, ended);
    assert_eq!(told.recv_timeout(LONG), Ok(true));
    assert_eq!(core.waiting(), before + 1);
    core.writer.set(Mode::Records);
    core.writer.wait_for(2);
    let entries = core.writer.entries();
    assert_eq!(entries[1].action.to_string(), "socket.connect");
}

/// The log has the entries `numbers`, in that order and no other, and nothing more comes.
fn assert_recorded(writer: &Writer, numbers: impl IntoIterator<Item = u8>) {
    let expected: Vec<_> = numbers
        .into_iter()
        .map(|number| owed(number).entry().clone())
        .collect();
    writer.wait_for(expected.len());
    std::thread::sleep(Duration::from_millis(60));
    let entries = writer.entries();
    let ids = |entries: &[AuditEntry]| entries.iter().map(|entry| entry.id).collect::<Vec<_>>();
    assert_eq!(ids(&entries), ids(&expected));
    assert_eq!(entries, expected);
}

/// AC1: a writer that stops in the middle of a run has every entry once it is back, in the order they were
/// made, those that waited before any new one.
#[test]
fn what_waited_is_recorded_first_and_in_order() {
    let core = Core::new("trail-order", PATIENT);
    assert_eq!(core.append(1), Ok(Kept::InLog));
    core.writer.set(Mode::Leaves);
    core.writer.hang_up();
    for number in 2..=4 {
        // The first one waits for the writer as long as the test lets it.
        if number == 2 {
            let trail = core.trail.clone();
            let appending = core
                .runtime
                .spawn(async move { trail.append(&owed(2), ORDINARY).await });
            std::thread::sleep(Duration::from_millis(50));
            core.writer.set(Mode::Refuses(AuditError::NotRecorded));
            let kept = core.runtime.block_on(appending).expect("ran");
            assert_eq!(kept, Ok(Kept::Spooled));
        } else {
            assert_eq!(core.append(number), Ok(Kept::Spooled));
        }
    }
    // The writer is back and has not answered yet: a new entry goes behind those that wait.
    let sent = core.writer.sent();
    core.writer.set(Mode::Holds);
    core.writer.wait_sent(sent + 1);
    let trail = core.trail.clone();
    let late = core
        .runtime
        .spawn(async move { trail.append(&owed(5), ORDINARY).await });
    std::thread::sleep(Duration::from_millis(50));
    core.writer.set(Mode::Records);
    core.runtime.block_on(late).expect("ran").expect("kept");
    until(|| core.waiting() == 0);
    core.append(6).expect("kept");
    assert_recorded(&core.writer, 1..=6);
    until(|| core.ready(Tier::HumanOnly, ORDINARY).is_ok());
    assert_eq!(core.append(7), Ok(Kept::InLog));
    assert_eq!(core.told(InstanceAdminAlert::AuditWriterAway), 1);
}

/// AC1: what waited when the Core ended is recorded by the next one, once, whatever moment it ended at:
/// before the entry was sent, after it was recorded without a word, and after it was recorded and answered.
#[test]
fn what_waited_is_recorded_once_through_a_crash() {
    for ends in [Mode::Leaves, Mode::RecordsUnsaid, Mode::Records] {
        let core = Core::new(&format!("trail-crash-{ends:?}").to_lowercase(), SPOOLING);
        core.lose_the_writer();
        for number in 1..=3 {
            assert_eq!(core.append(number), Ok(Kept::Spooled));
        }
        core.writer.set(ends);
        if ends != Mode::Leaves {
            core.writer.wait_for(1);
        }
        let (paths, writer) = core.end();
        writer.set(Mode::Records);
        for _ in 0..2 {
            let core = Core::on(paths.clone(), writer.clone(), PATIENT);
            until(|| core.waiting() == 0);
            core.end();
        }
        assert_recorded(&writer, 0..=3);
    }
}

/// AC5: an entry altered on the disk is not recorded, the others are, and it is given up once.
#[test]
fn an_altered_entry_is_left_out_and_holds_nothing_back() {
    let core = Core::new("trail-altered", SPOOLING);
    core.lose_the_writer();
    for number in 1..=3 {
        core.append(number).expect("spooled");
    }
    let (paths, writer) = core.end();
    let path = paths.data.join(AUDIT_SPOOL_FILE_NAME);
    let mut bytes = fs::read(&path).expect("read");
    // The third slot has the second of these, after that of the lost writer.
    bytes[3 * 2048 + 70] ^= 0x80;
    fs::write(&path, bytes).expect("written");
    writer.set(Mode::Records);
    let core = Core::on(paths, writer, PATIENT);
    until(|| core.waiting() == 0);
    assert_eq!(core.append(4), Ok(Kept::InLog));
    assert_recorded(&core.writer, [0, 1, 3, 4]);
    let core_db = core.core_db.get().expect("open");
    let alerts = core.runtime.block_on(core_db.alerts()).expect("read");
    let altered = Alert::from(InstanceAdminAlert::AuditSpoolAltered);
    let told: Vec<_> = alerts.iter().filter(|one| one.alert == altered).collect();
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].times, 1);
    assert!(altered.is_security());
}

/// An entry that another version of the Core wrote is no altered one: it is given up with an alert that says so.
#[test]
fn an_entry_of_another_version_is_told_as_such() {
    let core = Core::new("trail-version", SPOOLING);
    core.lose_the_writer();
    let core_db = core.core_db.get().expect("open");
    core.runtime.block_on(core_db.spool_of_another_version());
    core.append(2).expect("spooled");
    core.writer.set(Mode::Records);
    until(|| core.waiting() == 0);
    assert_recorded(&core.writer, [0, 2]);
    assert_eq!(core.told(InstanceAdminAlert::AuditEntryRefused), 1);
    let alerts = core.runtime.block_on(core_db.alerts()).expect("read");
    let altered = Alert::from(InstanceAdminAlert::AuditSpoolAltered);
    assert!(alerts.iter().all(|one| one.alert != altered));
}

/// The review of Story 6.3, M2: everything was sent and `core.db` could not be told. Reads begin meanwhile, since
/// the log takes entries, and the places are free once `core.db` is told, which whoever asks next brings about.
#[test]
fn a_spool_that_core_db_was_not_told_of_stops_nothing() {
    let core = Core::new("trail-untold", SPOOLING);
    core.lose_the_writer();
    let core_db = core.core_db.get().expect("open");
    core.runtime.block_on(core_db.leave_untold(true));
    for number in 1..SMALL.entries {
        core.append(u8::try_from(number).expect("small"))
            .expect("room");
    }
    core.writer.set(Mode::Records);
    until(|| core.ready(Tier::HumanOnly, ORDINARY).is_ok());
    let answers = || TIERS.map(|tier| core.ready(tier, ORDINARY));
    assert_eq!(answers(), [Ok(()); 4]);
    core.runtime.block_on(core_db.leave_untold(false));
    assert_eq!(answers(), [Ok(()); 4]);
    core.lose_the_writer();
    assert_eq!(answers()[..2], [Ok(()); 2], "there is room");
}

/// Tells the test below that it is the process whose keys are wiped.
const WIPED: &str = "VILICUS_TEST_WIPED";

/// A Core that stops has no key of the spool any more. What waits is neither read as altered nor passed over, and
/// what the Core still records goes to a writer that is well. The wipe is that of the whole process: it has one of
/// its own.
#[test]
fn a_core_that_stops_leaves_what_waits_and_sends_the_rest() {
    if std::env::var_os(WIPED).is_none() {
        let name = "audit::tests::spool::a_core_that_stops_leaves_what_waits_and_sends_the_rest";
        let ran = std::process::Command::new(std::env::current_exe().expect("this test"))
            .args(["--exact", "--nocapture", name])
            .env(WIPED, "1")
            .output()
            .expect("ran");
        let said = [ran.stdout, ran.stderr].map(|said| String::from_utf8_lossy(&said).into_owned());
        assert!(ran.status.success(), "{said:?}");
        assert!(said[0].contains("1 passed"), "{said:?}");
        return;
    }
    // The spool is not sent meanwhile.
    let bounds = Bounds {
        reconnect: 100 * LONG,
        ..SPOOLING
    };
    let core = Core::new("trail-wiped", bounds);
    core.lose_the_writer();
    for number in 1..=3 {
        core.append(number).expect("spooled");
    }
    // This wipe takes the key of their parameters too, which a stop leaves.
    let last = [4, 5, 6].map(owed);
    core.writer.set(Mode::Records);
    vilicus_crypto::wipe_key_memory_before_abort();
    let core_db = core.core_db.get().expect("open");
    let page = core.runtime.block_on(core_db.spooled());
    assert_eq!(page.err(), Some(SpoolRefused::Over));
    for owed in &last {
        let kept = core.runtime.block_on(core.trail.append(owed, ORDINARY));
        assert_eq!(kept, Ok(Kept::InLog));
    }
    std::thread::sleep(Duration::from_millis(60));
    assert_eq!(core.writer.entries(), last.map(|owed| owed.entry().clone()));
    assert_eq!(core.waiting(), 4, "for the next Core");
    // This process ends with the test: no thread may use the cryptography of a file by then.
    core.end();
}

/// An entry that the writer refuses for good does not keep the next ones waiting.
#[test]
fn an_entry_in_conflict_is_given_up() {
    let core = Core::new("trail-conflict", SPOOLING);
    core.lose_the_writer();
    for number in 1..=2 {
        core.append(number).expect("spooled");
    }
    let mut other = owed(1).entry().clone();
    other.outcome = AuditOutcome::Unknown;
    core.writer.plant(other);
    core.writer.set(Mode::Records);
    until(|| core.waiting() == 0);
    let entries = core.writer.wait_for(3);
    let ids: Vec<_> = entries.iter().map(|entry| entry.id).collect();
    let expected = [1, 0, 2].map(|number| owed(number).entry().id);
    assert_eq!(ids, expected);
    assert_eq!(core.told(InstanceAdminAlert::AuditEntryRefused), 1);
}

/// Every tier, with what is asked of the trail before it begins.
pub(super) const TIERS: [Tier; 4] = [
    Tier::Read,
    Tier::ReversibleWrite,
    Tier::Irreversible,
    Tier::HumanOnly,
];

/// AC3, AC4 and section 17: what may begin, by tier, as the writer leaves, the spool fills, and the writer
/// comes back; and that the emergency set always may.
#[test]
fn what_may_begin_follows_the_tier() {
    let core = Core::new("trail-ready", SPOOLING);
    let answers = || TIERS.map(|tier| core.ready(tier, ORDINARY));
    let emergencies = || {
        for tier in TIERS {
            assert_eq!(core.ready(tier, Standing::Emergency), Ok(()));
        }
    };
    until(|| core.ready(Tier::HumanOnly, ORDINARY).is_ok());
    assert_eq!(answers(), [Ok(()); 4]);
    core.lose_the_writer();
    let away = Err(Unrecorded::Away);
    assert_eq!(answers(), [Ok(()), Ok(()), away, away]);
    emergencies();
    for number in 1..SMALL.entries {
        core.append(u8::try_from(number).expect("small"))
            .expect("room");
    }
    let full = Err(Unrecorded::SpoolFull);
    for _ in 0..2 {
        assert_eq!(answers(), [full, full, away, away]);
        assert_eq!(core.append(20), Err(Unrecorded::SpoolFull));
    }
    emergencies();
    assert_eq!(core.told(InstanceAdminAlert::AuditSpoolFull), 1, "once");
    // Back, with its first entry not recorded yet.
    let sent = core.writer.sent();
    core.writer.set(Mode::Holds);
    core.writer.wait_sent(sent + 1);
    core.writer.set(Mode::Records);
    until(|| core.ready(Tier::HumanOnly, ORDINARY).is_ok());
    assert_eq!(core.waiting(), 0, "nothing waits before it");
    assert_eq!(answers(), [Ok(()); 4]);
    // Full another time, which is told again.
    core.lose_the_writer();
    for number in 1..SMALL.entries {
        core.append(u8::try_from(number).expect("small"))
            .expect("room");
    }
    assert_eq!(answers()[..2], [full; 2]);
    assert_eq!(core.told(InstanceAdminAlert::AuditSpoolFull), 2);
    for refused in [
        Unrecorded::Away,
        Unrecorded::SpoolFull,
        Unrecorded::CatchingUp,
    ] {
        assert_eq!(refused.retry_class(), RetryClass::Retryable);
    }
}

/// Nobody waits for the entries of the spool while a slow writer takes them: many who ask at once are all answered
/// between a few of them, with a spool that has room and with a full one, and an unlock has its place there.
#[test]
fn a_long_replay_holds_nobody_up() {
    const ASKED: u8 = 16;
    for is_full in [false, true] {
        let paths = new_paths(&format!("trail-replay-{is_full}"));
        let clocks = SetClocks::at(noon());
        create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &clocks).expect("created");
        let waiting = 100;
        let size = SpoolSize {
            entries: if is_full { waiting } else { 2 * waiting },
            reserve: 2,
        };
        // Longer than it takes to ask.
        let slow = Duration::from_secs(2);
        let core = Core::of_size(paths, Writer::new(), PATIENT, size);
        core.writer.set(Mode::Refuses(AuditError::NotRecorded));
        for number in 0..waiting {
            let kept = core.append(u8::try_from(number).expect("small"));
            assert_eq!(kept, Ok(Kept::Spooled));
        }
        let sent = core.writer.sent();
        core.writer.set(Mode::Slow(slow));
        core.writer.wait_sent(sent + 1);
        let asked: Vec<_> = (0..ASKED)
            .map(|number| {
                let trail = core.trail.clone();
                let entry = owed(200 + number);
                core.runtime
                    .spawn(async move { trail.append(&entry, ORDINARY).await })
            })
            .collect();
        let kept = core
            .runtime
            .block_on(core.trail.record(Event::Authentication {
                member: Some(ella()),
                how: Authentication::Unlock,
                outcome: AuditOutcome::Done,
            }));
        assert_eq!(kept, Ok(Kept::Spooled));
        let mut kept = 0;
        for appending in asked {
            match core.runtime.block_on(appending).expect("ran") {
                Ok(Kept::Spooled) => kept += 1,
                // Some find the room of the entries that were recorded meanwhile.
                Err(Unrecorded::SpoolFull) if is_full => {}
                other => panic!("{is_full}: {other:?}"),
            }
        }
        let taken = core.writer.sent() - sent;
        assert!(taken < usize::from(ASKED / 2), "{taken} went before them");
        // One that comes after them, while the round that follows so many is under way.
        std::thread::sleep(Duration::from_millis(100));
        match core.append(250) {
            Ok(Kept::Spooled) => kept += 1,
            Err(Unrecorded::SpoolFull) if is_full => {}
            other => panic!("{is_full}: {other:?}"),
        }
        assert!(core.waiting() > 0, "the replay goes on");
        core.writer.set(Mode::Records);
        until(|| core.waiting() == 0);
        assert_eq!(core.writer.entries().len(), waiting as usize + 1 + kept);
    }
}

/// Clients that ask again as soon as they are answered leave no moment at which nothing is asked: with several,
/// the request of one waits while another is answered. The writer is found all the same once it is back, what
/// waited goes first and in order, and they are answered throughout, with room in the spool and with none.
#[test]
fn a_client_that_never_pauses_does_not_keep_the_replay_from_going_on() {
    const WAITING: u8 = 40;
    const CLIENTS: usize = 8;
    for is_full in [false, true] {
        let paths = new_paths(&format!("trail-no-pause-{is_full}"));
        let clocks = SetClocks::at(noon());
        create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &clocks).expect("created");
        let size = SpoolSize {
            entries: if is_full { WAITING.into() } else { 2_000 },
            reserve: 2,
        };
        let core = Core::of_size(paths, Writer::new(), SPOOLING, size);
        core.lose_the_writer();
        for number in 1..WAITING {
            core.append(number).expect("room");
        }
        let (tell, told) = channel();
        let ask = |client: usize| {
            let (trail, tell) = (core.trail.clone(), tell.clone());
            async move {
                loop {
                    // Half of them as a client that retries at once, whose refusals have their entries too.
                    // The answers of these need nothing of the disk, and can all come at one moment.
                    if client.is_multiple_of(2) {
                        let _ = trail.ready(Tier::ReversibleWrite, ORDINARY).await;
                    }
                    let kept = trail.append(&owed(200), ORDINARY).await;
                    if tell.send(kept).is_err() || kept == Ok(Kept::InLog) {
                        return;
                    }
                }
            }
        };
        let clients: Vec<_> = (0..CLIENTS)
            .map(|client| core.runtime.spawn(ask(client)))
            .collect();
        // They have asked several times, and go on.
        for _ in 0..5 * CLIENTS {
            let kept = told.recv_timeout(LONG).expect("answered");
            assert_eq!(kept.is_ok(), !is_full, "{kept:?}");
        }
        core.writer.set(Mode::Records);
        // That a client has an entry in the log itself says that nothing waits any more.
        for client in clients {
            let ran = async { tokio::time::timeout(LONG, client).await };
            core.runtime.block_on(ran).expect("in time").expect("ran");
        }
        for kept in told.try_iter() {
            let is_refused = is_full && kept == Err(Unrecorded::SpoolFull);
            assert!(kept.is_ok() || is_refused, "{kept:?}");
        }
        assert_recorded(&core.writer, (0..WAITING).chain([200]));
    }
}

/// Clients that do nothing but write, without a pause, add an entry to the spool each time they are answered.
/// It empties all the same, in about as many entries as it held.
#[test]
fn a_backlog_empties_faster_than_writes_add_to_it() {
    const WAITING: u8 = 100;
    let paths = new_paths("trail-writes-only");
    let clocks = SetClocks::at(noon());
    create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &clocks).expect("created");
    let size = SpoolSize {
        entries: 2_000,
        reserve: 2,
    };
    let core = Core::of_size(paths, Writer::new(), SPOOLING, size);
    core.lose_the_writer();
    for number in 1..WAITING {
        core.append(number).expect("room");
    }
    let clients: Vec<_> = (0..8)
        .map(|_| {
            let trail = core.trail.clone();
            core.runtime.spawn(async move {
                let mut added = 0;
                while trail.append(&owed(200), ORDINARY).await.expect("kept") == Kept::Spooled {
                    added += 1;
                }
                added
            })
        })
        .collect();
    core.writer.set(Mode::Records);
    let added = clients.into_iter().map(|client| {
        let ran = async { tokio::time::timeout(LONG, client).await };
        core.runtime.block_on(ran).expect("in time").expect("ran")
    });
    let added: u32 = added.sum();
    assert!(added < 3 * u32::from(WAITING), "{added} were added");
    assert_recorded(&core.writer, (0..WAITING).chain([200]));
}

/// A writer that takes connections and does not greet holds up nobody who does not need it, however long the
/// Core waits for its word.
#[test]
fn a_connection_that_is_being_made_holds_nobody_up() {
    let core = Core::new("trail-no-greeting", PATIENT);
    core.writer.set(Mode::Refuses(AuditError::NotRecorded));
    assert_eq!(core.append(0), Ok(Kept::Spooled));
    let (_, taken) = core.writer.connections();
    core.writer.set(Mode::NeverGreets);
    core.writer.hang_up();
    until(|| core.writer.connections().1 > taken);
    let begun = Instant::now();
    for number in 1..=4 {
        assert_eq!(core.append(number), Ok(Kept::Spooled));
        assert_eq!(core.ready(Tier::ReversibleWrite, ORDINARY), Ok(()));
    }
    assert!(
        begun.elapsed() < PATIENT.append / 2,
        "{:?}",
        begun.elapsed()
    );
}

/// While the writer records what waited, a new action that needs the log waits for that.
#[test]
fn what_needs_the_log_waits_for_what_waited() {
    let core = Core::new("trail-catching-up", PATIENT);
    core.writer.set(Mode::Refuses(AuditError::NotRecorded));
    for number in 0..4 {
        assert_eq!(core.append(number), Ok(Kept::Spooled));
    }
    // It takes the first ones, and is asked while it has the last.
    core.writer.set(Mode::RecordsUpTo(2));
    core.writer.wait_for(2);
    let trail = core.trail.clone();
    let asked = core
        .runtime
        .spawn(async move { trail.ready(Tier::HumanOnly, ORDINARY).await });
    std::thread::sleep(Duration::from_millis(30));
    core.writer.set(Mode::RecordsUpTo(3));
    let refused = core.runtime.block_on(asked).expect("ran");
    assert_eq!(refused, Err(Unrecorded::CatchingUp));
    core.writer.set(Mode::Records);
    until(|| core.ready(Tier::HumanOnly, ORDINARY).is_ok());
    assert_recorded(&core.writer, 0..4);
}

/// Nor does an entry that a file has go past those that wait, with a writer that is well.
#[test]
fn an_entry_of_a_file_goes_past_none_that_waits() {
    let core = Core::new("trail-file-order", PATIENT);
    core.writer.set(Mode::Refuses(AuditError::NotRecorded));
    for number in 0..4 {
        assert_eq!(core.append(number), Ok(Kept::Spooled));
    }
    core.writer.set(Mode::RecordsUpTo(2));
    core.writer.wait_for(2);
    let trail = core.trail.clone();
    let asked = core
        .runtime
        .spawn(async move { trail.append_from_file(&owed(9)).await });
    std::thread::sleep(Duration::from_millis(30));
    core.writer.set(Mode::RecordsUpTo(3));
    let refused = core.runtime.block_on(asked).expect("ran");
    assert_eq!(refused, Err(Unrecorded::CatchingUp));
    core.writer.set(Mode::Records);
    assert_recorded(&core.writer, 0..4);
}

/// AC4: with the spool full, each action of the emergency set that exists goes on, and its entry waits in the
/// reserve. A new authentication does not compile here until it says whether it is of the set.
#[test]
fn the_emergency_set_goes_on_with_a_full_spool() {
    for how in Authentication::ALL.iter().copied() {
        let is_emergency = match how {
            Authentication::Unlock
            | Authentication::UnlockAtHost
            | Authentication::Extended
            | Authentication::ExtendedAtHost
            | Authentication::Lock
            | Authentication::WindowEnded
            | Authentication::Login
            | Authentication::Logout
            | Authentication::SessionProof
            | Authentication::DeviceRemoved => true,
            Authentication::Recovery
            | Authentication::StepUp
            | Authentication::PasskeyAdded
            | Authentication::Setup
            | Authentication::AdminRecovery
            | Authentication::PasskeyCheck
            | Authentication::Request
            | Authentication::PairingOpened
            | Authentication::DeviceAdded
            | Authentication::DeviceAddedAtHost
            | Authentication::AuthorizedReenrollment
            | Authentication::ReenrollmentOpened
            | Authentication::Reenrolled
            | Authentication::Enrolled
            | Authentication::EnrolledFromHost
            | Authentication::PassphraseChanged
            | Authentication::EnrollmentOpened
            | Authentication::AuthorizedAddition
            | Authentication::AuthorizedRefusal
            | Authentication::Admitted => false,
        };
        let expected = if is_emergency {
            Standing::Emergency
        } else {
            ORDINARY
        };
        assert_eq!(how.standing(), expected, "{how:?}");
        let core = Core::new(&format!("trail-emergency-{how:?}").to_lowercase(), SPOOLING);
        core.lose_the_writer();
        for number in 1..SMALL.entries {
            core.append(u8::try_from(number).expect("small"))
                .expect("room");
        }
        let full = u64::from(SMALL.entries);
        assert_eq!(core.waiting(), full);
        let act = || {
            core.runtime.block_on(async {
                match how {
                    Authentication::Unlock => core.trail.unlocked(ella(), Ok(())).await.is_ok(),
                    Authentication::Lock => {
                        core.trail.locked(ella()).await;
                        true
                    }
                    Authentication::Recovery => {
                        let attempt = async { panic!("it was begun") };
                        let refused: Result<Result<(), RecoveryRefused>, _> =
                            core.trail.recovered(ella(), attempt).await;
                        assert_eq!(refused.err(), Some(Unrecorded::Away));
                        false
                    }
                    Authentication::UnlockAtHost
                    | Authentication::Extended
                    | Authentication::ExtendedAtHost
                    | Authentication::WindowEnded
                    | Authentication::Login
                    | Authentication::Logout
                    | Authentication::SessionProof
                    | Authentication::DeviceRemoved => {
                        let done = AuditOutcome::Done;
                        core.trail.authenticated(Some(ella()), how, done).await;
                        true
                    }
                    Authentication::StepUp
                    | Authentication::PasskeyAdded
                    | Authentication::Setup
                    | Authentication::AdminRecovery
                    | Authentication::PasskeyCheck
                    | Authentication::Request
                    | Authentication::PairingOpened
                    | Authentication::DeviceAdded
                    | Authentication::DeviceAddedAtHost
                    | Authentication::AuthorizedReenrollment
                    | Authentication::ReenrollmentOpened
                    | Authentication::Reenrolled
                    | Authentication::Enrolled
                    | Authentication::EnrolledFromHost
                    | Authentication::PassphraseChanged
                    | Authentication::EnrollmentOpened
                    | Authentication::AuthorizedAddition
                    | Authentication::AuthorizedRefusal
                    | Authentication::Admitted => core
                        .trail
                        .ready(Tier::HumanOnly, how.standing())
                        .await
                        .is_ok(),
                }
            })
        };
        assert_eq!(act(), is_emergency, "{how:?}");
        assert_eq!(core.waiting(), full + u64::from(is_emergency));
        // An ordinary write is refused meanwhile.
        let write = core.ready(Tier::ReversibleWrite, ORDINARY);
        assert_eq!(write, Err(Unrecorded::SpoolFull));
        assert_eq!(core.told(InstanceAdminAlert::AuditEntryLost), 0);
        // Past the reserve it goes on still, and the instance admin is told of each entry that is lost.
        for _ in 0..SMALL.reserve {
            assert_eq!(act(), is_emergency);
        }
        let lost = u32::from(is_emergency);
        assert_eq!(core.told(InstanceAdminAlert::AuditEntryLost), lost);
        core.writer.set(Mode::Records);
        until(|| core.waiting() == 0);
        let recorded = core.writer.entries();
        let of_the_set = recorded
            .iter()
            .filter(|entry| entry.member == Some(ella()))
            .count();
        let expected = if is_emergency {
            SMALL.reserve as usize
        } else {
            0
        };
        assert_eq!(of_the_set, expected, "{how:?}");
    }
}

/// D176: what the Core records of itself while the writer is away waits with the hash under its key.
#[test]
fn what_waits_has_the_keyed_hash_of_its_parameters() {
    let core = Core::new("trail-spooled-hash", SPOOLING);
    core.lose_the_writer();
    let wrong = Err::<(), _>(UnlockRefused::WrongPassphrase);
    let trail = &core.trail;
    core.runtime.block_on(async {
        trail.unlocked(ella(), wrong).await.expect_err("refused");
        trail.unlocked(ella(), Ok(())).await.expect("unlocked");
        trail.locked(ella()).await;
    });
    assert_eq!(core.waiting(), 4);
    core.writer.set(Mode::Records);
    let entries = core.writer.wait_for(4);
    for entry in &entries[1..] {
        assert_eq!(entry.member, Some(ella()));
        assert_eq!(entry.parameters, hash_of_none(entry.id));
    }
}

/// Wrong passphrases do not take the room of the unlocks.
#[test]
fn a_failed_unlock_does_not_take_the_reserve() {
    let core = Core::new("trail-failed-unlocks", SPOOLING);
    core.lose_the_writer();
    for _ in 0..SMALL.entries + SMALL.reserve + 2 {
        let wrong = Err::<(), _>(UnlockRefused::WrongPassphrase);
        let unlocked = core.runtime.block_on(core.trail.unlocked(ella(), wrong));
        assert!(unlocked.is_err());
    }
    // Nor that of the writes.
    assert_eq!(core.waiting(), READS);
    let room = [Tier::Read, Tier::ReversibleWrite].map(|tier| core.ready(tier, ORDINARY));
    assert_eq!(room, [Err(Unrecorded::SpoolFull), Ok(())]);
    for number in 1..=2 {
        assert_eq!(core.append(number), Ok(Kept::Spooled));
    }
    assert_eq!(core.append(3), Err(Unrecorded::SpoolFull));
    let unlocked = core.runtime.block_on(core.trail.unlocked(ella(), Ok(())));
    assert!(unlocked.is_ok());
    assert_eq!(core.waiting(), u64::from(SMALL.entries) + 1);
    assert_eq!(core.told(InstanceAdminAlert::AuditEntryLost), 0);
    assert_eq!(core.told(InstanceAdminAlert::AuditSpoolFull), 1, "once");
}

/// Reads take no room while the log takes entries: they begin without any. Once it does not, they are refused.
#[test]
fn a_read_needs_no_room_while_the_log_takes_entries() {
    let paths = new_paths("trail-no-room");
    let clocks = SetClocks::at(noon());
    create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &clocks).expect("created");
    let none = SpoolSize {
        entries: 0,
        reserve: 2,
    };
    let core = Core::of_size(paths, Writer::new(), SPOOLING, none);
    until(|| core.ready(Tier::Read, ORDINARY).is_ok());
    assert_eq!(core.append(1), Ok(Kept::InLog));
    core.writer.set(Mode::Leaves);
    core.writer.hang_up();
    let refused = core.ready(Tier::Read, ORDINARY);
    assert_eq!(refused, Err(Unrecorded::SpoolFull));
    core.writer.set(Mode::Records);
    until(|| core.ready(Tier::Read, ORDINARY).is_ok());
}

/// An entry that a file has goes past none that waits, takes no room of the spool, and is not taken for
/// recorded.
#[test]
fn an_entry_that_a_file_has_waits_there() {
    let core = Core::new("trail-from-file", SPOOLING);
    core.lose_the_writer();
    let sent_again = || {
        let entry = owed(9);
        core.runtime.block_on(core.trail.append_from_file(&entry))
    };
    assert_eq!(sent_again(), Err(Unrecorded::Away));
    assert_eq!(core.waiting(), 1);
    core.writer.set(Mode::Records);
    until(|| core.waiting() == 0);
    until(|| sent_again().is_ok());
    assert_recorded(&core.writer, [0, 9]);
}

/// A writer that answers each check and ends at each entry: the entry whose answer was lost is the first that
/// waits, so what needs the log begins once, and again only when that entry is recorded. The rest goes on.
#[test]
fn an_entry_whose_answer_was_lost_goes_before_what_needs_the_log() {
    let core = Core::new("spool-lost-answer", SPOOLING);
    core.writer.set(Mode::LeavesAtEntries);
    core.ready(Tier::HumanOnly, Standing::Ordinary)
        .expect("it answers a check");
    assert_eq!(core.append(1), Ok(Kept::Spooled));
    for number in 2..5 {
        let refused = core.ready(Tier::HumanOnly, Standing::Ordinary);
        assert_eq!(refused, Err(Unrecorded::Away));
        core.ready(Tier::ReversibleWrite, Standing::Ordinary)
            .expect("there is room");
        assert_eq!(core.append(number), Ok(Kept::Spooled));
    }
    core.writer.set(Mode::Records);
    until(|| core.ready(Tier::HumanOnly, Standing::Ordinary).is_ok());
    assert_recorded(&core.writer, 1..5);
}

/// The time that runs out on a writer that left is not that of one that hangs: it is tried again soon.
#[test]
fn a_writer_that_left_is_tried_again_soon() {
    let bounds = Bounds {
        append: Duration::from_secs(2),
        // Time enough to have it record before it is tried again.
        reconnect: Duration::from_secs(2),
        owed: 100 * LONG,
        ..PATIENT
    };
    let core = Core::new("spool-left", bounds);
    core.writer.set(Mode::Leaves);
    let asking = core.trail.clone();
    let asked = core
        .runtime
        .spawn(async move { asking.append(&owed(1), Standing::Ordinary).await });
    core.writer.wait_sent(1);
    // One told to be silent before it left would keep the connection.
    until(|| core.writer.connections().0 == 0);
    core.writer.set(Mode::Silent);
    let answer = core.runtime.block_on(asked).expect("ran");
    assert_eq!(answer, Ok(Kept::Spooled));
    core.writer.set(Mode::Records);
    until(|| core.waiting() == 0);
    assert_recorded(&core.writer, 1..2);
}

/// A writer that takes connections and entries and never answers holds up whoever asks once, not at each
/// attempt.
#[test]
fn a_writer_that_hangs_does_not_hold_up_each_entry() {
    let bounds = Bounds {
        owed: 100 * LONG,
        ..SPOOLING
    };
    let core = Core::new("trail-hung", bounds);
    // The entry is what finds it silent, not the comparison.
    core.writer.wait_compared(0);
    until(|| core.ready(Tier::HumanOnly, ORDINARY).is_ok());
    core.writer.set(Mode::Silent);
    assert_eq!(core.append(0), Ok(Kept::Spooled));
    let sent = core.writer.sent();
    for number in 1..=4 {
        assert_eq!(core.append(number), Ok(Kept::Spooled));
        std::thread::sleep(SPOOLING.reconnect);
    }
    assert_eq!(core.writer.sent(), sent, "nobody waited for it again");
    assert_eq!(core.told(InstanceAdminAlert::AuditWriterAway), 1);
}

/// More entries than a slow but healthy writer records in the time that each may wait, behind others that
/// wait in the spool or not: each is kept, once and on the one connection, and nobody is told that
/// the writer is away.
#[test]
fn a_backlog_is_kept_and_is_no_fault_of_the_writer() {
    const EACH: usize = 40;
    let paths = new_paths("trail-backlog");
    let clocks = SetClocks::at(noon());
    create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &clocks).expect("created");
    let size = SpoolSize {
        entries: 200,
        reserve: 2,
    };
    let core = Core::of_size(paths, Writer::new(), SPOOLING, size);
    until(|| core.ready(Tier::HumanOnly, ORDINARY).is_ok());
    let slowly = Mode::Slow(SPOOLING.append / 15);
    let mut expected = 0;
    for is_behind_a_spool in [false, true] {
        let mut outages = 0;
        if is_behind_a_spool {
            core.writer.set(Mode::Refuses(AuditError::NotRecorded));
            for _ in 0..EACH {
                expected += 1;
                let entry = u8::try_from(expected).expect("small");
                assert_eq!(core.append(entry), Ok(Kept::Spooled));
            }
            outages = 1;
        }
        let taken = core.writer.connections().1;
        core.writer.set(slowly);
        let asked: Vec<_> = (0..EACH)
            .map(|_| {
                expected += 1;
                let entry = owed(u8::try_from(expected).expect("small"));
                let trail = core.trail.clone();
                let appending = async move { trail.append(&entry, ORDINARY).await };
                core.runtime.spawn(appending)
            })
            .collect();
        for appending in asked {
            let kept = core.runtime.block_on(appending).expect("ran");
            assert!(kept.is_ok(), "{is_behind_a_spool}: {kept:?}");
        }
        until(|| core.waiting() == 0);
        core.writer.wait_for(expected);
        assert_eq!(core.writer.connections().1, taken, "{is_behind_a_spool}");
        let away = core.told(InstanceAdminAlert::AuditWriterAway);
        assert_eq!(away, outages, "{is_behind_a_spool}");
        core.writer.set(Mode::Records);
    }
    let mut ids: Vec<_> = core
        .writer
        .entries()
        .iter()
        .map(|entry| entry.id.to_bytes())
        .collect();
    assert_eq!(ids.len(), expected, "each once");
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), expected);
}

/// Whoever asks may stop waiting for its turn. The entry has its place all the same, and nobody hears that the
/// writer is away.
#[test]
fn an_entry_nobody_waits_for_any_more_is_kept() {
    const COUNT: u8 = 40;
    let paths = new_paths("trail-late");
    let clocks = SetClocks::at(noon());
    create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &clocks).expect("created");
    let size = SpoolSize {
        entries: 200,
        reserve: 2,
    };
    // Time to begin the first, and for each write to a disk that may be busy.
    let bounds = Bounds {
        append: LONG,
        spool: Duration::from_secs(8),
        whole: Duration::from_secs(9),
        ..PATIENT
    };
    let core = Core::of_size(paths, Writer::new(), bounds, size);
    core.settled();
    let taken = core.writer.connections().1;
    // The first is with the writer until nobody waits for any of them.
    core.writer.set(Mode::Holds);
    let ask = |number| {
        let trail = core.trail.clone();
        let appending = async move { trail.append(&owed(number), ORDINARY).await };
        core.runtime.spawn(appending)
    };
    let mut asked = vec![ask(0)];
    core.writer.wait_sent(1);
    asked.extend((1..COUNT).map(ask));
    for appending in asked {
        let kept = core.runtime.block_on(appending).expect("ran");
        assert_eq!(kept, Err(Unrecorded::Busy));
    }
    // The second goes to the spool at once: it does not hold the writer's time of whoever asks next.
    core.writer.set(Mode::RecordsUpTo(1));
    until(|| core.waiting() == 1);
    core.writer.set(Mode::Records);
    core.writer.wait_for(COUNT.into());
    until(|| core.waiting() == 0);
    assert_eq!(core.writer.entries().len(), usize::from(COUNT));
    assert_eq!(core.writer.connections().1, taken);
    assert_eq!(core.told(InstanceAdminAlert::AuditWriterAway), 0);
}

/// A disk that stalls has the writer record nothing and `core.db` begin nothing. What begins is refused, but for the
/// emergency set, and so is each entry that a file has. The one that was with `core.db` reaches the log once the disk
/// is back; the next ones were taken nowhere, and are for that file to send again.
#[test]
fn an_entry_that_a_stalled_core_db_has_is_recorded_later() {
    let core = Core::new("trail-stalled", SHORT);
    until(|| core.ready(Tier::HumanOnly, ORDINARY).is_ok());
    core.writer.set(Mode::Leaves);
    core.writer.hang_up();
    let core_db = core.core_db.get().expect("open");
    let held = core_db.hold();
    for number in [1, 2] {
        core.append(number).expect_err("on no disk");
    }
    for tier in TIERS {
        core.ready(tier, ORDINARY).expect_err("no place for it");
        assert_eq!(core.ready(tier, Standing::Emergency), Ok(()));
    }
    drop(held);
    core.writer.set(Mode::Records);
    core.writer.wait_for(1);
    until(|| core.ready(Tier::HumanOnly, ORDINARY).is_ok());
    assert_recorded(&core.writer, [1]);
}

/// Without `core.db` there is no spool: a write that can be undone needs the log as well.
#[test]
fn no_core_db_is_no_spool() {
    let (runtime, writer) = (runtime(), Writer::new());
    let (trail, _) = trail_to(runtime.handle(), &writer, Arc::default(), SPOOLING);
    writer.set(Mode::Leaves);
    let ready = runtime.block_on(trail.ready(Tier::ReversibleWrite, ORDINARY));
    assert_eq!(ready, Err(Unrecorded::Away));
    let appended = runtime.block_on(trail.append(&owed(1), ORDINARY));
    assert_eq!(appended, Err(Unrecorded::Away));
}

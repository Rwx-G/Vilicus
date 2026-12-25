//! D173, point 8: entries that no file has, while neither the writer nor `core.db` takes any.

use std::sync::mpsc::{Sender, TryRecvError, channel};

use tokio::task::JoinHandle;
use vilicus_types::{Principal, UtcMillis};

use super::spool::{Core, TIERS, until};
use super::*;
use crate::alert::{Alert, InstanceAdminAlert, Intruder, SocketName};
use crate::audit::held::{HELD, HELD_OF_ONE, Held};
use crate::clock::testing::SetClocks;
use crate::core_db::tests::{SMALL, new_paths, utc};
use crate::core_db::{BesideNewCoreDb, create};
use crate::execution::threads::tests::Joined;
use crate::record::tests::noon;
use crate::sockets::tests::runtime;

const ORDINARY: Standing = Standing::Ordinary;
const HELD_ANSWER: Result<Kept, NotKept> = Err(NotKept {
    why: Unrecorded::Away,
    fate: Fate::Held,
});

fn member(number: usize) -> Id {
    let number = u8::try_from(number).expect("small");
    Id::new_v7(UtcMillis::UNIX_EPOCH, [number; 10]).expect("in range")
}

/// The entry `number` of an action of `member`, as whoever repeats it leaves many.
fn acted(number: usize, member: Id, outcome: AuditOutcome) -> OwedEntry {
    changed(&owed(0), number, |entry| {
        entry.principal = Principal::Member;
        entry.member = Some(member);
        entry.outcome = outcome;
    })
}

fn changed(owed: &OwedEntry, number: usize, change: impl FnOnce(&mut AuditEntry)) -> OwedEntry {
    let mut entry = owed.entry().clone();
    let mut random = [0; 10];
    random[..8].copy_from_slice(&(number as u64).to_be_bytes());
    entry.id = Id::new_v7(noon(), random).expect("in range");
    change(&mut entry);
    let stored = CanonicalBytes::encode(&entry).expect("encoded");
    OwedEntry::from_stored(stored.as_bytes()).expect("an entry")
}

fn refused() -> AuditOutcome {
    AuditOutcome::Refused(ErrorCode::from_static("test.refused"))
}

/// A Core whose writer is away and whose `core.db` answers nothing until what is returned is dropped.
fn stalled(label: &str, bounds: Bounds) -> (Core, Sender<()>) {
    let core = Core::new(label, bounds);
    core.settled();
    core.writer.set(Mode::Leaves);
    core.writer.hang_up();
    let stall = core.core_db.get().expect("open").hold();
    (core, stall)
}

impl Core {
    fn unfiled(&self, owed: &OwedEntry, standing: Standing) -> Result<Kept, NotKept> {
        let appending = self.trail.append_unfiled(owed, standing);
        self.runtime.block_on(appending)
    }

    fn hold(&self, numbers: impl IntoIterator<Item = u8>) {
        for number in numbers {
            assert_eq!(self.unfiled(&owed(number), ORDINARY), HELD_ANSWER);
        }
    }

    fn settle(&self, within: Duration) {
        let trail = self.trail.clone();
        self.runtime
            .block_on(async move { trail.settle(Instant::now() + within).await });
    }

    fn lost(&self) -> u32 {
        self.told(InstanceAdminAlert::AuditEntryLost)
    }
}

/// The log has these entries of [`owed`], in that order, each once.
fn assert_log(writer: &Writer, numbers: impl IntoIterator<Item = u8>) {
    let expected: Vec<_> = numbers
        .into_iter()
        .map(|one| owed(one).entry().id)
        .collect();
    writer.wait_for(expected.len());
    std::thread::sleep(Duration::from_millis(60));
    let ids: Vec<_> = writer.entries().iter().map(|entry| entry.id).collect();
    assert_eq!(ids, expected);
}

fn assert_said(line: &str) {
    let lines = log::captured::lines();
    assert!(lines.iter().any(|said| said.contains(line)), "{line}");
}

/// What `core.db` was late to take, the first one with it, goes to the spool once it answers, once each and in order,
/// and nothing newer goes before: an action that has its entry in a file leaves it there, and what needs a place is
/// not begun.
#[test]
fn what_waits_in_memory_goes_to_the_spool_in_order() {
    let (core, stall) = stalled("held-order", STALLED);
    core.hold(1..=3);
    assert_eq!(core.append(9), Err(Unrecorded::Away), "a file has it");
    core.hold(4..=5);
    for tier in TIERS {
        let ready = core.ready(tier, ORDINARY);
        assert_eq!(ready, Err(Unrecorded::Away));
        assert_eq!(core.ready(tier, Standing::Emergency), Ok(()));
    }
    drop(stall);
    until(|| core.waiting() == 5);
    // A disk that is slow for a moment answers late and has it all the same.
    until(|| core.append(6) == Ok(Kept::Spooled) || core.waiting() == 6);
    assert_eq!(core.waiting(), 6, "each once");
    core.writer.set(Mode::Records);
    assert_log(&core.writer, 1..=6);
    assert_eq!(core.lost(), 0);
}

/// An unlock goes on, and nobody is told that its entry is lost: it is not.
#[test]
fn an_unlock_of_a_stalled_core_has_its_entry() {
    let (core, stall) = stalled("held-unlock", STALLED);
    core.runtime.block_on(async {
        let unlocked = core.trail.unlocked(member(1), Ok(())).await;
        unlocked.expect("unlocked");
        core.trail.locked(member(1)).await;
    });
    drop(stall);
    core.writer.set(Mode::Records);
    let actions = core.writer.wait_for(2);
    let actions = actions.iter().map(|entry| entry.action.to_string());
    assert_eq!(
        actions.collect::<Vec<_>>(),
        ["member.unlock", "member.lock"]
    );
    assert_eq!(core.lost(), 0);
}

/// What became of the entry of an intruder is told once it is known, so that no other one is sent for them while it
/// waits in memory, and that none counts for their hour that was lost.
#[test]
fn what_became_of_an_intruder_in_memory_is_told_at_the_end() {
    let (core, stall) = stalled("held-intruder", STALLED);
    let (tell, told) = channel();
    let ended = move |is_kept| tell.send(is_kept).expect("heard");
    core.trail
        .intruder_refused(&SocketName::Admin, Intruder::NotRoot, ended);
    until(|| core.trail.0.held.count() == 1);
    // Behind it, but for the moment between its count and its place in the channel.
    core.hold([1]);
    assert_eq!(told.try_recv(), Err(TryRecvError::Empty));
    drop(stall);
    core.writer.set(Mode::Records);
    assert_eq!(told.recv_timeout(LONG), Ok(true));
    let entries = core.writer.wait_for(2);
    let of_the_intruder = |entry: &&AuditEntry| entry.action.to_string() == "socket.connect";
    assert_eq!(entries.iter().filter(of_the_intruder).count(), 1);
}

/// One that finds the spool full after the wait is lost, and is told as such.
#[test]
fn an_intruder_that_the_spool_has_no_room_for_is_told_as_lost() {
    let (core, stall) = stalled("held-intruder-full", STALLED);
    core.hold(1..=u8::try_from(SMALL.entries).expect("small"));
    let (tell, told) = channel();
    let ended = move |is_kept| tell.send(is_kept).expect("heard");
    core.trail
        .intruder_refused(&SocketName::Admin, Intruder::NotRoot, ended);
    // Behind it.
    core.hold([100]);
    assert_eq!(told.try_recv(), Err(TryRecvError::Empty));
    drop(stall);
    assert_eq!(told.recv_timeout(LONG), Ok(false));
}

/// How many of these entries a new queue takes.
fn taken(
    held: &mut Held,
    entries: impl IntoIterator<Item = OwedEntry>,
    standing: Standing,
) -> usize {
    let taken = entries
        .into_iter()
        .filter(|one| held.push(one.clone(), standing));
    taken.count()
}

/// Whoever repeats something has a part of the places, and what is refused has one altogether: the rest is for the
/// others, and all of it is bounded.
#[test]
fn one_origin_does_not_take_the_places_of_the_others() {
    let mut held = Held::default();
    let of = |who: usize, outcome: AuditOutcome| {
        (0..HELD).map(move |number| acted(number, member(who), outcome.clone()))
    };
    assert_eq!(taken(&mut held, of(1, refused()), ORDINARY), HELD_OF_ONE);
    assert_eq!(taken(&mut held, of(2, refused()), ORDINARY), HELD_OF_ONE);
    assert_eq!(taken(&mut held, of(3, refused()), ORDINARY), HELD_OF_ONE);
    let refusals = HELD * 4 / 5;
    let left = refusals - 3 * HELD_OF_ONE;
    assert_eq!(taken(&mut held, of(4, refused()), ORDINARY), left);
    assert_eq!(taken(&mut held, of(5, refused()), ORDINARY), 0);
    // What was done still has its places, and an unlock has.
    let done = taken(&mut held, of(5, AuditOutcome::Done), Standing::Emergency);
    assert_eq!(done, HELD - refusals);
    assert_eq!(taken(&mut held, of(6, AuditOutcome::Done), ORDINARY), 0);
    held.pass();
    assert_eq!(taken(&mut held, of(6, AuditOutcome::Done), ORDINARY), 1);
}

/// Whoever tries passphrases gives the names of others: these attempts have one part together, whoever they name, and
/// take none from the members who are in, from an intruder, or from the attempts at something else.
#[test]
fn failed_attempts_share_one_part_whoever_they_name() {
    let attempts = |how: &'static str| {
        (0..HELD).map(move |number| {
            let named = member(number % 200);
            changed(&acted(number, named, refused()), number, |entry| {
                entry.action = ActionName::from_static(how);
            })
        })
    };
    let mut held = Held::default();
    assert_eq!(
        taken(&mut held, attempts("member.unlock"), ORDINARY),
        HELD_OF_ONE
    );
    assert_eq!(
        taken(&mut held, attempts("member.recover"), ORDINARY),
        HELD_OF_ONE
    );
    let intruder = changed(&acted(0, member(0), refused()), 0, |entry| {
        entry.member = None;
        entry.action = ActionName::from_static("socket.connect");
    });
    assert_eq!(taken(&mut held, [intruder], ORDINARY), 1);
    assert_eq!(
        taken(&mut held, [acted(0, member(0), refused())], ORDINARY),
        1
    );
    let unlocked = changed(&acted(0, member(0), AuditOutcome::Done), 0, |entry| {
        entry.action = ActionName::from_static("member.unlock");
    });
    assert_eq!(taken(&mut held, [unlocked], Standing::Emergency), 1);
}

/// The newest is the one that is dropped. The instance admin is told once, however many are, and again when it
/// happens again later; the log says how many.
#[test]
fn a_full_memory_drops_the_newest_and_tells_once() {
    const DROPPED: usize = 23;
    let bounds = Bounds {
        // The queue is empty before that, and nothing else happens then.
        owed: Duration::from_secs(1),
        ..STALLED
    };
    let (core, stall) = stalled("held-full", bounds);
    let entries: Vec<_> = (0..HELD_OF_ONE + DROPPED)
        .map(|number| acted(number, member(1), refused()))
        .collect();
    for (number, entry) in entries.iter().enumerate() {
        let answer = core.unfiled(entry, ORDINARY);
        let fate = if number < HELD_OF_ONE {
            Fate::Held
        } else {
            Fate::GoneAndTold
        };
        let why = Unrecorded::Away;
        assert_eq!(answer, Err(NotKept { why, fate }), "{number}");
    }
    assert_eq!(core.lost(), 1);
    // The spool of the test is too small for them all: the log takes them.
    core.writer.set(Mode::Records);
    drop(stall);
    core.writer.wait_for(1);
    let said = format!("audit: {DROPPED} entries are lost");
    until(|| {
        log::captured::lines()
            .iter()
            .any(|line| line.contains(&said))
    });
    let recorded = core.writer.entries();
    assert!(
        recorded
            .iter()
            .all(|one| *one != *entries[HELD_OF_ONE].entry())
    );
    assert_eq!(core.lost(), 1);

    until(|| core.ready(Tier::HumanOnly, ORDINARY).is_ok());
    core.writer.set(Mode::Leaves);
    core.writer.hang_up();
    let stall = core.core_db.get().expect("open").hold();
    for entry in &entries {
        core.unfiled(entry, ORDINARY).expect_err("on no disk");
    }
    assert_eq!(core.lost(), 2);
    drop(stall);
}

/// Entries that could not even be asked for are lost as well, and told as the others: once while they go on being
/// lost, also when the writer records in between.
#[test]
fn an_entry_that_finds_no_turn_is_told_as_lost() {
    const DROPPED: [usize; 2] = [19, 12];
    let bounds = Bounds {
        append: LONG,
        whole: Duration::from_secs(2),
        spool: Duration::from_millis(100),
        owed: LONG,
        ..PATIENT
    };
    let core = Core::new("held-no-turn", bounds);
    // `core.db` holds the link up for no longer than `spool`.
    until(|| core.ready(Tier::HumanOnly, ORDINARY).is_ok());
    let ask = |number: usize| -> JoinHandle<_> {
        let (trail, entry) = (core.trail.clone(), acted(number, member(1), refused()));
        core.runtime
            .spawn(async move { trail.append_unfiled(&entry, ORDINARY).await })
    };
    for (wave, dropped) in DROPPED.into_iter().enumerate() {
        let sent = core.writer.sent();
        core.writer.set(Mode::Holds);
        let mut asked = vec![ask(1000 * wave)];
        core.writer.wait_sent(sent + 1);
        let others = 1000 * wave + 1..=1000 * wave + QUEUED + dropped;
        asked.extend(others.map(ask));
        for asked in asked {
            let answer = core.runtime.block_on(asked).expect("ran");
            assert_eq!(answer, Err(Unrecorded::Busy.into()));
        }
        assert_eq!(core.lost(), 1);
        core.writer.set(Mode::Records);
        until(|| core.ready(Tier::HumanOnly, ORDINARY).is_ok());
    }
    core.settle(LONG);
    let dropped: usize = DROPPED.iter().sum();
    assert_said(&format!("audit: {dropped} entries are lost"));
}

/// How many were lost is said when that is over, also when nothing is asked any more.
#[test]
fn the_number_of_lost_entries_is_said_while_nothing_is_asked() {
    const LOST: usize = 13;
    let bounds = Bounds {
        owed: Duration::from_secs(1),
        ..PATIENT
    };
    let core = Core::new("held-said", bounds);
    core.settled();
    (0..LOST).for_each(|_| core.trail.0.losses.add());
    // The link sees it as it turns, and is asked nothing after.
    core.ready(Tier::HumanOnly, ORDINARY).expect("well");
    let said = format!("audit: {LOST} entries are lost");
    until(|| {
        log::captured::lines()
            .iter()
            .any(|line| line.contains(&said))
    });
}

/// An unlock whose entry the writer refuses for good has none, and the instance admin is told so.
#[test]
fn an_unlock_that_the_writer_refuses_for_good_is_told() {
    let core = Core::new("held-conflict", PATIENT);
    assert_eq!(core.append(1), Ok(Kept::InLog));
    let mut other = owed(2).entry().clone();
    other.id = owed(1).entry().id;
    let stored = CanonicalBytes::encode(&other).expect("encoded");
    let other = OwedEntry::from_stored(stored.as_bytes()).expect("an entry");
    let answer = core.unfiled(&other, Standing::Emergency);
    let conflict = Unrecorded::Refused(AuditError::Conflict);
    assert_eq!(answer, Err(conflict.into()));
    assert_eq!(core.lost(), 1);
}

/// A spool that is full by the time it answers takes none of them, as it would have: the instance admin is told of
/// each unlock that is lost.
#[test]
fn an_unlock_that_finds_a_full_spool_after_the_wait_is_told() {
    let (core, stall) = stalled("held-full-spool", STALLED);
    let writes = u8::try_from(SMALL.entries).expect("small");
    core.hold(1..=writes);
    let unlocks = SMALL.reserve + 2;
    for number in 0..unlocks {
        let entry = acted(number as usize, member(1), AuditOutcome::Done);
        assert_eq!(core.unfiled(&entry, Standing::Emergency), HELD_ANSWER);
    }
    drop(stall);
    until(|| core.lost() == unlocks - SMALL.reserve);
    assert_eq!(core.waiting(), u64::from(SMALL.entries + SMALL.reserve));
    assert_eq!(core.told(InstanceAdminAlert::AuditSpoolFull), 1);
}

/// Without a spool they wait for the writer, and nothing newer is recorded before them, whether a file has it or not.
/// What needs the log finds that it is back, and begins behind them.
#[test]
fn without_a_spool_the_log_takes_what_waits_first() {
    let (runtime, writer) = (runtime(), Writer::new());
    let bounds = Bounds {
        // They are not tried by themselves meanwhile.
        reconnect: 100 * LONG,
        ..SPOOLING
    };
    let (trail, _) = trail_to(runtime.handle(), &writer, Arc::default(), bounds);
    writer.set(Mode::Leaves);
    let unfiled = |number| runtime.block_on(trail.append_unfiled(&owed(number), ORDINARY));
    assert_eq!(unfiled(1), HELD_ANSWER);
    writer.set(Mode::Records);
    assert_eq!(unfiled(2), HELD_ANSWER);
    let filed = runtime.block_on(trail.append(&owed(9), ORDINARY));
    assert_eq!(filed, Err(Unrecorded::Away));
    let filed = runtime.block_on(trail.append_from_file(&owed(9)));
    assert_eq!(filed, Err(Unrecorded::Away));
    assert!(writer.entries().is_empty());
    let ready = runtime.block_on(trail.ready(Tier::HumanOnly, ORDINARY));
    assert_eq!(ready, Ok(()));
    assert_log(&writer, 1..=2);
}

/// They go to the spool of a `core.db` that opens later, while the writer is still away.
#[test]
fn a_core_db_that_opens_later_takes_what_waits() {
    let paths = new_paths("held-opened-late");
    let clocks = Arc::new(SetClocks::at(noon()));
    create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &*clocks).expect("created");
    let (runtime, writer, threads) = (runtime(), Writer::new(), Joined::new());
    writer.set(Mode::Leaves);
    let core_db = Arc::new(Opening::patient(SMALL));
    let (trail, _) = trail_to(runtime.handle(), &writer, Arc::clone(&core_db), SPOOLING);
    for number in 1..=3 {
        let answer = runtime.block_on(trail.append_unfiled(&owed(number), ORDINARY));
        assert_eq!(answer, HELD_ANSWER);
    }
    core_db
        .open(&paths, clocks, &Arc::default(), &threads)
        .expect("opened");
    let waiting = || {
        let state = core_db.get().expect("open").spool_state();
        runtime.block_on(state).expect("a spool").waiting
    };
    until(|| waiting() == 3);
    writer.set(Mode::Records);
    assert_log(&writer, 1..=3);
    core_db.stop();
}

/// A Core that stops does not wait for `core.db`: the log takes them, in order. The one that `core.db` was late to
/// take is sent again by the next Core, and is in the log once.
#[test]
fn a_core_that_stops_sends_what_waits_to_the_log() {
    let (core, stall) = stalled("held-stop", STALLED);
    core.hold(1..=4);
    core.writer.set(Mode::Records);
    core.settle(LONG);
    let ids: Vec<_> = core.writer.entries().iter().map(|one| one.id).collect();
    assert_eq!(ids, [1, 2, 3, 4].map(|number| owed(number).entry().id));
    drop(stall);
    let (paths, writer) = core.end();
    let core = Core::on(paths, writer, PATIENT);
    until(|| core.waiting() == 0);
    assert_eq!(core.append(5), Ok(Kept::InLog));
    assert_log(&core.writer, 1..=5);
}

/// What was asked before the stop is not in memory yet while the entry before it is seen to, which a file has: the stop
/// waits for it.
#[test]
fn a_core_that_stops_waits_for_what_was_asked_before() {
    let bounds = Bounds {
        spool: Duration::from_secs(2),
        whole: Duration::from_millis(100),
        ..STALLED
    };
    let (core, stall) = stalled("held-stop-asked", bounds);
    let late = core.append(9);
    assert_eq!(late, Err(Unrecorded::Busy), "core.db is waited for");
    let answer = core.unfiled(&owed(1), ORDINARY);
    assert_eq!(answer, Err(Unrecorded::Busy.into()));
    core.writer.set(Mode::Records);
    core.settle(LONG);
    let recorded = core.writer.entries().len();
    assert_eq!(recorded, 1);
    drop(stall);
}

/// A `core.db` that takes the first one after all, while the log takes it from a Core that stops, does not stand for
/// the next one.
#[test]
fn a_core_that_stops_takes_no_entry_for_another() {
    let (core, stall) = stalled("held-stop-late", STALLED);
    core.hold(1..=3);
    let sent = core.writer.sent();
    core.writer.set(Mode::Holds);
    let trail = core.trail.clone();
    let settling = core
        .runtime
        .spawn(async move { trail.settle(Instant::now() + LONG).await });
    core.writer.wait_sent(sent + 1);
    drop(stall);
    // It was the first job there.
    assert_eq!(core.waiting(), 1);
    core.writer.set(Mode::Records);
    core.runtime.block_on(settling).expect("ran");
    assert_log(&core.writer, 1..=3);
}

/// An attempt that runs out of time does not put the next one off beyond the end: the writer may be well by then. The
/// pause is there for a Core that goes on, and is over when the stop comes.
#[test]
fn a_core_that_stops_tries_a_writer_that_was_late_again() {
    let bounds = Bounds {
        owed: 100 * LONG,
        ..STALLED
    };
    for is_late_before in [false, true] {
        let (runtime, writer) = (runtime(), Writer::new());
        writer.serve_in_parallel();
        writer.set(if is_late_before {
            Mode::Holds
        } else {
            Mode::Leaves
        });
        let (trail, _) = trail_to(runtime.handle(), &writer, Arc::default(), bounds);
        let taken = || writer.connections().1;
        for number in 1..=2 {
            let entry = owed(number);
            let holding = trail.append_unfiled(&entry, ORDINARY);
            let answer = runtime.block_on(holding).expect_err("no answer");
            assert_eq!(answer.fate, Fate::Held);
        }
        let settle = async move { trail.settle(Instant::now() + LONG / 4).await };
        let begun = std::time::Instant::now();
        if is_late_before {
            writer.set(Mode::Records);
            runtime.block_on(settle);
        } else {
            let sent = writer.sent();
            writer.set(Mode::Holds);
            let settling = runtime.spawn(settle);
            writer.wait_sent(sent + 1);
            // The next one is made once that attempt is over.
            let before = taken();
            until(|| taken() > before);
            writer.set(Mode::Records);
            runtime.block_on(settling).expect("ran");
        }
        assert!(begun.elapsed() < LONG / 4, "{is_late_before}");
        assert_log(&writer, 1..=2);
    }
}

/// An entry that the writer refuses for good does not keep those behind it.
#[test]
fn an_entry_in_conflict_keeps_nothing_back_in_memory() {
    let (runtime, writer) = (runtime(), Writer::new());
    let mut planted = owed(9).entry().clone();
    planted.id = owed(1).entry().id;
    writer.plant(planted.clone());
    let (trail, alerts) = trail_to(runtime.handle(), &writer, Arc::default(), STALLED);
    writer.set(Mode::Leaves);
    for number in 1..=2 {
        let entry = owed(number);
        let holding = trail.append_unfiled(&entry, Standing::Emergency);
        assert_eq!(runtime.block_on(holding), HELD_ANSWER);
    }
    writer.set(Mode::Records);
    let entries = writer.wait_for(2);
    assert_eq!(entries, [planted, owed(2).entry().clone()]);
    let lost = Alert::from(InstanceAdminAlert::AuditEntryLost);
    assert_eq!(alerts.times_of(&lost), 1);
    let ready = trail.ready(Tier::HumanOnly, ORDINARY);
    assert_eq!(runtime.block_on(ready), Ok(()));
}

/// The number has those that had no turn yet as well.
#[test]
fn a_core_that_stops_counts_what_was_asked_and_had_no_turn() {
    const ASKED: usize = 29;
    let bounds = Bounds {
        append: LONG,
        ..PATIENT
    };
    let core = Core::new("held-left-asked", bounds);
    core.settled();
    core.writer.set(Mode::Holds);
    for number in 0..ASKED {
        let (trail, entry) = (core.trail.clone(), acted(number, member(1), refused()));
        core.runtime
            .spawn(async move { trail.append_unfiled(&entry, ORDINARY).await });
    }
    until(|| core.trail.0.held.count() == ASKED);
    core.settle(Duration::from_millis(300));
    assert_said(&format!("audit: {ASKED} entries that waited in memory"));
}

/// It ends within its time when nothing takes them, and says how many are lost.
#[test]
fn a_core_that_stops_says_how_many_are_left() {
    const LEFT: u8 = 17;
    let (core, stall) = stalled("held-left", STALLED);
    core.hold(1..=LEFT);
    let begun = std::time::Instant::now();
    core.settle(Duration::from_millis(300));
    assert!(begun.elapsed() < LONG / 2, "{:?}", begun.elapsed());
    assert_said(&format!("audit: {LEFT} entries that waited in memory"));
    drop(stall);
}

/// One that waits for nothing ends at once.
#[test]
fn a_core_that_stops_with_nothing_in_memory_does_not_wait() {
    let core = Core::new("held-none", PATIENT);
    until(|| core.ready(Tier::HumanOnly, ORDINARY).is_ok());
    let begun = std::time::Instant::now();
    core.settle(LONG);
    assert!(begun.elapsed() < LONG / 2);
}

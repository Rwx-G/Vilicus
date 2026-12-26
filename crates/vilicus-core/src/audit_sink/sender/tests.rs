//! Story 11.6, AC2, AC4: when a record goes, what it says, and what becomes of a sink that takes none.

use std::sync::atomic::{AtomicU32, Ordering};

use tokio::runtime::Runtime;
use vilicus_proto::audit_sink::SINK_RECORD_MAX;
use vilicus_types::Id;

use super::*;
use crate::audit::tests::{LONG, PATIENT, Writer, owed, trail_to};
use crate::audit::{Standing, Trail};
use crate::clock::testing::SetClocks;
use crate::core_db::tests::{SMALL, new_paths, utc};
use crate::core_db::{BesideNewCoreDb, CorePaths, create, store_of};
use crate::execution::threads::tests::Joined;
use crate::push::tests::private_destination;
use crate::record::tests::noon;
use crate::sockets::tests::{runtime, until};

/// How the sink of a test answers.
#[derive(Clone, Copy)]
enum Answer {
    Says(Option<u16>),
    IsAway,
    /// It never does.
    Hangs,
}

struct State {
    answer: Answer,
    /// What was allowed last; `None` before the first look.
    allowed: Option<Option<Destination>>,
    looks: u32,
    /// What was named as private with it.
    named: Vec<PrivateDestinationRow>,
    /// The same, when the first record came.
    named_at_first: Option<Vec<PrivateDestinationRow>>,
    asked: Vec<(Destination, Vec<u8>)>,
}

/// A sink of the test, and the way to it.
#[derive(Clone)]
struct Sink(Arc<Mutex<State>>);

impl Sink {
    fn new(answer: Answer) -> Self {
        Self(Arc::new(Mutex::new(State {
            answer,
            allowed: None,
            looks: 0,
            named: Vec::new(),
            named_at_first: None,
            asked: Vec::new(),
        })))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("no test panicked")
    }

    fn set(&self, answer: Answer) {
        self.state().answer = answer;
    }

    fn count(&self) -> usize {
        self.state().asked.len()
    }

    /// Waits until the sender looked some more times.
    fn wait_looks(&self) {
        let before = self.state().looks;
        until(|| self.state().looks > before + 4);
    }

    /// Waits until it was sent some more records.
    fn wait_more(&self) {
        let before = self.count();
        until(|| self.count() > before + 3);
    }
}

impl Way for Sink {
    async fn allow(
        &self,
        sink: Option<Destination>,
        named: Option<&[PrivateDestinationRow]>,
    ) -> bool {
        let mut state = self.state();
        state.named = named.map_or_else(|| std::mem::take(&mut state.named), <[_]>::to_vec);
        state.allowed = Some(sink);
        state.looks += 1;
        true
    }

    async fn ask(&self, sink: &Destination, request: &[u8]) -> Result<Option<u16>, Failure> {
        let answer = {
            let mut state = self.state();
            assert_eq!(state.allowed, Some(Some(sink.clone())), "it is allowed");
            if state.asked.is_empty() {
                state.named_at_first = Some(state.named.clone());
            }
            state.asked.push((sink.clone(), request.to_vec()));
            state.answer
        };
        match answer {
            Answer::Says(status) => Ok(status),
            Answer::IsAway => Err(Failure::NoTunnel),
            Answer::Hangs => std::future::pending().await,
        }
    }
}

const TAKES: Answer = Answer::Says(Some(204));

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

const FAST: Pace = Pace {
    look: Duration::from_millis(2),
    every: Duration::from_millis(4),
    again: Duration::from_millis(1),
    told_after: DAY,
};

/// One record and no other.
const ONCE: Pace = Pace {
    every: LONG,
    ..FAST
};

fn sink(host: &str) -> AuditSinkRow {
    AuditSinkRow {
        host: host.to_owned(),
        port: 8443,
        path: "/vilicus".to_owned(),
        set_at: noon(),
        taken: None,
        failing_since: None,
        is_told: false,
    }
}

static NEXT: AtomicU32 = AtomicU32::new(0);

fn files() -> CorePaths {
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let paths = new_paths(&format!("sink-{number}"));
    let clocks = SetClocks::at(noon());
    create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &clocks).expect("created");
    let mut store = store_of(&paths);
    store
        .transaction(|tables| tables.set_audit_sink(&sink("sink.example.org")))
        .expect("stored");
    store.close().expect("closed");
    paths
}

/// A Core with its sender, on files that outlive it.
struct Core {
    runtime: Runtime,
    sender: Arc<Sender<Sink>>,
    core_db: Arc<Opening>,
    trail: Trail,
    clocks: Arc<SetClocks>,
    threads: Joined,
    stop: Stop,
}

impl Core {
    fn start(paths: &CorePaths, to: &Sink, pace: Pace) -> Self {
        let runtime = runtime();
        let writer = Writer::new();
        let core_db = Arc::new(Opening::patient(SMALL));
        let (trail, alerts) = trail_to(runtime.handle(), &writer, Arc::clone(&core_db), PATIENT);
        let threads = Joined::new();
        let clocks = Arc::new(SetClocks::at(noon()));
        core_db
            .open(paths, clocks.clone(), &alerts, &threads)
            .expect("opened");
        let stop = Stop::default();
        let (of_db, of_clocks) = (Arc::clone(&core_db), clocks.clone());
        let sender = Sender::new(to.clone(), of_db, of_clocks, pace, stop.clone());
        let sender = Arc::new(sender);
        runtime.spawn(Arc::clone(&sender).run());
        Self {
            runtime,
            sender,
            core_db,
            trail,
            clocks,
            threads,
            stop,
        }
    }

    fn db(&self) -> &CoreDb {
        self.core_db.get().expect("open")
    }

    fn kept(&self) -> AuditSinkRow {
        let kept = self.runtime.block_on(self.db().audit_sink());
        kept.expect("read").expect("one")
    }

    /// Since when it fails, on the wall clock.
    fn failing_since(&self) -> Option<UtcMillis> {
        self.kept().failing_since.map(|since| since.wall)
    }

    fn change(&self, change: impl FnOnce(&CoreTables<'_>) + Send + 'static) {
        let changed = self.db().transaction(move |tables, _| {
            change(tables);
            Ok(())
        });
        self.runtime.block_on(changed).expect("stored");
    }

    /// The notes of the records that `to` was sent.
    fn notes(&self, to: &Sink) -> Vec<SinkNote> {
        let state = to.state();
        let open = |(_, request): &(Destination, Vec<u8>)| {
            let note = self.db().sink_seal().open(body(request));
            note.expect("it opens")
        };
        state.asked.iter().map(open).collect()
    }

    /// Records an entry, and waits until its place is known as the end: the Core compares the log first.
    fn append(&self, number: u8) -> AuditReceipt {
        let sequence = |end: Option<AuditReceipt>| end.map_or(0, |end| end.position.sequence);
        let before = sequence(self.db().last_audit_end());
        let entry = owed(number);
        let appended = self.trail.append(&entry, Standing::Ordinary);
        self.runtime.block_on(appended).expect("recorded");
        until(|| sequence(self.db().last_audit_end()) > before);
        self.db().last_audit_end().expect("one")
    }

    /// How often the adults were told that the sink takes nothing, and whether that is over.
    fn told(&self) -> Vec<bool> {
        let queued = self.runtime.block_on(self.db().alerts()).expect("read");
        let of_the_sink = queued.into_iter().filter(|one| {
            matches!(
                one.alert,
                Alert::EveryAdult(AdultsAlert::AuditSinkUnreached { .. })
            )
        });
        let of_the_sink = of_the_sink.map(|one| {
            assert_eq!(one.times, 1, "it was raised again");
            one.over_at.is_some()
        });
        of_the_sink.collect()
    }

    /// As a crash of the process.
    fn end(self) {
        self.db().stop();
        self.runtime.shutdown_background();
        let deadline = Instant::now() + LONG;
        runtime().block_on(self.threads.ended(deadline));
        drop((self.sender, self.trail));
        until(|| Arc::strong_count(&self.core_db) == 1);
    }
}

fn body(request: &[u8]) -> &[u8] {
    let end = request.windows(4).position(|four| four == b"\r\n\r\n");
    &request[end.expect("a head") + 4..]
}

/// The times of the architecture document, from one record to the next.
#[test]
fn the_wait_grows_with_the_failures_up_to_the_rhythm() {
    let seconds: Vec<u64> = (0..8).map(|n| Pace::CORE.wait(n).as_secs()).collect();
    assert_eq!(seconds, [900, 30, 60, 120, 240, 480, 900, 900]);
    assert_eq!(Pace::CORE.wait(u32::MAX), Pace::CORE.every);
}

/// AC2: whoever holds the sink sees neither by the times nor by the lengths whether anything was recorded.
#[test]
fn records_go_also_when_nothing_happened_and_look_the_same() {
    let to = Sink::new(TAKES);
    let core = Core::start(&files(), &to, FAST);
    to.wait_more();
    let quiet = to.count();
    let ends: Vec<_> = core.notes(&to).iter().map(|note| note.end).collect();
    let is_empty = |end: &Option<AuditReceipt>| end.is_none_or(|end| end.position.sequence == 0);
    assert!(ends.iter().all(is_empty), "{ends:?}");
    let end = core.append(1);
    until(|| {
        core.notes(&to)
            .last()
            .is_some_and(|note| note.end == Some(end))
    });
    to.set(Answer::Says(Some(503)));
    to.wait_more();
    to.set(TAKES);
    to.wait_more();
    let state = to.state();
    assert!(state.asked.len() > quiet);
    let first = state.asked[0].1.len();
    for (at, request) in &state.asked {
        assert_eq!((at.host.as_str(), at.port), ("sink.example.org", 8443));
        assert_eq!(request.len(), first);
        assert!(body(request).len() <= SINK_RECORD_MAX);
    }
    // Not one is as another, also when the log did not move.
    for (number, (_, request)) in state.asked.iter().enumerate() {
        assert!(state.asked[..number].iter().all(|(_, one)| one != request));
    }
}

/// Every record has an id of its own, and names the last one the sink says it took.
#[test]
fn a_record_names_the_last_one_that_was_taken() {
    let paths = files();
    let to = Sink::new(TAKES);
    let core = Core::start(&paths, &to, FAST);
    to.wait_more();
    to.set(Answer::Says(None));
    // The one on its way may still be taken.
    to.wait_looks();
    let failing = to.count();
    to.wait_more();
    let notes = core.notes(&to);
    assert_eq!(notes[0].taken, None);
    for (before, note) in notes.iter().zip(&notes[1..]).take(2) {
        assert_eq!(note.taken, Some(before.record));
    }
    let last = notes[failing].taken;
    assert!(last.is_some());
    assert!(notes[failing..].iter().all(|note| note.taken == last));
    // And so does the first one of the next Core.
    until(|| core.kept().taken.map(|(record, _)| record) == last);
    core.end();
    let next = Sink::new(TAKES);
    let core = Core::start(&paths, &next, ONCE);
    until(|| next.count() == 1);
    assert_eq!(core.notes(&next)[0].taken, last);
}

/// A sink at home is named private just before it is set: the first record goes with that in force.
#[test]
fn the_first_record_goes_with_what_is_private_by_then() {
    let paths = files();
    let named = private_destination("sink.example.org");
    let mut store = store_of(&paths);
    store
        .transaction(|tables| tables.set_private_destination(&named))
        .expect("stored");
    store.close().expect("closed");
    let to = Sink::new(TAKES);
    let _core = Core::start(&paths, &to, ONCE);
    until(|| to.count() == 1);
    assert_eq!(to.state().named_at_first, Some(vec![named]));
}

/// One goes at once, and none before the next is due.
#[test]
fn no_record_goes_before_it_is_due() {
    let to = Sink::new(TAKES);
    let core = Core::start(&files(), &to, ONCE);
    until(|| to.count() == 1);
    core.append(1);
    to.wait_looks();
    assert_eq!(to.count(), 1);
}

/// The body is the record, and nothing else is told to the sink.
#[test]
fn a_record_goes_with_these_headers_alone() {
    let head = "POST /vilicus HTTP/1.1\r\nHost: sink.example.org:8443\r\nContent-Type: application/cbor\r\n\
                Content-Length: 3\r\nConnection: close\r\n\r\n";
    let request = request(&sink("sink.example.org"), &[1, 2, 3]);
    assert_eq!(request, [head.as_bytes(), &[1, 2, 3]].concat());
}

/// AC4: it is tried again, and every adult is told once when it lasts; that it works again ends it.
#[test]
fn a_sink_that_takes_nothing_for_a_day_is_told_once() {
    for answer in [
        Answer::IsAway,
        Answer::Says(None),
        Answer::Says(Some(500)),
        // Nothing follows it.
        Answer::Says(Some(302)),
    ] {
        let to = Sink::new(answer);
        let core = Core::start(&files(), &to, FAST);
        until(|| to.count() > 0 && core.failing_since() == Some(noon()));
        core.clocks.pass(DAY - Duration::from_millis(1));
        to.wait_more();
        assert!(core.told().is_empty());
        core.clocks.pass(Duration::from_millis(1));
        until(|| core.told() == [false]);
        core.clocks.pass(3 * DAY);
        to.wait_more();
        assert_eq!(core.told(), [false]);
        assert_eq!(core.kept().taken, None);
        to.set(TAKES);
        until(|| core.told() == [true]);
        let kept = core.kept();
        assert_eq!((kept.failing_since, kept.is_told), (None, false));
        assert!(kept.taken.is_some());
    }
}

/// How long it fails is known over a restart: a Core that starts again each day must tell of it too.
#[test]
fn a_failure_is_told_over_a_restart() {
    let paths = files();
    let to = Sink::new(Answer::IsAway);
    let core = Core::start(&paths, &to, FAST);
    until(|| core.kept().failing_since.is_some());
    core.end();
    let core = Core::start(&paths, &to, FAST);
    core.clocks.pass(DAY);
    until(|| core.told() == [false]);
}

/// A clock that was put back makes nobody wait for the time to come again, and tells nothing early.
#[test]
fn a_failure_from_the_future_begins_now() {
    let to = Sink::new(Answer::IsAway);
    let core = Core::start(&files(), &to, FAST);
    until(|| core.kept().failing_since.is_some());
    core.clocks.move_wall(-60_000);
    let now = core.clocks.read().wall;
    until(|| core.failing_since() == Some(now));
    assert!(core.told().is_empty());
}

/// Story 11.9: whoever puts the clock back again and again, each time to before the first failure and over restarts too,
/// does not keep the adults from being told.
#[test]
fn a_clock_that_is_put_back_each_hour_silences_nothing() {
    let paths = files();
    let to = Sink::new(Answer::IsAway);
    let mut core = Core::start(&paths, &to, FAST);
    until(|| core.failing_since().is_some());
    for hour in 1..=24 {
        assert!(core.told().is_empty(), "{hour}");
        core.clocks.pass(DAY / 24);
        // The next one starts on the clock that this one had at its start.
        core.end();
        core = Core::start(&paths, &to, FAST);
        core.clocks.move_wall(-60_000 * hour);
        let now = core.clocks.read().wall;
        until(|| core.failing_since() == Some(now));
    }
    until(|| core.told() == [false]);
}

/// Another sink is sent its first record at once, the one before gets nothing more, and neither does one that was
/// removed. What the last one failed is not told of the next.
#[test]
fn a_sink_that_is_replaced_or_removed_gets_nothing_more() {
    let to = Sink::new(TAKES);
    let core = Core::start(&files(), &to, ONCE);
    until(|| core.kept().taken.is_some());
    core.change(|tables| {
        let other = sink("other.example.org");
        tables.set_audit_sink(&other).expect("set");
    });
    until(|| to.count() == 2);
    assert_eq!(to.state().asked[1].0.host, "other.example.org");
    assert_eq!(core.notes(&to)[1].taken, None, "nothing of the other one");
    core.change(|tables| {
        tables.remove_audit_sink().expect("removed");
    });
    until(|| to.state().allowed == Some(None));
    to.wait_looks();
    assert_eq!(to.count(), 2);
}

/// The same address set again is another sink: whoever holds it now is sent a record at once, and nothing of what the one
/// before took is told to them.
#[test]
fn an_address_that_is_set_again_is_another_sink() {
    let to = Sink::new(TAKES);
    let core = Core::start(&files(), &to, ONCE);
    until(|| core.kept().taken.is_some());
    core.change(|tables| {
        let again = AuditSinkRow {
            set_at: UtcMillis::from_millis(noon().as_millis() + 1).expect("an instant"),
            ..sink("sink.example.org")
        };
        tables.set_audit_sink(&again).expect("set");
    });
    until(|| to.count() == 2);
    assert_eq!(core.notes(&to)[1].taken, None);
}

/// What was set or removed since the last look is what the last record goes by, and the way there is asked for.
#[test]
fn the_last_record_goes_to_the_sink_of_the_stop() {
    const NO_LOOK: Pace = Pace { look: LONG, ..ONCE };
    for next in [Some("other.example.org"), None] {
        let to = Sink::new(TAKES);
        let core = Core::start(&files(), &to, NO_LOOK);
        until(|| core.kept().taken.is_some());
        core.change(move |tables| {
            if let Some(host) = next {
                tables.set_audit_sink(&sink(host)).expect("set");
            } else {
                tables.remove_audit_sink().expect("removed");
            }
        });
        core.stop.begin();
        let known = || {
            core.sender
                .turn()
                .as_ref()
                .map(|turn| turn.sink.host.clone())
        };
        until(|| known().as_deref() == next);
        core.runtime.block_on(core.sender.last());
        let state = to.state();
        let hosts: Vec<_> = state.asked.iter().map(|(at, _)| at.host.as_str()).collect();
        let expected: Vec<_> = [Some("sink.example.org"), next]
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(hosts, expected);
    }
}

/// What a sink answers late is not kept with the one that took its place.
#[test]
fn an_answer_is_kept_with_the_sink_that_gave_it() {
    let core = Core::start(&files(), &Sink::new(Answer::Hangs), ONCE);
    core.change(|tables| {
        let kept = sink("other.example.org");
        tables.set_audit_sink(&kept).expect("set");
        let late = AuditSinkRow {
            taken: Some((id(7), noon())),
            ..sink("sink.example.org")
        };
        for is_taken in [true, false] {
            note(tables, &late, is_taken, DAY, noon()).expect("noted");
            assert_eq!(tables.audit_sink().expect("read"), Some(kept.clone()));
        }
    });
}

fn id(number: u8) -> Id {
    Id::new_v7(noon(), [number; 10]).expect("an id")
}

/// The record of the stop has the place of the very last entry, also with `core.db` closed.
#[test]
fn the_last_record_has_the_end_of_the_log() {
    let to = Sink::new(TAKES);
    let core = Core::start(&files(), &to, ONCE);
    until(|| core.kept().taken.is_some());
    core.stop.begin();
    let end = core.append(1);
    core.db().stop();
    core.runtime.block_on(core.sender.last());
    let notes = core.notes(&to);
    assert_eq!(notes.len(), 2);
    assert_eq!(notes[1].end, Some(end));
    assert_eq!(notes[1].taken, Some(notes[0].record));
    // Without its key there is none to make.
    core.db().sink_seal().forget();
    core.runtime.block_on(core.sender.last());
    assert_eq!(to.count(), 2);
}

/// Neither a sink that is away nor one that takes nothing at the stop is an alert.
#[test]
fn a_stop_without_its_record_is_no_alert() {
    let to = Sink::new(TAKES);
    let core = Core::start(&files(), &to, ONCE);
    until(|| core.kept().taken.is_some());
    core.stop.begin();
    to.set(Answer::IsAway);
    core.clocks.pass(2 * DAY);
    core.runtime.block_on(core.sender.last());
    assert_eq!((to.count(), core.told()), (2, vec![]));
    assert_eq!(core.kept().failing_since, None);
}

/// Without a sink nothing goes, at the stop either.
#[test]
fn no_sink_is_sent_nothing() {
    let paths = files();
    let mut store = store_of(&paths);
    store
        .transaction(|tables| tables.remove_audit_sink())
        .expect("removed");
    store.close().expect("closed");
    let to = Sink::new(TAKES);
    let core = Core::start(&paths, &to, FAST);
    to.wait_looks();
    core.runtime.block_on(core.sender.last());
    assert_eq!((to.count(), to.state().allowed.clone()), (0, Some(None)));
}

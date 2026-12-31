//! Stories 9.1 and 9.3: the partitions of a member are open once they are unlocked, and until their time is over or
//! they lock them. Each test of a crash is a row of the table of the module.

use tokio::runtime::Runtime;
use vilicus_crypto::{FoundedHousehold, MemberKeyPairs};
use vilicus_types::{CLOCK_JUMP_THRESHOLD, UNLOCK_WINDOW_DEFAULT};

use super::*;
use crate::audit::tests::{PATIENT, Writer};
use crate::availability::ModuleStates;
use crate::execution::tests::{begun, call, gate, handlers, titles};
use crate::execution::threads::tests::Joined;
use crate::passkeys::access::tests::Core;
use crate::record::tests::noon;
use crate::record::tests_call::{ella, noe};

/// The execution model of a Core with two modules.
pub(crate) struct Rooms {
    pub(crate) execution: Arc<Execution>,
    pub(crate) runtime: Runtime,
    _writer: Writer,
    _threads: Joined,
}

impl Rooms {
    pub(crate) fn new() -> Self {
        crate::keys::tests::key_memory();
        let writer = Writer::new();
        let (runtime, execution) = Execution::start(
            handlers(),
            Arc::new(ModuleStates::new()),
            std::num::NonZeroUsize::new(2).expect("two"),
            writer.socket.clone(),
            PATIENT,
            Opening::default(),
        )
        .expect("started");
        let hashes = execution.trail().parameter_hashes();
        let key = crate::audit::tests::instance_key();
        hashes.key_from(&key).expect("keyed");
        Self {
            _threads: Joined::of(&execution.threads_for_tests()),
            execution: Arc::new(execution),
            runtime,
            _writer: writer,
        }
    }

    /// Whether the partitions of the household and of `member` are open, each with every module.
    pub(crate) fn are_open(&self, member: Id) -> [bool; 2] {
        let modules = self.execution.handlers().registry().modules();
        [Partition::Household, Partition::Member(member)].map(|partition| {
            let writers = self.execution.writers(partition);
            writers.is_some_and(|writers| {
                let mut names = modules.iter().map(|one| ModuleName::from_static(one.name));
                names.all(|name| writers.writer(&name).is_some())
            })
        })
    }
}

/// Far above what any step of these tests takes.
const LONG: Duration = Duration::from_secs(60);

const MINUTE: Duration = Duration::from_secs(60);

fn length(time: Duration) -> UnlockWindowLength {
    UnlockWindowLength::new(time).expect("in bounds")
}

/// The household key, as an unlock has it from what is stored.
fn key_of(founded: &FoundedHousehold, key_pairs: &MemberKeyPairs, dek: &MemberDek) -> HouseholdKey {
    let opened = key_pairs.member_key();
    let opened = opened.open_household_key(&founded.wrapped, &founded.permanent_mac);
    let confirmed = opened
        .expect("opened")
        .confirm_commitment(dek, &founded.commitment);
    confirmed.expect("confirmed")
}

/// A household of two, whose keys are at hand.
struct Home {
    /// Dropped before the Core, which waits for the thread of the `core.db` that this has.
    household: Household,
    core: Core,
    key_pairs: MemberKeyPairs,
    dek: Arc<MemberDek>,
    founded: FoundedHousehold,
    /// Dropped last: tasks of the Core keep its threads.
    rooms: Rooms,
}

impl Home {
    fn new(label: &str) -> Self {
        let rooms = Rooms::new();
        let core = Core::pending(&format!("household-{label}"));
        let household = core.access.household().clone();
        household.is_of(&rooms.execution, &core.data);
        let dek = Arc::new(MemberDek::generate(ella(), 1).expect("a key"));
        let key_pairs = MemberKeyPairs::generate(ella()).expect("keys");
        let founded = FoundedHousehold::create(1, &key_pairs, &dek, noon()).expect("founded");
        Self {
            rooms,
            core,
            household,
            key_pairs,
            dek,
            founded,
        }
    }

    fn key(&self) -> HouseholdKey {
        key_of(&self.founded, &self.key_pairs, &self.dek)
    }

    /// The unlock, before a file is opened.
    fn begin(&self, dek: &Arc<MemberDek>, time: Duration) -> Result<Option<Openings>, StaysLocked> {
        let unlocked = self
            .household
            .unlock(Arc::clone(dek), self.key(), length(time));
        self.core.wait(unlocked)
    }

    /// The unlock, until the files serve.
    fn unlock(&self, dek: &Arc<MemberDek>, time: Duration) {
        if let Some(openings) = self.begin(dek, time).expect("unlocked") {
            assert!(self.core.wait(self.household.open(openings)));
        }
    }

    /// Locks `member`, as they ask.
    fn lock(&self, member: Id) -> bool {
        let closing = self.household.begin_to_lock(member);
        let is_locked = closing.is_some();
        if let Some(closing) = closing {
            let done = self.household.finish_locking(closing, Authentication::Lock);
            self.core.wait(done);
        }
        is_locked
    }

    /// A turn of the main loop, and what it begins.
    fn turn(&self) {
        self.core.wait(async {
            for closing in self.household.take_ended().await {
                let how = Authentication::WindowEnded;
                self.household.finish_locking(closing, how).await;
            }
        });
    }

    /// The windows that `core.db` has.
    fn stored(&self) -> Vec<(Id, bool)> {
        let core_db = self.core.core_db.get().expect("open");
        let read = self.core.wait(core_db.deadlines()).expect("read");
        let windows = read
            .iter()
            .filter(|one| one.kind == DeadlineKind::UnlockWindow);
        windows.map(|one| (one.subject, one.is_over)).collect()
    }

    /// The entries of `member`, once the log has `count`.
    fn entries(&self, member: Id, count: usize) -> Vec<String> {
        let read = || -> Vec<String> {
            let entries = self.core.writer.entries();
            let own = entries.iter().filter(|entry| entry.member == Some(member));
            own.map(|entry| entry.action.as_str().to_owned()).collect()
        };
        let deadline = std::time::Instant::now() + LONG;
        while read().len() < count {
            assert!(std::time::Instant::now() < deadline, "{:?}", read());
            let moment = async { tokio::time::sleep(Duration::from_millis(5)).await };
            self.core.wait(moment);
        }
        // Nothing comes after them.
        let mut entries = read();
        entries.sort();
        entries
    }
}

#[test]
fn an_unlock_makes_the_files_and_opens_them_until_its_time_is_over() {
    let home = Home::new("window");
    assert_eq!(home.household.left(ella()), None);
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
    assert_eq!(home.household.left(ella()), Some(UNLOCK_WINDOW_DEFAULT));
    assert_eq!(home.stored(), [(ella(), false)]);

    home.core
        .clocks
        .pass(UNLOCK_WINDOW_DEFAULT - Duration::from_secs(1));
    home.turn();
    assert_eq!(home.rooms.are_open(ella()), [true, true]);

    home.core.clocks.pass(Duration::from_secs(1));
    // It is over at that moment, whenever the partitions close.
    assert_eq!(home.household.left(ella()), None);
    assert!(home.household.has_windows());
    home.turn();
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
    assert!(!home.household.has_windows());
    assert_eq!(home.stored(), []);
    assert_eq!(
        home.entries(ella(), 2),
        ["member.unlock", "member.unlock_ended"]
    );
}

/// A crash as the files are made leaves some of them out: the next unlock makes those, and opens the others.
#[test]
fn an_unlock_opens_the_files_that_are_there_and_makes_those_that_are_not() {
    let home = Home::new("missing");
    let module = ModuleName::from_static("tasks");
    let household_key = home.key();
    let there = files_of(
        &household_key,
        &home.core.data,
        std::slice::from_ref(&module),
    );
    let there = there.expect("made");
    let path = there[0].file.path();
    let before = std::fs::read(&path).expect("read");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
    // The salt of the file is what it was: it is the same one.
    assert_eq!(std::fs::read(&path).expect("read")[..16], before[..16]);

    let files = || {
        std::fs::read_dir(&home.core.data)
            .expect("read")
            .filter_map(Result::ok)
            .filter(|file| file.path().extension().is_some_and(|kind| kind == "db"))
            .count()
    };
    let made = files();
    assert!(home.lock(ella()));
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
    assert_eq!(files(), made, "none was made anew");
}

/// The household's partition is open for as long as one of them is unlocked, and nobody's lock is that of another.
#[test]
fn the_household_closes_after_the_last_member() {
    let home = Home::new("two");
    home.unlock(&home.dek, 60 * MINUTE);
    let of_noe = Arc::new(MemberDek::generate(noe(), 1).expect("a key"));
    home.unlock(&of_noe, 61 * MINUTE);

    home.core.clocks.pass(60 * MINUTE);
    home.turn();
    assert_eq!(home.rooms.are_open(ella()), [true, false]);
    assert_eq!(home.rooms.are_open(noe()), [true, true]);
    assert_eq!(home.stored(), [(noe(), false)]);
    assert!(!home.lock(ella()));
    assert_eq!(home.rooms.are_open(noe()), [true, true]);
    assert!(home.lock(noe()));
    assert_eq!(home.rooms.are_open(noe()), [false, false]);
    assert_eq!(home.entries(noe(), 2), ["member.lock", "member.unlock"]);
}

/// Nothing is open when the files cannot be made, and nobody unlocked.
#[test]
fn an_unlock_that_fails_leaves_nothing_open() {
    let home = Home::new("no-directory");
    let away = home.core.data.with_extension("away");
    std::fs::rename(&home.core.data, &away).expect("moved");
    let begun = home.begin(&home.dek, UNLOCK_WINDOW_DEFAULT);
    assert!(begun.is_err());
    std::fs::rename(&away, &home.core.data).expect("moved back");
    assert_eq!(home.household.left(ella()), None);
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
    assert_eq!(home.stored(), []);
}

/// AC2: a host that slept has a monotonic clock that stood still. Its windows are over by the other one.
#[test]
fn a_window_is_over_by_whichever_clock_went_further() {
    let home = Home::new("clocks");
    home.unlock(&home.dek, 60 * MINUTE);
    let half = MINUTE / 2;
    home.core.clocks.move_wall(30_000);
    assert_eq!(home.household.left(ella()), Some(60 * MINUTE - half));
    // Set back, it gives nothing back.
    home.core.clocks.move_wall(-60_000);
    home.core.clocks.pass(MINUTE);
    assert_eq!(home.household.left(ella()), Some(59 * MINUTE));
    home.turn();
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
    home.core.clocks.move_wall(60 * 60_000);
    assert_eq!(home.household.left(ella()), None);
    home.turn();
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
}

/// AD-30: a clock that jumps back leaves nobody unlocked for longer than they chose. The deadline of `core.db` is over as
/// soon as the clocks are in doubt, though both clocks of the window say that it lasts.
#[test]
fn a_clock_that_jumps_back_ends_the_windows() {
    let home = Home::new("jump");
    home.unlock(&home.dek, 60 * MINUTE);
    let jump = i64::try_from((CLOCK_JUMP_THRESHOLD + MINUTE).as_millis()).expect("a short time");
    home.core.clocks.move_wall(-jump);
    assert_eq!(home.household.left(ella()), Some(60 * MINUTE));
    home.turn();
    assert_eq!(home.household.left(ella()), None);
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
    assert_eq!(home.stored(), []);
}

/// A jump that nobody looked at before the unlock is none of the new window's.
#[test]
fn a_jump_from_before_an_unlock_leaves_its_window() {
    let home = Home::new("jump-before");
    let jump = i64::try_from((CLOCK_JUMP_THRESHOLD + MINUTE).as_millis()).expect("a short time");
    for of in [-jump, jump] {
        home.core.clocks.move_wall(of);
        home.unlock(&home.dek, 60 * MINUTE);
        home.turn();
        assert_eq!(home.household.left(ella()), Some(60 * MINUTE), "{of}");
        assert!(home.lock(ella()));
    }
}

/// What `core.db` says decides, and when it cannot be read the clocks go on.
#[test]
fn a_window_goes_on_without_core_db_and_ends_in_time() {
    let home = Home::new("without");
    home.unlock(&home.dek, 60 * MINUTE);
    home.core.core_db.get().expect("open").stop();
    home.turn();
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
    home.core.clocks.pass(60 * MINUTE);
    home.turn();
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
}

/// AC4: the end that is chosen last is the one that counts, sooner or later than the one before, from then on. The files
/// stay as they are.
#[test]
fn a_member_who_is_unlocked_sets_another_end() {
    let home = Home::new("extend");
    home.unlock(&home.dek, 60 * MINUTE);
    let before = home.rooms.execution.writers(Partition::Member(ella()));
    home.core.clocks.pass(30 * MINUTE);
    let begun = home.begin(&home.dek, 60 * MINUTE).expect("extended");
    assert!(begun.is_none(), "nothing is opened again");
    assert_eq!(home.household.left(ella()), Some(60 * MINUTE));
    assert_eq!(home.stored(), [(ella(), false)]);
    home.core.clocks.pass(31 * MINUTE);
    home.turn();
    let after = home.rooms.execution.writers(Partition::Member(ella()));
    assert!(Arc::ptr_eq(
        &before.expect("open"),
        &after.expect("open still")
    ));
    assert!(home.begin(&home.dek, MINUTE).expect("shortened").is_none());
    home.core.clocks.pass(MINUTE);
    home.turn();
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
    assert_eq!(home.stored(), []);
    assert_eq!(
        home.entries(ella(), 4),
        [
            "member.extend_unlock",
            "member.extend_unlock",
            "member.unlock",
            "member.unlock_ended"
        ]
    );
}

/// A window that is over and that no turn found yet has its end before the next one begins.
#[test]
fn an_unlock_right_after_the_end_begins_another_window() {
    let home = Home::new("over");
    home.unlock(&home.dek, MINUTE);
    home.core.clocks.pass(MINUTE);
    home.unlock(&home.dek, MINUTE);
    assert_eq!(home.household.left(ella()), Some(MINUTE));
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
    assert_eq!(home.stored(), [(ella(), false)]);
    assert_eq!(
        home.entries(ella(), 3),
        ["member.unlock", "member.unlock", "member.unlock_ended"]
    );
}

/// A lock that comes before the files are open wins: they do not open, and their time is not waited for.
#[test]
fn a_member_who_locks_before_the_files_are_open_stays_locked() {
    let home = Home::new("early");
    let openings = home.begin(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let openings = openings.expect("unlocked").expect("to open");
    assert!(home.lock(ella()));
    assert!(home.core.wait(home.household.open(openings)));
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
    assert_eq!(home.stored(), []);
    assert_eq!(home.entries(ella(), 2), ["member.lock", "member.unlock"]);
}

/// The files of an unlock that was locked again leave those of the next one alone, however late they come.
#[test]
fn an_unlock_that_comes_late_leaves_the_next_one_alone() {
    let home = Home::new("late");
    let late = home.begin(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let late = late.expect("unlocked").expect("to open");
    assert!(home.lock(ella()));
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let partition = Partition::Member(ella());
    let before = home.rooms.execution.writers(partition).expect("open");
    assert!(home.core.wait(home.household.open(late)));
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
    let after = home.rooms.execution.writers(partition).expect("open still");
    assert!(Arc::ptr_eq(&before, &after));
}

/// The files that do not open lock their member again, who is told so and has an entry of it.
#[test]
fn files_that_do_not_open_lock_their_member() {
    let home = Home::new("broken");
    let openings = home.begin(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let openings = openings.expect("unlocked").expect("to open");
    home.rooms.execution.pool().stop();
    assert!(!home.core.wait(home.household.open(openings)));
    assert_eq!(home.household.left(ella()), None);
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
    assert_eq!(home.stored(), []);
    assert_eq!(
        home.entries(ella(), 2),
        ["member.unlock", "member.unlock_ended"]
    );
}

/// The files of an unlock of `member`, who has one now, that do not open.
pub(crate) async fn openings_that_fail(household: &Household, member: Id) -> Openings {
    let dek = Arc::new(MemberDek::generate(member, 1).expect("a key"));
    let key_pairs = MemberKeyPairs::generate(member).expect("keys");
    let founded = FoundedHousehold::create(1, &key_pairs, &dek, noon()).expect("founded");
    let key = key_of(&founded, &key_pairs, &dek);
    let unlocked = household.unlock(dek, key, length(UNLOCK_WINDOW_DEFAULT));
    let mut openings = unlocked.await.expect("unlocked").expect("to open");
    openings.own.clone_from(&openings.household);
    openings
}

/// The household's partition does not stay open for a member whose own does not open.
#[test]
fn the_household_closes_when_the_member_s_own_files_do_not_open() {
    let home = Home::new("own-broken");
    let openings = home.begin(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let mut openings = openings.expect("unlocked").expect("to open");
    // Files of another partition: this one refuses them, and that of the household is open by then.
    openings.own.clone_from(&openings.household);
    assert!(!home.core.wait(home.household.open(openings)));
    assert_eq!(home.household.left(ella()), None);
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
    // Nor is anything left of it that would hold back the next one.
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
}

/// A lock that comes while another end is stored wins: the member hears that they are locked, and nothing is left of it.
#[test]
fn a_lock_that_comes_as_another_end_is_stored_wins() {
    let home = Home::new("extending");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let held = home.core.core_db.get().expect("open").hold();
    let (household, dek, key) = (home.household.clone(), Arc::clone(&home.dek), home.key());
    let extended = begun(&home.rooms.runtime, async move {
        household.unlock(dek, key, length(60 * MINUTE)).await
    });
    let closing = home.household.begin_to_lock(ella()).expect("unlocked");
    drop(held);
    assert!(home.rooms.runtime.block_on(extended).is_err());
    let done = home.household.finish_locking(closing, Authentication::Lock);
    home.core.wait(done);
    assert_eq!(home.household.left(ella()), None);
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
    assert_eq!(home.stored(), []);
    // The window that the lock ended was gone from `core.db` by then, and the lock has its entry all the same.
    let entries = [
        "member.extend_unlock",
        "member.lock",
        "member.unlock",
        "member.unlock_ended",
    ];
    assert_eq!(home.entries(ella(), 4), entries);
}

/// Whoever unlocks, and locks while the files of the time before close still, stays locked once those are closed.
#[test]
fn a_member_who_locks_while_the_files_of_before_close_stays_locked() {
    let home = Home::new("closing");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let writers = home.rooms.execution.writers(Partition::Member(ella()));
    let writers = writers.expect("open");
    let handlers = home.rooms.execution.handlers();
    let title = "running as the member locks";
    let (started, open) = gate(title);
    let running = home
        .rooms
        .runtime
        .spawn(async move { call(&writers, handlers, "tasks", "block", title).await });
    started.recv_timeout(LONG).expect("the handler runs");
    let first = home.household.begin_to_lock(ella()).expect("unlocked");

    let openings = home.begin(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let openings = openings.expect("unlocked").expect("to open");
    let household = home.household.clone();
    let opening = begun(&home.rooms.runtime, async move {
        household.open(openings).await
    });
    let second = home.household.begin_to_lock(ella()).expect("unlocked");
    open.send(()).expect("the handler waits");
    assert!(home.rooms.runtime.block_on(opening));
    for closing in [first, second] {
        let done = home.household.finish_locking(closing, Authentication::Lock);
        home.core.wait(done);
    }
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
    assert!(
        home.rooms
            .runtime
            .block_on(running)
            .expect("joined")
            .is_ok()
    );
}

/// A write under way as the time is over is whole, and one that waits behind it is refused whole.
#[test]
fn a_window_that_ends_leaves_no_write_half_done() {
    let home = Home::new("writing");
    home.unlock(&home.dek, MINUTE);
    let member = Partition::Member(ella());
    let writers = home.rooms.execution.writers(member).expect("open");
    let handlers = home.rooms.execution.handlers();
    let title = "running as the window ends";
    let (started, open) = gate(title);
    let running = home.rooms.runtime.spawn({
        let writers = Arc::clone(&writers);
        async move { call(&writers, handlers, "tasks", "block", title).await }
    });
    started.recv_timeout(LONG).expect("the handler runs");
    let queued = begun(
        &home.rooms.runtime,
        call(&writers, handlers, "tasks", "add", "queued"),
    );
    home.core.clocks.pass(MINUTE);
    let mut ended = home.core.wait(home.household.take_ended());
    assert_eq!(ended.len(), 1);
    open.send(()).expect("the handler waits");
    let closing = ended.remove(0);
    let done = home
        .household
        .finish_locking(closing, Authentication::WindowEnded);
    home.core.wait(done);
    let running = home.rooms.runtime.block_on(running).expect("joined");
    assert!(running.expect("ran").value.is_ok());
    let queued = home.rooms.runtime.block_on(queued);
    assert!(queued.expect("ran").value.is_err());

    home.unlock(&home.dek, MINUTE);
    let writers = home.rooms.execution.writers(member).expect("open");
    let kept = home.rooms.runtime.block_on(titles(&writers, "tasks"));
    assert_eq!(kept, [title]);
}

/// AC6 and the rows of a crash: whatever an earlier process left of a window, everybody is locked, and the end has one
/// entry.
#[test]
fn the_windows_of_an_earlier_process_are_ended_once() {
    let mut home = Home::new("restart");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let of_noe = Arc::new(MemberDek::generate(noe(), 1).expect("a key"));
    // This one never had a file open.
    drop(
        home.begin(&of_noe, UNLOCK_WINDOW_DEFAULT)
            .expect("unlocked"),
    );
    assert_eq!(home.stored().len(), 2);
    let core_db = Arc::clone(&home.core.core_db);
    home.core.again(PATIENT);
    let next = home.core.access.household().clone();
    assert_eq!((next.left(ella()), next.left(noe())), (None, None));
    for _ in 0..2 {
        let ended = next.end_former_windows(core_db.get().expect("open"));
        home.core.wait(ended).expect("ended");
        assert_eq!(home.stored(), []);
    }
    for member in [ella(), noe()] {
        assert_eq!(
            home.entries(member, 2),
            ["member.unlock", "member.unlock_ended"]
        );
    }
}

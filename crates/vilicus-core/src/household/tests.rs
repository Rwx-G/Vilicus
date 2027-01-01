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
use crate::testing::key_of;

/// The execution model of a Core with two modules.
pub(crate) struct Rooms {
    pub(crate) execution: Arc<Execution>,
    pub(crate) runtime: Runtime,
    pub(crate) writer: Writer,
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
            writer,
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

/// A household of two, whose keys are at hand.
pub(crate) struct Home {
    /// Dropped before the Core, which waits for the thread of the `core.db` that this has.
    pub(crate) household: Household,
    pub(crate) core: Core,
    key_pairs: MemberKeyPairs,
    pub(crate) dek: Arc<MemberDek>,
    founded: FoundedHousehold,
    /// Dropped last: tasks of the Core keep its threads.
    pub(crate) rooms: Rooms,
}

impl Drop for Home {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.core.records_all();
        }
    }
}

impl Home {
    pub(crate) fn new(label: &str) -> Self {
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
        self.begin_since(dek, time, self.household.asked(dek.member()))
    }

    /// The unlock, before a file is opened, that was asked for as `asked` says.
    fn begin_since(
        &self,
        dek: &Arc<MemberDek>,
        time: Duration,
        asked: Asked,
    ) -> Result<Option<Openings>, StaysLocked> {
        let unlocked = self.household.unlock(
            Arc::clone(dek),
            Some(Arc::new(self.key())),
            length(time),
            asked,
        );
        self.core.wait(unlocked)
    }

    /// Unlocks the member of `dek`, whom nobody admitted to the household, until the files serve.
    pub(crate) fn unlock_alone(&self, dek: &Arc<MemberDek>, time: Duration) {
        let asked = self.household.asked(dek.member());
        let unlocked = self
            .household
            .unlock(Arc::clone(dek), None, length(time), asked);
        if let Some(openings) = self.core.wait(unlocked).expect("unlocked") {
            assert!(self.core.wait(self.household.open(openings)));
        }
    }

    /// The unlock, until the files serve.
    pub(crate) fn unlock(&self, dek: &Arc<MemberDek>, time: Duration) {
        if let Some(openings) = self.begin(dek, time).expect("unlocked") {
            assert!(self.core.wait(self.household.open(openings)));
        }
    }

    /// Locks `member`, as they ask.
    pub(crate) fn lock(&self, member: Id) -> bool {
        let closing = self.household.begin_to_lock(member);
        let is_locked = closing.is_some();
        if let Some(closing) = closing {
            let done = self.household.finish_locking(closing, Authentication::Lock);
            self.core.wait(done);
        }
        is_locked
    }

    /// A turn of the main loop, and what it begins.
    pub(crate) fn turn(&self) {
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
    let (there, _) = there.expect("made");
    let path = there.files[0].file.path();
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

/// Story 9.5: a member whom no adult admitted has their own partition, and neither opens that of the household nor keeps
/// it open, whoever else is unlocked.
#[test]
fn a_member_without_the_household_key_opens_their_own_partition_alone() {
    let home = Home::new("alone");
    let of_noe = Arc::new(MemberDek::generate(noe(), 1).expect("a key"));
    home.unlock_alone(&of_noe, 60 * MINUTE);
    assert_eq!(home.rooms.are_open(noe()), [false, true]);
    let of_household = |data: &Path| {
        let files = std::fs::read_dir(data).expect("read");
        let mut names = files.map(|file| file.expect("read").file_name());
        names.any(|name| name.to_string_lossy().ends_with(".household.db"))
    };
    assert!(!of_household(&home.core.data), "none was made");

    home.unlock(&home.dek, 60 * MINUTE);
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
    // Another end to the window gives nothing more.
    home.unlock(&of_noe, 61 * MINUTE);
    assert!(home.lock(ella()));
    assert_eq!(home.rooms.are_open(noe()), [false, true]);
    assert!(home.lock(noe()));
    assert_eq!(home.rooms.are_open(noe()), [false, false]);
}

/// The Core of the testbed starts again beside the files of its last run, whose keys went with it.
#[test]
fn the_testbed_unlocks_beside_the_files_of_an_earlier_run() {
    let home = Home::new("anew");
    for _ in 0..2 {
        let unlocked = crate::testing::unlock_anew(&home.core.access, ella());
        home.core.wait(unlocked);
        assert_eq!(home.rooms.are_open(ella()), [true, true]);
        assert!(home.lock(ella()));
    }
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
    let asked = household.asked(member);
    let unlocked = household.unlock(
        dek,
        Some(Arc::new(key)),
        length(UNLOCK_WINDOW_DEFAULT),
        asked,
    );
    let mut openings = unlocked.await.expect("unlocked").expect("to open");
    let household = openings.household.as_ref().expect("with the household");
    openings.own.files.clone_from(&household.files);
    openings
}

/// The household's partition does not stay open for a member whose own does not open.
#[test]
fn the_household_closes_when_the_member_s_own_files_do_not_open() {
    let home = Home::new("own-broken");
    let openings = home.begin(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let mut openings = openings.expect("unlocked").expect("to open");
    // Files of another partition: this one refuses them, and that of the household is open by then.
    let household = openings.household.as_ref().expect("with the household");
    openings.own.files.clone_from(&household.files);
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
    let asked = home.household.asked(ella());
    let extended = begun(&home.rooms.runtime, async move {
        household
            .unlock(dek, Some(Arc::new(key)), length(60 * MINUTE), asked)
            .await
    });
    let closing = home.household.begin_to_lock(ella()).expect("unlocked");
    drop(held);
    let extended = home.rooms.runtime.block_on(extended);
    assert_eq!(extended.err(), Some(StaysLocked::LockedMeanwhile));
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

/// A window whose time is over while another end is stored stays ended, also when no turn found that yet.
#[test]
fn a_window_that_ends_as_another_end_is_stored_stays_ended() {
    let home = Home::new("over-extending");
    home.unlock(&home.dek, MINUTE);
    let held = home.core.core_db.get().expect("open").hold();
    let (household, dek, key) = (home.household.clone(), Arc::clone(&home.dek), home.key());
    let asked = home.household.asked(ella());
    let extended = begun(&home.rooms.runtime, async move {
        household
            .unlock(dek, Some(Arc::new(key)), length(60 * MINUTE), asked)
            .await
    });
    home.core.clocks.pass(MINUTE);
    drop(held);
    let extended = home.rooms.runtime.block_on(extended);
    assert_eq!(extended.err(), Some(StaysLocked::LockedMeanwhile));
    assert_eq!(home.household.left(ella()), None);
    home.turn();
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
    assert_eq!(home.stored(), []);
}

/// A lock that comes as an unlock is stored finds nothing to lock, and wins all the same.
#[test]
fn a_lock_that_comes_as_an_unlock_is_stored_wins() {
    let home = Home::new("lock-first");
    let held = home.core.core_db.get().expect("open").hold();
    let (household, dek, key) = (home.household.clone(), Arc::clone(&home.dek), home.key());
    let asked = home.household.asked(ella());
    let unlocked = begun(&home.rooms.runtime, async move {
        household
            .unlock(dek, Some(Arc::new(key)), length(60 * MINUTE), asked)
            .await
    });
    assert!(home.household.begin_to_lock(ella()).is_none());
    drop(held);
    let unlocked = home.rooms.runtime.block_on(unlocked);
    assert_eq!(unlocked.err(), Some(StaysLocked::LockedMeanwhile));
    assert_eq!(home.household.left(ella()), None);
    assert_eq!(home.stored(), []);
    let entries = ["member.unlock", "member.unlock_ended"];
    assert_eq!(home.entries(ella(), 2), entries);
    // The next one is not held back.
    home.unlock(&home.dek, MINUTE);
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
}

/// D208: a browser and the host that have the key at once begin one window. The second finds it, and sets its end alone.
#[test]
fn two_unlocks_at_once_begin_one_window() {
    let home = Home::new("two-at-once");
    let held = home.core.core_db.get().expect("open").hold();
    let asked = home.household.asked(ella());
    let [first, second] = [(); 2].map(|()| {
        let (household, dek, key) = (home.household.clone(), Arc::clone(&home.dek), home.key());
        begun(&home.rooms.runtime, async move {
            household
                .unlock(dek, Some(Arc::new(key)), length(60 * MINUTE), asked)
                .await
        })
    });
    drop(held);
    let first = home.rooms.runtime.block_on(first).expect("unlocked");
    let second = home.rooms.runtime.block_on(second).expect("unlocked");
    assert!(second.is_none(), "a second window");
    let openings = first.expect("the files of the window");
    assert!(home.core.wait(home.household.open(openings)));
    assert_eq!(home.stored(), [(ella(), false)]);
    assert!(home.lock(ella()));
    assert_eq!(home.stored(), []);
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
}

/// What was asked for before a lock, or before the window ended, opens nothing: the passphrase was looked at meanwhile.
#[test]
fn an_unlock_that_was_asked_for_before_a_lock_opens_nothing() {
    let home = Home::new("asked-before");
    let since = |asked| home.begin_since(&home.dek, 60 * MINUTE, asked).err();
    let locked = home.household.asked(ella());
    assert!(!home.lock(ella()));
    assert_eq!(since(locked), Some(StaysLocked::LockedMeanwhile));

    home.unlock(&home.dek, MINUTE);
    let unlocked = home.household.asked(ella());
    assert!(home.lock(ella()));
    assert_eq!(since(unlocked), Some(StaysLocked::LockedMeanwhile));

    // Before a turn found the end, and after one did.
    for has_turn in [false, true] {
        home.unlock(&home.dek, MINUTE);
        let unlocked = home.household.asked(ella());
        home.core.clocks.pass(MINUTE);
        if has_turn {
            home.turn();
        }
        assert_eq!(since(unlocked), Some(StaysLocked::LockedMeanwhile));
        assert_eq!(home.household.left(ella()), None);
    }

    // Whoever asked once the time was over is let in, though a turn finds that end meanwhile.
    home.unlock(&home.dek, MINUTE);
    home.core.clocks.pass(MINUTE);
    let over = home.household.asked(ella());
    home.turn();
    assert_eq!(since(over), None);
    // A lock of somebody else is none of theirs.
    let asked = home.household.asked(ella());
    assert!(!home.lock(noe()));
    assert_eq!(since(asked), None);

    // What was refused began no window that would have to end.
    let mut entries = vec!["member.extend_unlock", "member.lock"];
    entries.extend(["member.unlock"; 5]);
    entries.extend(["member.unlock_ended"; 3]);
    assert_eq!(home.entries(ella(), entries.len()), entries);
}

/// Whoever gets other keys has nothing opened, whoever asks and whenever: the copies would go, or be put in the place of a
/// file that is open.
#[test]
fn nothing_opens_of_a_member_who_gets_other_keys() {
    let home = Home::new("rekeying");
    home.unlock(&home.dek, 60 * MINUTE);
    let locked_before = home.household.asked(noe());
    assert!(
        home.household
            .begin_to_rekey(noe(), locked_before)
            .is_none()
    );
    let asked = home.household.asked(ella());
    assert!(home.lock(ella()));
    assert!(home.household.begin_to_rekey(ella(), asked).is_none());

    home.unlock(&home.dek, 60 * MINUTE);
    assert!(home.household.begin_to_rekey(ella(), asked).is_none());
    let asked = home.household.asked(ella());
    let begun = home.household.begin_to_rekey(ella(), asked);
    let (closing, mut rekeying) = begun.expect("unlocked");
    let done = home.household.finish_locking(closing, Authentication::Lock);
    assert!(home.core.wait(done));
    let next = Arc::new(MemberDek::generate(ella(), 2).expect("a key"));
    let copied = rekeying.copy(Arc::clone(&home.dek), Arc::clone(&next));
    home.core.wait(copied).expect("copied");
    let beside = home.begin(&home.dek, MINUTE).err();
    assert_eq!(beside, Some(StaysLocked::LockedMeanwhile));
    home.core.wait(rekeying.are_copied()).expect("there still");
    // Somebody else is not kept waiting.
    let of_noe = Arc::new(MemberDek::generate(noe(), 1).expect("a key"));
    home.unlock(&of_noe, MINUTE);

    home.core.wait(rekeying.settle(true, next.version()));
    home.unlock(&next, MINUTE);
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
}

/// Who asked for an unlock while the keys changed may have the key that is given up by then. The copies that wait for their
/// place are not those of that key, and are all that opens the files with the next one.
#[test]
fn an_unlock_from_during_a_change_opens_nothing_after_it() {
    let home = Home::new("rekeying-during");
    home.unlock(&home.dek, 60 * MINUTE);
    let asked = home.household.asked(ella());
    let begun = home.household.begin_to_rekey(ella(), asked);
    let (closing, mut rekeying) = begun.expect("unlocked");
    let done = home.household.finish_locking(closing, Authentication::Lock);
    assert!(home.core.wait(done));
    let next = Arc::new(MemberDek::generate(ella(), 2).expect("a key"));
    let copied = rekeying.copy(Arc::clone(&home.dek), Arc::clone(&next));
    home.core.wait(copied).expect("copied");
    let during = home.household.asked(ella());
    // The exchange comes to nothing.
    home.household.leave_copies_for_tests();
    home.core.wait(rekeying.settle(true, next.version()));
    let late = home.begin_since(&home.dek, MINUTE, during).err();
    assert_eq!(late, Some(StaysLocked::LockedMeanwhile));
    assert!(home.core.data.join(format!("{}.rekeyed", ella())).exists());
    home.unlock(&next, MINUTE);
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
}

/// Story 9.5: whoever has no key of the household has files of their own, whose copies take their place as well.
#[test]
fn copies_take_their_place_without_the_key_of_the_household() {
    let home = Home::new("rekeying-alone");
    home.unlock_alone(&home.dek, 60 * MINUTE);
    let begun = home
        .household
        .begin_to_rekey(ella(), home.household.asked(ella()));
    let (closing, mut rekeying) = begun.expect("unlocked");
    let done = home.household.finish_locking(closing, Authentication::Lock);
    assert!(home.core.wait(done));
    let next = Arc::new(MemberDek::generate(ella(), 2).expect("a key"));
    let copied = rekeying.copy(Arc::clone(&home.dek), Arc::clone(&next));
    home.core.wait(copied).expect("copied");
    // The Core ended before the exchange.
    drop(rekeying);
    home.unlock_alone(&next, MINUTE);
    assert!(!home.core.data.join(format!("{}.rekeyed", ella())).exists());
    assert_eq!(home.rooms.are_open(ella()), [false, true]);
}

/// Begins to change the keys of the member of `home`, whose files are closed by then.
pub(crate) fn rekeying(home: &Home) -> (Rekeying, Arc<MemberDek>) {
    let asked = home.household.asked(ella());
    let begun = home.household.begin_to_rekey(ella(), asked);
    let (closing, rekeying) = begun.expect("unlocked");
    let done = home.household.finish_locking(closing, Authentication::Lock);
    home.core.wait(done);
    let next = Arc::new(MemberDek::generate(ella(), 2).expect("a key"));
    (rekeying, next)
}

/// Has the files of the member of `home` take the keys of `next`, and opens them with these.
pub(crate) fn ends(home: &Home, mut rekeying: Rekeying, next: &Arc<MemberDek>) {
    let copied = rekeying.copy(Arc::clone(&home.dek), Arc::clone(next));
    home.core.wait(copied).expect("copied");
    home.core.wait(rekeying.settle(true, next.version()));
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
    home.unlock(next, MINUTE);
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
}

/// Another end for a window looks for a module that was left out, and would make a file that is not there under the key
/// that is given up. One that waited for its turn as the keys began to change makes none.
#[test]
fn another_end_from_before_a_change_makes_no_file() {
    let home = Home::new("rekeying-another-end");
    home.unlock(&home.dek, MINUTE);
    home.lock(ella());
    let own = Partition::Member(ella());
    // With the other part of it gone as well, nobody ever had it.
    let _away = without_tasks(&home, own);
    home.unlock(&home.dek, MINUTE);
    let tasks = ModuleFile::new(&home.core.data, ModuleName::from_static("tasks"), own);
    let beside = std::fs::read_dir(&home.core.data).expect("read");
    for one in beside.map(|one| one.expect("read").path()) {
        let name = one.file_name().and_then(std::ffi::OsStr::to_str);
        if name.is_some_and(|name| name.starts_with(&tasks.file_name())) {
            std::fs::remove_file(&one).expect("removed");
        }
    }
    let making = Arc::clone(&home.household.0.making);
    let held = home.core.wait(Arc::clone(&making).lock_owned());
    let (household, dek, key) = (home.household.clone(), Arc::clone(&home.dek), home.key());
    let asked = household.asked(ella());
    let waits = home.core.runtime.spawn(async move {
        household
            .unlock(dek, Some(Arc::new(key)), length(MINUTE), asked)
            .await
    });
    let deadline = std::time::Instant::now() + LONG;
    // The household has one, and so have this test, what it holds, and who waits.
    while Arc::strong_count(&making) < 4 {
        assert!(std::time::Instant::now() < deadline, "it never waits");
        std::thread::sleep(Duration::from_millis(5));
    }
    let (rekeying, next) = rekeying(&home);
    drop(held);
    let refused = home.core.wait(waits).expect("joined").err();
    assert_eq!(refused, Some(StaysLocked::LockedMeanwhile));
    assert!(!tasks.path().exists());
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
    ends(&home, rekeying, &next);
}

/// The files of an open partition are never exchanged: another end for a window leaves the copies alone.
#[test]
fn another_end_exchanges_no_file() {
    let home = Home::new("rekeying-open");
    home.unlock(&home.dek, MINUTE);
    home.lock(ella());
    let bring = without_tasks(&home, Partition::Member(ella()));
    home.unlock(&home.dek, MINUTE);
    RekeyedCopies::of(&home.core.data, ella())
        .begin()
        .expect("begun");
    let place = home.core.data.join(format!("{}.rekeyed", ella()));
    home.unlock(&home.dek, MINUTE);
    assert!(place.exists());
    bring();
    home.lock(ella());
    home.unlock(&home.dek, MINUTE);
    assert!(!place.exists());
}

/// What an unlock found before the keys change opens nothing with the former ones, neither meanwhile nor after it.
#[test]
fn openings_from_before_a_change_open_nothing() {
    for is_after in [false, true] {
        let home = Home::new(&format!("rekeying-openings-{is_after}"));
        home.unlock(&home.dek, MINUTE);
        home.lock(ella());
        let bring = without_tasks(&home, Partition::Member(ella()));
        home.unlock(&home.dek, MINUTE);
        bring();
        let found = home.begin(&home.dek, MINUTE).expect("extended");
        let found = found.expect("found");
        let (rekeying, next) = rekeying(&home);
        if is_after {
            ends(&home, rekeying, &next);
            let writers = || home.rooms.execution.writers(Partition::Member(ella()));
            let before = writers().expect("open");
            home.core.wait(home.household.open(found));
            assert!(Arc::ptr_eq(&before, &writers().expect("open")));
            assert!(home.household.left(ella()).is_some());
        } else {
            home.core.wait(home.household.open(found));
            assert_eq!(home.rooms.are_open(ella()), [false, false]);
            ends(&home, rekeying, &next);
        }
    }
}

/// A module that was found has the files of the member close, which a call holds up. Whoever locks them then is told of no
/// file that stays open, and the change of the keys finds it all the same.
#[test]
fn files_that_another_opening_closes_keep_the_keys() {
    let home = Home::new("rekeying-closes");
    home.unlock(&home.dek, 60 * MINUTE);
    home.lock(ella());
    let own = Partition::Member(ella());
    let other = ModuleFile::new(&home.core.data, ModuleName::from_static("notes"), own);
    let away = other.epoch_path().with_extension("away");
    std::fs::rename(other.epoch_path(), &away).expect("moved");
    home.unlock(&home.dek, 60 * MINUTE);
    std::fs::rename(&away, other.epoch_path()).expect("moved back");
    let writers = home.rooms.execution.writers(own).expect("open");
    let handlers = home.rooms.execution.handlers();
    let title = "running as a module is found";
    let (started, open) = gate(title);
    let running = home
        .rooms
        .runtime
        .spawn(async move { call(&writers, handlers, "tasks", "block", title).await });
    started.recv_timeout(LONG).expect("the handler runs");
    let found = home.begin(&home.dek, 60 * MINUTE).expect("extended");
    let (household, found) = (home.household.clone(), found.expect("found"));
    let opens = home
        .rooms
        .runtime
        .spawn(async move { household.open(found).await });
    let deadline = std::time::Instant::now() + LONG;
    while home.rooms.execution.writers(own).is_some() {
        assert!(std::time::Instant::now() < deadline, "it never closes");
        std::thread::sleep(Duration::from_millis(5));
    }
    let (mut changing, next) = rekeying(&home);
    let copied = changing.copy(Arc::clone(&home.dek), next);
    assert!(home.core.wait(copied).is_err());
    home.core.wait(changing.settle(false, home.dek.version()));
    open.send(()).expect("the handler waits");
    home.rooms.runtime.block_on(opens).expect("joined");
    let ran = home.rooms.runtime.block_on(running);
    // It ran for longer than it may, perhaps, and then it wrote nothing.
    drop(ran.expect("joined"));
    let states = home.rooms.execution.states();
    while states
        .hold_locked(own, [ModuleName::from_static("tasks")])
        .is_err()
    {
        assert!(std::time::Instant::now() < deadline, "the file stays open");
        std::thread::sleep(Duration::from_millis(5));
    }
    home.unlock(&home.dek, MINUTE);
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
}

/// An unlock that waited for another one looks once more as its turn comes.
#[test]
fn an_unlock_that_waited_leaves_the_copies_alone() {
    let home = Home::new("rekeying-waited");
    home.unlock(&home.dek, MINUTE);
    assert!(home.lock(ella()));
    let copies = RekeyedCopies::of(&home.core.data, ella());
    copies.begin().expect("begun");
    let place = home.core.data.join(format!("{}.rekeyed", ella()));
    let making = Arc::clone(&home.household.0.making);
    let held = home.core.wait(Arc::clone(&making).lock_owned());
    let (household, dek, key) = (home.household.clone(), Arc::clone(&home.dek), home.key());
    let asked = household.asked(ella());
    let waits = home.core.runtime.spawn(async move {
        household
            .unlock(dek, Some(Arc::new(key)), length(MINUTE), asked)
            .await
    });
    let deadline = std::time::Instant::now() + LONG;
    // The household has one, and so have this test, what it holds, and who waits.
    while Arc::strong_count(&making) < 4 {
        assert!(std::time::Instant::now() < deadline, "it never waits");
        std::thread::sleep(Duration::from_millis(5));
    }
    home.household.windows().rekeying.insert(ella());
    drop(held);
    let refused = home.core.wait(waits).expect("joined").err();
    assert_eq!(refused, Some(StaysLocked::LockedMeanwhile));
    assert!(place.exists());
}

/// The partition of the household closes after the last member, whose write may run still.
#[test]
fn the_household_closes_after_the_last_write() {
    let home = Home::new("last-write");
    home.unlock(&home.dek, MINUTE);
    let of_noe = Arc::new(MemberDek::generate(noe(), 1).expect("a key"));
    home.unlock(&of_noe, MINUTE);
    let writers = home.rooms.execution.writers(Partition::Member(ella()));
    let writers = writers.expect("open");
    let handlers = home.rooms.execution.handlers();
    let title = "running as both windows end";
    let (started, open) = gate(title);
    let running = home
        .rooms
        .runtime
        .spawn(async move { call(&writers, handlers, "tasks", "block", title).await });
    started.recv_timeout(LONG).expect("the handler runs");
    home.core.clocks.pass(MINUTE);
    let ended = home.core.wait(home.household.take_ended());
    let (of_ella, of_noe): (Vec<_>, Vec<_>) =
        ended.into_iter().partition(|one| one.member() == ella());
    assert_eq!((of_ella.len(), of_noe.len()), (1, 1));
    let finish = |ended: Vec<Closing>| {
        for closing in ended {
            let done = home
                .household
                .finish_locking(closing, Authentication::WindowEnded);
            home.core.wait(done);
        }
    };
    finish(of_noe);
    assert_eq!(home.rooms.are_open(noe()), [true, false]);
    open.send(()).expect("the handler waits");
    let running = home.rooms.runtime.block_on(running).expect("joined");
    assert!(running.expect("ran").value.is_ok());
    finish(of_ella);
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
}

/// A `core.db` that hangs keeps nobody unlocked whose time is over by the clocks in memory, and no file open.
#[test]
fn a_core_db_that_hangs_holds_no_end_back() {
    let home = Home::new("hangs");
    home.unlock(&home.dek, MINUTE);
    let held = home.core.core_db.get().expect("open").hold();
    // This turn finds nothing over, and hangs.
    let household = home.household.clone();
    let hangs = begun(&home.rooms.runtime, async move {
        household.take_ended().await.len()
    });
    home.core.clocks.pass(MINUTE);
    let ended = home.household.take_ended();
    let mut ended = home
        .core
        .wait(async { tokio::time::timeout(LONG, ended).await })
        .expect("does not wait");
    assert_eq!(ended.len(), 1);
    let (household, closing) = (home.household.clone(), ended.remove(0));
    let finished = begun(&home.rooms.runtime, async move {
        let how = Authentication::WindowEnded;
        household.finish_locking(closing, how).await;
    });
    let deadline = std::time::Instant::now() + LONG;
    while home.rooms.execution.writers(Partition::Household).is_some() {
        assert!(std::time::Instant::now() < deadline, "the files stay open");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
    drop(held);
    assert_eq!(home.rooms.runtime.block_on(hangs), 0);
    home.rooms.runtime.block_on(finished);
}

/// The end that `core.db` did not take has its entry with the next unlock, once.
#[test]
fn an_end_that_was_not_stored_comes_with_the_next_unlock() {
    let home = Home::new("owed-end");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let closing = home.household.begin_to_lock(ella()).expect("unlocked");
    let owed = home.household.entry(ella(), Authentication::Lock);
    let lacks = (closing.window.id, owed.expect("made"));
    home.household.windows().not_stored.insert(ella(), lacks);
    home.core.wait(home.household.close_files(closing));
    assert_eq!(home.stored(), [(ella(), false)]);
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    assert_eq!(home.stored(), [(ella(), false)]);
    assert!(home.lock(ella()));
    let entries = [
        "member.lock",
        "member.lock",
        "member.unlock",
        "member.unlock",
    ];
    assert_eq!(home.entries(ella(), 4), entries);

    // It is what a lock leaves when `core.db` takes nothing.
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    home.core.core_db.get().expect("open").stop();
    assert!(home.lock(ella()));
    assert!(home.household.windows().not_stored.contains_key(&ella()));
}

/// The owed end is kept with the window that replaces its own, in one commit, and not once that window is gone.
#[test]
fn an_owed_end_is_kept_while_its_window_is_there() {
    let home = Home::new("owed-kept");
    let core_db = home.core.core_db.get().expect("open");
    let kept = || {
        let owed = home.core.wait(core_db.owed_entries());
        let (owed, _) = owed.expect("read");
        let own = owed
            .iter()
            .filter(|owed| owed.entry().member == Some(ella()));
        own.count()
    };
    let start = |former| {
        let owed = home.household.entry(ella(), Authentication::Unlock);
        let started =
            core_db.start_unlock_window(ella(), length(MINUTE), owed.expect("made"), former);
        home.core.wait(started).expect("started")
    };
    let (first, _) = start(None);
    assert_eq!(kept(), 1);
    let ended = home.household.entry(ella(), Authentication::Lock);
    let former = Some((first, ended.expect("made")));
    assert!(start(former.clone()).1);
    assert_eq!(kept(), 3);
    assert!(!start(former).1);
    assert_eq!(kept(), 4);
}

/// A file that is damaged, or that lost what lies beside it, keeps its own module closed and no other.
#[test]
fn a_damaged_file_keeps_its_module_alone_closed() {
    let home = Home::new("damaged");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let is_open = |partition, module| {
        let writers = home.rooms.execution.writers(partition).expect("open");
        writers.writer(&ModuleName::from_static(module)).is_some()
    };
    let others: Vec<&str> = {
        let registry = home.rooms.execution.handlers().registry();
        let names = registry.modules().iter().map(|module| module.name);
        names.filter(|name| *name != "tasks").collect()
    };
    assert!(!others.is_empty());
    for partition in [Partition::Member(ella()), Partition::Household] {
        let tasks = ModuleName::from_static("tasks");
        let file = ModuleFile::new(&home.core.data, tasks, partition);
        let epoch = file.epoch_path();
        for (path, is_gone) in [(&epoch, false), (&epoch, true), (&file.path(), true)] {
            home.lock(ella());
            let was = std::fs::read(path).expect("read");
            if is_gone {
                std::fs::remove_file(path).expect("removed");
            } else {
                std::fs::write(path, b"").expect("written");
            }
            home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
            assert!(!is_open(partition, "tasks"));
            assert!(others.iter().all(|name| is_open(partition, name)));
            home.lock(ella());
            std::fs::write(path, was).expect("put back");
            home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
            assert!(is_open(partition, "tasks"));
        }
    }
}

/// A file that could not be had for a moment is open again once its member sets another end, and one that is still damaged
/// interrupts nothing. The household's is so as soon as nobody else is unlocked.
#[test]
fn another_end_opens_a_module_that_was_left_out() {
    let home = Home::new("left-out");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let writers = |partition| home.rooms.execution.writers(partition).expect("open");
    let has_tasks = |partition| {
        writers(partition)
            .writer(&ModuleName::from_static("tasks"))
            .is_some()
    };
    let (own, shared) = (Partition::Member(ella()), Partition::Household);
    let of_noe = Arc::new(MemberDek::generate(noe(), 1).expect("a key"));
    for partition in [own, shared] {
        home.lock(ella());
        let tasks = ModuleName::from_static("tasks");
        let epoch = ModuleFile::new(&home.core.data, tasks, partition).epoch_path();
        let away = epoch.with_extension("away");
        std::fs::rename(&epoch, &away).expect("moved");
        home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
        assert!(!has_tasks(partition));

        let before = [writers(own), writers(shared)];
        home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
        for (before, partition) in before.iter().zip([own, shared]) {
            assert!(Arc::ptr_eq(before, &writers(partition)));
        }
        std::fs::rename(&away, &epoch).expect("moved back");
        if partition == shared {
            home.unlock(&of_noe, UNLOCK_WINDOW_DEFAULT);
            home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
            assert!(!has_tasks(shared));
            for (before, partition) in before.iter().zip([own, shared]) {
                assert!(Arc::ptr_eq(before, &writers(partition)));
            }
            assert_eq!(home.rooms.are_open(noe()), [false, true]);
            assert!(home.lock(noe()));
        }
        home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
        assert!(has_tasks(partition));
        assert_eq!(home.rooms.are_open(ella()), [true, true]);

        // Nothing is left to try.
        let before = writers(own);
        home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
        assert!(Arc::ptr_eq(&before, &writers(own)));
    }
}

/// Whoever locks before a module that was found is opened stays locked.
#[test]
fn a_lock_wins_over_a_module_that_was_found() {
    let home = Home::new("left-out-lock");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    home.lock(ella());
    let tasks = ModuleName::from_static("tasks");
    for partition in [Partition::Member(ella()), Partition::Household] {
        let epoch = ModuleFile::new(&home.core.data, tasks.clone(), partition).epoch_path();
        let away = epoch.with_extension("away");
        std::fs::rename(&epoch, &away).expect("moved");
        home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
        std::fs::rename(&away, &epoch).expect("moved back");
        let openings = home.begin(&home.dek, UNLOCK_WINDOW_DEFAULT);
        let openings = openings.expect("extended").expect("found");
        assert!(home.lock(ella()));
        assert!(home.core.wait(home.household.open(openings)));
        assert_eq!(home.household.left(ella()), None);
        assert_eq!(home.rooms.are_open(ella()), [false, false]);
    }
}

/// Takes a file of the module `tasks` in `partition` away, and gives what brings it back.
fn without_tasks(home: &Home, partition: Partition) -> impl FnOnce() {
    let tasks = ModuleName::from_static("tasks");
    let epoch = ModuleFile::new(&home.core.data, tasks, partition).epoch_path();
    let away = epoch.with_extension("away");
    std::fs::rename(&epoch, &away).expect("moved");
    move || std::fs::rename(&away, &epoch).expect("moved back")
}

/// A member without the key of the household gets a module of their own back, and leaves the household as it is: closed, so
/// that the next one opens it whole, or open without a module, which an admitted one still gets back beside them.
#[test]
fn another_end_without_the_household_key_leaves_the_household_alone() {
    let home = Home::new("left-out-alone");
    let of_noe = Arc::new(MemberDek::generate(noe(), 1).expect("a key"));
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    home.unlock_alone(&of_noe, UNLOCK_WINDOW_DEFAULT);
    for is_household_open in [false, true] {
        home.lock(ella());
        home.lock(noe());
        let bring_own = without_tasks(&home, Partition::Member(noe()));
        let bring_household = is_household_open.then(|| {
            let bring = without_tasks(&home, Partition::Household);
            home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
            bring
        });
        home.unlock_alone(&of_noe, UNLOCK_WINDOW_DEFAULT);
        assert_eq!(home.rooms.are_open(noe()), [false, false]);
        bring_own();
        if let Some(bring) = bring_household {
            bring();
        }
        let household = || home.rooms.execution.writers(Partition::Household);
        assert_eq!(household().is_some(), is_household_open);

        // With the key too: their window began without it.
        home.unlock(&of_noe, UNLOCK_WINDOW_DEFAULT);
        assert_eq!(home.rooms.are_open(noe()), [false, true]);
        assert_eq!(household().is_some(), is_household_open);

        let own = || home.rooms.execution.writers(Partition::Member(noe()));
        let before = own().expect("open");
        home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
        assert_eq!(home.rooms.are_open(ella()), [true, true]);
        assert!(Arc::ptr_eq(&before, &own().expect("open")));
    }
}

/// What the household is without is known for as long as it is open: whoever found its file and locks before it opens takes
/// nothing from the others.
#[test]
fn a_lock_forgets_no_module_of_the_household() {
    let home = Home::new("left-out-kept");
    let of_noe = Arc::new(MemberDek::generate(noe(), 1).expect("a key"));
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    home.lock(ella());
    let bring = without_tasks(&home, Partition::Household);
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    home.unlock(&of_noe, UNLOCK_WINDOW_DEFAULT);
    bring();
    let openings = home.begin(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let openings = openings.expect("extended").expect("found");
    assert!(home.lock(ella()));
    assert!(home.core.wait(home.household.open(openings)));
    assert_eq!(home.rooms.are_open(noe()), [false, true]);
    home.unlock(&of_noe, UNLOCK_WINDOW_DEFAULT);
    assert_eq!(home.rooms.are_open(noe()), [true, true]);
}

/// An unlock and another end right after it open their files at once, one of them with a module of the household that the
/// other one found closed. Their member stays unlocked, with every module.
#[test]
fn another_end_while_the_files_open_locks_nobody() {
    let home = Home::new("left-out-twice");
    let of_noe = Arc::new(MemberDek::generate(noe(), 1).expect("a key"));
    home.unlock(&of_noe, UNLOCK_WINDOW_DEFAULT);
    home.lock(noe());
    for is_second_first in [false, true] {
        let bring = without_tasks(&home, Partition::Household);
        home.unlock(&of_noe, UNLOCK_WINDOW_DEFAULT);
        bring();
        let begin = || {
            let openings = home.begin(&home.dek, UNLOCK_WINDOW_DEFAULT);
            openings.expect("unlocked").expect("to open")
        };
        let mut both = [begin(), begin()];
        if is_second_first {
            both.reverse();
        }
        home.lock(noe());
        let opened = both.map(|openings| {
            let household = home.household.clone();
            let opening = async move { household.open(openings).await };
            home.rooms.runtime.spawn(opening)
        });
        for opened in opened {
            assert!(home.rooms.runtime.block_on(opened).expect("it ends"));
        }
        assert!(home.household.left(ella()).is_some());
        assert_eq!(home.rooms.are_open(ella()), [true, true]);
        home.lock(ella());
    }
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

/// A job at the state of a plugin that runs as its member is locked has their key until it ends. The lock waits for it.
#[test]
fn a_lock_waits_for_the_key_of_the_state_of_plugins() {
    let home = Home::new("state-root-lent");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let lent = home.household.plugin_state_root(Some(ella()));
    let lent = lent.expect("unlocked");
    let closing = home.household.begin_to_lock(ella()).expect("unlocked");
    assert!(home.household.plugin_state_root(Some(ella())).is_none());
    let household = home.household.clone();
    home.core.wait(async move {
        let locking = tokio::spawn(async move {
            let how = Authentication::Lock;
            household.finish_locking(closing, how).await;
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!locking.is_finished(), "nobody waited for the key");
        drop(lent);
        locking.await.expect("locked");
    });
}

/// What runs for a member ends with the opening it began in: a lock is told once the member is locked, and a quick unlock
/// after it is another opening. A window that is chosen anew goes on with the same one.
#[test]
fn a_lock_is_told_and_the_next_unlock_is_another_opening() {
    let home = Home::new("openings");
    let mut locks = home.household.locks();
    assert_eq!(home.household.opening_of(ella()), None);
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let first = home.household.opening_of(ella()).expect("unlocked");
    home.unlock(&home.dek, MINUTE);
    assert_eq!(home.household.opening_of(ella()), Some(first));
    assert!(!locks.has_changed().expect("it is there"));

    assert!(home.lock(ella()));
    assert!(locks.has_changed().expect("it is there"));
    locks.mark_unchanged();
    assert_eq!(home.household.opening_of(ella()), None);
    home.unlock(&home.dek, MINUTE);
    let second = home.household.opening_of(ella()).expect("unlocked");
    assert_ne!(first, second);

    home.core.clocks.pass(MINUTE);
    assert_eq!(home.household.opening_of(ella()), None);
    home.turn();
    assert!(locks.has_changed().expect("it is there"));
}

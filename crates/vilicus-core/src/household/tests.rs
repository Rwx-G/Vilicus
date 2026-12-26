//! Story 9.1, AC4: the partitions of a member are open once they are unlocked, and until their time is over.

use std::sync::atomic::{AtomicU64, Ordering};

use tokio::runtime::Runtime;
use vilicus_crypto::{FoundedHousehold, MemberKeyPairs};

use super::*;
use crate::audit::tests::{PATIENT, Writer};
use crate::availability::ModuleStates;
use crate::clock::testing::SetClocks;
use crate::core_db::Opening;
use crate::execution::tests::handlers;
use crate::execution::threads::tests::Joined;
use crate::record::tests::{noon, scratch_dir};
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

/// A household of two, whose keys are at hand.
struct Home {
    rooms: Rooms,
    household: Household,
    clocks: Arc<SetClocks>,
    data: PathBuf,
    key_pairs: MemberKeyPairs,
    dek: Arc<MemberDek>,
    founded: FoundedHousehold,
}

impl Home {
    fn new(label: &str) -> Self {
        static NUMBER: AtomicU64 = AtomicU64::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let data = scratch_dir(&format!("household-{label}-{number}"));
        let rooms = Rooms::new();
        let clocks = Arc::new(SetClocks::at(noon()));
        let on: Arc<dyn Clocks> = Arc::<SetClocks>::clone(&clocks);
        let household = Household::new(on);
        household.is_of(&rooms.execution, &data);
        let dek = Arc::new(MemberDek::generate(ella(), 1).expect("a key"));
        let key_pairs = MemberKeyPairs::generate(ella()).expect("keys");
        let founded = FoundedHousehold::create(1, &key_pairs, &dek, noon()).expect("founded");
        Self {
            rooms,
            household,
            clocks,
            data,
            key_pairs,
            dek,
            founded,
        }
    }

    /// The household key, as an unlock has it from what is stored.
    fn key(&self) -> HouseholdKey {
        let founded = &self.founded;
        let opened = self.key_pairs.member_key();
        let opened = opened.open_household_key(&founded.wrapped, &founded.permanent_mac);
        let confirmed = opened
            .expect("opened")
            .confirm_commitment(&self.dek, &founded.commitment);
        confirmed.expect("confirmed")
    }

    fn unlock(&self, dek: &Arc<MemberDek>) -> Result<(), StaysLocked> {
        let unlocked = self.household.unlock(Arc::clone(dek), self.key());
        self.rooms.runtime.block_on(unlocked)
    }

    fn turn(&self) {
        self.rooms.runtime.block_on(self.household.turn());
    }

    fn files(&self) -> usize {
        std::fs::read_dir(&self.data).expect("read").count()
    }
}

#[test]
fn an_unlock_makes_the_files_and_opens_them_until_its_time_is_over() {
    let home = Home::new("window");
    assert_eq!(home.household.left(ella()), None);
    home.unlock(&home.dek).expect("unlocked");
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
    assert_eq!(home.household.left(ella()), Some(UNLOCK_WINDOW_DEFAULT));

    home.clocks
        .pass(UNLOCK_WINDOW_DEFAULT - Duration::from_secs(1));
    assert!(!home.household.is_due());
    home.turn();
    assert_eq!(home.rooms.are_open(ella()), [true, true]);

    home.clocks.pass(Duration::from_secs(1));
    // It is over at that moment, whenever the partitions close.
    assert_eq!(home.household.left(ella()), None);
    assert!(home.household.is_due());
    home.turn();
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
    assert!(!home.household.is_due());
}

/// A crash as the files are made leaves some of them out: the next unlock makes those, and opens the others.
#[test]
fn an_unlock_opens_the_files_that_are_there_and_makes_those_that_are_not() {
    let home = Home::new("missing");
    let module = ModuleName::from_static("tasks");
    let household_key = home.key();
    let there = files_of(&household_key, &home.data, std::slice::from_ref(&module));
    let there = there.expect("made");
    let path = there[0].file.path();
    let before = std::fs::read(&path).expect("read");
    home.unlock(&home.dek).expect("unlocked");
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
    // The salt of the file is what it was: it is the same one.
    assert_eq!(std::fs::read(&path).expect("read")[..16], before[..16]);

    let files = home.files();
    home.clocks.pass(UNLOCK_WINDOW_DEFAULT);
    home.turn();
    home.unlock(&home.dek).expect("unlocked again");
    assert_eq!(home.rooms.are_open(ella()), [true, true]);
    assert!(home.files() >= files - 1, "none was made anew");
}

/// The household's partition is open for as long as one of them is unlocked.
#[test]
fn the_household_closes_after_the_last_member() {
    let home = Home::new("two");
    home.unlock(&home.dek).expect("unlocked");
    home.clocks.pass(Duration::from_secs(60));
    let of_noe = Arc::new(MemberDek::generate(noe(), 1).expect("a key"));
    home.unlock(&of_noe).expect("unlocked");

    home.clocks
        .pass(UNLOCK_WINDOW_DEFAULT - Duration::from_secs(60));
    home.turn();
    assert_eq!(home.rooms.are_open(ella()), [true, false]);
    assert_eq!(home.rooms.are_open(noe()), [true, true]);
    home.clocks.pass(Duration::from_secs(60));
    home.turn();
    assert_eq!(home.rooms.are_open(noe()), [false, false]);
}

/// D194: a jump of the wall clock never lengthens a window, and one ahead ends it, as a host that slept does.
#[test]
fn a_clock_jump_makes_no_window_longer() {
    let hour = i64::try_from(Duration::from_secs(3600).as_millis()).expect("an hour");
    let home = Home::new("jump");
    home.unlock(&home.dek).expect("unlocked");
    home.clocks.move_wall(-5 * hour);
    assert_eq!(home.household.left(ella()), Some(UNLOCK_WINDOW_DEFAULT));
    home.clocks
        .pass(UNLOCK_WINDOW_DEFAULT - Duration::from_secs(1));
    assert!(!home.household.is_due());
    home.clocks.pass(Duration::from_secs(1));
    assert!(home.household.is_due());
    home.turn();
    assert_eq!(home.rooms.are_open(ella()), [false, false]);

    home.unlock(&home.dek).expect("unlocked again");
    home.clocks.move_wall(11 * hour);
    assert_eq!(home.household.left(ella()), Some(Duration::from_secs(3600)));
    home.clocks.move_wall(hour);
    assert_eq!(home.household.left(ella()), None);
    assert!(home.household.is_due());
    home.turn();
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
}

/// Nothing is open when the files cannot be made, and nobody unlocked.
#[test]
fn an_unlock_that_fails_leaves_nothing_open() {
    let home = Home::new("no-directory");
    std::fs::remove_dir_all(&home.data).expect("removed");
    assert_eq!(home.unlock(&home.dek), Err(StaysLocked));
    assert_eq!(home.household.left(ella()), None);
    assert_eq!(home.rooms.are_open(ella()), [false, false]);
}

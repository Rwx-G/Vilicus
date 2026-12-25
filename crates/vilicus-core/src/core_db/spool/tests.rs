//! Story 6.3: the audit spool on the disk, through crashes and changes made behind the Core's back.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use tokio::runtime::Runtime;
use tokio::time::Instant;
use vilicus_proto::audit::{AuditEntry, AuditIdentifiers, AuditOutcome};
use vilicus_storage::{AUDIT_SPOOL_ENTRY_MAX_LEN, AUDIT_SPOOL_FILE_NAME, CORE_FILE_NAME};
use vilicus_types::{ActionName, ErrorCode, Id, Tier};

use super::*;
use crate::alert::queue::QueuedAlert;
use crate::audit::ParameterHashes;
use crate::audit::tests::{LONG, owed};
use crate::clock::testing::SetClocks;
use crate::core_db::tests::{new_paths, utc};
use crate::core_db::{BesideNewCoreDb, CorePaths, create};
use crate::execution::threads::tests::Joined;
use crate::record::tests::noon;

/// The size of the spool of a test.
pub(crate) const SMALL: SpoolSize = SpoolSize {
    entries: 6,
    reserve: 2,
};

impl CoreDb {
    /// Has `core.db` refuse, or not, to be told of the spool, as a disk that is full does.
    pub(crate) async fn leave_untold(&self, is_untold: bool) {
        let set = move |spool: &mut Spool, _: &mut Ring, _: &mut KeeperParts<'_>| {
            spool.is_untold = is_untold;
            Ok(())
        };
        self.with_spool(set).await.expect("open");
    }

    /// Has an entry wait that another version of the Core wrote.
    pub(crate) async fn spool_of_another_version(&self) {
        let append = |spool: &mut Spool, ring: &mut Ring, keeper: &mut KeeperParts<'_>| {
            let number = ring.row.next;
            let place = AuditSpoolPlace {
                spool: ring.row.spool,
                sequence: number,
            };
            let sealed = spool.key.seal(place, b"of another version")?;
            let slot = slot_of(ring.row.slots, number);
            ring.file.write(slot, number, &sealed).expect("written");
            ring.row.next += 1;
            spool.keep(ring, 0, keeper);
            Ok(())
        };
        self.with_spool(append).await.expect("spooled");
    }
}

/// Bytes of a slot of the file.
const SLOT: usize = 2048;

/// A `core.db` and its spool, opened and closed as the test says.
struct Files {
    paths: CorePaths,
    clocks: Arc<SetClocks>,
    runtime: Runtime,
}

struct Opened<'a> {
    files: &'a Files,
    db: CoreDb,
    threads: Joined,
}

impl Files {
    fn new(label: &str) -> Self {
        let paths = new_paths(label);
        let clocks = Arc::new(SetClocks::at(noon()));
        create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &*clocks).expect("created");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a runtime");
        Self {
            paths,
            clocks,
            runtime,
        }
    }

    fn open(&self, size: SpoolSize) -> Opened<'_> {
        let threads = Joined::new();
        let clocks = Arc::<SetClocks>::clone(&self.clocks);
        let db = CoreDb::open(
            &self.paths,
            clocks,
            Arc::default(),
            size,
            LONG,
            &threads,
            &ParameterHashes::unkeyed(),
        )
        .expect("opened");
        Opened {
            files: self,
            db,
            threads,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.paths.data.join(name)
    }

    fn bytes(&self) -> Vec<u8> {
        fs::read(self.path(AUDIT_SPOOL_FILE_NAME)).expect("read")
    }

    fn core_db(&self) -> Vec<u8> {
        fs::read(self.path(CORE_FILE_NAME)).expect("read")
    }

    fn core_db_once_closed(&self, core: Opened<'_>) -> Vec<u8> {
        core.close();
        self.core_db()
    }

    fn put_core_db(&self, bytes: &[u8]) {
        fs::write(self.path(CORE_FILE_NAME), bytes).expect("written");
    }

    /// Puts a new `core.db` in the place of this one, under the same instance key.
    fn renew_core_db(&self) {
        fs::remove_file(self.path(CORE_FILE_NAME)).expect("removed");
        let beside = BesideNewCoreDb::ExistingWrappers;
        create(&self.paths, &utc(), beside, &*self.clocks).expect("created");
    }

    fn put(&self, bytes: &[u8]) {
        fs::write(self.path(AUDIT_SPOOL_FILE_NAME), bytes).expect("written");
    }
}

impl Opened<'_> {
    fn state(&self) -> Result<SpoolState, SpoolRefused> {
        self.files.runtime.block_on(self.db.spool_state())
    }

    fn spool(&self, number: u8) -> Result<SpoolState, SpoolRefused> {
        self.spool_as(number, Standing::Ordinary)
    }

    fn spool_as(&self, number: u8, standing: Standing) -> Result<SpoolState, SpoolRefused> {
        let spooling = self.db.spool(owed(number), standing);
        self.files.runtime.block_on(spooling)
    }

    fn page(&self) -> Vec<Spooled> {
        self.files
            .runtime
            .block_on(self.db.spooled())
            .expect("read")
    }

    fn pass(&self, next: u64, altered: u64) -> SpoolState {
        let passing = self.db.spool_passed(next, altered);
        self.files.runtime.block_on(passing).expect("passed")
    }

    /// The entries that wait, each by the number [`owed`] made it of, or `None` when it is altered.
    fn waiting(&self) -> Vec<Option<u8>> {
        let numbered: Vec<_> = (0..=20).map(owed).collect();
        let number = |entry: OwedEntry| {
            let place = numbered.iter().position(|known| *known == entry);
            u8::try_from(place.expect("one of the test's")).expect("small")
        };
        let page = self.page();
        page.into_iter()
            .map(|one| one.entry.ok().map(number))
            .collect()
    }

    /// How many times the instance admin was told of an altered entry.
    fn told(&self) -> u32 {
        let alerts: Vec<QueuedAlert> = self.files.runtime.block_on(self.db.alerts()).expect("read");
        let altered = Alert::from(InstanceAdminAlert::AuditSpoolAltered);
        let told = alerts.iter().filter(|queued| queued.alert == altered);
        told.map(|queued| queued.times).sum()
    }

    fn close(self) {
        self.db.stop();
        let ended = async { self.threads.ended(Instant::now() + LONG).await };
        self.files.runtime.block_on(ended);
        assert_eq!(self.threads.left(), 0, "it is closed");
    }
}

fn some(numbers: impl IntoIterator<Item = u8>) -> Vec<Option<u8>> {
    numbers.into_iter().map(Some).collect()
}

/// AC1: the entries wait in the order they came, also through a restart, until they are passed over.
#[test]
fn entries_wait_in_their_order_through_a_restart() {
    let files = Files::new("spool-order");
    let core = files.open(SMALL);
    let empty = SpoolState {
        waiting: 0,
        has_room: true,
        has_room_for_reads: true,
    };
    assert_eq!(core.state(), Ok(empty));
    for number in 1..=3 {
        let state = core.spool(number).expect("spooled");
        assert_eq!(state.waiting, u64::from(number));
    }
    assert_eq!(core.pass(1, 0).waiting, 2);
    core.close();
    let core = files.open(SMALL);
    assert_eq!(core.state().expect("open").waiting, 2);
    core.spool(4).expect("spooled");
    assert_eq!(core.waiting(), some([2, 3, 4]));
    let numbers: Vec<_> = core.page().iter().map(|one| one.number).collect();
    assert_eq!(numbers, [1, 2, 3], "a number is never used again");
    assert_eq!(core.pass(4, 0), empty);
    core.close();
    let core = files.open(SMALL);
    assert_eq!(core.state(), Ok(empty));
    assert_eq!(core.told(), 0);
}

/// AC4: an entry of any kind has the operator's room, one of the emergency set that and the reserve, and the
/// reserve ends too. A place is free again once its entry is passed over.
#[test]
fn a_full_spool_refuses_and_keeps_its_reserve() {
    let files = Files::new("spool-full");
    let core = files.open(SMALL);
    for number in 1..=6 {
        assert_eq!(core.spool(number).expect("room").has_room, number < 6);
    }
    assert_eq!(core.spool(7), Err(SpoolRefused::Full));
    for number in 7..=8 {
        let state = core.spool_as(number, Standing::Emergency).expect("reserve");
        assert!(!state.has_room);
    }
    let no_reserve = core.spool_as(9, Standing::Emergency);
    assert_eq!(no_reserve, Err(SpoolRefused::Full));
    assert_eq!(core.waiting(), some(1..=8), "nothing was written over");
    assert!(!core.pass(2, 0).has_room);
    assert!(core.pass(3, 0).has_room);
    core.spool(9).expect("room");
    assert_eq!(core.waiting(), some(4..=9));
}

/// The entries of reads, and of what was refused or failed, have a part of the operator's room. No number of them
/// stops a write, whatever else waits.
#[test]
fn what_changes_nothing_takes_its_part_only() {
    let files = Files::new("spool-share");
    let core = files.open(SMALL);
    let code = ErrorCode::from_static("test.refused");
    let entries = [
        (Tier::Read, AuditOutcome::Done),
        (Tier::ReversibleWrite, AuditOutcome::Refused(code.clone())),
        (Tier::HumanOnly, AuditOutcome::Failed(code)),
        (Tier::Read, AuditOutcome::Unknown),
    ];
    let spool = |number: u8| {
        let (tier, outcome) = entries[usize::from(number) % entries.len()].clone();
        let entry = AuditEntry {
            tier,
            outcome,
            ..owed(number).entry().clone()
        };
        let stored = vilicus_proto::CanonicalBytes::encode(&entry).expect("encoded");
        let entry = OwedEntry::from_stored(stored.as_bytes()).expect("decoded");
        files
            .runtime
            .block_on(core.db.spool(entry, Standing::Ordinary))
    };
    // Four fifths of six.
    for number in 0..4 {
        let state = spool(number).expect("room");
        assert!(state.has_room);
        assert_eq!(state.has_room_for_reads, number < 3);
    }
    for number in 4..8 {
        assert_eq!(spool(number), Err(SpoolRefused::Full), "{number}");
    }
    assert!(core.spool(8).expect("room").has_room);
    assert!(!core.spool(9).expect("room").has_room);
    assert_eq!(core.spool(10), Err(SpoolRefused::Full));
}

/// The ring goes round many times.
#[test]
fn a_slot_is_used_again_once_its_entry_is_passed_over() {
    let files = Files::new("spool-ring");
    let core = files.open(SMALL);
    let mut next = 0;
    for round in 0..9 {
        for number in 1..=5 {
            core.spool(number + round).expect("room");
        }
        assert_eq!(core.waiting(), some(1 + round..=5 + round));
        next += 5;
        assert_eq!(core.pass(next, 0).waiting, 0);
    }
    assert_eq!(core.told(), 0);
}

/// AC5: whatever was done to the file, an entry that is not as it was written is not given back, the others
/// are, and each is counted.
#[test]
fn an_entry_changed_on_the_disk_is_found_and_the_others_are_not_lost() {
    let slot = |number: usize| (number + 1) * SLOT;
    let flipped = |bytes: &mut Vec<u8>, at: usize| bytes[at] ^= 1;
    type Change<'a> = &'a dyn Fn(&mut Vec<u8>);
    let cases: [(&str, Change<'_>, &[u8]); 9] = [
        ("byte", &|bytes| flipped(bytes, slot(1) + 60), &[2]),
        ("number", &|bytes| flipped(bytes, slot(1) + 7), &[2]),
        ("length", &|bytes| flipped(bytes, slot(1) + 9), &[2]),
        ("removed", &|bytes| bytes[slot(2)..slot(3)].fill(0), &[3]),
        ("first", &|bytes| bytes[slot(0)..slot(1)].fill(0), &[1]),
        ("last", &|bytes| bytes[slot(4)..slot(5)].fill(0), &[5]),
        ("cut", &|bytes| bytes.truncate(slot(3) + 10), &[4, 5]),
        (
            "swapped",
            &|bytes| {
                let (one, other) = bytes.split_at_mut(slot(2));
                one[slot(1)..].swap_with_slice(&mut other[..SLOT]);
            },
            &[2, 3],
        ),
        (
            "renumbered",
            // The next entry in the place of this one, under its number.
            &|bytes| {
                bytes.copy_within(slot(2)..slot(3), slot(1));
                bytes[slot(1) + 7] = 1;
            },
            &[2],
        ),
    ];
    for (name, change, lost) in cases {
        let files = Files::new(&format!("spool-altered-{name}"));
        let core = files.open(SMALL);
        for number in 1..=5 {
            core.spool(number).expect("spooled");
        }
        core.close();
        let mut bytes = files.bytes();
        change(&mut bytes);
        files.put(&bytes);
        let core = files.open(SMALL);
        let expected: Vec<_> = (1..=5)
            .map(|number| (!lost.contains(&number)).then_some(number))
            .collect();
        assert_eq!(core.waiting(), expected, "{name}");
        assert_eq!(core.pass(5, lost.len() as u64).waiting, 0);
        core.close();
        // Once, also after a restart.
        let core = files.open(SMALL);
        assert_eq!(core.told() as usize, lost.len(), "{name}");
        core.spool(6).expect("spooled");
        assert_eq!(core.waiting(), some([6]), "{name}");
    }
}

/// An older copy of the file has none of the entries that came after it, and one that is gone has none: each is
/// missed.
#[test]
fn an_older_file_or_none_is_found() {
    let files = Files::new("spool-older");
    let core = files.open(SMALL);
    for number in 1..=2 {
        core.spool(number).expect("spooled");
    }
    core.close();
    let older = files.bytes();
    let core = files.open(SMALL);
    core.pass(2, 0);
    for number in 3..=5 {
        core.spool(number).expect("spooled");
    }
    core.close();
    files.put(&older);
    let core = files.open(SMALL);
    assert_eq!(core.waiting(), [None, None, None]);
    core.pass(5, 3);
    assert_eq!(core.told(), 3);
    core.spool(6).expect("spooled");
    core.spool(7).expect("spooled");
    core.close();
    fs::remove_file(files.path(AUDIT_SPOOL_FILE_NAME)).expect("removed");
    let core = files.open(SMALL);
    assert_eq!(core.state().expect("a new one").waiting, 0);
    assert_eq!(core.told(), 5);
    core.spool(8).expect("spooled");
    assert_eq!(core.waiting(), some([8]));
    core.close();
    // The file of another spool has none of this one's: its own wait, and what waited is missed.
    files.put(&older);
    for _ in 0..2 {
        let core = files.open(SMALL);
        assert_eq!(core.waiting(), some([1, 2]));
        assert_eq!(core.told(), 6);
        core.close();
    }
}

/// The review of Story 6.3, M1: an older `core.db`, as from a backup, knows neither the entries that came
/// since nor that the ring went round. All that the file still has waits again.
#[test]
fn an_older_core_db_loses_no_entry_of_the_file() {
    let files = Files::new("spool-older-core-db");
    let core = files.open(SMALL);
    core.spool(1).expect("spooled");
    core.pass(1, 0);
    core.close();
    let older = files.core_db();
    let core = files.open(SMALL);
    for number in 2..=5 {
        core.spool(number).expect("spooled");
    }
    core.pass(5, 0);
    for number in 6..=11 {
        core.spool(number).expect("spooled");
    }
    assert_eq!(core.waiting(), some(6..=11));
    core.close();
    files.put_core_db(&older);
    for _ in 0..2 {
        let core = files.open(SMALL);
        // The fourth and fifth were sent already, and their slots not used again.
        assert_eq!(core.waiting(), some(4..=11));
        assert_eq!(core.told(), 0);
        core.close();
    }
    let core = files.open(SMALL);
    core.pass(11, 0);
    core.spool(12).expect("spooled");
    assert_eq!(core.waiting(), some([12]));
}

/// The same where the file was made anew since, for another size: it is of a spool that `core.db` does not know.
#[test]
fn an_older_core_db_takes_the_spool_that_was_made_since() {
    let files = Files::new("spool-older-resized");
    let core = files.open(SMALL);
    core.spool(1).expect("spooled");
    core.pass(1, 0);
    let nothing_waits = files.core_db_once_closed(core);
    let core = files.open(SMALL);
    core.spool(2).expect("spooled");
    let one_waits = files.core_db_once_closed(core);
    let core = files.open(SMALL);
    core.pass(2, 0);
    core.close();
    let other = SpoolSize {
        entries: 5,
        ..SMALL
    };
    let core = files.open(other);
    for number in 3..=5 {
        core.spool(number).expect("spooled");
    }
    core.close();
    for (older, missed) in [(nothing_waits, 0), (one_waits, 1)] {
        files.put_core_db(&older);
        for _ in 0..2 {
            let core = files.open(other);
            assert_eq!(core.waiting(), some(3..=5));
            assert_eq!(core.told(), missed, "what that core.db had waiting");
            core.close();
        }
    }
}

/// A full spool that `core.db` knows nothing of, reserve included.
#[test]
fn a_full_spool_unknown_to_core_db_is_found() {
    let files = Files::new("spool-older-full");
    let core = files.open(SMALL);
    core.state().expect("open");
    let older = files.core_db_once_closed(core);
    let core = files.open(SMALL);
    for number in 1..=8 {
        core.spool_as(number, Standing::Emergency).expect("room");
    }
    core.close();
    files.put_core_db(&older);
    let core = files.open(SMALL);
    assert_eq!(core.waiting(), some(1..=8));
}

/// An altered entry among those `core.db` does not know hides none of the others.
#[test]
fn an_altered_entry_hides_none_that_core_db_does_not_know() {
    let files = Files::new("spool-older-altered");
    let core = files.open(SMALL);
    core.spool(1).expect("spooled");
    let older = files.core_db_once_closed(core);
    let core = files.open(SMALL);
    for number in 2..=5 {
        core.spool(number).expect("spooled");
    }
    core.close();
    files.put_core_db(&older);
    let mut bytes = files.bytes();
    bytes[2 * SLOT + 60] ^= 1;
    files.put(&bytes);
    let core = files.open(SMALL);
    assert_eq!(core.waiting(), [Some(1), None, Some(3), Some(4), Some(5)]);
}

/// A first slot that names another spool takes nothing from the entries, which say themselves whose they are:
/// none is told as altered, at no start.
#[test]
fn an_altered_id_of_the_spool_loses_no_entry() {
    let files = Files::new("spool-id-altered");
    let core = files.open(SMALL);
    for number in 1..=4 {
        core.spool(number).expect("spooled");
    }
    core.close();
    let mut bytes = files.bytes();
    bytes[16] ^= 1;
    files.put(&bytes);
    for _ in 0..2 {
        let core = files.open(SMALL);
        assert_eq!(core.waiting(), some(1..=4));
        assert_eq!(core.told(), 0);
        core.close();
    }
}

/// An altered first slot is not kept: the file is made anew as soon as nothing waits in it, while the Core runs and
/// as it starts, and nobody is told, since nothing is lost.
#[test]
fn an_empty_spool_with_an_altered_id_is_made_anew() {
    let files = Files::new("spool-id-renewed");
    let alter_id = || {
        let mut bytes = files.bytes();
        bytes[16] ^= 1;
        files.put(&bytes);
        bytes[..SLOT].to_vec()
    };
    let core = files.open(SMALL);
    core.spool(1).expect("spooled");
    core.close();
    let altered = alter_id();
    let core = files.open(SMALL);
    core.pass(1, 0);
    assert_ne!(files.bytes()[..SLOT], altered);
    core.close();
    let altered = alter_id();
    let core = files.open(SMALL);
    assert_eq!(core.waiting(), []);
    assert_ne!(files.bytes()[..SLOT], altered);
    // The new one is as good as any.
    core.spool(2).expect("spooled");
    core.close();
    let core = files.open(SMALL);
    assert_eq!(core.waiting(), some([2]));
    assert_eq!(core.told(), 0);
}

/// With the first slot altered, an entry that does not open is counted once: in its turn when it waits, and as the
/// spool is opened when nothing else says that there was one.
#[test]
fn an_altered_id_of_the_spool_hides_no_altered_entry() {
    let files = Files::new("spool-id-and-entries");
    let core = files.open(SMALL);
    core.spool(1).expect("spooled");
    let older = files.core_db_once_closed(core);
    let core = files.open(SMALL);
    for number in 2..=5 {
        core.spool(number).expect("spooled");
    }
    core.close();
    files.put_core_db(&older);
    let mut bytes = files.bytes();
    bytes[16] ^= 1;
    // The second, and the last, which that core.db does not know.
    bytes[2 * SLOT + 60] ^= 1;
    bytes[5 * SLOT + 60] ^= 1;
    files.put(&bytes);
    let core = files.open(SMALL);
    assert_eq!(core.waiting(), [Some(1), None, Some(3), Some(4)]);
    assert_eq!(core.told(), 1, "the last");
    core.pass(4, 1);
    assert_eq!(core.told(), 2);
}

/// A file that is no spool any more is never replaced without a word: with a new `core.db`, which knows of no
/// entry, and with one that has none waiting.
#[test]
fn a_file_that_is_no_spool_any_more_is_told() {
    for is_new in [true, false] {
        for how in ["cut", "marked"] {
            let files = Files::new(&format!("spool-none-{is_new}-{how}"));
            let core = files.open(SMALL);
            core.state().expect("open");
            let older = files.core_db_once_closed(core);
            let core = files.open(SMALL);
            for number in 1..=4 {
                core.spool(number).expect("spooled");
            }
            core.close();
            let mut bytes = files.bytes();
            if how == "cut" {
                bytes.truncate(SLOT / 2);
            } else {
                bytes[0] ^= 1;
            }
            files.put(&bytes);
            if is_new {
                files.renew_core_db();
            } else {
                files.put_core_db(&older);
            }
            for _ in 0..2 {
                let core = files.open(SMALL);
                if how == "marked" && !is_new {
                    // Its entries say what it is.
                    assert_eq!(core.waiting(), some(1..=4));
                    assert_eq!(core.told(), 0);
                } else {
                    assert_eq!(core.waiting(), []);
                    assert_eq!(core.told(), 1, "{is_new} {how}");
                }
                core.close();
            }
        }
    }
}

/// A crash after the entry was written and before `core.db` knew: the file is one entry ahead.
#[test]
fn an_entry_core_db_does_not_know_yet_is_found() {
    let files = Files::new("spool-ahead");
    let core = files.open(SMALL);
    core.spool(1).expect("spooled");
    core.close();
    let before = fs::read(files.path(CORE_FILE_NAME)).expect("read");
    let core = files.open(SMALL);
    core.spool(2).expect("spooled");
    core.spool(3).expect("spooled");
    core.close();
    fs::write(files.path(CORE_FILE_NAME), before).expect("written");
    for _ in 0..2 {
        let core = files.open(SMALL);
        assert_eq!(core.waiting(), some([1, 2, 3]));
        core.close();
    }
}

/// A crash before the file has the whole entry: nobody was told that it waits, and the next one takes its
/// place.
#[test]
fn an_entry_written_in_part_is_none() {
    let files = Files::new("spool-torn");
    let core = files.open(SMALL);
    core.spool(1).expect("spooled");
    core.close();
    let before = fs::read(files.path(CORE_FILE_NAME)).expect("read");
    let core = files.open(SMALL);
    core.spool(2).expect("spooled");
    core.close();
    fs::write(files.path(CORE_FILE_NAME), before).expect("written");
    let mut bytes = files.bytes();
    bytes[2 * SLOT + 100..3 * SLOT].fill(0);
    files.put(&bytes);
    let core = files.open(SMALL);
    assert_eq!(core.waiting(), some([1]));
    core.spool(3).expect("spooled");
    assert_eq!(core.waiting(), some([1, 3]));
    assert_eq!(core.told(), 0);
}

/// With a new `core.db` under the same instance key, the entries of the file wait again, those that were sent
/// as well; under another key none is read, and the instance admin is told.
#[test]
fn the_file_outlives_its_core_db() {
    let files = Files::new("spool-new-core-db");
    let core = files.open(SMALL);
    for number in 1..=7 {
        core.spool_as(number, Standing::Emergency).expect("spooled");
    }
    core.pass(4, 0);
    for number in 8..=10 {
        core.spool_as(number, Standing::Emergency).expect("spooled");
    }
    core.close();
    files.renew_core_db();
    let core = files.open(SMALL);
    // The first two were written over.
    assert_eq!(core.waiting(), some(3..=10));
    core.close();
    fs::write(&files.paths.instance_key, [0x43; 32]).expect("written");
    files.renew_core_db();
    let core = files.open(SMALL);
    assert_eq!(core.state().expect("a new one").waiting, 0);
    assert_eq!(core.told(), 8);
}

/// An entry from long ago put back in its slot does not have a new `core.db` look for all that came since.
#[test]
fn an_adopted_file_has_no_more_entries_than_slots() {
    let files = Files::new("spool-adopted-old");
    let core = files.open(SMALL);
    core.spool(1).expect("spooled");
    core.close();
    let old = files.bytes()[SLOT..2 * SLOT].to_vec();
    let core = files.open(SMALL);
    core.pass(1, 0);
    for number in 2..=20 {
        core.spool(number).expect("spooled");
        core.pass(u64::from(number), 0);
    }
    core.close();
    let mut bytes = files.bytes();
    bytes[SLOT..2 * SLOT].copy_from_slice(&old);
    files.put(&bytes);
    files.renew_core_db();
    let core = files.open(SMALL);
    // The number 16, of the entry 17, is the one that was written over.
    let expected = (13..=20).map(|number| (number != 17).then_some(number));
    assert_eq!(core.waiting(), expected.collect::<Vec<_>>());
}

/// AC2: a smaller setting loses nothing: it refuses until fewer wait. The file takes its new size once it is
/// empty, whichever way the setting went.
#[test]
fn another_size_applies_without_losing_an_entry() {
    let slots_of = |files: &Files| files.bytes().len() / SLOT - 1;
    let files = Files::new("spool-resized");
    let core = files.open(SMALL);
    for number in 1..=5 {
        core.spool(number).expect("spooled");
    }
    core.close();
    let smaller = SpoolSize {
        entries: 2,
        ..SMALL
    };
    let core = files.open(smaller);
    assert!(!core.state().expect("open").has_room);
    assert_eq!(core.spool(6), Err(SpoolRefused::Full));
    core.spool_as(6, Standing::Emergency).expect("reserve");
    assert_eq!(core.waiting(), some(1..=6));
    assert_eq!(slots_of(&files), 8);
    assert!(!core.pass(4, 0).has_room, "two wait");
    assert!(core.pass(5, 0).has_room);
    assert_eq!(core.pass(6, 0).waiting, 0);
    assert_eq!(slots_of(&files), 4);
    core.spool(7).expect("spooled");
    core.close();
    let core = files.open(SMALL);
    assert_eq!(core.waiting(), some([7]));
    core.spool(8).expect("spooled");
    // No more than the file of the smaller size has.
    assert_eq!(core.spool(9), Err(SpoolRefused::Full));
    core.pass(2, 0);
    assert_eq!(slots_of(&files), 8);
    core.close();
    // An empty one takes it as it is opened.
    let core = files.open(smaller);
    core.state().expect("open");
    assert_eq!(slots_of(&files), 4);
    assert_eq!(core.told(), 0);
}

/// A file that cannot be made is no spool, for a time, and is said once.
#[test]
fn a_file_that_cannot_be_made_is_tried_again_later() {
    let files = Files::new("spool-unmade");
    let path = files.path(AUDIT_SPOOL_FILE_NAME);
    fs::create_dir(&path).expect("made");
    let core = files.open(SMALL);
    assert_eq!(core.state(), Err(SpoolRefused::Unavailable));
    fs::remove_dir(&path).expect("removed");
    assert_eq!(core.spool(1), Err(SpoolRefused::Unavailable));
    files.clocks.pass(RETRY_WAIT);
    core.spool(1).expect("spooled");
    let lines = crate::log::captured::lines().concat();
    assert_eq!(lines.matches("there is no spool").count(), 1, "{lines}");
}

/// The longest entry there can be has its place.
#[test]
fn the_longest_entry_fits_a_slot() {
    let longest = "a".repeat(64);
    let id = |number: u8| Id::new_v7(noon(), [number; 10]).expect("in range");
    let entry = AuditEntry {
        assistant: Some(id(1)),
        task: Some(id(2)),
        member: Some(id(3)),
        capability_token: Some(id(4)),
        action: ActionName::parse(&longest).expect("a name"),
        tier: Tier::ReversibleWrite,
        identifiers: AuditIdentifiers::new((0..64).map(id).collect()).expect("the most"),
        outcome: AuditOutcome::Refused(ErrorCode::parse(&longest).expect("a code")),
        ..owed(1).entry().clone()
    };
    assert!(AuditIdentifiers::new((0..65).map(id).collect()).is_none());
    let stored = vilicus_proto::CanonicalBytes::encode(&entry).expect("encoded");
    let length = stored.as_bytes().len() + vilicus_crypto::AUDIT_SPOOL_SEAL_LEN;
    // With what a further field of an entry would take.
    assert!(length + 128 <= AUDIT_SPOOL_ENTRY_MAX_LEN, "{length}");
    let owed = OwedEntry::from_stored(stored.as_bytes()).expect("decoded");
    let files = Files::new("spool-longest");
    let core = files.open(SMALL);
    let spooling = core.db.spool(owed.clone(), Standing::Ordinary);
    files.runtime.block_on(spooling).expect("spooled");
    assert_eq!(core.page()[0].entry, Ok(owed));
}

/// Nothing of an entry can be read on the disk.
#[test]
fn the_file_does_not_show_its_entries() {
    let files = Files::new("spool-sealed");
    let core = files.open(SMALL);
    core.spool(1).expect("spooled");
    let action = b"test.owed";
    let holds = |path: &Path| {
        let bytes = fs::read(path).expect("read");
        bytes.windows(action.len()).any(|part| part == action)
    };
    assert!(!holds(&files.path(AUDIT_SPOOL_FILE_NAME)));
}

/// While `core.db` cannot be written, entries still wait, and no slot is written over that `core.db` thinks
/// waits.
#[test]
fn a_core_db_that_cannot_be_written_loses_no_entry() {
    let clocks = Arc::new(SetClocks::at(noon()));
    let (mut keeper, disk) = crate::core_db::tests::keeper_on_a_disk("spool-disk-full", &clocks);
    let spool = |keeper: &mut Keeper, number: u8| {
        let append = |spool: &mut Spool, ring: &mut Ring, parts: &mut KeeperParts<'_>| {
            spool.append(ring, &owed(number), Standing::Ordinary, parts)
        };
        keeper.with_spool(append).map(|((), state)| state)
    };
    let pass = |keeper: &mut Keeper, next: u64| {
        let pass = |spool: &mut Spool, ring: &mut Ring, parts: &mut KeeperParts<'_>| {
            spool.passed(ring, next, 1, parts);
            Ok(())
        };
        keeper.with_spool(pass).expect("open").1
    };
    for number in 1..=4 {
        spool(&mut keeper, number).expect("spooled");
    }
    disk.fill(true);
    spool(&mut keeper, 5).expect("the file has its space");
    let state = pass(&mut keeper, 5);
    assert_eq!((state.waiting, state.has_room), (0, true));
    let altered = Alert::from(InstanceAdminAlert::AuditSpoolAltered);
    assert_eq!(keeper.alerts.raised(), [altered], "told all the same");
    let state = spool(&mut keeper, 6).expect("the sixth place");
    assert!(!state.has_room, "as the next one is answered");
    assert_eq!(spool(&mut keeper, 7), Err(SpoolRefused::Full));
    disk.fill(false);
    assert!(pass(&mut keeper, 5).has_room);
    spool(&mut keeper, 7).expect("free again");
}

/// The review of Story 6.3, M2: when `core.db` could not be told that the last entries were sent, a turn of its
/// writer tells it once it can be written, and the places are free again.
#[test]
fn a_spool_that_core_db_could_not_be_told_of_is_free_again() {
    let clocks = Arc::new(SetClocks::at(noon()));
    let (mut keeper, disk) = crate::core_db::tests::keeper_on_a_disk("spool-settled", &clocks);
    let state = |keeper: &mut Keeper| keeper.with_spool(|_, _, _| Ok(())).expect("open").1;
    for number in 1..=6 {
        let append = |spool: &mut Spool, ring: &mut Ring, parts: &mut KeeperParts<'_>| {
            spool.append(ring, &owed(number), Standing::Ordinary, parts)
        };
        keeper.with_spool(append).expect("spooled");
    }
    disk.fill(true);
    let pass = |spool: &mut Spool, ring: &mut Ring, parts: &mut KeeperParts<'_>| {
        spool.passed(ring, 6, 0, parts);
        Ok(())
    };
    keeper.with_spool(pass).expect("open");
    keeper.turn(false);
    let stuck = SpoolState {
        waiting: 0,
        has_room: false,
        has_room_for_reads: false,
    };
    assert_eq!(state(&mut keeper), stuck);
    disk.fill(false);
    keeper.turn(false);
    assert!(state(&mut keeper).has_room);
}

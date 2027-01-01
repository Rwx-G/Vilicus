//! Story 9.9: the files of a member are all under the new key or all under the old one, wherever a re-key is cut short.

use std::fs;
use std::path::PathBuf;

use vilicus_types::{Id, ModuleName, Partition};

use super::{CopiedFile, RekeyedCopies};
use crate::error::Error;
use crate::tests::{
    EPOCH, KEY, TestKey, create_module_file, key_text, raw_connection_keyed, scratch_dir,
};
use crate::{KeyEpoch, ModuleFile, Read, create, open, read_epoch};

const NEW_KEY: TestKey = TestKey(key_text([0x3c; 32]));
const NEW: KeyEpoch = KeyEpoch {
    partition_root_version: EPOCH.partition_root_version + 1,
    generation: 0,
};

fn member(number: u8) -> Id {
    Id::from_bytes([1, 0x9e, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, number]).expect("an id")
}

/// The files of two modules for one member, beside those of another member and of the household.
struct Files {
    data: PathBuf,
    copies: RekeyedCopies,
    own: Vec<ModuleFile>,
}

impl Files {
    fn new(label: &str) -> Self {
        let data = scratch_dir(label);
        let made = |module, of, text: &str| {
            let file = ModuleFile::new(&data, ModuleName::from_static(module), of);
            let made = create(&file, &KEY, EPOCH).expect("created");
            made.close().expect("closed");
            let raw = raw_connection_keyed(&file.path(), &KEY.0);
            raw.execute_batch(&format!(
                "CREATE TABLE items (label TEXT NOT NULL); INSERT INTO items VALUES ('{text}');"
            ))
            .expect("filled");
            raw.close().expect("closed");
            file
        };
        let own = ["calendar", "tasks"];
        let own = own.map(|module| made(module, Partition::Member(member(1)), module));
        made("tasks", Partition::Member(member(2)), "another");
        create_module_file(&data);
        Self {
            copies: RekeyedCopies::of(&data, member(1)),
            data,
            own: own.to_vec(),
        }
    }

    /// Every copy, as before `wrappers.db` is written.
    fn copied(&self) -> Vec<CopiedFile> {
        self.copies.begin().expect("begun");
        let files = self.copies.files().expect("found").into_iter();
        files
            .map(|file| {
                let added = self.copies.add(&file, &KEY, &NEW_KEY, NEW);
                added.expect("copied")
            })
            .collect()
    }

    /// Each file opens with `key` alone, at `epoch`, and has what it had; no copy is left.
    fn are_under(&self, key: &TestKey, epoch: KeyEpoch) {
        let other = if key.0 == KEY.0 { &NEW_KEY } else { &KEY };
        for file in &self.own {
            assert_eq!(read_epoch(file).expect("a sidecar"), epoch);
            assert!(matches!(open::<Read>(file, other), Err(Error::WrongKey)));
            let opened = open::<Read>(file, key).expect("opened");
            assert_eq!(opened.epoch(), epoch);
            opened.close().expect("closed");
            let label: String = raw_connection_keyed(&file.path(), &key.0)
                .query_row("SELECT label FROM items", [], |row| row.get(0))
                .expect("read");
            assert_eq!(label, file.module().as_str());
        }
        assert!(!self.copies.directory().exists());
    }
}

#[test]
fn the_files_of_the_member_alone_are_found() {
    let files = Files::new("rekeyed-found");
    fs::write(files.data.join("tasks.db"), "").expect("written");
    fs::write(files.data.join("notes.txt"), "").expect("written");
    assert_eq!(files.copies.files().expect("found"), files.own);
}

#[test]
fn the_copies_take_the_place_of_the_files_at_their_version() {
    let files = Files::new("rekeyed-whole");
    let before: Vec<_> = files.own.iter().map(|one| fs::read(one.path())).collect();
    files.copied();
    for (file, before) in files.own.iter().zip(before) {
        assert_eq!(fs::read(file.path()).expect("read"), before.expect("read"));
    }
    let settled = files.copies.settle(NEW.partition_root_version);
    assert_eq!(settled.expect("settled"), files.own.len());
    files.are_under(&NEW_KEY, NEW);
    let again = files.copies.settle(NEW.partition_root_version);
    assert_eq!(again.expect("nothing to do"), 0);
    files.are_under(&NEW_KEY, NEW);
}

/// `wrappers.db` was not written: the files stay as they are.
#[test]
fn copies_of_a_version_that_was_not_committed_go() {
    let files = Files::new("rekeyed-old");
    files.copied();
    let settled = files.copies.settle(EPOCH.partition_root_version);
    assert_eq!(settled.expect("settled"), 0);
    files.are_under(&KEY, EPOCH);
}

/// The Core ended while the last copy was made, or re-keyed.
#[test]
fn a_copy_that_was_not_finished_goes() {
    for pending in [false, true] {
        let files = Files::new("rekeyed-half");
        files.copied();
        let name = files.own[1].file_name();
        let half = files.copies.directory().join(format!("{name}.epoch"));
        if pending {
            fs::copy(&half, half.with_extension("epoch.next")).expect("copied");
        } else {
            fs::remove_file(half).expect("removed");
        }
        let settled = files.copies.settle(EPOCH.partition_root_version);
        assert_eq!(settled.expect("settled"), 0);
        files.are_under(&KEY, EPOCH);
    }
}

/// The Core ended after `wrappers.db` was written, at each point of the exchange.
#[test]
fn an_exchange_that_was_cut_short_goes_on() {
    for whole in 0..2 {
        for is_between in [false, true] {
            let files = Files::new("rekeyed-cut");
            files.copied();
            let copies = files.copies.directory();
            for (at, file) in files.own.iter().enumerate() {
                let sidecar = format!("{}.epoch", file.file_name());
                if at < whole || (at == whole && is_between) {
                    fs::rename(copies.join(file.file_name()), file.path()).expect("moved");
                }
                if at < whole {
                    fs::rename(copies.join(sidecar), file.epoch_path()).expect("moved");
                }
            }
            let settled = files.copies.settle(NEW.partition_root_version);
            settled.expect("settled");
            files.are_under(&NEW_KEY, NEW);
        }
    }
}

/// A log beside a file is in the way of a copy. Once the copy counts, its key is gone, and it goes with it: it would keep the
/// member from their files for good.
#[test]
fn a_log_is_in_the_way_of_a_copy_until_the_copy_counts() {
    let files = Files::new("rekeyed-wal");
    let wal = files.own[0].wal_path();
    fs::write(&wal, [0]).expect("written");
    files.copies.begin().expect("begun");
    let refused = files.copies.add(&files.own[0], &KEY, &NEW_KEY, NEW);
    assert!(matches!(refused, Err(Error::WalNotEmpty(_))));
    fs::remove_file(&wal).expect("removed");
    let copied = files.copied();
    assert!(files.copies.are_whole(&copied).expect("read"));
    fs::write(&wal, [0]).expect("written");
    assert!(!files.copies.are_whole(&copied).expect("read"));
    let settled = files.copies.settle(NEW.partition_root_version);
    assert_eq!(settled.expect("settled"), files.own.len());
    assert!(!wal.exists());
    files.are_under(&NEW_KEY, NEW);
}

/// Right before the key is given up, each file is there as it was copied, and its copy is under the next one.
#[test]
fn a_file_that_has_not_its_copy_is_found() {
    let files = Files::new("rekeyed-lacking");
    let are_whole = |copied: &[CopiedFile]| files.copies.are_whole(copied).expect("read");
    let copied = files.copied();
    assert!(are_whole(&copied));
    assert!(!are_whole(&copied[1..]));

    let copies = files.copies.directory();
    for name in [
        files.own[1].file_name(),
        format!("{}.epoch", files.own[1].file_name()),
    ] {
        let copied = files.copied();
        fs::remove_file(copies.join(name)).expect("removed");
        assert!(!are_whole(&copied));
    }
    let copied = files.copied();
    fs::copy(
        files.own[1].epoch_path(),
        copies.join(format!("{}.epoch", files.own[1].file_name())),
    )
    .expect("copied");
    assert!(!are_whole(&copied));

    let copied = files.copied();
    let changed = fs::File::options().write(true).open(files.own[0].path());
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
    let changed = changed.expect("opened");
    changed.set_modified(later).expect("changed");
    assert!(!are_whole(&copied));

    let copied = files.copied();
    let another = Partition::Member(member(1));
    let another = ModuleFile::new(&files.data, ModuleName::from_static("notes"), another);
    let made = create(&another, &KEY, EPOCH).expect("created");
    made.close().expect("closed");
    assert!(!are_whole(&copied));
}

/// A copy that was cut short before its re-key is one of the file under the key that it has.
#[test]
fn a_copy_under_the_key_of_its_file_takes_nothing_from_it() {
    let files = Files::new("rekeyed-same");
    files.copies.begin().expect("begun");
    let copy = files.copies.directory().join(files.own[0].file_name());
    crate::maintenance::copy_file(&files.own[0], &copy).expect("copied");
    let wal = files.own[0].wal_path();
    fs::write(&wal, [7]).expect("written");
    let settled = files.copies.settle(EPOCH.partition_root_version);
    assert_eq!(settled.expect("settled"), 0);
    assert_eq!(fs::read(&wal).expect("read"), [7]);
    fs::remove_file(&wal).expect("removed");
    files.are_under(&KEY, EPOCH);
}

/// A copy of the version that counts is never thrown away, in whatever state it is.
#[test]
fn a_half_copy_of_the_version_that_counts_is_an_error() {
    let files = Files::new("rekeyed-half-counts");
    files.copied();
    let half = files.copies.directory();
    let half = half.join(format!("{}.epoch", files.own[1].file_name()));
    fs::copy(&half, half.with_extension("epoch.next")).expect("copied");
    let refused = files.copies.settle(NEW.partition_root_version);
    assert!(matches!(refused, Err(Error::EpochTransitionPending { .. })));
    assert!(half.exists());
}

/// There is to be room for every file, and for twice the largest beside them.
#[test]
fn the_room_is_that_of_every_file_and_of_what_is_written_beside_them() {
    let files = Files::new("rekeyed-room");
    let lengths = files.own.iter().map(|file| {
        let metadata = fs::metadata(file.path());
        metadata.expect("there").len()
    });
    let lengths: Vec<u64> = lengths.collect();
    let largest = lengths.iter().max().expect("two");
    let needed = lengths.iter().sum::<u64>() + 2 * largest;
    assert_eq!(files.copies.room().expect("read"), needed);
}

/// What an earlier try left is not taken for a copy of a later one, and an old state goes with its key.
#[test]
fn a_try_begins_with_nothing_and_leaves_no_old_state() {
    let files = Files::new("rekeyed-again");
    files.copied();
    files.copies.begin().expect("begun");
    let left = fs::read_dir(files.copies.directory()).expect("read");
    assert_eq!(left.count(), 0);
    let cold = files.own[0].path().with_extension("db.pre-1.0");
    fs::copy(files.own[0].path(), &cold).expect("copied");
    files.copied();
    let settled = files.copies.settle(NEW.partition_root_version);
    settled.expect("settled");
    assert!(!cold.exists());
    files.are_under(&NEW_KEY, NEW);
}

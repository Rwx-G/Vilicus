//! Story 6.1, AC2 and AC3: `audit.db` is created by an explicit step, opened under its key, refused as it
//! is when it is not the file this version makes, and only ever added to.

use std::fs;
use std::path::PathBuf;

use vilicus_types::UtcMillis;

use super::*;
use crate::tests::{KEY, TestKey, key_text, raw_connection, scratch_dir};

/// Stands for the writer's HMAC: a hash is all it covers, written out.
struct PlainChain;

impl AuditChain for PlainChain {
    fn link(&self, sequence: u64, previous: &[u8], entry: &[u8]) -> Result<Vec<u8>> {
        // The last bytes of the previous hash only, so that hashes do not grow with the log.
        let tail = &previous[previous.len().saturating_sub(24)..];
        Ok([&sequence.to_be_bytes(), tail, b"|", entry].concat())
    }

    fn verify(&self, hash: &[u8], sequence: u64, previous: &[u8], entry: &[u8]) -> Result<bool> {
        Ok(self.link(sequence, previous, entry)? == hash)
    }
}

fn chain() -> Box<dyn AuditChain> {
    Box::new(PlainChain)
}

const OTHER_KEY: TestKey = TestKey(key_text([0x11; 32]));

fn id(last: u8) -> Id {
    Id::new_v7(UtcMillis::UNIX_EPOCH, [last; 10]).expect("an id")
}

fn created(label: &str) -> (PathBuf, AuditLog) {
    let dir = scratch_dir(label);
    let log = create_audit(&dir, &KEY, chain(), id(0), b"opening").expect("created");
    (dir, log)
}

fn reopened(dir: &Path) -> Result<AuditLog> {
    open_audit(dir, &KEY, chain())
}

fn rows(log: &AuditLog) -> Vec<(i64, Vec<u8>)> {
    let mut statement = log
        .raw()
        .prepare("SELECT sequence, entry FROM entries ORDER BY sequence")
        .expect("prepared");
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .expect("read")
        .collect::<rusqlite::Result<_>>()
        .expect("rows")
}

/// Runs `sql` on a closed `audit.db`, as somebody who has its key would.
fn edited(dir: &Path, sql: &str) {
    let connection = raw_connection(&dir.join(AUDIT_FILE_NAME));
    connection.execute_batch(sql).expect("edited");
}

#[test]
fn records_are_numbered_from_the_opening_and_kept_across_a_reopening() {
    let (dir, mut log) = created("audit-new");
    assert_eq!((log.opening(), log.head().sequence), (&b"opening"[..], 0));
    let first = log.append(id(1), b"one").expect("added");
    let second = log.append(id(2), b"two").expect("added");
    assert_eq!((first.sequence, second.sequence), (1, 2));
    assert_eq!(
        second.hash,
        PlainChain.link(2, &first.hash, b"two").expect("linked")
    );
    log.close().expect("closed");

    let mut log = reopened(&dir).expect("opened");
    assert_eq!(log.head(), &second);
    assert_eq!(log.opening(), b"opening");
    assert_eq!(log.append(id(3), b"three").expect("added").sequence, 3);
    let kept = rows(&log);
    let contents: Vec<&[u8]> = kept.iter().map(|(_, entry)| entry.as_slice()).collect();
    assert_eq!(contents, [&b"opening"[..], b"one", b"two", b"three"]);
}

/// An acknowledgement lost, before or after the writer ran again: the record is there once.
#[test]
fn a_record_sent_again_keeps_its_place() {
    let (dir, mut log) = created("audit-again");
    let first = log.append(id(1), b"one").expect("added");
    log.append(id(2), b"two").expect("added");
    assert_eq!(log.append(id(1), b"one").expect("known"), first);
    assert!(matches!(
        log.append(id(1), b"other"),
        Err(Error::AuditEntryConflict)
    ));
    assert!(matches!(
        log.append(id(0), b"one"),
        Err(Error::AuditEntryConflict)
    ));
    // Without the checkpoint of a close, as after a crash of the process.
    assert!(
        FileState::of(&dir.join(AUDIT_FILES[1]))
            .expect("read")
            .is_some_and(|wal| wal.len > 0)
    );
    drop(log);
    let mut log = reopened(&dir).expect("opened");
    assert_eq!(log.append(id(1), b"one").expect("known"), first);
    assert_eq!(rows(&log).len(), 3);
    assert_eq!(log.append(id(3), b"three").expect("added").sequence, 3);
}

/// What an acknowledged record was committed with is on the disk already: another process sees it while
/// the log is still open.
#[test]
fn an_added_record_is_committed_before_its_place_is_given() {
    let (dir, mut log) = created("audit-committed");
    let place = log.append(id(1), b"one").expect("added");
    let other = raw_connection(&dir.join(AUDIT_FILE_NAME));
    let hash: Vec<u8> = other
        .query_row("SELECT hash FROM entries WHERE sequence = 1", [], |row| {
            row.get(0)
        })
        .expect("committed");
    assert_eq!(hash, place.hash);
}

#[test]
fn the_connection_of_the_log_changes_and_removes_nothing() {
    let (_dir, mut log) = created("audit-append-only");
    log.append(id(1), b"one").expect("added");
    for sql in [
        "UPDATE entries SET entry = x'00'",
        "DELETE FROM entries",
        "DROP TABLE entries",
        "INSERT INTO _meta (key, value) VALUES ('x', 1)",
        "UPDATE _meta SET value = 2",
        "CREATE TABLE other (x)",
        "PRAGMA writable_schema = ON",
    ] {
        let refused = Error::from(log.raw().execute_batch(sql).expect_err(sql));
        assert!(refused.is_refusal(), "{sql}: {refused}");
    }
    assert_eq!(rows(&log).len(), 2);
}

#[test]
fn a_log_is_never_made_over_another_nor_by_opening() {
    let dir = scratch_dir("audit-missing");
    assert!(matches!(reopened(&dir), Err(Error::AuditDbMissing(_))));
    assert_eq!(fs::read_dir(&dir).expect("listed").count(), 0);

    let (dir, log) = created("audit-existing");
    log.close().expect("closed");
    let again = create_audit(&dir, &KEY, chain(), id(9), b"new");
    assert!(matches!(again, Err(Error::AlreadyExists(_))));
}

/// What SQLite keeps beside an `audit.db` that is gone is not nothing.
#[test]
fn what_is_left_of_a_lost_log_is_named_and_kept() {
    for left in &AUDIT_FILES[1..] {
        let dir = scratch_dir("audit-left");
        fs::write(dir.join(left), b"left").expect("written");
        let opened = reopened(&dir);
        assert!(matches!(&opened, Err(Error::AuditDbLost(path)) if path.ends_with(left)));
        let created = create_audit(&dir, &KEY, chain(), id(0), b"opening");
        assert!(matches!(created, Err(Error::AuditDbLost(_))));
        assert_eq!(fs::read_dir(&dir).expect("listed").count(), 1);
    }
}

/// What a crash left while a log was made is not the log, and does not stop the next attempt.
#[test]
fn an_interrupted_creation_leaves_no_log() {
    let dir = scratch_dir("audit-interrupted");
    fs::write(dir.join("audit.db.create"), b"half").expect("written");
    fs::write(dir.join("audit.db.create-wal"), b"half").expect("written");
    assert!(matches!(reopened(&dir), Err(Error::AuditDbMissing(_))));
    create_audit(&dir, &KEY, chain(), id(0), b"opening").expect("created");
}

/// Every file of `dir`, with what it holds.
fn contents(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let files = fs::read_dir(dir).expect("listed");
    files
        .map(|file| file.expect("listed").path())
        .map(|path| (path.clone(), fs::read(path).expect("read")))
        .collect()
}

/// Lets the file system's clock go on, whose tick a change of the next moment could share.
fn next_tick() {
    std::thread::sleep(std::time::Duration::from_millis(30));
}

/// A crash leaves the last records in the write-ahead log: a log that is refused keeps it, whoever closes.
#[test]
fn a_refused_log_keeps_its_write_ahead_log() {
    struct Refusing;
    impl AuditChain for Refusing {
        fn link(&self, _: u64, _: &[u8], _: &[u8]) -> Result<Vec<u8>> {
            Ok(Vec::new())
        }
        fn verify(&self, _: &[u8], _: u64, _: &[u8], _: &[u8]) -> Result<bool> {
            Ok(false)
        }
    }
    let (dir, mut log) = created("audit-refused-wal");
    log.append(id(1), b"one").expect("added");
    drop(log);
    let log_files = || {
        let mut files = contents(&dir);
        // The index of the write-ahead log, which any reader makes again.
        files.remove(&dir.join(AUDIT_FILES[2]));
        files
    };
    let before = log_files();
    assert!(!before[&dir.join(AUDIT_FILES[1])].is_empty());
    let refused = open_audit(&dir, &KEY, Box::new(Refusing));
    assert!(matches!(refused, Err(Error::AuditChainBroken { .. })));
    assert!(matches!(
        open_audit(&dir, &OTHER_KEY, chain()),
        Err(Error::WrongKey)
    ));
    assert!(before == log_files(), "the refusal changed the log");

    // One that is found changed while it is open, too: here by one byte after the last record.
    let mut log = reopened(&dir).expect("opened");
    next_tick();
    let wal = dir.join(AUDIT_FILES[1]);
    let mut changed = fs::read(&wal).expect("read");
    changed.push(0);
    fs::write(&wal, changed).expect("changed");
    let before = log_files();
    assert!(matches!(
        log.append(id(2), b"two"),
        Err(Error::AuditLogMoved)
    ));
    assert!(matches!(log.close(), Err(Error::AuditLogMoved)));
    assert!(before == log_files(), "the close changed the log");
}

/// A log whose hashes hold at both ends and not between them gives no place for a record that was changed.
#[test]
fn a_known_record_is_checked_before_its_place_is_given_again() {
    let (dir, mut log) = created("audit-known-changed");
    for number in 1..=4 {
        log.append(id(number), b"same").expect("added");
    }
    log.close().expect("closed");
    edited(&dir, "UPDATE entries SET hash = x'00' WHERE sequence = 1");
    let mut log = reopened(&dir).expect("its ends hold");
    let refused = log.append(id(1), b"same");
    assert!(matches!(
        refused,
        Err(Error::AuditChainBroken { sequence: 1 })
    ));
}

#[test]
fn a_file_that_is_not_this_versions_is_refused_as_it_is() {
    let refused = |label: &str, change: &dyn Fn(&Path)| {
        let (dir, mut log) = created(label);
        log.append(id(1), b"one").expect("added");
        log.append(id(2), b"two").expect("added");
        log.close().expect("closed");
        assert_eq!(contents(&dir).len(), 1, "a log that is closed is one file");
        change(&dir);
        let before = contents(&dir);
        let error = reopened(&dir).expect_err(label);
        assert!(before == contents(&dir), "{label} changed the log");
        error
    };
    let write = |bytes: &'static [u8]| {
        move |dir: &Path| fs::write(dir.join(AUDIT_FILE_NAME), bytes).expect("written")
    };
    let sql = |sql: &'static str| move |dir: &Path| edited(dir, sql);

    assert!(matches!(
        refused("audit-empty", &write(b"")),
        Error::AuditDbSchemaVersion { found: None }
    ));
    assert!(matches!(
        refused("audit-damaged", &write(&[0x5a; 8192])),
        Error::WrongKey
    ));
    assert!(matches!(
        refused("audit-newer", &sql("UPDATE _meta SET value = 2")),
        Error::AuditDbSchemaVersion { found: Some(2) }
    ));
    assert!(matches!(
        refused(
            "audit-trigger",
            &sql("CREATE TRIGGER t AFTER INSERT ON entries BEGIN DELETE FROM entries; END")
        ),
        Error::AuditDbSchemaChanged
    ));
    assert!(matches!(
        refused("audit-other-journal", &sql("PRAGMA journal_mode = DELETE")),
        Error::AuditDbSchemaChanged
    ));
    for (label, change, at) in [
        (
            "audit-last-edited",
            "UPDATE entries SET entry = x'00' WHERE sequence = 2",
            2,
        ),
        (
            "audit-last-hash",
            "UPDATE entries SET hash = x'00' WHERE sequence = 2",
            2,
        ),
        (
            "audit-before-last",
            "DELETE FROM entries WHERE sequence = 1",
            1,
        ),
        (
            "audit-before-edited",
            "UPDATE entries SET hash = x'00' WHERE sequence = 1",
            2,
        ),
        (
            "audit-renumbered",
            "UPDATE entries SET sequence = 7 WHERE sequence = 2",
            6,
        ),
        (
            "audit-opening-gone",
            "DELETE FROM entries WHERE sequence = 0",
            0,
        ),
        (
            "audit-opening-edited",
            "UPDATE entries SET entry = x'00' WHERE sequence = 0",
            0,
        ),
        ("audit-emptied", "DELETE FROM entries", 0),
    ] {
        let error = refused(label, &sql(change));
        assert!(
            matches!(error, Error::AuditChainBroken { sequence } if sequence == at),
            "{label}: {error}"
        );
    }
}

#[test]
fn another_key_does_not_open_the_log() {
    let (dir, log) = created("audit-other-key");
    log.close().expect("closed");
    let refused = open_audit(&dir, &OTHER_KEY, chain());
    assert!(matches!(refused, Err(Error::WrongKey)));
}

/// While it is open, a log whose end is not where this writer left it takes nothing more: cut, continued
/// by another, or changed in place.
#[test]
fn a_log_moved_under_its_writer_takes_nothing_more() {
    for (label, change) in [
        ("audit-cut", "DELETE FROM entries WHERE sequence = 2"),
        (
            "audit-continued",
            "INSERT INTO entries VALUES (3, zeroblob(16), x'00', x'00')",
        ),
        (
            "audit-replaced",
            "UPDATE entries SET hash = x'00' WHERE sequence = 2",
        ),
    ] {
        let (dir, mut log) = created(label);
        log.append(id(1), b"one").expect("added");
        log.append(id(2), b"two").expect("added");
        next_tick();
        edited(&dir, change);
        let refused = log.append(id(3), b"three");
        assert!(matches!(refused, Err(Error::AuditLogMoved)), "{label}");
        // Also when the files did not tell, as in the moment between their check and the addition.
        let refused = log.add(id(3), b"three");
        assert!(matches!(refused, Err(Error::AuditLogMoved)), "{label}");
    }
}

#[test]
fn a_log_that_lost_its_name_takes_nothing_more() {
    let (dir, mut log) = created("audit-renamed");
    let path = dir.join(AUDIT_FILE_NAME);
    fs::rename(&path, dir.join("moved")).expect("moved");
    let refused = log.append(id(1), b"one");
    assert!(matches!(refused, Err(Error::AuditLogMoved)));
    fs::copy(dir.join("moved"), &path).expect("copied");
    let refused = log.append(id(1), b"one");
    assert!(matches!(refused, Err(Error::AuditLogMoved)));
}

/// `cp` of an older copy keeps the file and its name, and SQLite would go on from the pages it has read.
#[test]
fn a_log_written_over_in_place_takes_nothing_more() {
    let write_over = |path: &Path, bytes: &[u8]| fs::write(path, bytes).expect("written over");
    for (label, at, make) in [
        ("audit-over-older", 0, None),
        ("audit-over-emptied", 0, Some(Vec::new())),
        ("audit-over-wal", 1, Some(vec![0; 4096])),
    ] {
        let (dir, mut log) = created(label);
        let path = dir.join(AUDIT_FILES[at]);
        let bytes = make.unwrap_or_else(|| fs::read(&path).expect("read"));
        log.append(id(1), b"one").expect("added");
        next_tick();
        write_over(&path, &bytes);
        assert!(matches!(log.check(), Err(Error::AuditLogMoved)), "{label}");
        let refused = log.append(id(2), b"two");
        assert!(matches!(refused, Err(Error::AuditLogMoved)), "{label}");
        drop(log);
        assert!(fs::read(&path).expect("read") == bytes, "{label}: changed");
    }
}

/// The records of a write-ahead log that lost its name are nowhere else: they go into `audit.db`, and the file
/// that has the name now is left.
#[test]
fn a_write_ahead_log_that_lost_its_name_loses_no_record() {
    for (label, replaced) in [("audit-wal-gone", false), ("audit-wal-replaced", true)] {
        let (dir, mut log) = created(label);
        let place = log.append(id(1), b"one").expect("added");
        let wal = dir.join(AUDIT_FILES[1]);
        fs::rename(&wal, dir.join("moved")).expect("moved");
        if replaced {
            fs::write(&wal, b"another").expect("written");
        }
        let refused = log.append(id(2), b"two");
        assert!(
            matches!(refused, Err(Error::AuditWalReplaced { merged: true })),
            "{label}: {refused:?}"
        );
        assert!(log.append(id(2), b"two").is_err(), "{label}: for good");
        drop(log);
        if replaced {
            assert_eq!(fs::read(&wal).expect("kept"), b"another");
            fs::remove_file(&wal).expect("removed");
        }
        assert_eq!(reopened(&dir).expect("opened").head(), &place, "{label}");
    }
}

/// A merge that did not end is not said to have: here another connection still reads.
#[test]
fn a_merge_that_does_not_end_is_said() {
    let (dir, mut log) = created("audit-wal-busy");
    log.append(id(1), b"one").expect("added");
    let access = OpenFlags::SQLITE_OPEN_READ_ONLY;
    let reader = connect(&dir.join(AUDIT_FILE_NAME), &KEY, access).expect("opened");
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM entries")
        .expect("reads");
    fs::remove_file(dir.join(AUDIT_FILES[1])).expect("removed");
    let refused = log.append(id(2), b"two");
    assert!(matches!(
        refused,
        Err(Error::AuditWalReplaced { merged: false })
    ));
}

/// The file that was judged must be the one that has the name once the log is open.
#[test]
fn a_file_replaced_while_it_is_judged_is_not_opened() {
    struct Replacing(PathBuf, std::cell::Cell<u32>);
    impl AuditChain for Replacing {
        fn link(&self, sequence: u64, previous: &[u8], entry: &[u8]) -> Result<Vec<u8>> {
            PlainChain.link(sequence, previous, entry)
        }
        fn verify(&self, hash: &[u8], sequence: u64, before: &[u8], entry: &[u8]) -> Result<bool> {
            self.1.set(self.1.get() + 1);
            // The first and the last record, twice.
            if self.1.get() == 4 {
                let moved = self.0.with_extension("moved");
                fs::rename(&self.0, &moved)?;
                fs::copy(&moved, &self.0)?;
            }
            PlainChain.verify(hash, sequence, before, entry)
        }
    }
    let (dir, mut log) = created("audit-judged");
    log.append(id(1), b"one").expect("added");
    log.close().expect("closed");
    let chain = Replacing(dir.join(AUDIT_FILE_NAME), std::cell::Cell::new(0));
    let opened = open_audit(&dir, &KEY, Box::new(chain));
    assert!(matches!(opened, Err(Error::AuditLogMoved)));
    assert_eq!(reopened(&dir).expect("opened").head().sequence, 1);
}

/// `audit.db` that is not as it was left takes nothing, not even those records.
#[test]
fn nothing_is_merged_into_a_file_that_changed() {
    let (dir, mut log) = created("audit-both-changed");
    log.append(id(1), b"one").expect("added");
    let path = dir.join(AUDIT_FILE_NAME);
    let bytes = fs::read(&path).expect("read");
    fs::remove_file(dir.join(AUDIT_FILES[1])).expect("removed");
    next_tick();
    fs::write(&path, &bytes).expect("written over");
    assert!(matches!(
        log.append(id(2), b"two"),
        Err(Error::AuditLogMoved)
    ));
    drop(log);
    assert!(fs::read(&path).expect("read") == bytes);
}

/// A name lost while a record was being added: the record is committed, and its place is not given.
#[test]
fn a_name_lost_during_an_addition_is_seen_before_the_answer() {
    struct Moving(PathBuf);
    impl AuditChain for Moving {
        fn link(&self, sequence: u64, previous: &[u8], entry: &[u8]) -> Result<Vec<u8>> {
            if sequence > 0 {
                fs::rename(&self.0, self.0.with_extension("moved"))?;
            }
            PlainChain.link(sequence, previous, entry)
        }
        fn verify(&self, hash: &[u8], sequence: u64, before: &[u8], entry: &[u8]) -> Result<bool> {
            PlainChain.verify(hash, sequence, before, entry)
        }
    }
    for (name, is_wal) in [(AUDIT_FILES[0], false), (AUDIT_FILES[1], true)] {
        let dir = scratch_dir("audit-during");
        let moving = Box::new(Moving(dir.join(name)));
        let mut log = create_audit(&dir, &KEY, moving, id(0), b"opening").expect("created");
        let refused = log.append(id(1), b"one").expect_err("not acknowledged");
        assert_eq!(
            matches!(refused, Error::AuditWalReplaced { merged: true }),
            is_wal,
            "{refused:?}"
        );
        drop(log);
        if is_wal {
            assert_eq!(reopened(&dir).expect("opened").head().sequence, 1);
        }
    }
}

/// Story 6.1, second review, N1: an older copy of the write-ahead log that has the name undoes the merge as the
/// log is opened, which is why the error has it moved away first. Moved away, nothing is lost.
#[test]
fn an_older_wal_in_the_place_of_the_last_is_to_be_moved_away() {
    for is_moved_away in [false, true] {
        let (dir, mut log) = created(&format!("audit-older-wal-{is_moved_away}"));
        let wal = dir.join(AUDIT_FILES[1]);
        let older = dir.join("older");
        for number in 1..=8 {
            log.append(id(number), b"one").expect("added");
            if number == 3 {
                fs::copy(&wal, &older).expect("copied");
            }
        }
        fs::rename(&older, &wal).expect("replaced");
        let refused = log.append(id(9), b"nine").expect_err("replaced");
        assert!(matches!(refused, Error::AuditWalReplaced { merged: true }));
        assert!(refused.to_string().contains("move away"), "{refused}");
        drop(log);
        if is_moved_away {
            fs::rename(&wal, &older).expect("moved");
        }
        let last = reopened(&dir).expect("opened").head().sequence;
        assert_eq!(last, if is_moved_away { 8 } else { 3 });
    }
}

/// Story 6.1, second review, N2: a look at the files that fails once, just after the record was committed, does
/// not have the writer take its own write for another's. The record has its place when it is sent again.
#[test]
fn a_look_that_fails_after_an_addition_is_taken_again() {
    struct Hiding(PathBuf);
    impl AuditChain for Hiding {
        fn link(&self, sequence: u64, previous: &[u8], entry: &[u8]) -> Result<Vec<u8>> {
            if sequence == 1 {
                // No directory has the name, so that no file in it can be looked at.
                fs::rename(&self.0, self.0.with_extension("hidden"))?;
                fs::write(&self.0, b"")?;
            }
            PlainChain.link(sequence, previous, entry)
        }
        fn verify(&self, hash: &[u8], sequence: u64, before: &[u8], entry: &[u8]) -> Result<bool> {
            PlainChain.verify(hash, sequence, before, entry)
        }
    }
    for is_replaced in [false, true] {
        let dir = scratch_dir(&format!("audit-unseen-{is_replaced}"));
        let hiding = Box::new(Hiding(dir.clone()));
        let mut log = create_audit(&dir, &KEY, hiding, id(0), b"opening").expect("created");
        let unseen = log.append(id(1), b"one");
        assert!(matches!(unseen, Err(Error::Io(_))), "{unseen:?}");
        fs::remove_file(&dir).expect("removed");
        fs::rename(dir.with_extension("hidden"), &dir).expect("back");
        if is_replaced {
            fs::rename(dir.join(AUDIT_FILES[0]), dir.join("moved")).expect("moved");
            fs::copy(dir.join("moved"), dir.join(AUDIT_FILES[0])).expect("copied");
            assert!(matches!(log.check(), Err(Error::AuditLogMoved)));
            continue;
        }
        log.check().expect("the same files");
        assert_eq!(log.append(id(1), b"one").expect("there").sequence, 1);
        assert_eq!(log.append(id(2), b"two").expect("added").sequence, 2);
        // Seen again: what another process changes is found as ever.
        next_tick();
        let path = dir.join(AUDIT_FILES[0]);
        fs::write(&path, fs::read(&path).expect("read")).expect("written over");
        assert!(matches!(log.check(), Err(Error::AuditLogMoved)));
    }
}

/// What the file alone cannot tell: a log whose end was cut while nobody had it open is one that ends
/// there. `doc/decisions.md`, D171, states it.
#[test]
fn a_log_cut_while_closed_opens_where_it_was_cut() {
    let (dir, mut log) = created("audit-cut-closed");
    log.append(id(1), b"one").expect("added");
    log.append(id(2), b"two").expect("added");
    log.close().expect("closed");
    edited(&dir, "DELETE FROM entries WHERE sequence = 2");
    assert_eq!(reopened(&dir).expect("opened").head().sequence, 1);
}

/// A failed write leaves the log where it was, and the same record goes in once there is room.
#[test]
fn a_full_disk_leaves_the_log_as_it_was() {
    let (_dir, mut log) = created("audit-full");
    let first = log.append(id(1), b"one").expect("added");
    // SQLite answers its page limit as it does a full disk.
    authorizer::remove(log.raw()).expect("removed");
    let limit = |pages: i64| {
        log.raw()
            .pragma_update_and_check(None, "max_page_count", pages, |row| row.get::<_, i64>(0))
            .expect("limited")
    };
    limit(1);
    let large = vec![0x61; 64 * 1024];
    let error = log.append(id(2), &large).expect_err("full");
    assert!(error.is_environmental(), "{error}");
    assert_eq!(log.head(), &first);
    log.raw()
        .pragma_update_and_check(None, "max_page_count", 1_000_000, |row| {
            row.get::<_, i64>(0)
        })
        .expect("limited");
    authorizer::install_direct(log.raw(), Policy::Append).expect("installed");
    assert_eq!(log.append(id(2), &large).expect("added").sequence, 2);
}

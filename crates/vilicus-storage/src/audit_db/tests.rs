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

/// A place holds with what was added since, for as long as nothing up to it is gone or another.
#[test]
fn a_log_has_the_places_it_gave_and_no_other() {
    let (dir, mut log) = created("audit-has");
    let mut places = vec![log.head().clone()];
    for number in 1..=3 {
        places.push(log.append(id(number), &[number]).expect("added"));
    }
    let has = |log: &mut AuditLog, place: &AuditHead| log.has(&KEY, place).expect("read");
    for place in &places {
        assert!(has(&mut log, place));
    }
    let other = AuditHead {
        sequence: 1,
        hash: places[2].hash.clone(),
    };
    assert!(!has(&mut log, &other));
    let ahead = AuditHead {
        sequence: 4,
        hash: places[3].hash.clone(),
    };
    assert!(!has(&mut log, &ahead));
    // The log is as its writer left it.
    assert_eq!(log.append(id(4), &[4]).expect("added").sequence, 4);
    log.close().expect("closed");

    edited(&dir, "DELETE FROM entries WHERE sequence > 1");
    let mut log = reopened(&dir).expect("opened");
    assert!(has(&mut log, &places[1]));
    assert!(!has(&mut log, &places[3]));
    for number in 11..=14 {
        log.append(id(number), &[number]).expect("added");
        // Also as another entry has its number, the last one or not.
        assert!(!has(&mut log, &places[3]), "with {number}");
    }
    assert!(has(&mut log, &places[1]));
    // Asked together they are answered as one by one, in their order.
    let each: Vec<bool> = places.iter().map(|place| has(&mut log, place)).collect();
    assert_eq!(log.has_each(&KEY, &places).expect("read"), each);
    assert_eq!(each, [true, true, false, false]);
    assert_eq!(log.has_each(&KEY, &[]).expect("read"), []);
}

/// A place on a page that cannot be read is none, and the log takes entries as before.
#[test]
fn a_place_on_a_damaged_page_is_none_and_the_log_goes_on() {
    let (dir, mut log) = created("audit-has-damaged");
    let mut places = Vec::new();
    for number in 1..=200 {
        places.push(log.append(id(number), &[number; 400]).expect("added"));
    }
    log.close().expect("closed");
    let path = dir.join(AUDIT_FILE_NAME);
    let mut bytes = fs::read(&path).expect("read");
    let middle = bytes.len() / 2;
    bytes[middle..middle + 8192].fill(0x5a);
    fs::write(&path, bytes).expect("damaged");
    let mut log = reopened(&dir).expect("opened");
    let gone = |place| !log.has(&KEY, place).expect("said");
    assert!(places.iter().any(gone));
    let each = log.has_each(&KEY, &places).expect("said");
    assert!(each.contains(&false) && each.contains(&true), "{each:?}");
    assert_eq!(log.append(id(201), b"more").expect("added").sequence, 201);
}

/// What the host prevents says nothing of the log: no place is said to be gone for it.
#[test]
fn a_place_the_host_does_not_let_be_read_is_not_said_to_be_gone() {
    struct NoKey;
    impl FileKeying for NoKey {
        fn lend_key_text(&self, _: &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()> {
            Err(Error::KeyUnavailable)
        }
    }
    let (_, mut log) = created("audit-has-host");
    let place = log.append(id(1), b"one").expect("added");
    log.append(id(2), b"two").expect("added");
    assert!(matches!(
        log.has(&NoKey, &place),
        Err(Error::KeyUnavailable)
    ));
    assert!(log.has(&KEY, &place).expect("read"));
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

/// A stop of the process takes the key back at any moment of an opening. Whichever it is, the log is as it was, and
/// opens the next time; one that was being begun is begun then, or is there.
#[test]
fn an_opening_whose_key_is_taken_back_leaves_the_log_as_it_was() {
    struct TakenBack(std::cell::Cell<u32>);
    impl FileKeying for TakenBack {
        fn lend_key_text(&self, key_with: &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()> {
            let left = self.0.get().checked_sub(1).ok_or(Error::KeyUnavailable)?;
            self.0.set(left);
            KEY.lend_key_text(key_with)
        }
    }
    // How often the key is lent before all is well: `tried` is told what each failure left.
    let lent = |open: &dyn Fn(&dyn FileKeying) -> Result<AuditLog>, tried: &dyn Fn()| {
        let mut lent = 0;
        loop {
            match open(&TakenBack(lent.into())) {
                Ok(log) => return (lent, log),
                Err(error) => assert!(matches!(error, Error::KeyUnavailable), "{error:?}"),
            }
            tried();
            lent += 1;
        }
    };

    let (dir, mut log) = created("audit-taken-back");
    log.append(id(1), b"one").expect("added");
    log.close().expect("closed");
    let before = contents(&dir);
    assert_eq!(before.len(), 1);
    let open = |key: &dyn FileKeying| open_audit(&dir, key, chain());
    let (times, log) = lent(&open, &|| assert!(before == contents(&dir), "it changed"));
    assert_eq!((times, log.head().sequence), (2, 1));

    let dir = scratch_dir("audit-taken-back-new");
    let begin = |key: &dyn FileKeying| {
        if dir.join(AUDIT_FILE_NAME).exists() {
            open_audit(&dir, key, chain())
        } else {
            create_audit(&dir, key, chain(), id(0), b"opening")
        }
    };
    let tried = || assert!(left_of_a_lost_log(&dir).expect("read").is_none());
    let (_, log) = lent(&begin, &tried);
    assert_eq!((log.opening(), log.head().sequence), (&b"opening"[..], 0));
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

// Story 6.4: the check of the whole chain

/// Whole steps: no test but one of the time looks at it.
const LONG: Duration = Duration::from_secs(60);

fn checked_after(
    dir: &Path,
    after: Option<&AuditHead>,
    seen: &[AuditHead],
    time: Duration,
) -> Result<AuditChecked> {
    let check = AuditCheck {
        chain: &PlainChain,
        // The id of a record of these tests is that of its number, or any for one that says so.
        is_record: &|_, _, entry| entry != b"no record",
        after,
        seen,
        noted: None,
        time,
    };
    check_audit(dir, &KEY, &check)
}

fn checked(dir: &Path, seen: &[AuditHead]) -> AuditChecked {
    checked_after(dir, None, seen, LONG).expect("checked")
}

fn broken(sequence: u64, flaw: AuditFlaw) -> AuditChecked {
    AuditChecked::Broken { sequence, flaw }
}

/// A closed log of `count` entries after its opening, and the place of each.
fn closed_log(label: &str, count: u32) -> (PathBuf, Vec<AuditHead>) {
    let (dir, mut log) = created(label);
    let mut places = vec![log.head().clone()];
    for number in 1..=count {
        let mut random = [0; 10];
        random[..4].copy_from_slice(&number.to_be_bytes());
        let id = Id::new_v7(UtcMillis::UNIX_EPOCH, random).expect("an id");
        let entry = format!("entry {number}");
        places.push(log.append(id, entry.as_bytes()).expect("added"));
    }
    log.close().expect("closed");
    (dir, places)
}

/// AC1, and the files are as they were.
#[test]
fn a_whole_chain_is_said_to_be_with_its_last_record() {
    let (dir, places) = closed_log("check-whole", 5);
    let whole = AuditChecked::Whole {
        opening: b"opening".to_vec(),
        head: places[5].clone(),
    };
    let before = contents(&dir);
    assert_eq!(checked(&dir, &places), whole);
    assert!(before == contents(&dir), "the check changed the log");

    assert!(reopened(&dir).is_ok());
}

fn after_edit(label: &str, sql: &str) -> AuditChecked {
    let (dir, _) = closed_log(label, 5);
    edited(&dir, sql);
    let before = contents(&dir);
    let found = checked(&dir, &[]);
    assert!(before == contents(&dir), "the check changed the log");
    found
}

/// AC2, the content of an entry was modified.
#[test]
fn a_modified_entry_is_the_one_reported() {
    let edit = "UPDATE entries SET entry = CAST('entry 9' AS BLOB) WHERE sequence = 3";
    let found = after_edit("check-content", edit);
    assert_eq!(found, broken(3, AuditFlaw::Hash));
}

/// AC2, the hash of an entry was replaced. The entry after it does not hold either.
#[test]
fn a_replaced_hash_is_reported_where_it_is() {
    let edit = "UPDATE entries SET hash = (SELECT hash FROM entries WHERE sequence = 2) WHERE sequence = 3";
    let found = after_edit("check-hash", edit);
    assert_eq!(found, broken(3, AuditFlaw::Hash));
}

/// AC2, an entry was deleted.
#[test]
fn a_deleted_entry_is_reported_as_missing() {
    let found = after_edit("check-deleted", "DELETE FROM entries WHERE sequence = 3");
    assert_eq!(found, broken(3, AuditFlaw::Missing));
}

/// The earliest of two, at each end, and what a table can be made to hold beside.
#[test]
fn every_other_change_is_reported_at_the_earliest_record() {
    const RENUMBER: &str = "UPDATE entries SET sequence = -sequence WHERE sequence > 3;
         UPDATE entries SET sequence = 1 - sequence WHERE sequence < 0;";
    let inserted = format!(
        "PRAGMA ignore_check_constraints = ON; {RENUMBER}
         INSERT INTO entries VALUES (4, zeroblob(16), x'00', x'00');"
    );
    let long = "UPDATE entries SET entry = zeroblob(1048577) WHERE sequence = 2";
    for (label, edit, sequence, flaw) in [
        (
            "check-two",
            "UPDATE entries SET entry = x'00' WHERE sequence IN (2, 4)",
            2,
            AuditFlaw::Hash,
        ),
        (
            "check-first",
            "UPDATE entries SET entry = x'00' WHERE sequence = 0",
            0,
            AuditFlaw::Hash,
        ),
        (
            "check-first-gone",
            "DELETE FROM entries WHERE sequence = 0",
            0,
            AuditFlaw::Missing,
        ),
        (
            "check-last",
            "UPDATE entries SET entry = x'00' WHERE sequence = 5",
            5,
            AuditFlaw::Hash,
        ),
        (
            "check-emptied",
            "DELETE FROM entries",
            0,
            AuditFlaw::Missing,
        ),
        (
            "check-reordered",
            "PRAGMA ignore_check_constraints = ON;
             UPDATE entries SET sequence = -1 WHERE sequence = 2;
             UPDATE entries SET sequence = 2 WHERE sequence = 3;
             UPDATE entries SET sequence = 3 WHERE sequence = -1;",
            2,
            AuditFlaw::Hash,
        ),
        ("check-inserted", &inserted, 4, AuditFlaw::Hash),
        (
            "check-below",
            "PRAGMA ignore_check_constraints = ON;
             INSERT INTO entries VALUES (-7, zeroblob(16), x'00', x'00');",
            0,
            AuditFlaw::Content,
        ),
        ("check-long", long, 2, AuditFlaw::Content),
        (
            "check-far",
            "UPDATE entries SET sequence = 9223372036854775807 WHERE sequence = 5",
            5,
            AuditFlaw::Missing,
        ),
        (
            "check-trigger",
            "CREATE TRIGGER t AFTER INSERT ON entries BEGIN DELETE FROM entries; END",
            0,
            AuditFlaw::Unreadable,
        ),
        (
            "check-older",
            "UPDATE _meta SET value = 0",
            0,
            AuditFlaw::Unreadable,
        ),
    ] {
        assert_eq!(after_edit(label, edit), broken(sequence, flaw), "{label}");
    }
}

/// A record whose hash holds and that is none: only who has the key can make one.
#[test]
fn a_record_that_is_none_is_reported() {
    let (dir, mut log) = created("check-no-record");
    log.append(id(1), b"one").expect("added");
    log.append(id(2), b"no record").expect("added");
    log.append(id(3), b"three").expect("added");
    log.close().expect("closed");
    assert_eq!(checked(&dir, &[]), broken(2, AuditFlaw::Content));
}

/// The file alone cannot tell; a place seen before does.
#[test]
fn an_end_that_was_cut_shows_against_a_place_seen_before_only() {
    let (dir, places) = closed_log("check-cut", 5);
    edited(&dir, "DELETE FROM entries WHERE sequence > 3");
    assert!(matches!(
        checked(&dir, &places[..=3]),
        AuditChecked::Whole { head, .. } if head == places[3]
    ));
    assert_eq!(checked(&dir, &places[5..]), broken(4, AuditFlaw::Cut));
    let far = AuditHead {
        sequence: u64::MAX,
        ..places[5].clone()
    };
    assert_eq!(checked(&dir, &[far]), broken(4, AuditFlaw::Cut));
}

/// Another chain, whole, in the place of the one that was seen.
#[test]
fn a_chain_written_again_shows_against_a_place_seen_before() {
    let (dir, places) = closed_log("check-rewritten", 5);
    let seen = AuditHead {
        sequence: 3,
        hash: places[2].hash.clone(),
    };
    assert_eq!(
        checked(&dir, std::slice::from_ref(&seen)),
        broken(3, AuditFlaw::Rewritten)
    );
    // Also where the step before ended.
    let found = checked_after(&dir, Some(&places[3]), &[seen], LONG);
    assert_eq!(found.expect("checked"), broken(3, AuditFlaw::Rewritten));
}

/// A place that was noted is compared with a chain that holds, and never hides one that does not.
#[test]
fn a_note_is_compared_once_the_chain_holds() {
    let (dir, places) = closed_log("check-note", 5);
    let compared = |noted: &AuditHead| {
        let check = AuditCheck {
            chain: &PlainChain,
            is_record: &|_, _, _| true,
            after: None,
            seen: &[],
            noted: Some(noted),
            time: LONG,
        };
        check_audit(&dir, &KEY, &check).expect("checked")
    };
    let (opening, head) = (b"opening".to_vec(), places[5].clone());
    let whole = AuditChecked::Whole {
        opening: opening.clone(),
        head: head.clone(),
    };
    for noted in &places {
        assert_eq!(compared(noted), whole);
    }
    let other = AuditChecked::NotAsNoted { opening, head };
    for sequence in [0, 2, 6, u64::MAX] {
        let hash = places[3].hash.clone();
        assert_eq!(compared(&AuditHead { sequence, hash }), other);
    }
    edited(&dir, "UPDATE entries SET entry = x'00' WHERE sequence = 4");
    let mistyped = AuditHead {
        sequence: 2,
        hash: places[3].hash.clone(),
    };
    assert_eq!(compared(&mistyped), broken(4, AuditFlaw::Hash));
}

/// Pages SQLCipher refuses, each in turn: the first record that cannot be read, or none where the page holds
/// no record. The key of another log finds nothing.
#[test]
fn a_damaged_page_is_reported_at_the_first_record_on_it() {
    let (dir, _) = closed_log("check-page", 400);
    let path = dir.join(AUDIT_FILE_NAME);
    let whole = fs::read(&path).expect("read");
    let mut found = std::collections::BTreeSet::new();
    for page in 0..whole.len() / 4096 {
        let mut damaged = whole.clone();
        damaged[page * 4096 + 2000] ^= 1;
        fs::write(&path, &damaged).expect("damaged");
        match checked(&dir, &[]) {
            AuditChecked::Broken { sequence, flaw } => {
                assert_eq!(flaw, AuditFlaw::Unreadable, "page {page}");
                found.insert(sequence);
            }
            // A page of the index of the ids.
            AuditChecked::Whole { head, .. } => assert_eq!(head.sequence, 400, "page {page}"),
            other @ (AuditChecked::To(_) | AuditChecked::NotAsNoted { .. }) => {
                panic!("{other:?}")
            }
        }
        assert!(fs::read(&path).expect("read") == damaged);
    }
    assert!(found.contains(&0) && found.len() > 3, "{found:?}");
    assert!(found.last().is_some_and(|last| *last > 200), "{found:?}");

    fs::write(&path, b"").expect("emptied");
    assert_eq!(checked(&dir, &[]), broken(0, AuditFlaw::Unreadable));
    fs::write(&path, &whole).expect("put back");
    let check = AuditCheck {
        chain: &PlainChain,
        is_record: &|_, _, _| true,
        after: None,
        seen: &[],
        noted: None,
        time: LONG,
    };
    let found = check_audit(&dir, &OTHER_KEY, &check).expect("checked");
    assert_eq!(found, broken(0, AuditFlaw::Unreadable));
}

/// After a return to an older package: the log was read under its key, and nothing is wrong with it.
#[test]
fn a_log_of_a_later_version_is_not_called_broken() {
    let (dir, _) = closed_log("check-newer", 2);
    edited(&dir, "UPDATE _meta SET value = 2");
    let before = contents(&dir);
    let found = checked_after(&dir, None, &[], LONG);
    assert!(matches!(
        found,
        Err(Error::AuditDbSchemaVersion { found: Some(2) })
    ));
    assert!(before == contents(&dir));
}

/// Steps that end at once have one record each, and give the place the next one goes on from, whatever happens
/// between two.
#[test]
fn a_long_log_is_checked_in_steps() {
    let (dir, places) = closed_log("check-steps", 1100);
    let step = |after: Option<&AuditHead>, seen: &[AuditHead]| {
        checked_after(&dir, after, seen, Duration::ZERO).expect("checked")
    };
    let first = AuditChecked::To(places[0].clone());
    assert_eq!(step(None, &places[1100..]), first);
    let second = AuditChecked::To(places[512].clone());
    assert_eq!(step(Some(&places[511]), &[]), second);
    let last = AuditChecked::To(places[1100].clone());
    assert_eq!(step(Some(&places[1099]), &places[1100..]), last);
    // More than one transaction reads.
    let rest = checked_after(&dir, Some(&places[1]), &places[1100..], LONG);
    assert!(matches!(
        rest,
        Ok(AuditChecked::Whole { head, .. }) if head == places[1100]
    ));
    assert!(matches!(
        step(Some(&places[1100]), &[]),
        AuditChecked::Whole { head, .. } if head == places[1100]
    ));

    // Where the last step ended is looked at again.
    edited(&dir, "UPDATE entries SET hash = x'00' WHERE sequence = 511");
    let changed = broken(511, AuditFlaw::Hash);
    assert_eq!(step(Some(&places[511]), &[]), changed);
    edited(&dir, "DELETE FROM entries WHERE sequence >= 511");
    let gone = broken(511, AuditFlaw::Missing);
    assert_eq!(step(Some(&places[511]), &[]), gone);
}

/// Nothing is said of a chain that could not be looked at.
#[test]
fn a_log_that_is_not_there_is_no_broken_chain() {
    let dir = scratch_dir("check-missing");
    let missing = checked_after(&dir, None, &[], LONG);
    assert!(matches!(missing, Err(Error::AuditDbMissing(_))));
    fs::write(dir.join(AUDIT_FILES[1]), b"left").expect("written");
    let lost = checked_after(&dir, None, &[], LONG);
    assert!(matches!(lost, Err(Error::AuditDbLost(_))));

    struct Withheld;
    impl FileKeying for Withheld {
        fn lend_key_text(&self, _: &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()> {
            Err(Error::KeyUnavailable)
        }
    }
    let (dir, _) = closed_log("check-no-key", 1);
    let check = AuditCheck {
        chain: &PlainChain,
        is_record: &|_, _, _| true,
        after: None,
        seen: &[],
        noted: None,
        time: LONG,
    };
    let unkeyed = check_audit(&dir, &Withheld, &check);
    assert!(matches!(unkeyed, Err(Error::KeyUnavailable)));
}

/// A chain that grows between two steps is whole up to its new end.
#[test]
fn an_open_log_is_checked_while_it_grows() {
    let (dir, places) = closed_log("check-grows", 600);
    let mut log = reopened(&dir).expect("opened");
    let step = |log: &mut AuditLog, after: Option<&AuditHead>| {
        let head = log.head().clone();
        let check = AuditCheck {
            chain: &PlainChain,
            is_record: &|_, _, _| true,
            after,
            seen: std::slice::from_ref(&head),
            noted: None,
            time: Duration::ZERO,
        };
        log.check_chain(&KEY, &check).expect("checked")
    };
    let last = AuditChecked::To(places[600].clone());
    assert_eq!(step(&mut log, Some(&places[599])), last);
    let added = log.append(id(200), b"meanwhile").expect("added");
    let whole = AuditChecked::Whole {
        opening: b"opening".to_vec(),
        head: added.clone(),
    };
    let grown = AuditChecked::To(added.clone());
    assert_eq!(step(&mut log, Some(&places[600])), grown);
    assert_eq!(step(&mut log, Some(&added)), whole);
    log.append(id(201), b"after it").expect("added");
}

/// A page in the middle was damaged before the log was opened, whose ends hold: a check finds it, and the
/// log goes on.
#[test]
fn a_break_in_the_middle_does_not_stop_the_log() {
    let (dir, _) = closed_log("check-goes-on", 400);
    let path = dir.join(AUDIT_FILE_NAME);
    let whole = fs::read(&path).expect("read");
    let is_broken_within = |log: &mut AuditLog| {
        let check = AuditCheck {
            chain: &PlainChain,
            is_record: &|_, _, _| true,
            after: None,
            seen: &[],
            noted: None,
            time: LONG,
        };
        match log.check_chain(&KEY, &check).expect("checked") {
            AuditChecked::Broken { sequence, flaw } => {
                assert_eq!(flaw, AuditFlaw::Unreadable);
                sequence > 1
            }
            _ => false,
        }
    };
    let mut met = 0_u8;
    for page in 1..whole.len() / 4096 {
        let mut damaged = whole.clone();
        damaged[page * 4096 + 2000] ^= 1;
        fs::write(&path, &damaged).expect("damaged");
        let Ok(mut log) = reopened(&dir) else {
            continue;
        };
        if !is_broken_within(&mut log) {
            continue;
        }
        met += 1;
        log.append(id(200), b"after it").expect("added");
        assert!(is_broken_within(&mut log), "page {page}");
        log.append(id(201), b"after it").expect("added");
        log.close().expect("closed");
    }
    assert!(met > 2, "{met}");
}

/// A step ends within its time, not with a number of records: on a slow disk a few of them take that long.
#[test]
fn a_step_ends_within_its_time() {
    let (dir, places) = closed_log("check-time", 200);
    let checked_within = |time| {
        let check = AuditCheck {
            chain: &PlainChain,
            is_record: &|_, _, _| {
                std::thread::sleep(Duration::from_millis(5));
                true
            },
            after: None,
            seen: &[],
            noted: None,
            time,
        };
        check_audit(&dir, &KEY, &check).expect("checked")
    };
    // The rows alone take a second.
    let AuditChecked::To(place) = checked_within(Duration::from_millis(50)) else {
        panic!("it went on past its time")
    };
    assert!(place.sequence <= 10, "{place:?}");
    assert_eq!(place, places[usize::try_from(place.sequence).expect("few")]);
}

/// Another process writes over the end of the write-ahead log while the chain is checked, and leaves its length:
/// the log takes nothing more, as after such a write at any other time.
#[test]
fn a_write_during_a_check_is_no_change_of_the_log_itself() {
    use std::os::unix::fs::FileExt as _;

    let (_dir, mut log) = created("check-written");
    log.append(id(1), b"one").expect("added");
    let wal = log.directory.join(AUDIT_FILES[1]);
    let is_written = std::cell::Cell::new(false);
    let written = |log: &mut AuditLog, does_write: bool| {
        let check = AuditCheck {
            chain: &PlainChain,
            is_record: &|_, _, _| {
                if does_write && !is_written.replace(true) {
                    // Past the tick of the clock of the file system in which the record was added.
                    std::thread::sleep(Duration::from_millis(50));
                    let file = fs::OpenOptions::new().write(true).open(&wal);
                    let file = file.expect("opened");
                    let len = file.metadata().expect("there").len();
                    file.write_all_at(&[0; 64], len - 64).expect("written");
                }
                true
            },
            after: None,
            seen: &[],
            noted: None,
            time: LONG,
        };
        log.check_chain(&KEY, &check)
    };
    written(&mut log, false).expect("checked");
    log.append(id(2), b"two").expect("a check changes nothing");
    let _ = written(&mut log, true);
    assert!(is_written.get());
    assert!(matches!(log.check(), Err(Error::AuditLogMoved)));
    let refused = log.append(id(3), b"three");
    assert!(matches!(refused, Err(Error::AuditLogMoved)));
    // Nor is one that came before it taken over.
    let again = written(&mut log, false);
    assert!(matches!(again, Err(Error::AuditLogMoved)));
}

/// The check reads through a connection that SQLite itself lets change nothing, whatever its authorizer says.
#[test]
fn the_connection_of_a_check_cannot_write() {
    let (dir, _) = closed_log("check-read-only", 1);
    let connection = connect_unchanged(&dir.join(AUDIT_FILE_NAME), &KEY).expect("open");
    let changed = connection.execute("DELETE FROM entries", []);
    let code = changed.expect_err("refused").sqlite_error_code();
    assert_eq!(code, Some(rusqlite::ErrorCode::ReadOnly));
}

/// Story 11.10: the records come back from the last one to the first, without the opening, in steps that go on where
/// the last one ended, also when others are added between two.
#[test]
fn records_are_read_back_in_steps_while_the_log_grows() {
    let (dir, places) = closed_log("read-back", 1300);
    let mut log = reopened(&dir).expect("opened");
    let mut all = Vec::new();
    log.read_back(&KEY, None, LONG, &mut |entry| {
        all.push(entry.to_vec());
        Ok(ControlFlow::Continue(()))
    })
    .expect("read");
    assert_eq!(all.len(), places.len() - 1);
    assert!(!all.contains(&b"opening".to_vec()));

    let (mut before, mut read, mut steps) = (None, Vec::new(), 0);
    loop {
        let mut left = 7;
        let reached = log.read_back(&KEY, before, LONG, &mut |entry| {
            read.push(entry.to_vec());
            left -= 1;
            Ok(if left == 0 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            })
        });
        let reached = reached.expect("read");
        steps += 1;
        if steps < 50 {
            log.append(id(150 + steps), b"meanwhile").expect("added");
        }
        if reached == 0 {
            break;
        }
        assert!(before.is_none_or(|before| reached < before));
        before = Some(reached);
    }
    assert_eq!(read, all);
}

/// Without time a step reads one record, and says 0 with the first one: nothing is before it.
#[test]
fn a_step_back_reads_one_record_at_least() {
    let (dir, _) = closed_log("read-back-one", 3);
    let mut log = reopened(&dir).expect("opened");
    let mut step = |before| {
        let mut count = 0;
        let reached = log.read_back(&KEY, before, Duration::ZERO, &mut |_| {
            count += 1;
            Ok(ControlFlow::Continue(()))
        });
        (reached.expect("read"), count)
    };
    assert_eq!(step(None), (3, 1));
    assert_eq!(step(Some(3)), (2, 1));
    assert_eq!(step(Some(2)), (0, 1));
    for past in [0, 1] {
        assert_eq!(step(Some(past)), (0, 0));
    }
}

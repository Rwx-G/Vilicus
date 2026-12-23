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
    let path = dir.join(AUDIT_FILE_NAME);
    fs::rename(&path, dir.join("moved")).expect("moved");
    fs::write(dir.join("audit.db-wal"), b"left").expect("written");
    let beside = create_audit(&dir, &KEY, chain(), id(9), b"new");
    assert!(matches!(beside, Err(Error::AlreadyExists(_))));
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

#[test]
fn a_file_that_is_not_this_versions_is_refused_as_it_is() {
    let refused = |label: &str, change: &dyn Fn(&Path)| {
        let (dir, mut log) = created(label);
        log.append(id(1), b"one").expect("added");
        log.append(id(2), b"two").expect("added");
        log.close().expect("closed");
        change(&dir);
        let before = fs::read(dir.join(AUDIT_FILE_NAME)).expect("read");
        let error = reopened(&dir).expect_err(label);
        let after = fs::read(dir.join(AUDIT_FILE_NAME)).expect("read");
        assert!(before == after, "{label} changed the file");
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
        edited(&dir, change);
        let refused = log.append(id(3), b"three");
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

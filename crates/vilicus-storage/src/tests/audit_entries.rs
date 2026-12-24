//! Story 6.2: the audit entries a module file holds until the audit log has them.

use vilicus_types::{CallId, Id, Principal, Source, UtcMillis};

use super::{KEY, create_module_file, scratch_dir};
use crate::error::Error;
use crate::{AuditIntent, AuditIntentRow, CallKey, Handle, Write, open};

fn id(number: u8) -> Id {
    Id::new_v7(UtcMillis::UNIX_EPOCH, [number; 10]).expect("in range")
}

fn opened(label: &str) -> Handle<Write> {
    let file = create_module_file(&scratch_dir(label));
    open::<Write>(&file, &KEY).expect("open")
}

fn append(handle: &Handle<Write>, source: &Source, number: u8) -> Result<(), Error> {
    handle.append_audit_intent(&AuditIntent {
        call: key(source, number),
        id: id(number),
        action: "tasks.add",
        entry: &[number, 0xff],
        created_at: UtcMillis::UNIX_EPOCH,
    })
}

fn key(source: &Source, number: u8) -> CallKey<'_> {
    CallKey {
        principal: Principal::Member,
        source,
        call_id: CallId::from(id(number + 100)),
    }
}

fn row(seq: i64, number: u8) -> AuditIntentRow {
    AuditIntentRow {
        seq,
        id: id(number),
        entry: vec![number, 0xff],
    }
}

/// A `COMMIT` leaves a doubt only where the last frame of its transaction may be whole in the log: not after a
/// write that failed, nor where nothing was begun.
#[test]
fn a_failed_commit_is_in_doubt_only_after_its_last_write() {
    use rusqlite::ffi;
    for (code, is_in_doubt) in [
        (ffi::SQLITE_FULL, false),
        (ffi::SQLITE_IOERR_WRITE, false),
        (ffi::SQLITE_IOERR_FSYNC, true),
        (ffi::SQLITE_IOERR_SHMSIZE, true),
        (ffi::SQLITE_NOMEM, true),
        (ffi::SQLITE_CORRUPT, true),
    ] {
        let error = rusqlite::Error::SqliteFailure(ffi::Error::new(code), None);
        assert_eq!(
            crate::error::may_be_committed(&error),
            is_in_doubt,
            "{code}"
        );
    }
    let handle = opened("commit-nothing");
    let failed = handle.commit().expect_err("nothing was begun");
    assert!(!failed.is_in_doubt);
}

/// An entry commits with what it is about, or not at all.
#[test]
fn an_entry_is_written_in_the_transaction_of_its_call_only() {
    let handle = opened("audit-intent-transaction");
    let source = Source::Member(id(9));
    assert!(matches!(
        append(&handle, &source, 1),
        Err(Error::NoTransaction)
    ));
    handle.execute_batch("BEGIN IMMEDIATE").expect("begun");
    append(&handle, &source, 1).expect("written");
    handle.execute_batch("ROLLBACK").expect("rolled back");
    assert_eq!(handle.pending_audit_intents(0, 10).expect("read"), []);
    handle.execute_batch("BEGIN IMMEDIATE").expect("begun");
    let empty = AuditIntent {
        call: key(&source, 1),
        id: id(1),
        action: "tasks.add",
        entry: &[],
        created_at: UtcMillis::UNIX_EPOCH,
    };
    let refused = handle.append_audit_intent(&empty);
    assert!(matches!(refused, Err(Error::InvalidOutboxRow)));
    handle.execute_batch("ROLLBACK").expect("rolled back");
}

/// They come back as they were written, in commit order and by page, each known by its call, until they are
/// removed; no other work on the outbox sees them.
#[test]
fn entries_wait_in_commit_order_until_they_are_removed() {
    let handle = opened("audit-intent-order");
    let (source, other) = (Source::Member(id(9)), Source::Member(id(8)));
    handle.execute_batch("BEGIN IMMEDIATE").expect("begun");
    for number in [3, 1, 2] {
        append(&handle, &source, number).expect("written");
    }
    handle.execute_batch("COMMIT").expect("committed");
    let all = [row(1, 3), row(2, 1), row(3, 2)];
    let page = |after, limit| handle.pending_audit_intents(after, limit).expect("read");
    assert_eq!(page(0, 10), all);
    assert_eq!(page(0, 2), all[..2]);
    assert_eq!(page(2, 2), all[2..]);
    let of_call = |source, number| {
        handle
            .audit_intent_of_call(&key(source, number))
            .expect("read")
    };
    assert_eq!(of_call(&source, 1), Some(row(2, 1)));
    assert_eq!(of_call(&source, 4), None);
    assert_eq!(of_call(&other, 1), None, "of another caller");
    assert!(handle.pending_outbox(0, 10).expect("read").is_empty());
    let late = UtcMillis::from_millis(i64::from(u32::MAX) * 1000).expect("in range");
    handle.purge_outbox(late).expect("purged");
    assert_eq!(
        handle.pending_audit_intents(0, 10).expect("read"),
        all,
        "no retention removes what the log does not have"
    );
    handle
        .remove_audit_intents(&[id(3), id(2), id(7)])
        .expect("removed");
    let left = handle.pending_audit_intents(0, 10).expect("read");
    assert_eq!(left, all[1..2]);
}

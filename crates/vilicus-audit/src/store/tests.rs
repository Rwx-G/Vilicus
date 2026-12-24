//! Story 6.1, AC2 and AC3: the log under the keys of a real audit key, begun with a permit only, and what
//! is answered when it is not open.

use std::sync::Once;
use std::sync::atomic::{AtomicU32, Ordering};

use vilicus_proto::audit::{AuditEntry, AuditIdentifiers, AuditOutcome, ParametersHash};
use vilicus_proto::message::Message;
use vilicus_types::{ActionName, Principal, Taint, Tier};

use super::*;

pub(crate) fn key_memory() {
    static SET_UP: Once = Once::new();
    SET_UP.call_once(|| {
        vilicus_crypto::harden_process().expect("hardened");
        vilicus_crypto::lock_key_memory().expect("locked");
        vilicus_storage::initialise().expect("SQLCipher");
    });
}

/// A new directory in memory, whose name says which test it is of.
pub(crate) fn directory(label: &str) -> PathBuf {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed);
    let name = format!("vilicus-audit-{}-{count}-{label}", std::process::id());
    let directory = std::env::temp_dir().join(name);
    fs::create_dir_all(&directory).expect("made");
    directory
}

pub(crate) fn keys(byte: u8) -> Keys {
    key_memory();
    let path = directory("credential").join("vilicus.audit-key");
    fs::write(&path, [byte; 32]).expect("written");
    Keys::read(&path).expect("read")
}

pub(crate) fn permit(directory: &Path) {
    fs::write(directory.join(NEW_LOG_PERMIT), b"").expect("permitted");
}

/// A store whose log was just begun.
pub(crate) fn begun(label: &str) -> (PathBuf, Store) {
    let directory = directory(label);
    permit(&directory);
    let mut store = Store::new(directory.clone(), Some(keys(7)));
    store.open().expect("begun");
    (directory, store)
}

pub(crate) fn id(last: u8) -> Id {
    Id::new_v7(UtcMillis::UNIX_EPOCH, [last; 10]).expect("an id")
}

pub(crate) fn entry(last: u8) -> AuditEntry {
    AuditEntry {
        id: id(last),
        at: UtcMillis::from_millis(1_700_000_000_000).expect("an instant"),
        principal: Principal::Member,
        member: Some(id(200)),
        assistant: None,
        task: None,
        capability_token: None,
        action: ActionName::from_static("member.unlock"),
        tier: Tier::HumanOnly,
        identifiers: AuditIdentifiers::default(),
        parameters: ParametersHash([3; 32]),
        taint: Taint::Trusted,
        outcome: AuditOutcome::Done,
    }
}

pub(crate) fn request(entry: AuditEntry) -> Request<AuditRequest> {
    match entry.message(id(250)) {
        Message::Request(request) => request,
        other => panic!("{other:?}"),
    }
}

fn append(store: &mut Store, last: u8) -> Result<AuditPosition, AuditError> {
    let reply = store.serve(request(entry(last)))?;
    let AuditReply::Recorded(receipt) = reply else {
        panic!("{reply:?}")
    };
    let (opening, _) = status(store)?;
    assert_eq!(receipt.log, opening.log);
    Ok(receipt.position)
}

fn status(store: &mut Store) -> Result<(AuditOpening, AuditPosition), AuditError> {
    let request = Request {
        request_id: id(251),
        call_id: None,
        body: AuditAdminRequest::Status,
    };
    let AuditAdminReply::Status { opening, head } = store.administer(request)?;
    Ok((opening, head))
}

/// Every record, with its hash checked by the chain key from the first one on, as Story 6.4 will.
fn verified_records(directory: &Path) -> Vec<AuditRecord> {
    let keys = keys(7);
    let mut log = open_audit(
        directory,
        &keys.database,
        Box::new(Chain(keys.chain.clone())),
    )
    .expect("open");
    let last = log.head().sequence;
    let opening = wire::decode(log.opening()).expect("a record");
    let mut records = vec![opening];
    for number in 1..=last {
        let entry = entry(u8::try_from(number).expect("few"));
        let content = CanonicalBytes::encode(&AuditRecord::Entry(Box::new(entry.clone())));
        let content = content.expect("encoded");
        // Sent again, it is found, and its hash checked, at its own place.
        let place = log.append(entry.id, content.as_bytes()).expect("known");
        assert_eq!(place.sequence, number);
        records.push(AuditRecord::Entry(Box::new(entry)));
    }
    assert_eq!(log.head().sequence, last, "nothing was added");
    records
}

#[test]
fn entries_are_recorded_in_order_and_found_after_a_restart() {
    let (directory, mut store) = begun("order");
    let (opening, start) = status(&mut store).expect("open");
    assert_eq!(start.sequence, 0);
    let places: Vec<AuditPosition> = (1..=3)
        .map(|last| append(&mut store, last).expect("recorded"))
        .collect();
    let sequences: Vec<u64> = places.iter().map(|place| place.sequence).collect();
    assert_eq!(sequences, [1, 2, 3]);
    store.close();
    assert_eq!(append(&mut store, 4), Err(AuditError::NotRecorded));

    let mut store = Store::new(directory.clone(), Some(keys(7)));
    assert_eq!(status(&mut store), Ok((opening, places[2])));
    drop(store);
    let records = verified_records(&directory);
    assert_eq!(records[0], AuditRecord::Opening(opening));
    assert_eq!(records.len(), 4);
}

/// The hash of an entry, computed from what the log holds with the known construction of the chain
/// (`vilicus-crypto`), is the one the Core is answered.
#[test]
fn a_place_is_the_chain_of_the_canonical_record() {
    let (_directory, mut store) = begun("chain");
    let (opening, start) = status(&mut store).expect("open");
    let chain = keys(7).chain;
    let hash = |sequence, previous: &[u8], record: &AuditRecord| {
        let content = CanonicalBytes::encode(record).expect("encoded");
        let hash = chain.link(sequence, previous, content.as_bytes());
        AuditHash(hash.expect("linked"))
    };
    let first = hash(0, &[], &AuditRecord::Opening(opening));
    assert_eq!(start.hash, first);
    let place = append(&mut store, 1).expect("recorded");
    let record = AuditRecord::Entry(Box::new(entry(1)));
    assert_eq!(place.hash, hash(1, &first.0, &record));
}

#[test]
fn an_entry_sent_again_is_recorded_once_and_another_under_its_id_never() {
    let (_directory, mut store) = begun("again");
    let place = append(&mut store, 1).expect("recorded");
    append(&mut store, 2).expect("recorded");
    assert_eq!(append(&mut store, 1), Ok(place));
    let other = AuditEntry {
        outcome: AuditOutcome::Unknown,
        ..entry(1)
    };
    assert_eq!(
        store.serve(request(other)),
        Err(AuditError::Conflict),
        "one id is one entry"
    );
    let mut mistaken = request(entry(3));
    mistaken.call_id = Some(id(4));
    assert_eq!(store.serve(mistaken), Err(AuditError::CallIdMismatch));
    assert_eq!(status(&mut store).expect("open").1.sequence, 2);
}

fn check(store: &mut Store) -> Result<Id, AuditError> {
    let Message::Request(request) = AuditRequest::check(id(9)) else {
        panic!("no request")
    };
    let reply = store.serve(request)?;
    let AuditReply::Ready(log) = reply else {
        panic!("{reply:?}")
    };
    Ok(log)
}

/// What the Core asks before a write is answered by the log, not by the process: with its id, or with why
/// no entry would be taken.
#[test]
fn a_check_says_whether_the_log_takes_entries() {
    let (directory, mut store) = begun("check");
    let (opening, start) = status(&mut store).expect("open");
    assert_eq!(check(&mut store), Ok(opening.log));
    assert_eq!(
        status(&mut store).expect("open").1,
        start,
        "nothing is added"
    );

    let mut keyless = Store::new(directory.clone(), None);
    assert_eq!(check(&mut keyless), Err(AuditError::NoKey));
    let empty = self::directory("check-no-log");
    let mut without = Store::new(empty.clone(), Some(keys(7)));
    assert_eq!(check(&mut without), Err(AuditError::NoLog));
    // It opens the log as an entry does: no restart is needed.
    permit(&empty);
    assert!(check(&mut without).is_ok());

    // The file is replaced under the writer.
    let log = directory.join(AUDIT_FILE_NAME);
    let copy = directory.join("copy");
    fs::copy(&log, &copy).expect("copied");
    fs::rename(&copy, &log).expect("replaced");
    assert_eq!(check(&mut store), Err(AuditError::Damaged));
    assert_eq!(append(&mut store, 1), Err(AuditError::Damaged), "for good");
}

#[test]
fn a_log_begins_with_a_permit_only_and_the_permit_is_used_up() {
    let directory = directory("permit");
    let mut store = Store::new(directory.clone(), Some(keys(7)));
    assert_eq!(append(&mut store, 1), Err(AuditError::NoLog));
    assert_eq!(fs::read_dir(&directory).expect("listed").count(), 0);
    // It needs no restart.
    permit(&directory);
    assert_eq!(append(&mut store, 1).expect("recorded").sequence, 1);
    assert!(!directory.join(NEW_LOG_PERMIT).exists());
    store.close();

    // The log is lost: nothing takes its place.
    let log = directory.join(vilicus_storage::AUDIT_FILE_NAME);
    fs::rename(&log, directory.join("lost")).expect("moved");
    let mut store = Store::new(directory.clone(), Some(keys(7)));
    assert_eq!(append(&mut store, 2), Err(AuditError::NoLog));
    assert!(!log.exists());
}

/// A log that is there wins over a permit, which a crash between the two steps leaves.
#[test]
fn a_permit_beside_a_log_begins_nothing_and_goes() {
    let (directory, mut store) = begun("both");
    append(&mut store, 1).expect("recorded");
    let before = status(&mut store).expect("open");
    store.close();
    permit(&directory);
    let mut store = Store::new(directory.clone(), Some(keys(7)));
    assert_eq!(status(&mut store), Ok(before));
    assert!(!directory.join(NEW_LOG_PERMIT).exists());
}

#[test]
fn two_logs_have_two_ids() {
    let (_, mut one) = begun("one");
    let (_, mut other) = begun("other");
    let (one, other) = (status(&mut one), status(&mut other));
    assert_ne!(one.expect("open").0.log, other.expect("open").0.log);
}

#[test]
fn without_a_key_nothing_is_begun_and_nothing_recorded() {
    let directory = directory("no-key");
    permit(&directory);
    let mut store = Store::new(directory.clone(), None);
    assert_eq!(store.open(), Err(AuditError::NoKey));
    assert_eq!(append(&mut store, 1), Err(AuditError::NoKey));
    assert_eq!(status(&mut store), Err(AuditError::NoKey));
    assert_eq!(fs::read_dir(&directory).expect("listed").count(), 1);
}

/// Another key, or a damaged file: the log stays closed and as it is, until the process starts again. A permit
/// beside it is used up: the log moved away to be looked at is not replaced.
#[test]
fn a_log_that_does_not_open_stays_as_it_is() {
    let (directory, mut store) = begun("damaged");
    append(&mut store, 1).expect("recorded");
    store.close();
    let log = directory.join(vilicus_storage::AUDIT_FILE_NAME);
    let whole = fs::read(&log).expect("read");
    permit(&directory);

    let mut other_key = Store::new(directory.clone(), Some(keys(8)));
    assert_eq!(append(&mut other_key, 2), Err(AuditError::Damaged));
    assert!(!directory.join(NEW_LOG_PERMIT).exists());
    let aside = directory.join("aside");
    fs::rename(&log, &aside).expect("moved");
    let mut store = Store::new(directory.clone(), Some(keys(7)));
    assert_eq!(append(&mut store, 2), Err(AuditError::NoLog));
    fs::rename(&aside, &log).expect("put back");
    fs::write(&log, vec![0x5a; whole.len()]).expect("damaged");
    let mut store = Store::new(directory.clone(), Some(keys(7)));
    assert_eq!(append(&mut store, 2), Err(AuditError::Damaged));
    fs::write(&log, &whole).expect("put back");
    assert_eq!(
        append(&mut store, 2),
        Err(AuditError::Damaged),
        "for this process"
    );
    let mut restarted = Store::new(directory, Some(keys(7)));
    assert_eq!(append(&mut restarted, 2).expect("recorded").sequence, 2);
}

/// A file that opens, whose records another key sealed.
#[test]
fn a_log_sealed_under_another_chain_key_is_refused() {
    let (directory, mut store) = begun("another-chain");
    append(&mut store, 1).expect("recorded");
    store.close();
    let forger = Keys {
        chain: keys(8).chain,
        ..keys(7)
    };
    let mut store = Store::new(directory, Some(forger));
    assert_eq!(append(&mut store, 2), Err(AuditError::Damaged));
}

/// A log that opens and holds, but does not begin as one does.
#[test]
fn a_first_record_that_is_no_opening_is_refused() {
    let directory = directory("no-opening");
    let keys = keys(7);
    let entry = CanonicalBytes::encode(&AuditRecord::Entry(Box::new(entry(1)))).expect("encoded");
    let chain = Box::new(Chain(Arc::clone(&keys.chain)));
    let log = create_audit(&directory, &keys.database, chain, id(1), entry.as_bytes());
    log.expect("created").close().expect("closed");
    let mut store = Store::new(directory, Some(keys));
    assert_eq!(append(&mut store, 2), Err(AuditError::Damaged));
}

/// What SQLite kept beside a missing `audit.db` is a log that was lost: no permit begins another over it, and
/// one is begun without a restart once root has moved it away.
#[test]
fn what_is_left_of_a_log_is_not_a_place_for_a_new_one() {
    for left in &vilicus_storage::AUDIT_FILES[1..] {
        let directory = directory("left");
        fs::write(directory.join(left), b"left").expect("written");
        let mut store = Store::new(directory.clone(), Some(keys(7)));
        assert_eq!(append(&mut store, 1), Err(AuditError::NoLog));
        permit(&directory);
        assert_eq!(append(&mut store, 1), Err(AuditError::NoLog), "{left}");
        assert!(!directory.join(AUDIT_FILE_NAME).exists());
        assert_eq!(fs::read(directory.join(left)).expect("kept"), b"left");
        fs::rename(directory.join(left), directory.join("aside")).expect("moved");
        assert_eq!(append(&mut store, 1).expect("recorded").sequence, 1);
    }
}

/// An older copy of the log takes its name, or another process adds to it, while the writer has it open.
#[test]
fn a_log_that_is_not_the_one_left_is_refused_while_the_writer_runs() {
    let (directory, mut store) = begun("put-back");
    append(&mut store, 1).expect("recorded");
    store.close();
    let log = directory.join(vilicus_storage::AUDIT_FILE_NAME);
    let older = directory.join("older");
    fs::copy(&log, &older).expect("copied");
    let mut store = Store::new(directory.clone(), Some(keys(7)));
    append(&mut store, 2).expect("recorded");
    let mut another = Store::new(directory.clone(), Some(keys(7)));
    append(&mut another, 3).expect("recorded");
    assert_eq!(append(&mut store, 4), Err(AuditError::Damaged), "added to");

    fs::rename(&older, &log).expect("put back");
    assert_eq!(
        append(&mut another, 4),
        Err(AuditError::Damaged),
        "replaced"
    );
    assert_eq!(
        append(&mut another, 4),
        Err(AuditError::Damaged),
        "for good"
    );
}

/// Root is not shown the end of a log that is no longer there.
#[test]
fn the_status_is_of_the_files_in_place() {
    let (directory, mut store) = begun("status");
    append(&mut store, 1).expect("recorded");
    fs::rename(directory.join(AUDIT_FILE_NAME), directory.join("moved")).expect("moved");
    assert_eq!(status(&mut store), Err(AuditError::Damaged));
}

/// The chain key, and not the pool, decides whether an open log takes entries: the open file needs no key
/// text. That the wipe of SIGTERM leaves the chain key is `vilicus-crypto`'s test.
#[test]
fn an_open_log_needs_the_chain_key_alone() {
    let (_directory, mut store) = begun("after-wipe");
    store.keys = None;
    assert_eq!(append(&mut store, 1).expect("recorded").sequence, 1);
}

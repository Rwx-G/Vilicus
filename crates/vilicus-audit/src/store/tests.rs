//! Story 6.1, AC2 and AC3: the log under the keys of a real audit key, begun with a permit only, and what
//! is answered when it is not open.

use std::sync::Once;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use vilicus_proto::audit::{
    AuditDestination, AuditEntry, AuditIdentifiers, AuditOutcome, ParametersHash,
};
use vilicus_proto::message::Message;
use vilicus_types::{ActionName, ErrorCode, InstanceName, Principal, Taint, Tier};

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
        destination: None,
        own_delay: None,
        accepted_swap: None,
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
    match store.status()? {
        AuditAdminReply::Status { opening, head } => Ok((opening, head)),
        other => panic!("{other:?}"),
    }
}

/// Every record, with its hash checked by the chain key from the first one on, apart from the check of Story 6.4.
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
    mistaken.call_id = Some(id(4).into());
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

fn compare(
    store: &mut Store,
    seen: Option<AuditPosition>,
) -> Result<(AuditPosition, bool), AuditError> {
    let Message::Request(request) = AuditRequest::compare(id(9), seen) else {
        panic!("no request")
    };
    let AuditReply::Compared(compared) = store.serve(request)? else {
        panic!("another answer")
    };
    assert_eq!(compared.log, status(store)?.0.log);
    Ok((compared.end, compared.has_seen))
}

/// R68: beside a place it gave before, a log says whether it was cut, or is an older copy of itself, whatever was
/// added to it since. It goes on.
#[test]
fn a_log_says_whether_it_has_a_place_it_gave() {
    let (directory, mut store) = begun("compare");
    let start = status(&mut store).expect("open").1;
    assert_eq!(compare(&mut store, None), Ok((start, true)));
    let first = append(&mut store, 1).expect("recorded");
    let second = append(&mut store, 2).expect("recorded");
    assert_eq!(compare(&mut store, Some(first)), Ok((second, true)));
    assert_eq!(compare(&mut store, Some(second)), Ok((second, true)));
    store.close();
    let (log, older) = (directory.join(AUDIT_FILE_NAME), directory.join("older"));
    fs::copy(&log, &older).expect("copied");

    let mut store = Store::new(directory.clone(), Some(keys(7)));
    let third = append(&mut store, 3).expect("recorded");
    store.close();
    fs::rename(&older, &log).expect("put back");
    let mut store = Store::new(directory.clone(), Some(keys(7)));
    assert_eq!(compare(&mut store, Some(third)), Ok((second, false)));
    for last in 4..=6 {
        append(&mut store, last).expect("recorded");
    }
    let (end, has_third) = compare(&mut store, Some(third)).expect("compared");
    assert_eq!((end.sequence, has_third), (5, false));
    assert_eq!(compare(&mut store, Some(second)), Ok((end, true)));
    assert_eq!(append(&mut store, 7).expect("recorded").sequence, 6);

    let mut keyless = Store::new(directory, None);
    assert_eq!(compare(&mut keyless, None), Err(AuditError::NoKey));
}

/// Story 11.6: root learns which of many places the log has, and of which log.
#[test]
fn root_learns_which_places_a_log_has() {
    let (_, mut store) = begun("has");
    let (opening, start) = status(&mut store).expect("open");
    let first = append(&mut store, 1).expect("recorded");
    let second = append(&mut store, 2).expect("recorded");
    let other = AuditPosition {
        hash: second.hash,
        ..first
    };
    let ahead = AuditPosition {
        sequence: 3,
        ..second
    };
    let store = Mutex::new(store);
    let asked = |places: &[AuditPosition]| {
        let asked = AuditAdminRequest::Has(places.to_vec());
        let Message::Request(request) = asked.message(id(9)) else {
            panic!("no request")
        };
        Store::administer(&store, request)
    };
    let expected = AuditAdminReply::Has {
        log: opening.log,
        has: vec![true, false, true, false, true],
    };
    assert_eq!(asked(&[start, other, first, ahead, second]), Ok(expected));
    held(&store).close();
    assert_eq!(asked(&[first]), Err(AuditError::NotRecorded));
}

/// Story 11.6, AC3: whoever has the audit key writes another chain that is whole, of the same log and as long, and only
/// the places that the sink was sent before tell: those up to the change are still there, and none after it.
#[test]
fn a_log_rewritten_under_its_key_has_not_the_places_it_gave() {
    let (directory, opening, places) = closed_with("rewritten", 6);
    let mut records = verified_records(&directory);
    let AuditRecord::Entry(changed) = &mut records[4] else {
        panic!("an entry")
    };
    changed.outcome = AuditOutcome::Refused(vilicus_types::ErrorCode::from_static("test.other"));

    let forged = super::tests::directory("forged");
    let keys = keys(7);
    let encoded = |record: &AuditRecord| CanonicalBytes::encode(record).expect("encoded");
    let first = encoded(&records[0]);
    let chain = Box::new(Chain(keys.chain.clone()));
    let mut log = create_audit(
        &forged,
        &keys.database,
        chain,
        opening.log,
        first.as_bytes(),
    )
    .expect("begun");
    for record in &records[1..] {
        let AuditRecord::Entry(entry) = record else {
            panic!("an entry")
        };
        let content = encoded(record);
        log.append(entry.id, content.as_bytes()).expect("added");
    }
    log.close().expect("closed");
    fs::rename(
        forged.join(AUDIT_FILE_NAME),
        directory.join(AUDIT_FILE_NAME),
    )
    .expect("put in its place");

    let store = store(&directory);
    let Ok(AuditFinding::Whole { log, head }) = check_chain(&store, None) else {
        panic!("nothing in the file tells")
    };
    assert_eq!((log, head.sequence), (opening.log, 6));
    let Message::Request(request) = AuditAdminRequest::Has(places).message(id(9)) else {
        panic!("no request")
    };
    let answer = Store::administer(&store, request);
    let has = vec![true, true, true, true, false, false, false];
    assert_eq!(answer, Ok(AuditAdminReply::Has { log, has }));
}

/// The files are looked at before anything is said of them, also when no place was given: the pages that this
/// process has read are of the log that was there.
#[test]
fn a_log_moved_under_its_writer_is_not_compared() {
    let (directory, mut store) = begun("compare-moved");
    append(&mut store, 1).expect("recorded");
    fs::rename(directory.join(AUDIT_FILE_NAME), directory.join("moved")).expect("moved");
    let Message::Request(request) = AuditRequest::compare(id(9), None) else {
        panic!("no request")
    };
    assert_eq!(store.serve(request), Err(AuditError::Damaged));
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

/// Tells the test below that it is the process whose keys are wiped.
const WIPED: &str = "VILICUS_TEST_WIPED_KEYS";

/// A stop that comes before the log is open is said to be one, and is no fault of the host or of the log. In a
/// process of its own, whose keys go.
#[test]
fn a_log_whose_keys_are_taken_back_is_not_called_damaged() {
    if std::env::var_os(WIPED).is_none() {
        let ran = std::process::Command::new(std::env::current_exe().expect("this test"))
            .args(["--exact", "--nocapture"])
            .arg("store::tests::a_log_whose_keys_are_taken_back_is_not_called_damaged")
            .env(WIPED, "1")
            .output()
            .expect("ran");
        let said = [ran.stdout, ran.stderr].concat();
        let said = String::from_utf8_lossy(&said);
        assert!(ran.status.success() && said.contains("1 passed"), "{said}");
        assert!(said.contains("this process is told to stop"), "{said}");
        assert!(!said.contains("nothing is recorded"), "{said}");
        return;
    }
    let (directory, mut store) = begun("taken-back");
    store.close();
    let mut store = Store::new(directory.clone(), Some(keys(7)));
    vilicus_crypto::wipe_key_memory_before_abort();
    assert_eq!(append(&mut store, 1), Err(AuditError::NotRecorded));
    assert!(matches!(store.state, State::Closed));
    let unread = Keys::read(&directory.join(AUDIT_FILE_NAME)).err();
    assert!(unread.is_some_and(|error| is_of_a_stop(&error)));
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

// Story 6.4: the check of the chain

/// A step of one turn.
const AT_ONCE: CheckTimes = CheckTimes {
    step: Duration::ZERO,
    hold: AUDIT_CHECK_HOLD,
};

/// What a whole check, in steps that end at once, finds. `noted` is a place seen before.
fn check_chain(
    store: &Mutex<Store>,
    noted: Option<AuditPosition>,
) -> Result<AuditFinding, AuditError> {
    let mut step = AuditCheckStep { after: None, noted };
    loop {
        match Store::check_chain(store, step, AT_ONCE, "root")? {
            AuditAdminReply::CheckedTo(place) => step.after = Some(place),
            AuditAdminReply::Found(finding) => return Ok(finding),
            other => panic!("{other:?}"),
        }
    }
}

fn broken(sequence: u64, flaw: AuditFlaw) -> Result<AuditFinding, AuditError> {
    Ok(AuditFinding::Broken { sequence, flaw })
}

/// A store that is closed, of a log with `count` entries.
fn closed_with(label: &str, count: u8) -> (PathBuf, AuditOpening, Vec<AuditPosition>) {
    let (directory, mut store) = begun(label);
    let (opening, start) = status(&mut store).expect("open");
    let entries = (1..=count).map(|last| append(&mut store, last).expect("recorded"));
    let places = std::iter::once(start).chain(entries).collect();
    store.close();
    (directory, opening, places)
}

fn store(directory: &Path) -> Mutex<Store> {
    Mutex::new(Store::new(directory.to_owned(), Some(keys(7))))
}

/// AC1: of an open log and of one this process has not opened, which stays closed.
#[test]
fn a_whole_chain_is_found_whole() {
    let (directory, opening, places) = closed_with("check-whole", 3);
    let store = store(&directory);
    let whole = |head| {
        let log = opening.log;
        Ok(AuditFinding::Whole { log, head })
    };
    assert_eq!(check_chain(&store, None), whole(places[3]));
    assert!(matches!(Store::held(&store).state, State::Closed));
    append(&mut Store::held(&store), 4).expect("recorded");
    let head = status(&mut Store::held(&store)).expect("open").1;
    assert_eq!(check_chain(&store, None), whole(head));
    for noted in &places {
        assert_eq!(check_chain(&store, Some(*noted)), whole(head));
    }
    // The log goes on, and its files are those it left.
    append(&mut Store::held(&store), 5).expect("recorded");
}

/// A note that does not match is no break: it may be mistyped.
#[test]
fn a_noted_place_that_is_not_in_the_chain_is_said() {
    let (directory, opening, places) = closed_with("check-noted", 3);
    let store = store(&directory);
    let far = AuditPosition {
        sequence: 9,
        ..places[3]
    };
    let not_as_noted = Ok(AuditFinding::NotAsNoted {
        log: opening.log,
        head: places[3],
    });
    assert_eq!(check_chain(&store, Some(far)), not_as_noted);
    let other = AuditPosition {
        sequence: 2,
        ..places[3]
    };
    assert_eq!(check_chain(&store, Some(other)), not_as_noted);
}

/// The log is damaged for the writer: root sees where, and it stays closed.
#[test]
fn a_log_that_does_not_open_is_checked() {
    let (directory, _, places) = closed_with("check-damaged", 3);
    let log = directory.join(AUDIT_FILE_NAME);
    let whole = fs::read(&log).expect("read");
    fs::write(&log, vec![0x5a; whole.len()]).expect("damaged");
    let store = store(&directory);
    let refused = append(&mut Store::held(&store), 4);
    assert_eq!(refused, Err(AuditError::Damaged));
    assert_eq!(check_chain(&store, None), broken(0, AuditFlaw::Unreadable));
    fs::write(&log, &whole).expect("put back");
    let found = check_chain(&store, Some(places[3])).expect("checked");
    assert!(matches!(found, AuditFinding::Whole { head, .. } if head == places[3]));
    let refused = append(&mut Store::held(&store), 4);
    assert_eq!(refused, Err(AuditError::Damaged), "for this process");
}

/// An older copy is put in the place of the log while the writer has it open: the end it had is missing, also
/// at a second check. Another writer sees nothing (R68).
#[test]
fn an_end_cut_while_the_writer_runs_is_found() {
    let (directory, _, _) = closed_with("check-cut", 2);
    let log = directory.join(AUDIT_FILE_NAME);
    let older = directory.join("older");
    fs::copy(&log, &older).expect("copied");
    let running = store(&directory);
    append(&mut Store::held(&running), 3).expect("recorded");
    fs::rename(&older, &log).expect("put back");
    for name in &vilicus_storage::AUDIT_FILES[1..] {
        fs::rename(
            directory.join(name),
            directory.join(format!("{name}-aside")),
        )
        .expect("moved");
    }
    for _ in 0..2 {
        assert_eq!(check_chain(&running, None), broken(3, AuditFlaw::Cut));
    }
    let refused = append(&mut Store::held(&running), 4);
    assert_eq!(refused, Err(AuditError::Damaged));
    let found = check_chain(&store(&directory), None);
    assert!(matches!(found, Ok(AuditFinding::Whole { head, .. }) if head.sequence == 2));
}

/// The log is taken away, or emptied, under a writer that has it open: that is a break, also at a second check, and
/// the writer takes no entry and begins no other log. Another writer knows only by a note that there was one.
#[test]
fn a_log_that_is_gone_is_a_break_for_whoever_knew_it() {
    let (directory, _, places) = closed_with("check-gone", 2);
    let running = store(&directory);
    append(&mut Store::held(&running), 3).expect("recorded");
    let aside = self::directory("check-gone-aside");
    for name in &vilicus_storage::AUDIT_FILES {
        fs::rename(directory.join(name), aside.join(name)).expect("moved");
    }
    permit(&directory);
    let gone = broken(0, AuditFlaw::Gone);
    for _ in 0..2 {
        assert_eq!(check_chain(&running, None), gone);
    }
    let refused = append(&mut Store::held(&running), 4);
    assert_eq!(refused, Err(AuditError::Damaged));
    assert!(!directory.join(AUDIT_FILE_NAME).exists());

    let later = store(&directory);
    assert_eq!(check_chain(&later, None), Err(AuditError::NoLog));
    assert_eq!(check_chain(&later, Some(places[2])), gone);
    let step = AuditCheckStep {
        after: Some(places[1]),
        noted: None,
    };
    let found = Store::check_chain(&later, step, AT_ONCE, "root");
    assert_eq!(found, gone.map(AuditAdminReply::Found), "between two steps");

    fs::write(directory.join(AUDIT_FILE_NAME), b"").expect("emptied");
    for store in [&running, &later] {
        assert_eq!(check_chain(store, None), broken(0, AuditFlaw::Unreadable));
    }
}

/// The hash holds, and the record is not what its place has: another kind, or under another id.
#[test]
fn a_record_is_that_of_its_place_and_its_row() {
    let opening = AuditOpening {
        log: id(1),
        opened_at: UtcMillis::UNIX_EPOCH,
    };
    let encoded = |record: &AuditRecord| {
        let encoded = CanonicalBytes::encode(record).expect("encoded");
        encoded.as_bytes().to_vec()
    };
    let opening = encoded(&AuditRecord::Opening(opening));
    let entry = encoded(&AuditRecord::Entry(Box::new(entry(1))));
    let (own, other) = (id(1).to_bytes(), id(2).to_bytes());
    assert!(is_record(0, &own, &opening) && is_record(1, &own, &entry));
    assert!(!is_record(1, &own, &opening) && !is_record(0, &own, &entry));
    assert!(!is_record(0, &other, &opening) && !is_record(1, &other, &entry));
    assert!(!is_record(1, &own, b"none") && !is_record(1, &own[..15], &entry));
}

/// Nothing to check: no chain is said to be broken, and none is begun.
#[test]
fn what_cannot_be_checked_is_not_said_to_be_broken() {
    let directory = directory("check-none");
    let no_key = Mutex::new(Store::new(directory.clone(), None));
    assert_eq!(check_chain(&no_key, None), Err(AuditError::NoKey));
    permit(&directory);
    let no_log = store(&directory);
    assert_eq!(check_chain(&no_log, None), Err(AuditError::NoLog));
    assert!(directory.join(NEW_LOG_PERMIT).exists() && !directory.join(AUDIT_FILE_NAME).exists());
    append(&mut Store::held(&no_log), 1).expect("begun");
    Store::held(&no_log).close();
    assert_eq!(check_chain(&no_log, None), Err(AuditError::NotChecked));
}

/// Entries are recorded while a check goes on, which ends at a place the log had meanwhile.
#[test]
fn entries_are_recorded_during_a_check() {
    let (_directory, mut store) = begun("check-meanwhile");
    for last in 1..=100 {
        append(&mut store, last).expect("recorded");
    }
    let store = Mutex::new(store);
    std::thread::scope(|scope| {
        let checking = scope.spawn(|| {
            let sequence_of = |_| match check_chain(&store, None).expect("checked") {
                AuditFinding::Whole { head, .. } => head.sequence,
                other => panic!("{other:?}"),
            };
            (0..10).map(sequence_of).collect::<Vec<_>>()
        });
        for last in 101..=200 {
            append(&mut Store::held(&store), last).expect("recorded");
        }
        let heads = checking.join().expect("checked");
        assert!(heads.is_sorted() && heads[0] >= 100, "{heads:?}");
    });
}

/// Whoever waits for the store has it at a pause of the check, not at its end. The Core waits for 3 seconds: this
/// check would go on for 6, and leaves some twenty pauses to a busy host before the bound.
#[test]
fn a_check_leaves_the_store_to_others_between_two_turns() {
    let store = Mutex::new(());
    let is_enough = AtomicBool::new(false);
    let turns = AtomicU32::new(0);
    std::thread::scope(|scope| {
        let checking = scope.spawn(|| {
            in_turns(&store, Duration::from_secs(6), |()| {
                turns.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(AUDIT_CHECK_HOLD);
                Ok(if is_enough.load(Ordering::Relaxed) {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                })
            })
        });
        let waits: Vec<Duration> = (0..10)
            .map(|_| {
                // Not twice in the same pause.
                let before = turns.load(Ordering::Relaxed);
                while turns.load(Ordering::Relaxed) == before && !checking.is_finished() {
                    std::thread::yield_now();
                }
                let begun = Instant::now();
                drop(held(&store));
                begun.elapsed()
            })
            .collect();
        is_enough.store(true, Ordering::Relaxed);
        assert_eq!(checking.join().expect("ran"), Ok(ControlFlow::Break(())));
        let longest = waits.iter().max().expect("ten");
        assert!(*longest < Duration::from_secs(1), "{waits:?}");
    });
}

/// The store is held as long as it is told, and one record at least is checked.
#[test]
fn a_check_holds_the_store_for_its_time() {
    let (directory, _, places) = closed_with("check-hold", 2);
    let store = store(&directory);
    let times = CheckTimes {
        step: Duration::ZERO,
        hold: Duration::ZERO,
    };
    let mut step = AuditCheckStep::default();
    for place in &places {
        let answer = Store::check_chain(&store, step, times, "root");
        assert_eq!(answer, Ok(AuditAdminReply::CheckedTo(*place)));
        step.after = Some(*place);
    }
    let answer = Store::check_chain(&store, step, times, "root");
    let is_whole = |head| matches!(head, AuditFinding::Whole { head, .. } if head == places[2]);
    assert!(matches!(answer, Ok(AuditAdminReply::Found(found)) if is_whole(found)));
}

/// It ends with the turn in which its time is over.
#[test]
fn a_check_ends_when_its_time_is_over() {
    let mut turns = 0;
    let ended = in_turns(&Mutex::new(()), Duration::from_millis(100), |()| {
        turns += 1;
        std::thread::sleep(Duration::from_millis(30));
        Ok(ControlFlow::<(), u32>::Continue(turns))
    });
    let Ok(ControlFlow::Continue(last)) = ended else {
        panic!("{ended:?}")
    };
    assert_eq!(last, turns);
    assert!((1..=4).contains(&turns), "{turns}");
}

fn reading(member: u8, before: Option<u64>, most: u16) -> AuditReading {
    AuditReading {
        member: id(member),
        before,
        most,
    }
}

fn of_member(number: u8, member: u8) -> AuditEntry {
    AuditEntry {
        member: Some(id(member)),
        ..entry(number)
    }
}

fn ids(page: &AuditPage) -> Vec<Id> {
    page.entries.iter().map(|entry| entry.id).collect()
}

/// Story 11.10, AC2: what leaves the writer for a member is what concerns them, the last one first.
#[test]
fn a_member_is_given_what_concerns_them_alone() {
    let (_directory, mut store) = begun("read-own");
    let entries = [
        of_member(1, 200),
        of_member(2, 201),
        AuditEntry {
            principal: Principal::Cli,
            member: None,
            action: ActionName::from_static("instance.status"),
            ..entry(3)
        },
        AuditEntry {
            principal: Principal::AiTask,
            outcome: AuditOutcome::Refused(ErrorCode::from_static("policy.denied")),
            ..of_member(4, 200)
        },
        AuditEntry {
            principal: Principal::AiTask,
            ..of_member(5, 201)
        },
        AuditEntry {
            principal: Principal::AiTask,
            member: None,
            ..entry(6)
        },
        AuditEntry {
            destination: Some(AuditDestination {
                host: InstanceName::new("push.home.arpa").expect("a name"),
                port: 443,
                range: None,
            }),
            action: ActionName::from_static("instance.name_private_destination"),
            ..of_member(7, 201)
        },
        AuditEntry {
            principal: Principal::Cli,
            member: None,
            action: ActionName::from_static("member.find"),
            ..entry(8)
        },
    ];
    for entry in &entries {
        store.serve(request(entry.clone())).expect("recorded");
    }
    let (opening, head) = status(&mut store).expect("open");
    let store = Mutex::new(store);
    let page = |member| {
        let asked = AuditRequest::read(id(9), reading(member, None, 25));
        let Message::Request(asked) = asked else {
            panic!("a request");
        };
        match Store::serve_core(&store, asked).expect("read") {
            AuditReply::Read(page) => page,
            other => panic!("{other:?}"),
        }
    };
    let own = page(200);
    assert_eq!((own.log, own.end, own.reached), (opening.log, head, 0));
    let expected = [6, 3, 2, 0].map(|place: usize| entries[place].clone());
    assert_eq!(own.entries, expected);
    assert_eq!(ids(&page(201)), [7, 5, 3, 2].map(id));
    // Somebody the log never named.
    assert_eq!(ids(&page(202)), [7, 3].map(id));
}

/// Pages follow one another without a gap and without an entry twice, whatever is added between two of them.
#[test]
fn pages_stay_right_while_entries_are_added() {
    let (_directory, mut store) = begun("read-pages");
    for number in 1..=60 {
        let member = if number % 3 == 0 { 201 } else { 200 };
        let entry = of_member(number, member);
        store.serve(request(entry)).expect("recorded");
    }
    let store = Mutex::new(store);
    let (mut before, mut read, mut added) = (None, Vec::new(), 100);
    loop {
        let page = Store::read(&store, reading(200, before, 7), CheckTimes::READING);
        let page = page.expect("read");
        assert!(page.entries.len() <= 7);
        read.extend(ids(&page));
        added += 1;
        let new = request(of_member(added, 200));
        Store::held(&store).serve(new).expect("recorded");
        if page.reached == 0 {
            break;
        }
        before = Some(page.reached);
    }
    let expected: Vec<Id> = (1..=60).rev().filter(|n| n % 3 != 0).map(id).collect();
    assert_eq!(read, expected);
}

/// A step of a reading ends when its time is over, with what it found, which may be nothing, and says up to where it
/// looked: a member of whom the log says little does not hold it.
#[test]
fn a_reading_ends_when_its_time_is_over() {
    let (_directory, mut store) = begun("read-time");
    store.serve(request(of_member(1, 200))).expect("recorded");
    for number in 2..=6 {
        store
            .serve(request(of_member(number, 201)))
            .expect("recorded");
    }
    let store = Mutex::new(store);
    let times = CheckTimes {
        step: Duration::ZERO,
        hold: Duration::ZERO,
    };
    let step = |before| {
        let page = Store::read(&store, reading(200, before, 25), times).expect("read");
        (page.reached, ids(&page))
    };
    let mut before = None;
    for expected in (2..=6).rev() {
        assert_eq!(step(before), (expected, vec![]));
        before = Some(expected);
    }
    assert_eq!(step(before), (0, vec![id(1)]));
}

/// Without a key or without a log, nothing is said to be in it.
#[test]
fn what_cannot_be_read_is_not_said_to_be_empty() {
    let read = |store: Store| {
        let store = Mutex::new(store);
        Store::read(&store, reading(200, None, 25), CheckTimes::READING)
    };
    let no_key = Store::new(directory("read-no-key"), None);
    assert_eq!(read(no_key), Err(AuditError::NoKey));
    let no_log = Store::new(directory("read-no-log"), Some(keys(7)));
    assert_eq!(read(no_log), Err(AuditError::NoLog));
}

/// D174 has the figures: how long the check of a million entries takes, and how long it keeps an entry waiting.
/// The ignored tests run in CI too, in a debug build: a large log is for whoever asks for one.
#[test]
#[ignore = "a measurement: VILICUS_AUDIT_ENTRIES=1000000, --release -- --ignored --nocapture"]
fn how_long_a_large_log_takes() {
    let count: u32 = std::env::var("VILICUS_AUDIT_ENTRIES")
        .map_or(1_000, |count| count.parse().expect("a number"));
    let (directory, mut store) = begun("large");
    let numbered = |number: u32| {
        let mut random = [0; 10];
        random[6..].copy_from_slice(&number.to_be_bytes());
        AuditEntry {
            id: Id::new_v7(UtcMillis::UNIX_EPOCH, random).expect("an id"),
            ..entry(1)
        }
    };
    for number in 1..=count {
        store.serve(request(numbered(number))).expect("recorded");
    }
    let len = fs::metadata(directory.join(AUDIT_FILE_NAME))
        .expect("there")
        .len();
    let store = Mutex::new(store);
    std::thread::scope(|scope| {
        let checking = scope.spawn(|| {
            let mut step = AuditCheckStep::default();
            let (begun, mut steps, mut longest) = (Instant::now(), 0, Duration::ZERO);
            loop {
                let step_begun = Instant::now();
                let answer =
                    Store::check_chain(&store, step, CheckTimes::WRITER, "root").expect("checked");
                (steps, longest) = (steps + 1, longest.max(step_begun.elapsed()));
                match answer {
                    AuditAdminReply::CheckedTo(place) => step.after = Some(place),
                    whole => return (begun.elapsed(), steps, longest, whole),
                }
            }
        });
        let (mut waited, mut added) = (Duration::ZERO, 0);
        while !checking.is_finished() {
            added += 1;
            let begun = Instant::now();
            let recorded = Store::held(&store).serve(request(numbered(count + added)));
            recorded.expect("recorded");
            waited = waited.max(begun.elapsed());
            std::thread::sleep(Duration::from_millis(20));
        }
        let (time, steps, longest, whole) = checking.join().expect("checked");
        println!(
            "{count} entries, {len} bytes: {time:?} in {steps} steps, the longest {longest:?}; {added} entries \
             added meanwhile, the longest wait {waited:?}; {whole:?}"
        );
    });
}

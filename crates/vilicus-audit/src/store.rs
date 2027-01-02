//! The log as the writer holds it: open, or closed for a reason that every request is answered with.
//!
//! A log that is not there, or could not be opened because of the host, such as on a full disk, is tried
//! again at each request. One that is damaged stays closed until the process starts again, so that an end
//! found moved under the writer is not taken for the end a moment later.
//!
//! # A new log
//!
//! The writer begins a log only when root left the file [`NEW_LOG_PERMIT`] beside where it goes, as
//! `vilicus instance create` does. So a log that was lost is never replaced by an empty one that looks like
//! it. The permit is good for one log: it is removed before the first entry is taken, and one found beside
//! an `audit.db` is removed before that file is looked at, whatever its state. What SQLite keeps beside an
//! `audit.db` that is gone is a log that was lost: none is begun until root has moved it away.
//!
//! # The check of the chain
//!
//! `vilicus audit verify` has the whole chain checked, open or closed, in steps of [`AUDIT_CHECK_TIME`] that the
//! client asks for one after the other (D174). The store is held for [`AUDIT_CHECK_HOLD`] at a time, so that an
//! entry is recorded between two; what is added before the check reached the end is checked with the rest.
//! The Core asks for the same once a week, over its own socket (D195).
//! A break found that way does not close the log: what the household does goes on being recorded, after it.
//! A log that is not there is broken when a place of it is known, to this process or from an operator's note.
//! Without one, nothing tells it from a log that was never begun: that is no answer about a chain.
//!
//! # The entries of a member
//!
//! The Core asks for the entries that concern one member ([`AuditEntry::concerns`]), the last one first, a page at a
//! time (Story 11.10). They are looked for in the same way as a chain is checked, a short time with the store and then
//! a pause, for [`AUDIT_READ_TIME`] at most. An entry of somebody else does not leave this process.

use std::fs::{self, File};
use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use vilicus_crypto::{
    AUDIT_HASH_LEN, AuditChainKey, AuditKey, CryptoError, DatabaseKey, KeyMemoryError,
};
use vilicus_proto::CanonicalBytes;
use vilicus_proto::audit::{
    AUDIT_CHECK_HOLD, AUDIT_CHECK_TIME, AUDIT_READ_TIME, AuditAdminReply, AuditAdminRequest,
    AuditCheckStep, AuditCompared, AuditEntry, AuditError, AuditFinding, AuditHash, AuditOpening,
    AuditPage, AuditPosition, AuditReading, AuditReceipt, AuditRecord, AuditReply, AuditRequest,
};
use vilicus_proto::message::Request;
use vilicus_proto::wire;
use vilicus_storage::{
    AUDIT_FILE_NAME, AuditChain, AuditCheck, AuditChecked, AuditHead, AuditLog,
    Error as StorageError, FileKeying, NEW_LOG_PERMIT, check_audit, create_audit, open_audit,
};
use vilicus_types::{AuditFlaw, Id, UtcMillis};

use crate::log;

// The protocol states the length of the hash the crate of the keys makes.
const _: () = assert!(AUDIT_HASH_LEN == vilicus_proto::audit::AUDIT_HASH_LEN);

/// How long a check or a reading goes on.
#[derive(Clone, Copy)]
struct CheckTimes {
    /// Before it answers.
    step: Duration,
    /// With the store at a time.
    hold: Duration,
}

impl CheckTimes {
    const WRITER: Self = Self {
        step: AUDIT_CHECK_TIME,
        hold: AUDIT_CHECK_HOLD,
    };

    const READING: Self = Self {
        step: AUDIT_READ_TIME,
        hold: AUDIT_CHECK_HOLD,
    };
}

/// How long a check then leaves the store to whoever waits for it: without that it takes it again before they
/// are awake, and an entry waits for the whole step.
const LEFT_TO_OTHERS: Duration = Duration::from_millis(1);

/// The keys of the log, both derived from the audit key, which is dropped.
pub(crate) struct Keys {
    database: FileKey,
    chain: Arc<AuditChainKey>,
}

impl Keys {
    /// From the credential at `path`.
    pub(crate) fn read(path: &Path) -> Result<Self, CryptoError> {
        let audit = AuditKey::from_credential(path)?;
        Ok(Self {
            database: FileKey(audit.database_key()?),
            chain: Arc::new(audit.chain_key()?),
        })
    }

    /// Whether the process was told to stop, which took back the key that opens the log.
    fn are_taken_back(&self) -> bool {
        self.database
            .0
            .with_sqlcipher_key_text(|_| ())
            .is_err_and(|error| is_of_a_stop(&error))
    }
}

/// Whether `error` is that of a process told to stop, whose keys are wiped at once.
pub(crate) fn is_of_a_stop(error: &CryptoError) -> bool {
    matches!(error, CryptoError::KeyMemory(KeyMemoryError::Wiped))
}

struct FileKey(DatabaseKey);

impl FileKeying for FileKey {
    fn lend_key_text(
        &self,
        key_with: &mut dyn FnMut(&[u8]) -> vilicus_storage::Result<()>,
    ) -> vilicus_storage::Result<()> {
        self.0
            .with_sqlcipher_key_text(|text| key_with(text))
            .map_err(|_| StorageError::KeyUnavailable)?
    }
}

struct Chain(Arc<AuditChainKey>);

impl AuditChain for Chain {
    fn link(
        &self,
        sequence: u64,
        previous: &[u8],
        entry: &[u8],
    ) -> vilicus_storage::Result<Vec<u8>> {
        self.0
            .link(sequence, previous, entry)
            .map(|hash| hash.to_vec())
            .map_err(|_| StorageError::KeyUnavailable)
    }

    fn verify(
        &self,
        hash: &[u8],
        sequence: u64,
        previous: &[u8],
        entry: &[u8],
    ) -> vilicus_storage::Result<bool> {
        match self.0.verify(hash, sequence, previous, entry) {
            Ok(()) => Ok(true),
            Err(CryptoError::Mac) => Ok(false),
            Err(_) => Err(StorageError::KeyUnavailable),
        }
    }
}

/// An open log.
struct Open {
    log: AuditLog,
    opening: AuditOpening,
}

enum State {
    Open(Box<Open>),
    /// Tried again at the next request.
    Closed,
    /// Closed until the process starts again.
    Refused(AuditError),
}

/// The log, and what opens it.
pub(crate) struct Store {
    directory: PathBuf,
    keys: Option<Keys>,
    state: State,
    /// What the operator was last told, so that it is said once.
    told: Option<NotOpen>,
    /// The end of the log that this process found moved: where it must still go to.
    lost_end: Option<AuditHead>,
}

/// Why a log is not open: what is answered, and what the operator is told.
#[derive(PartialEq, Eq)]
struct NotOpen(AuditError, String);

impl From<StorageError> for NotOpen {
    fn from(error: StorageError) -> Self {
        let why = match error {
            // Trying again changes neither: not the key of this file, or a file that came as one was begun.
            StorageError::WrongKey | StorageError::AlreadyExists(_) => AuditError::Damaged,
            StorageError::AuditDbMissing(_) | StorageError::AuditDbLost(_) => AuditError::NoLog,
            StorageError::AuditEntryConflict => AuditError::Conflict,
            ref error if error.is_environmental() => AuditError::NotRecorded,
            _ => AuditError::Damaged,
        };
        Self(why, error.to_string())
    }
}

impl From<io::Error> for NotOpen {
    fn from(error: io::Error) -> Self {
        Self(AuditError::NotRecorded, error.to_string())
    }
}

impl Store {
    /// The log of `directory` under `keys`, not opened yet. Without keys it never is.
    pub(crate) fn new(directory: PathBuf, keys: Option<Keys>) -> Self {
        let state = match keys {
            Some(_) => State::Closed,
            None => State::Refused(AuditError::NoKey),
        };
        Self {
            directory,
            keys,
            state,
            told: None,
            lost_end: None,
        }
    }

    /// Opens the log if it is not open, and says to the operator what came of it.
    pub(crate) fn open(&mut self) -> Result<(), AuditError> {
        self.opened().map(drop)
    }

    fn opened(&mut self) -> Result<&mut Open, AuditError> {
        if matches!(self.state, State::Closed)
            && let Some(keys) = &self.keys
        {
            match open_or_begin(&self.directory, keys) {
                Ok(open) => {
                    let (log, sequence) = (open.opening.log, open.log.head().sequence);
                    log::line(format_args!("the log {log} is open, entries={sequence}"));
                    self.told = None;
                    self.state = State::Open(Box::new(open));
                }
                Err(not_open) => return Err(self.close_for(not_open)),
            }
        }
        match &mut self.state {
            State::Open(open) => Ok(open),
            State::Refused(why) => Err(*why),
            State::Closed => Err(AuditError::NoKey),
        }
    }

    /// Leaves the log closed for `why`, and gives the answer.
    fn close_for(&mut self, not_open: NotOpen) -> AuditError {
        let NotOpen(why, detail) = &not_open;
        let why = *why;
        let next = match why {
            AuditError::Damaged => State::Refused(why),
            _ => State::Closed,
        };
        if let State::Open(open) = std::mem::replace(&mut self.state, next) {
            self.lost_end = Some(open.log.head().clone());
        }
        if self.told.as_ref() != Some(&not_open) {
            let directory = self.directory.display();
            match why {
                AuditError::NoLog => log::line(format_args!(
                    "nothing is recorded: {detail}. No log is begun by itself, since the last one may only \
                     be lost: put it back, or have root make the file {NEW_LOG_PERMIT} in {directory} to \
                     begin a new one, once what is left there of the old one is moved away"
                )),
                AuditError::Damaged => log::line(format_args!(
                    "nothing is recorded: {detail}. Keep {directory} as it is, find out what changed it, and \
                     restart this service once the log is put back"
                )),
                _ if self.keys.as_ref().is_some_and(Keys::are_taken_back) => {
                    log::line(format_args!(
                        "the log is not opened any more: this process is told to stop"
                    ));
                }
                _ => log::line(format_args!(
                    "nothing is recorded for now: {detail}. It is tried again with each entry"
                )),
            }
            self.told = Some(not_open);
        }
        why
    }

    /// The open log, whose end is where it was left.
    fn checked(&mut self) -> Result<&mut Open, AuditError> {
        if let Err(error) = self.opened()?.log.check() {
            let failed = NotOpen::from(error);
            return Err(match failed.0 {
                AuditError::Damaged => self.close_for(failed),
                why => why,
            });
        }
        self.opened()
    }

    /// Answers the Core, which holds the store for as long as its request takes, or for one hold of a check or of a
    /// reading at a time.
    pub(crate) fn serve_core(
        store: &Mutex<Self>,
        request: Request<AuditRequest>,
    ) -> Result<AuditReply, AuditError> {
        let after = match request.body {
            AuditRequest::CheckChain(after) => after,
            AuditRequest::Read(reading) => {
                return Self::read(store, reading, CheckTimes::READING).map(AuditReply::Read);
            }
            _ => return Self::held(store).serve(request),
        };
        let step = AuditCheckStep { after, noted: None };
        let answered = Self::check_chain(store, step, CheckTimes::WRITER, "the Core")?;
        match answered {
            AuditAdminReply::CheckedTo(place) => Ok(AuditReply::CheckedTo(place)),
            AuditAdminReply::Found(finding) => Ok(AuditReply::Found(finding)),
            AuditAdminReply::Status { .. } | AuditAdminReply::Has { .. } => {
                Err(AuditError::NotChecked)
            }
        }
    }

    /// Answers the Core on anything but a check of the chain and a reading.
    fn serve(&mut self, request: Request<AuditRequest>) -> Result<AuditReply, AuditError> {
        match request.body {
            AuditRequest::Append(entry) if request.call_id == Some(entry.id.into()) => {
                self.append(entry)
            }
            AuditRequest::Append(_) => Err(AuditError::CallIdMismatch),
            AuditRequest::Check => self
                .checked()
                .map(|open| AuditReply::Ready(open.opening.log)),
            AuditRequest::Compare(seen) => self.compare(seen).map(AuditReply::Compared),
            // Not under one hold of the store.
            AuditRequest::CheckChain(_) | AuditRequest::Read(_) => Err(AuditError::NotChecked),
        }
    }

    /// How the log stands beside `seen`, a place that the Core was given.
    fn compare(&mut self, seen: Option<AuditPosition>) -> Result<AuditCompared, AuditError> {
        self.checked()?;
        let (State::Open(open), Some(keys)) = (&mut self.state, &self.keys) else {
            return Err(AuditError::NoKey);
        };
        let has_seen = match &seen {
            Some(seen) => open.log.has(&keys.database, &head(seen)).map_err(|error| {
                log::line(format_args!(
                    "the entry {} could not be looked at: {error}",
                    seen.sequence
                ));
                AuditError::NotChecked
            })?,
            None => true,
        };
        if let (Some(seen), false) = (&seen, has_seen) {
            log::line(format_args!(
                "the Core knew this log with {} entries, and the last of them is not in it any more as it was, \
                 entries={}: its end was cut, an older copy put back, or the file is damaged. \
                 `vilicus audit verify` tells the last from the others",
                seen.sequence,
                open.log.head().sequence
            ));
        }
        Ok(AuditCompared {
            log: open.opening.log,
            end: position(open.log.head())?,
            has_seen,
        })
    }

    fn append(&mut self, entry: Box<AuditEntry>) -> Result<AuditReply, AuditError> {
        let id = entry.id;
        let open = self.opened()?;
        let log = open.opening.log;
        let content = CanonicalBytes::encode(&AuditRecord::Entry(entry)).map_err(|error| {
            log::line(format_args!(
                "an entry that was read is not written: {error}"
            ));
            AuditError::NotRecorded
        })?;
        match open.log.append(id, content.as_bytes()) {
            Ok(head) => {
                self.told = None;
                Ok(AuditReply::Recorded(AuditReceipt {
                    log,
                    position: position(&head)?,
                }))
            }
            Err(error) => {
                let failed = NotOpen::from(error);
                match failed.0 {
                    AuditError::Damaged => Err(self.close_for(failed)),
                    why => {
                        if why == AuditError::NotRecorded && self.told.as_ref() != Some(&failed) {
                            log::line(format_args!("an entry was not recorded: {}", failed.1));
                            self.told = Some(failed);
                        }
                        Err(why)
                    }
                }
            }
        }
    }

    /// Answers root.
    pub(crate) fn administer(
        store: &Mutex<Self>,
        request: Request<AuditAdminRequest>,
    ) -> Result<AuditAdminReply, AuditError> {
        match request.body {
            AuditAdminRequest::Status => Self::held(store).status(),
            AuditAdminRequest::Check(step) => {
                Self::check_chain(store, step, CheckTimes::WRITER, "root")
            }
            AuditAdminRequest::Has(places) => Self::held(store).has(&places),
        }
    }

    /// `store`, for this thread alone.
    pub(crate) fn held(store: &Mutex<Self>) -> MutexGuard<'_, Self> {
        held(store)
    }

    fn status(&mut self) -> Result<AuditAdminReply, AuditError> {
        let open = self.checked()?;
        Ok(AuditAdminReply::Status {
            opening: open.opening,
            head: position(open.log.head())?,
        })
    }

    /// Which of `places` the log has.
    fn has(&mut self, places: &[AuditPosition]) -> Result<AuditAdminReply, AuditError> {
        self.checked()?;
        let (State::Open(open), Some(keys)) = (&mut self.state, &self.keys) else {
            return Err(AuditError::NoKey);
        };
        let places: Vec<AuditHead> = places.iter().map(head).collect();
        let has = open.log.has_each(&keys.database, &places);
        let has = has.map_err(|error| {
            log::line(format_args!(
                "the places root gave could not be looked at: {error}"
            ));
            AuditError::NotChecked
        })?;
        Ok(AuditAdminReply::Has {
            log: open.opening.log,
            has,
        })
    }

    /// One step of the check of the chain, which `who` asked for.
    fn check_chain(
        store: &Mutex<Self>,
        step: AuditCheckStep,
        times: CheckTimes,
        who: &str,
    ) -> Result<AuditAdminReply, AuditError> {
        let noted = step.noted.as_ref().map(head);
        let mut after = step.after.as_ref().map(head);
        let ended = in_turns(store, times.step, |store| {
            Ok(
                match store.check_on(after.as_ref(), noted.as_ref(), times.hold)? {
                    AuditChecked::To(place) => {
                        after = Some(place.clone());
                        ControlFlow::Continue(place)
                    }
                    AuditChecked::Whole { opening, head } => {
                        ControlFlow::Break(AuditFinding::Whole {
                            log: opening_of(&opening).ok_or(AuditError::NotChecked)?.log,
                            head: position(&head)?,
                        })
                    }
                    AuditChecked::NotAsNoted { opening, head } => {
                        ControlFlow::Break(AuditFinding::NotAsNoted {
                            log: opening_of(&opening).ok_or(AuditError::NotChecked)?.log,
                            head: position(&head)?,
                        })
                    }
                    AuditChecked::Broken { sequence, flaw } => {
                        ControlFlow::Break(AuditFinding::Broken { sequence, flaw })
                    }
                },
            )
        })?;
        let finding = match ended {
            ControlFlow::Continue(place) => {
                return position(&place).map(AuditAdminReply::CheckedTo);
            }
            ControlFlow::Break(finding) => finding,
        };
        match &finding {
            AuditFinding::Whole { log, head } => log::line(format_args!(
                "{who} had the chain checked: the log {log} is whole, entries={}",
                head.sequence
            )),
            AuditFinding::NotAsNoted { log, head } => log::line(format_args!(
                "{who} had the chain checked: the log {log} is whole, entries={}, and has not the place that was \
                 noted",
                head.sequence
            )),
            AuditFinding::Broken { sequence, flaw } => log::line(format_args!(
                "{who} had the chain checked: it is broken at entry {sequence}: {flaw}. Keep {} as it is, \
                 and find out what changed it",
                Self::held(store).directory.display()
            )),
        }
        Ok(AuditAdminReply::Found(finding))
    }

    /// Checks the chain from `after` on, for `hold` and the record it is at then. It opens no log that is closed, and begins
    /// none: it reads the files as they are.
    fn check_on(
        &mut self,
        after: Option<&AuditHead>,
        noted: Option<&AuditHead>,
        hold: Duration,
    ) -> Result<AuditChecked, AuditError> {
        if let State::Open(open) = &self.state
            && let Err(error) = open.log.check()
        {
            let failed = NotOpen::from(error);
            if failed.0 != AuditError::Damaged {
                return Err(AuditError::NotChecked);
            }
            // The files that are there now are checked as those of a closed log.
            self.close_for(failed);
        }
        let Some(keys) = &self.keys else {
            return Err(match self.state {
                State::Refused(AuditError::NoKey) => AuditError::NoKey,
                _ => AuditError::NotChecked,
            });
        };
        let end = match &self.state {
            State::Open(open) => Some(open.log.head().clone()),
            _ => self.lost_end.clone(),
        };
        let chain = Chain(Arc::clone(&keys.chain));
        let check = AuditCheck {
            chain: &chain,
            is_record: &is_record,
            after,
            seen: end.as_slice(),
            noted,
            time: hold,
        };
        let checked = match &mut self.state {
            State::Open(open) => open.log.check_chain(&keys.database, &check),
            _ => check_audit(&self.directory, &keys.database, &check),
        };
        // One that ended an earlier step was there a moment ago.
        let was_there = end.is_some() || noted.is_some() || after.is_some();
        match checked {
            Err(StorageError::AuditDbMissing(_) | StorageError::AuditDbLost(_)) if was_there => {
                let flaw = AuditFlaw::Gone;
                Ok(AuditChecked::Broken { sequence: 0, flaw })
            }
            Err(StorageError::AuditDbMissing(_) | StorageError::AuditDbLost(_)) => {
                Err(AuditError::NoLog)
            }
            Err(error) => {
                log::line(format_args!("the chain was not checked: {error}"));
                Err(AuditError::NotChecked)
            }
            Ok(checked) => Ok(checked),
        }
    }

    /// One step of a reading.
    fn read(
        store: &Mutex<Self>,
        reading: AuditReading,
        times: CheckTimes,
    ) -> Result<AuditPage, AuditError> {
        let mut page: Option<AuditPage> = None;
        let full = usize::from(reading.most);
        let _: ControlFlow<()> = in_turns(store, times.step, |store| {
            let page = store.read_on(&reading, &mut page, times.hold)?;
            Ok(if page.reached == 0 || page.entries.len() >= full {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            })
        })?;
        page.ok_or(AuditError::NotChecked)
    }

    /// Looks on for the entries of `reading`, for `hold` and the record it is at then, and adds them to `page`, which it
    /// begins when there is none.
    fn read_on<'a>(
        &mut self,
        reading: &AuditReading,
        page: &'a mut Option<AuditPage>,
        hold: Duration,
    ) -> Result<&'a AuditPage, AuditError> {
        self.checked()?;
        let (State::Open(open), Some(keys)) = (&mut self.state, &self.keys) else {
            return Err(AuditError::NoKey);
        };
        let log = open.opening.log;
        let (before, mut begun) = match page.take() {
            // Another log took the place of the one this page is of.
            Some(begun) if begun.log != log => return Err(AuditError::NotChecked),
            Some(begun) => (Some(begun.reached), begun),
            None => {
                let begun = AuditPage {
                    log,
                    end: position(open.log.head())?,
                    entries: Vec::new(),
                    reached: 0,
                };
                (reading.before, begun)
            }
        };
        let full = usize::from(reading.most);
        let entries = &mut begun.entries;
        let read = open
            .log
            .read_back(&keys.database, before, hold, &mut |record| {
                let Ok(AuditRecord::Entry(entry)) = wire::decode(record) else {
                    return Err(StorageError::AuditDbSchemaChanged);
                };
                if entry.concerns(reading.member) {
                    entries.push(*entry);
                }
                Ok(if entries.len() >= full {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                })
            });
        begun.reached = read.map_err(|error| {
            log::line(format_args!("the entries were not read: {error}"));
            AuditError::NotChecked
        })?;
        Ok(page.insert(begun))
    }

    /// Closes the log for good.
    pub(crate) fn close(&mut self) {
        let last = std::mem::replace(&mut self.state, State::Refused(AuditError::NotRecorded));
        self.keys = None;
        if let State::Open(open) = last {
            let entries = open.log.head().sequence;
            match open.log.close() {
                Ok(()) => log::line(format_args!("the log is closed, entries={entries}")),
                // What was acknowledged is in the write-ahead log, which the next start reads.
                Err(error) => log::line(format_args!("the log was not closed well: {error}")),
            }
        }
    }
}

fn held<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Gives `turn` what is `shared` again and again, until it breaks with an answer or `time` is over, and leaves it
/// to others between two turns. What the last turn gave.
fn in_turns<T, Broken, Place>(
    shared: &Mutex<T>,
    time: Duration,
    mut turn: impl FnMut(&mut T) -> Result<ControlFlow<Broken, Place>, AuditError>,
) -> Result<ControlFlow<Broken, Place>, AuditError> {
    let begun = Instant::now();
    loop {
        let gave = turn(&mut held(shared))?;
        if gave.is_break() || begun.elapsed() >= time {
            return Ok(gave);
        }
        std::thread::sleep(LEFT_TO_OTHERS);
    }
}

fn head(place: &AuditPosition) -> AuditHead {
    AuditHead {
        sequence: place.sequence,
        hash: place.hash.0.to_vec(),
    }
}

/// What `record` opens, if it is the first record of a log.
fn opening_of(record: &[u8]) -> Option<AuditOpening> {
    match wire::decode(record) {
        Ok(AuditRecord::Opening(opening)) => Some(opening),
        _ => None,
    }
}

/// Whether `content`, in the row of `id`, is what a log has at `sequence`.
fn is_record(sequence: u64, id: &[u8], content: &[u8]) -> bool {
    let named = match wire::decode(content) {
        Ok(AuditRecord::Opening(opening)) if sequence == 0 => opening.log,
        Ok(AuditRecord::Entry(entry)) if sequence > 0 => entry.id,
        _ => return false,
    };
    named.to_bytes().as_slice() == id
}

fn position(head: &AuditHead) -> Result<AuditPosition, AuditError> {
    let hash = head.hash.as_slice().try_into();
    Ok(AuditPosition {
        sequence: head.sequence,
        hash: AuditHash(hash.map_err(|_| AuditError::Damaged)?),
    })
}

fn open_or_begin(directory: &Path, keys: &Keys) -> Result<Open, NotOpen> {
    let chain = || Box::new(Chain(Arc::clone(&keys.chain)));
    let permit = directory.join(NEW_LOG_PERMIT);
    let is_there = |path: &Path| match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    };
    let use_up = || {
        fs::remove_file(&permit)?;
        File::open(directory)?.sync_all()
    };
    let mut is_permitted = is_there(&permit)?;
    if is_permitted && is_there(&directory.join(AUDIT_FILE_NAME))? {
        // Left there, it would have this log replaced on the day it is moved away.
        use_up()?;
        is_permitted = false;
    }
    let log = match open_audit(directory, &keys.database, chain()) {
        Err(StorageError::AuditDbMissing(_)) if is_permitted => {
            let opening = new_opening()?;
            let record = CanonicalBytes::encode(&AuditRecord::Opening(opening))
                .map_err(|error| NotOpen::from(io::Error::other(error)))?;
            create_audit(
                directory,
                &keys.database,
                chain(),
                opening.log,
                record.as_bytes(),
            )?
        }
        opened => opened?,
    };
    if is_permitted {
        // Before the first entry.
        use_up()?;
    }
    let Some(opening) = opening_of(log.opening()) else {
        let what = "the first record is not the opening of a log";
        return Err(NotOpen(AuditError::Damaged, what.to_owned()));
    };
    Ok(Open { log, opening })
}

/// The opening of a new log, whose id no other log has.
fn new_opening() -> io::Result<AuditOpening> {
    let mut random = [0; 10];
    vilicus_crypto::os_random(&mut random).map_err(io::Error::other)?;
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    let millis = i64::try_from(since_epoch.as_millis()).map_err(io::Error::other)?;
    let opened_at = UtcMillis::from_millis(millis).map_err(io::Error::other)?;
    let log = Id::new_v7(opened_at, random).map_err(io::Error::other)?;
    Ok(AuditOpening { log, opened_at })
}

#[cfg(test)]
pub(crate) mod tests;

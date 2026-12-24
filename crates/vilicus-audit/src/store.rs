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
//! a log that is there is removed too.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use vilicus_crypto::{AUDIT_HASH_LEN, AuditChainKey, AuditKey, CryptoError, DatabaseKey};
use vilicus_proto::CanonicalBytes;
use vilicus_proto::audit::{
    AuditAdminReply, AuditAdminRequest, AuditError, AuditHash, AuditOpening, AuditPosition,
    AuditReceipt, AuditRecord, AuditReply, AuditRequest,
};
use vilicus_proto::message::Request;
use vilicus_proto::wire;
use vilicus_storage::{
    AuditChain, AuditHead, AuditLog, Error as StorageError, FileKeying, NEW_LOG_PERMIT,
    create_audit, open_audit,
};
use vilicus_types::{Id, UtcMillis};

use crate::log;

// The protocol states the length of the hash the crate of the keys makes.
const _: () = assert!(AUDIT_HASH_LEN == vilicus_proto::audit::AUDIT_HASH_LEN);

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
    told: Option<AuditError>,
}

/// Why a log is not open: what is answered, and what the operator is told.
struct NotOpen(AuditError, String);

impl From<StorageError> for NotOpen {
    fn from(error: StorageError) -> Self {
        let why = match error {
            // What is left of a log beside a missing one is some of its last entries.
            StorageError::WrongKey | StorageError::AlreadyExists(_) => AuditError::Damaged,
            StorageError::AuditDbMissing(_) => AuditError::NoLog,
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
    fn close_for(&mut self, NotOpen(why, detail): NotOpen) -> AuditError {
        self.state = match why {
            AuditError::Damaged => State::Refused(why),
            _ => State::Closed,
        };
        if self.told.replace(why) != Some(why) {
            let directory = self.directory.display();
            match why {
                AuditError::NoLog => log::line(format_args!(
                    "nothing is recorded: {detail}. No log is begun by itself, since the last one may only \
                     be lost: put it back, or have root make the file {NEW_LOG_PERMIT} in {directory} to \
                     begin a new one"
                )),
                AuditError::Damaged => log::line(format_args!(
                    "nothing is recorded: {detail}. Keep {directory} as it is, find out what changed it, and \
                     restart this service once the log is put back"
                )),
                _ => log::line(format_args!(
                    "nothing is recorded for now: {detail}. It is tried again with each entry"
                )),
            }
        }
        why
    }

    /// Answers the Core.
    pub(crate) fn append(
        &mut self,
        request: Request<AuditRequest>,
    ) -> Result<AuditReply, AuditError> {
        let AuditRequest::Append(entry) = request.body;
        let id = entry.id;
        if request.call_id != Some(id) {
            return Err(AuditError::CallIdMismatch);
        }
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
                        if why == AuditError::NotRecorded && self.told.replace(why) != Some(why) {
                            log::line(format_args!("an entry was not recorded: {}", failed.1));
                        }
                        Err(why)
                    }
                }
            }
        }
    }

    /// Answers root.
    pub(crate) fn administer(
        &mut self,
        request: Request<AuditAdminRequest>,
    ) -> Result<AuditAdminReply, AuditError> {
        match request.body {
            AuditAdminRequest::Status => {
                let open = self.opened()?;
                Ok(AuditAdminReply::Status {
                    opening: open.opening,
                    head: position(open.log.head())?,
                })
            }
        }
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
    let is_permitted = match fs::symlink_metadata(&permit) {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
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
        // Before the first entry: left there, it would have a lost log replaced.
        fs::remove_file(&permit)?;
        File::open(directory)?.sync_all()?;
    }
    let Ok(AuditRecord::Opening(opening)) = wire::decode(log.opening()) else {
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

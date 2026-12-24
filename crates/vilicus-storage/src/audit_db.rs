//! `audit.db` (`doc/architecture.md` section 14; spine AD-17; D22, D114; Story 6.1): the audit log, one
//! SQLCipher file keyed from the audit key, which its writer alone opens.
//!
//! The log is a list of records numbered from 0, the first being its opening. Each keeps the hash of its
//! number, of the hash before it and of its content, under a key this crate never holds ([`AuditChain`]).
//! Records are added at the end, and the connection's authorizer refuses every other change.
//!
//! # What an open log checks, and what it does not
//!
//! Opening reads the opening record and the last one, not every one: the whole chain is `vilicus audit
//! verify`'s (Story 6.4). At a start nothing in the files can tell that the end was cut or that they are an
//! older copy of the whole: only a hash kept elsewhere does.
//!
//! While the log is open, only this process changes `audit.db` and `audit.db-wal`. It keeps the device,
//! inode, links, size and change time that each had after its own last write, and compares them before each
//! addition: a file that was removed, replaced, or written over in place ends the additions
//! ([`Error::AuditLogMoved`], [`Error::AuditWalReplaced`]). Before a record's place is given, the two names
//! must still lead to the same files. What stays unseen is a write in place while a record is being added,
//! and one that leaves both the size and the change time: within one tick of the file system's clock after
//! this process's own write, or by whoever sets that clock or writes to the device below the file system.
//!
//! # A log that is refused is not changed
//!
//! A log is judged through a connection that cannot write, and no connection merges the write-ahead log as it
//! closes but that of [`AuditLog::close`], on files that are as they were left. `audit.db-shm`, the index
//! SQLite makes of the write-ahead log, is made again. One case differs: records whose write-ahead log lost
//! its name are nowhere else, so they are written into `audit.db` if that file is as it was left.
//!
//! # Adding a record twice
//!
//! A record has an id. The same id with the same content is the same record, sent again because its
//! acknowledgement was lost: it keeps the place it has. With another content it is refused
//! ([`Error::AuditEntryConflict`]).
//!
//! A file that is missing, damaged, under another key, of another version or of another schema is refused
//! as it is. [`open_audit`] never creates one, and [`create_audit`] refuses to run beside anything left of
//! one: a write-ahead log without its `audit.db` is a log that was lost ([`Error::AuditDbLost`]). SQLCipher answers a wrong key and a damaged first page alike, so [`Error::WrongKey`] means either.

use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use vilicus_types::Id;

use crate::authorizer::{self, Policy};
use crate::connection;
use crate::core_db::{schema_rows, suffixed};
use crate::error::{Error, Result};
use crate::ffi;
use crate::file;
use crate::handle::{self, FileKeying, RoleKind, Setup};

/// The file name of `audit.db` in the writer's directory.
pub const AUDIT_FILE_NAME: &str = "audit.db";

/// The files of a log in the writer's directory: `audit.db`, then what SQLite keeps beside it while it is
/// open and after a crash. Any of them is a log, or what is left of one.
pub const AUDIT_FILES: [&str; 3] = [AUDIT_FILE_NAME, "audit.db-wal", "audit.db-shm"];

/// The file whose presence beside where `audit.db` goes lets the writer begin a log, once. Root leaves it:
/// `vilicus instance create` on a new host, and a human who gives up a lost log.
pub const NEW_LOG_PERMIT: &str = "new-log";

/// The schema version of `audit.db` this writer creates and opens.
pub const AUDIT_DB_SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
    CREATE TABLE _meta (key TEXT PRIMARY KEY NOT NULL, value INTEGER NOT NULL) STRICT, WITHOUT ROWID;
    INSERT INTO _meta (key, value) VALUES ('audit_db_schema_version', 1);
    CREATE TABLE entries (
        sequence INTEGER PRIMARY KEY CHECK (sequence >= 0),
        id BLOB NOT NULL UNIQUE CHECK (length(id) = 16),
        entry BLOB NOT NULL,
        hash BLOB NOT NULL
    ) STRICT;
";

/// What computes and checks the hash of a record, under a key this crate never holds.
pub trait AuditChain: Send {
    /// The stored form of the hash of the record `sequence`, whose content is `entry`, after the one whose
    /// hash is `previous`: empty for the first.
    fn link(&self, sequence: u64, previous: &[u8], entry: &[u8]) -> Result<Vec<u8>>;

    /// Whether `hash` is that hash.
    fn verify(&self, hash: &[u8], sequence: u64, previous: &[u8], entry: &[u8]) -> Result<bool>;
}

/// A place of the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditHead {
    /// The record's number.
    pub sequence: u64,
    /// Its hash.
    pub hash: Vec<u8>,
}

/// An open `audit.db`.
pub struct AuditLog {
    connection: Connection,
    chain: Box<dyn AuditChain>,
    opening: Vec<u8>,
    head: AuditHead,
    directory: PathBuf,
    /// The files as this process last left them.
    left: Files,
    /// They could not be looked at after the last write, so `left` is from before it.
    is_left_unseen: bool,
}

/// What tells whether a file is the one it was, and unchanged. Any write, and any new or lost name, moves the
/// change time, which no call sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileState {
    device: u64,
    inode: u64,
    links: u64,
    len: u64,
    changed: (i64, i64),
}

impl FileState {
    /// Of the file at `path`, if there is one.
    fn of(path: &Path) -> io::Result<Option<Self>> {
        match std::fs::metadata(path) {
            Ok(found) => Ok(Some(Self {
                device: found.dev(),
                inode: found.ino(),
                links: found.nlink(),
                len: found.len(),
                changed: (found.ctime(), found.ctime_nsec()),
            })),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn is_same_file(&self, other: &Self) -> bool {
        (self.device, self.inode, self.links) == (other.device, other.inode, other.links)
    }
}

/// `audit.db` and its write-ahead log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Files {
    database: Option<FileState>,
    wal: Option<FileState>,
}

impl Files {
    fn of(directory: &Path) -> io::Result<Self> {
        Ok(Self {
            database: FileState::of(&directory.join(AUDIT_FILES[0]))?,
            wal: FileState::of(&directory.join(AUDIT_FILES[1]))?,
        })
    }
}

fn is_same_file(one: Option<FileState>, other: Option<FileState>) -> bool {
    matches!((one, other), (Some(one), Some(other)) if one.is_same_file(&other))
}

impl core::fmt::Debug for AuditLog {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("AuditLog")
            .field("sequence", &self.head.sequence)
            .finish_non_exhaustive()
    }
}

/// Creates `audit.db` in `directory` under `key` and `chain`, with `opening` as the content of its first
/// record and `id` as that record's id, and opens it. A human's step: refused beside an `audit.db`, and
/// beside what is left of one.
///
/// The file is built under another name, synced, then renamed, so that its own name exists only once it is
/// complete; what a crash left under the other name is discarded.
pub fn create_audit(
    directory: &Path,
    key: &dyn FileKeying,
    chain: Box<dyn AuditChain>,
    id: Id,
    opening: &[u8],
) -> Result<AuditLog> {
    let path = directory.join(AUDIT_FILE_NAME);
    if FileState::of(&path)?.is_some() {
        return Err(Error::AlreadyExists(path));
    }
    if let Some(left) = left_of_a_lost_log(directory)? {
        return Err(Error::AuditDbLost(left));
    }
    let staging = suffixed(&path, ".create");
    for suffix in ["", "-wal", "-shm"] {
        handle::remove_if_present(&suffixed(&staging, suffix))?;
    }
    let (connection, _) = handle::connect_path(&staging, key, Setup::Role(RoleKind::Write), true)?;
    let built = handle::in_transaction(&connection, || {
        connection.execute_batch(SCHEMA)?;
        insert(&connection, 0, id, opening, &chain.link(0, &[], opening)?)
    });
    let closed = handle::checkpoint_and_close(connection);
    built.and(closed)?;
    std::fs::File::open(&staging)?.sync_all()?;
    std::fs::rename(&staging, &path)?;
    file::sync_parent(&path)?;
    open_audit(directory, key, chain)
}

/// What is in `directory` of a log whose `audit.db` is not.
fn left_of_a_lost_log(directory: &Path) -> io::Result<Option<PathBuf>> {
    for name in &AUDIT_FILES[1..] {
        let path = directory.join(name);
        if FileState::of(&path)?.is_some() {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

/// A keyed connection to `audit.db` that leaves the write-ahead log as it is when it closes.
fn connect(path: &Path, key: &dyn FileKeying, access: OpenFlags) -> Result<Connection> {
    let connection = handle::open_with(path, access | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    handle::key_connection(&connection, key)?;
    Ok(connection)
}

/// Judges the log at `path` through a connection that cannot write to it, and, when it refuses the log, takes
/// away what SQLite put beside it.
fn judge_unchanged(
    directory: &Path,
    path: &Path,
    key: &dyn FileKeying,
    chain: &dyn AuditChain,
) -> Result<()> {
    let mut made = Vec::new();
    for name in &AUDIT_FILES[1..] {
        let beside = directory.join(name);
        if FileState::of(&beside)?.is_none() {
            made.push(beside);
        }
    }
    let judged = connect(path, key, OpenFlags::SQLITE_OPEN_READ_ONLY).and_then(|connection| {
        connection.pragma_update(None, "trusted_schema", false)?;
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        let mode: String = connection.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        if mode != "wal" {
            return Err(Error::AuditDbSchemaChanged);
        }
        judge(&connection, chain).map(drop)
    });
    if judged.is_err() {
        for beside in made {
            // Left there, it is no more than an empty write-ahead log and its index.
            let _ = handle::remove_if_present(&beside);
        }
    }
    judged
}

/// Opens `audit.db` in `directory` under `key` and `chain`. A log it refuses is as it was:
/// [`Error::AuditDbMissing`] when there is none, [`Error::AuditDbLost`] when only what SQLite keeps beside
/// it is there, [`Error::WrongKey`] when the key does not open it or its start is damaged,
/// [`Error::AuditDbSchemaVersion`] and [`Error::AuditDbSchemaChanged`] when it is not the file this version
/// makes, [`Error::AuditChainBroken`] when its first or its last record does not hold.
pub fn open_audit(
    directory: &Path,
    key: &dyn FileKeying,
    chain: Box<dyn AuditChain>,
) -> Result<AuditLog> {
    let path = directory.join(AUDIT_FILE_NAME);
    let Some(found) = FileState::of(&path)? else {
        return Err(match left_of_a_lost_log(directory)? {
            Some(left) => Error::AuditDbLost(left),
            None => Error::AuditDbMissing(path),
        });
    };
    if found.len == 0 {
        // SQLite would take it for a new database, and write its first page.
        return Err(Error::AuditDbSchemaVersion { found: None });
    }
    judge_unchanged(directory, &path, key, &*chain)?;
    let connection = connect(&path, key, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    handle::set_up(&connection, Setup::Role(RoleKind::Write))?;
    let (opening, head) = judge(&connection, &*chain)?;
    let left = Files::of(directory)?;
    // SQLite has a write-ahead log by now.
    if left.database != Some(found) || left.wal.is_none() {
        return Err(Error::AuditLogMoved);
    }
    Ok(AuditLog {
        connection,
        chain,
        opening,
        head,
        directory: directory.to_owned(),
        left,
        is_left_unseen: false,
    })
}

/// The content of the first record and the place of the last, once `connection` shows a log of this version
/// and both hold. The connection does nothing from then on but read and add.
fn judge(connection: &Connection, chain: &dyn AuditChain) -> Result<(Vec<u8>, AuditHead)> {
    let version: Option<i64> = connection
        .query_row(
            "SELECT value FROM _meta WHERE key = 'audit_db_schema_version'",
            [],
            |row| row.get(0),
        )
        .optional()
        .or_else(|error| match Error::from(error) {
            error if error.is_environmental() => Err(error),
            _ => Ok(None),
        })?;
    if version != Some(AUDIT_DB_SCHEMA_VERSION) {
        return Err(Error::AuditDbSchemaVersion { found: version });
    }
    let expected = connection::open_in_memory()?;
    expected.execute_batch(SCHEMA)?;
    if schema_rows(connection)? != schema_rows(&expected)? {
        return Err(Error::AuditDbSchemaChanged);
    }
    authorizer::install_direct(connection, Policy::Append)?;
    let opening = held(connection, chain, 0)?.entry;
    let last = last_sequence(connection)?;
    let head = AuditHead {
        sequence: last,
        hash: held(connection, chain, last)?.hash,
    };
    Ok((opening, head))
}

/// A stored record.
struct Stored {
    entry: Vec<u8>,
    hash: Vec<u8>,
}

fn stored(connection: &Connection, sequence: u64) -> Result<Stored> {
    let broken = Error::AuditChainBroken { sequence };
    let Ok(number) = i64::try_from(sequence) else {
        return Err(broken);
    };
    connection
        .query_row(
            "SELECT entry, hash FROM entries WHERE sequence = ?1",
            [number],
            |row| {
                Ok(Stored {
                    entry: row.get(0)?,
                    hash: row.get(1)?,
                })
            },
        )
        .optional()?
        .ok_or(broken)
}

/// The record `sequence`, once its hash holds after the one before it.
fn held(connection: &Connection, chain: &dyn AuditChain, sequence: u64) -> Result<Stored> {
    let previous = match sequence.checked_sub(1) {
        Some(before) => stored(connection, before)?.hash,
        None => Vec::new(),
    };
    let record = stored(connection, sequence)?;
    if chain.verify(&record.hash, sequence, &previous, &record.entry)? {
        Ok(record)
    } else {
        Err(Error::AuditChainBroken { sequence })
    }
}

fn last_sequence(connection: &Connection) -> Result<u64> {
    let last: Option<i64> =
        connection.query_row("SELECT max(sequence) FROM entries", [], |row| row.get(0))?;
    last.and_then(|last| u64::try_from(last).ok())
        .ok_or(Error::AuditChainBroken { sequence: 0 })
}

fn insert(connection: &Connection, number: i64, id: Id, entry: &[u8], hash: &[u8]) -> Result<()> {
    connection.execute(
        "INSERT INTO entries (sequence, id, entry, hash) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![number, id.to_bytes(), entry, hash],
    )?;
    Ok(())
}

impl AuditLog {
    /// The content of the log's first record.
    pub fn opening(&self) -> &[u8] {
        &self.opening
    }

    /// The place of the last record.
    pub fn head(&self) -> &AuditHead {
        &self.head
    }

    /// Adds a record of content `entry` and id `id` after the last one, and returns its place once it is on
    /// disk, in the files that have the names of the log. The same record again keeps its place; a failure
    /// leaves the log as it was, or is of a log that takes nothing more.
    pub fn append(&mut self, id: Id, entry: &[u8]) -> Result<AuditHead> {
        self.check()?;
        let added = self.add(id, entry);
        self.is_left_unseen = true;
        let now = Files::of(&self.directory)?;
        if !is_same_file(now.database, self.left.database) {
            return Err(Error::AuditLogMoved);
        }
        if !is_same_file(now.wal, self.left.wal) {
            return Err(self.merge_replaced_wal());
        }
        self.left = now;
        self.is_left_unseen = false;
        added
    }

    /// Whether the files are as this process left them, or only the same files when it could not look at them
    /// after its last write: it would take that write for another's.
    pub fn check(&self) -> Result<()> {
        let now = Files::of(&self.directory)?;
        let is_same_database = is_same_file(now.database, self.left.database);
        let is_same_wal = is_same_file(now.wal, self.left.wal);
        let is_unseen = self.is_left_unseen && is_same_database;
        if now == self.left || (is_unseen && is_same_wal) {
            Ok(())
        } else if (now.database == self.left.database || is_unseen) && !is_same_wal {
            Err(self.merge_replaced_wal())
        } else {
            Err(Error::AuditLogMoved)
        }
    }

    /// Writes into `audit.db`, which is as it was left, the records of the write-ahead log that this process
    /// alone still reaches.
    fn merge_replaced_wal(&self) -> Error {
        let merged = ffi::checkpoint_truncate(&self.connection);
        Error::AuditWalReplaced {
            merged: merged.is_ok_and(|frames| !frames.busy && frames.log == frames.checkpointed),
        }
    }

    fn add(&mut self, id: Id, entry: &[u8]) -> Result<AuditHead> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let last = last_sequence(&transaction)?;
        // The hash covers the sequence number.
        if stored(&transaction, last)?.hash != self.head.hash {
            return Err(Error::AuditLogMoved);
        }
        let known: Option<i64> = transaction
            .query_row(
                "SELECT sequence FROM entries WHERE id = ?1",
                [id.to_bytes()],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(known) = known {
            let sequence =
                u64::try_from(known).map_err(|_| Error::AuditChainBroken { sequence: last })?;
            let record = held(&transaction, &*self.chain, sequence)?;
            return if record.entry == entry {
                Ok(AuditHead {
                    sequence,
                    hash: record.hash,
                })
            } else {
                Err(Error::AuditEntryConflict)
            };
        }
        let sequence = last + 1;
        let number = i64::try_from(sequence).map_err(|_| Error::AuditLogMoved)?;
        let hash = self.chain.link(sequence, &self.head.hash, entry)?;
        insert(&transaction, number, id, entry, &hash)?;
        transaction.commit()?;
        self.head = AuditHead { sequence, hash };
        Ok(self.head.clone())
    }

    /// Closes the log after a TRUNCATE checkpoint, or as it is when it is not as it was left. The chain, and
    /// with it its key, goes first.
    pub fn close(self) -> Result<()> {
        let as_left = self.check();
        let Self {
            connection, chain, ..
        } = self;
        drop(chain);
        as_left?;
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, false)?;
        handle::checkpoint_and_close(connection)
    }

    #[cfg(test)]
    pub(crate) fn raw(&self) -> &Connection {
        &self.connection
    }
}

#[cfg(test)]
mod tests;

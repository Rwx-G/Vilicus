//! `audit.db` (`doc/architecture.md` section 14; spine AD-17; D22, D114; Story 6.1): the audit log, one
//! SQLCipher file keyed from the audit key, which its writer alone opens.
//!
//! The log is a list of records numbered from 0, the first being its opening. Each keeps the hash of its
//! number, of the hash before it and of its content, under a key this crate never holds ([`AuditChain`]).
//! Records are added at the end, and the connection's authorizer refuses every other change.
//!
//! # What an open log checks, and what it does not
//!
//! Opening reads the opening record and the last one, not every one: the whole chain is [`check_audit`]'s,
//! which `vilicus audit verify` asks for (Story 6.4). At a start nothing in the files can tell that the end was cut or that they are an
//! older copy of the whole: only a hash kept elsewhere does, as the Core's ([`AuditLog::has`]).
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
use std::ops::ControlFlow;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use vilicus_types::{AuditFlaw, Id};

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
    modified: (i64, i64),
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
                modified: (found.mtime(), found.mtime_nsec()),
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

/// What SQLite will put beside the log of `directory` as it opens it, since it is not there.
fn absent_beside(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut absent = Vec::new();
    for name in &AUDIT_FILES[1..] {
        let beside = directory.join(name);
        if FileState::of(&beside)?.is_none() {
            absent.push(beside);
        }
    }
    Ok(absent)
}

/// Takes away what SQLite put beside a log: no more than an empty write-ahead log and its index.
fn remove_made(made: &[PathBuf]) {
    for beside in made {
        let _ = handle::remove_if_present(beside);
    }
}

/// A connection to the log at `path` that cannot write to it.
fn connect_unchanged(path: &Path, key: &dyn FileKeying) -> Result<Connection> {
    let connection = connect(path, key, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    connection.pragma_update(None, "trusted_schema", false)?;
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    let mode: String = connection.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    if mode == "wal" {
        Ok(connection)
    } else {
        Err(Error::AuditDbSchemaChanged)
    }
}

/// A connection that adds to the log at `path`, with what [`judge`] gives, once the log was judged through one that
/// cannot write to it.
fn connect_judged(
    path: &Path,
    key: &dyn FileKeying,
    chain: &dyn AuditChain,
) -> Result<(Connection, Vec<u8>, AuditHead)> {
    judge(&connect_unchanged(path, key)?, chain)?;
    let connection = connect(path, key, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    handle::set_up(&connection, Setup::Role(RoleKind::Write))?;
    let (opening, head) = judge(&connection, chain)?;
    Ok((connection, opening, head))
}

/// The state of the `audit.db` at `path`, which is in `directory`.
fn found_in(directory: &Path, path: &Path) -> Result<FileState> {
    match FileState::of(path)? {
        Some(found) => Ok(found),
        None => Err(match left_of_a_lost_log(directory)? {
            Some(left) => Error::AuditDbLost(left),
            None => Error::AuditDbMissing(path.to_owned()),
        }),
    }
}

/// Opens `audit.db` in `directory` under `key` and `chain`. A log it does not open is as it was:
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
    let found = found_in(directory, &path)?;
    if found.len == 0 {
        // SQLite would take it for a new database, and write its first page.
        return Err(Error::AuditDbSchemaVersion { found: None });
    }
    let made = absent_beside(directory)?;
    // The key is lent for each connection, and a stop of the process may take it back between the two.
    let (connection, opening, head) =
        connect_judged(&path, key, &*chain).inspect_err(|_| remove_made(&made))?;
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

/// Whether `connection` shows a log of this version. It does nothing from then on but read and add.
fn judge_form(connection: &Connection) -> Result<()> {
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
    Ok(())
}

/// The content of the first record and the place of the last, once `connection` shows a log of this version
/// and both hold.
fn judge(connection: &Connection, chain: &dyn AuditChain) -> Result<(Vec<u8>, AuditHead)> {
    judge_form(connection)?;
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

    /// Checks the chain, as [`check_audit`] does. It has a connection of its own for that: the page that
    /// SQLCipher refuses would end the use of this one, and with it the additions.
    pub fn check_chain(
        &mut self,
        key: &dyn FileKeying,
        check: &AuditCheck<'_>,
    ) -> Result<AuditChecked> {
        self.check()?;
        let checked = check_audit(&self.directory, key, check);
        if ffi::is_root() {
            self.take_over_new_owner()?;
        }
        checked
    }

    /// Whether the chain has `place`, with what was added since or not: its hash covers every record up to it. It
    /// is read as [`check_chain`](Self::check_chain) reads, and one that cannot be is none, unless the host is
    /// what prevents it.
    pub fn has(&mut self, key: &dyn FileKeying, place: &AuditHead) -> Result<bool> {
        let has = self.has_each(key, std::slice::from_ref(place))?;
        Ok(has == [true])
    }

    /// The same for each of `places`, in their order.
    pub fn has_each(&mut self, key: &dyn FileKeying, places: &[AuditHead]) -> Result<Vec<bool>> {
        self.check()?;
        let has = self.look_for(key, places);
        if ffi::is_root() {
            self.take_over_new_owner()?;
        }
        has
    }

    fn look_for(&self, key: &dyn FileKeying, places: &[AuditHead]) -> Result<Vec<bool>> {
        let is_before_the_end = |place: &AuditHead| place.sequence < self.head.sequence;
        let connection = if places.iter().any(is_before_the_end) {
            match connect_unchanged(&self.directory.join(AUDIT_FILE_NAME), key) {
                Err(error) if error.is_environmental() => return Err(error),
                connection => connection.ok(),
            }
        } else {
            None
        };
        let has = |place: &AuditHead| {
            if !is_before_the_end(place) {
                return Ok(*place == self.head);
            }
            let Some(connection) = &connection else {
                return Ok(false);
            };
            match stored(connection, place.sequence) {
                Err(error) if error.is_environmental() => Err(error),
                found => Ok(found.is_ok_and(|there| there.hash == place.hash)),
            }
        };
        places.iter().map(has).collect()
    }

    /// Reads the records before the number `before`, or from the last one, back towards the first entry, and gives the
    /// content of each to `take`, until it answers that it has enough or `time` is over. It reads one at least, if
    /// there is one, and not the opening. It gives the number of the last one it read, or 0 once there are no more:
    /// where the next reading goes on.
    ///
    /// It has a connection of its own that cannot write, as [`check_chain`](Self::check_chain) has, and does not check
    /// the chain: that is for `check_chain`.
    pub fn read_back(
        &mut self,
        key: &dyn FileKeying,
        before: Option<u64>,
        time: Duration,
        take: &mut dyn FnMut(&[u8]) -> Result<ControlFlow<()>>,
    ) -> Result<u64> {
        self.check()?;
        let before = before.unwrap_or_else(|| self.head.sequence.saturating_add(1));
        let read = connect_unchanged(&self.directory.join(AUDIT_FILE_NAME), key)
            .and_then(|connection| walk_back(&connection, before, time, take));
        if ffi::is_root() {
            self.take_over_new_owner()?;
        }
        read
    }

    /// For the tests that run as root: the installed writer has a user of its own, and never comes here. SQLite
    /// run as root gives a write-ahead log it opens to the owner of the database, which moves the change time
    /// and nothing else. A write moves the time of the content too, and is no such change.
    fn take_over_new_owner(&mut self) -> Result<()> {
        let now = Files::of(&self.directory)?;
        if let (Some(wal), Some(left)) = (now.wal, self.left.wal)
            && wal.is_same_file(&left)
            && wal.modified == left.modified
        {
            self.left.wal = Some(wal);
        }
        Ok(())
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

/// Most records read in one transaction by [`check_audit`]: a longer one would keep SQLite from using the
/// write-ahead log again from its start.
const CHECKED_AT_ONCE: usize = 512;

/// Longest part of a record that is read: no message of the writer's socket is longer.
const MAX_CHECKED_LEN: u32 = 1 << 20;

/// Whether the content of the record of this number and this id is one a log has there.
type IsRecord<'a> = dyn Fn(u64, &[u8], &[u8]) -> bool + 'a;

/// What a log is checked with.
#[derive(Clone, Copy)]
pub struct AuditCheck<'a> {
    /// What computes the hashes.
    pub chain: &'a dyn AuditChain,
    /// Whether the content of the record of this number and this id is one a log has there.
    pub is_record: &'a IsRecord<'a>,
    /// Where an earlier step ended; `None` begins with the opening.
    pub after: Option<&'a AuditHead>,
    /// Places the chain was seen to have. One before `after` is that step's to compare.
    pub seen: &'a [AuditHead],
    /// A place a human noted, which may be mistyped: it is compared once the chain is known to hold.
    pub noted: Option<&'a AuditHead>,
    /// How long to go on: a step ends with the first record it reads past that, and reads one at least. The time
    /// SQLCipher takes to open the file is not in it.
    pub time: Duration,
}

/// Where one step of the check of a log ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditChecked {
    /// The chain holds up to here, and may go on.
    To(AuditHead),
    /// The chain holds up to its last record, which is this one, in a log of this opening.
    Whole {
        /// The content of the first record.
        opening: Vec<u8>,
        /// The last record.
        head: AuditHead,
    },
    /// As [`Whole`](Self::Whole), and the record that was noted is not there, or has another hash.
    NotAsNoted {
        /// The content of the first record.
        opening: Vec<u8>,
        /// The last record.
        head: AuditHead,
    },
    /// The earliest record that does not hold, and why.
    Broken {
        /// Its number.
        sequence: u64,
        /// Why.
        flaw: AuditFlaw,
    },
}

/// Checks the chain of the `audit.db` in `directory` as `check` says, one record after the other, through a
/// connection that cannot write. It holds one record in memory at a time, and the files are as they were after
/// it. For an open log, [`AuditLog::check_chain`].
///
/// It reads the table. The index of the ids is not read: a damaged one makes an addition fail.
///
/// An error means that the log is not there, is of a later version, or could not be read now, and says nothing of
/// the chain.
pub fn check_audit(
    directory: &Path,
    key: &dyn FileKeying,
    check: &AuditCheck<'_>,
) -> Result<AuditChecked> {
    let path = directory.join(AUDIT_FILE_NAME);
    if found_in(directory, &path)?.len == 0 {
        return Ok(unreadable(0));
    }
    let made = absent_beside(directory)?;
    let checked = match connect_unchanged(&path, key)
        .and_then(|connection| judge_form(&connection).map(|()| connection))
    {
        Ok(connection) => walk(&connection, check),
        Err(error) => or_unreadable(error, 0),
    };
    remove_made(&made);
    checked
}

fn unreadable(sequence: u64) -> AuditChecked {
    AuditChecked::Broken {
        sequence,
        flaw: AuditFlaw::Unreadable,
    }
}

/// `error`, met at the record `sequence`, when it is one of the host; the flaw it shows otherwise.
fn or_unreadable(error: Error, sequence: u64) -> Result<AuditChecked> {
    match error {
        // SQLCipher answers a wrong key and a damaged first page alike.
        Error::WrongKey => Ok(unreadable(sequence)),
        // It was read under its key: this program is older than the one that wrote it.
        Error::AuditDbSchemaVersion { found: Some(found) } if found > AUDIT_DB_SCHEMA_VERSION => {
            Err(error)
        }
        error if error.is_environmental() => Err(error),
        _ => Ok(unreadable(sequence)),
    }
}

fn walk(connection: &Connection, check: &AuditCheck<'_>) -> Result<AuditChecked> {
    let begun = Instant::now();
    let mut last = None;
    if let Some(after) = check.after {
        // The caller gives it: what it says is looked for, not believed.
        let flaw = match stored(connection, after.sequence) {
            Ok(found) if found.hash != after.hash => Some(AuditFlaw::Hash),
            Ok(_) => rewritten(check.seen, after),
            Err(Error::AuditChainBroken { .. }) => Some(AuditFlaw::Missing),
            Err(error) => return or_unreadable(error, after.sequence),
        };
        if let Some(flaw) = flaw {
            let sequence = after.sequence;
            return Ok(AuditChecked::Broken { sequence, flaw });
        }
        last = Some(after.clone());
    }
    loop {
        let is_end = match read_on(connection, check, begun, &mut last) {
            Ok(Ok(is_end)) => is_end,
            Ok(Err((sequence, flaw))) => return Ok(AuditChecked::Broken { sequence, flaw }),
            Err(error) => return or_unreadable(error, next(last.as_ref())),
        };
        if is_end {
            break;
        }
        if let Some(last) = &last
            && begun.elapsed() >= check.time
        {
            return Ok(AuditChecked::To(last.clone()));
        }
    }
    let end = next(last.as_ref());
    if check.seen.iter().any(|seen| seen.sequence >= end) {
        let flaw = AuditFlaw::Cut;
        return Ok(AuditChecked::Broken {
            sequence: end,
            flaw,
        });
    }
    let Some(head) = last else {
        let flaw = AuditFlaw::Missing;
        return Ok(AuditChecked::Broken { sequence: 0, flaw });
    };
    let opening = match stored(connection, 0) {
        Ok(first) => first.entry,
        Err(Error::AuditChainBroken { .. }) => {
            let flaw = AuditFlaw::Missing;
            return Ok(AuditChecked::Broken { sequence: 0, flaw });
        }
        Err(error) => return or_unreadable(error, 0),
    };
    let is_as_noted = match check.noted {
        Some(noted) => match stored(connection, noted.sequence) {
            Ok(there) => there.hash == noted.hash,
            Err(Error::AuditChainBroken { .. }) => false,
            Err(error) => return or_unreadable(error, noted.sequence),
        },
        None => true,
    };
    Ok(if is_as_noted {
        AuditChecked::Whole { opening, head }
    } else {
        AuditChecked::NotAsNoted { opening, head }
    })
}

/// The number of the record after `last`.
fn next(last: Option<&AuditHead>) -> u64 {
    last.map_or(0, |last| last.sequence.saturating_add(1))
}

/// The flaw of `here`, whose hash holds, when one of `seen` had another there.
fn rewritten(seen: &[AuditHead], here: &AuditHead) -> Option<AuditFlaw> {
    seen.iter()
        .any(|seen| seen.sequence == here.sequence && seen.hash != here.hash)
        .then_some(AuditFlaw::Rewritten)
}

/// The number of the earliest record that does not hold, and why.
type Break = (u64, AuditFlaw);

/// Checks the records after `last`, as many as one transaction reads or the time since `begun` allows, and moves
/// `last` over each that holds. Whether it came to the end.
fn read_on(
    connection: &Connection,
    check: &AuditCheck<'_>,
    begun: Instant,
    last: &mut Option<AuditHead>,
) -> Result<core::result::Result<bool, Break>> {
    // From below the first number there may be, so that a record put before the opening is met.
    let from = match last {
        Some(last) => match i64::try_from(last.sequence) {
            Ok(number) if number < i64::MAX => number + 1,
            _ => return Ok(Ok(true)),
        },
        None => i64::MIN,
    };
    // A part that is too long is not brought into memory.
    let mut statement = connection.prepare(
        "SELECT sequence, id,
            CASE WHEN length(entry) <= ?2 THEN entry END, CASE WHEN length(hash) <= ?2 THEN hash END
         FROM entries WHERE sequence >= ?1 ORDER BY sequence LIMIT ?3",
    )?;
    let mut rows = statement.query(rusqlite::params![
        from,
        MAX_CHECKED_LEN,
        i64::try_from(CHECKED_AT_ONCE).unwrap_or(i64::MAX)
    ])?;
    let mut read = 0;
    while let Some(row) = rows.next()? {
        let expected = next(last.as_ref());
        let is_expected = match u64::try_from(row.get::<_, i64>(0)?) {
            Ok(number) if number > expected => return Ok(Err((expected, AuditFlaw::Missing))),
            Ok(number) => number == expected,
            Err(_) => false,
        };
        let part = |column| row.get_ref(column).map(|value| value.as_blob().ok());
        let (Some(id), Some(entry), Some(hash), true) = (part(1)?, part(2)?, part(3)?, is_expected)
        else {
            return Ok(Err((expected, AuditFlaw::Content)));
        };
        let previous = last.as_ref().map_or(&[][..], |last| &last.hash);
        if !check.chain.verify(hash, expected, previous, entry)? {
            return Ok(Err((expected, AuditFlaw::Hash)));
        }
        if !(check.is_record)(expected, id, entry) {
            return Ok(Err((expected, AuditFlaw::Content)));
        }
        let here = AuditHead {
            sequence: expected,
            hash: hash.to_vec(),
        };
        if let Some(flaw) = rewritten(check.seen, &here) {
            return Ok(Err((expected, flaw)));
        }
        *last = Some(here);
        read += 1;
        if begun.elapsed() >= check.time {
            return Ok(Ok(false));
        }
    }
    Ok(Ok(read < CHECKED_AT_ONCE))
}

/// [`AuditLog::read_back`] on `connection`.
fn walk_back(
    connection: &Connection,
    before: u64,
    time: Duration,
    take: &mut dyn FnMut(&[u8]) -> Result<ControlFlow<()>>,
) -> Result<u64> {
    let begun = Instant::now();
    let mut reached = before;
    loop {
        // As for a check, a part that is too long is not brought into memory, and a transaction ends after so many.
        let mut statement = connection.prepare(
            "SELECT sequence, CASE WHEN length(entry) <= ?2 THEN entry END
             FROM entries WHERE sequence > 0 AND sequence < ?1 ORDER BY sequence DESC LIMIT ?3",
        )?;
        let mut rows = statement.query(rusqlite::params![
            i64::try_from(reached).unwrap_or(i64::MAX),
            MAX_CHECKED_LEN,
            i64::try_from(CHECKED_AT_ONCE).unwrap_or(i64::MAX)
        ])?;
        let mut read = 0;
        while let Some(row) = rows.next()? {
            let number: i64 = row.get(0)?;
            let sequence = u64::try_from(number).unwrap_or_default();
            let Some(entry) = row.get_ref(1)?.as_blob().ok() else {
                return Err(Error::AuditChainBroken { sequence });
            };
            let has_enough = take(entry)?.is_break();
            reached = sequence;
            read += 1;
            if has_enough || begun.elapsed() >= time {
                // The first entry has the number 1.
                return Ok(if reached > 1 { reached } else { 0 });
            }
        }
        if read < CHECKED_AT_ONCE {
            return Ok(0);
        }
    }
}

#[cfg(test)]
mod tests;

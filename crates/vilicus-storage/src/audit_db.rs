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
//! verify`'s (Story 6.4). While the log is open, each addition first checks that the file still has its name
//! and ends where this process left it, so a log another process added to, cut or replaced is found
//! ([`Error::AuditLogMoved`]). One written over in place may be found later only, since SQLite keeps the pages
//! it read. At the next start nothing in the file can tell that its end was cut or that
//! it is an older copy of the whole: only a hash kept elsewhere does.
//!
//! # Adding a record twice
//!
//! A record has an id. The same id with the same content is the same record, sent again because its
//! acknowledgement was lost: it keeps the place it has. With another content it is refused
//! ([`Error::AuditEntryConflict`]).
//!
//! A file that is missing, damaged, under another key, of another version or of another schema is refused
//! as it is. [`open_audit`] never creates one, and [`create_audit`] refuses to run beside anything left of
//! one. SQLCipher answers a wrong key and a damaged first page alike, so [`Error::WrongKey`] means either.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use vilicus_types::Id;

use crate::authorizer::{self, Policy};
use crate::connection;
use crate::core_db::{schema_rows, suffixed};
use crate::error::{Error, Result};
use crate::file;
use crate::handle::{self, FileKeying, RoleKind, Setup};

/// The file name of `audit.db` in the writer's directory.
pub const AUDIT_FILE_NAME: &str = "audit.db";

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
    path: PathBuf,
    /// The device and the inode of the file that was opened.
    file: (u64, u64),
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
/// beside the write-ahead log of one.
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
    for existing in [path.clone(), suffixed(&path, "-wal")] {
        if existing.try_exists()? {
            return Err(Error::AlreadyExists(existing));
        }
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

/// Opens `audit.db` in `directory` under `key` and `chain`. A file it refuses loses nothing:
/// [`Error::AuditDbMissing`] when there is none, [`Error::WrongKey`] when the key does not open it or its
/// start is damaged, [`Error::AuditDbSchemaVersion`] and [`Error::AuditDbSchemaChanged`] when it is not the
/// file this version makes, [`Error::AuditChainBroken`] when its first or its last record does not hold.
pub fn open_audit(
    directory: &Path,
    key: &dyn FileKeying,
    chain: Box<dyn AuditChain>,
) -> Result<AuditLog> {
    let path = directory.join(AUDIT_FILE_NAME);
    let found = match std::fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::AuditDbMissing(path));
        }
        Err(error) => return Err(error.into()),
    };
    if found.len() == 0 {
        // SQLite would take it for a new database, and write its first page.
        return Err(Error::AuditDbSchemaVersion { found: None });
    }
    let (connection, _) = handle::connect_path(&path, key, Setup::Role(RoleKind::Write), false)?;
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
    if schema_rows(&connection)? != schema_rows(&expected)? {
        return Err(Error::AuditDbSchemaChanged);
    }
    authorizer::install_direct(&connection, Policy::Append)?;
    let opening = held(&connection, &*chain, 0)?.entry;
    let last = last_sequence(&connection)?;
    let head = AuditHead {
        sequence: last,
        hash: held(&connection, &*chain, last)?.hash,
    };
    Ok(AuditLog {
        connection,
        chain,
        opening,
        head,
        path,
        file: (found.dev(), found.ino()),
    })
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
    /// disk. The same record again keeps its place; a failure leaves the log as it was.
    pub fn append(&mut self, id: Id, entry: &[u8]) -> Result<AuditHead> {
        self.has_its_name()?;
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

    /// SQLite goes on writing to a file that lost its name, where nobody finds the entries again.
    fn has_its_name(&self) -> Result<()> {
        match std::fs::metadata(&self.path) {
            Ok(found) if (found.dev(), found.ino()) == self.file => Ok(()),
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
            _ => Err(Error::AuditLogMoved),
        }
    }

    /// Closes the file after a TRUNCATE checkpoint. The chain, and with it its key, goes first.
    pub fn close(self) -> Result<()> {
        let Self {
            connection, chain, ..
        } = self;
        drop(chain);
        handle::checkpoint_and_close(connection)
    }

    #[cfg(test)]
    pub(crate) fn raw(&self) -> &Connection {
        &self.connection
    }
}

#[cfg(test)]
mod tests;

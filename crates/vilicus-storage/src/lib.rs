//! SQLCipher handles, the SQLite authorizer and the migrations runner of Vilicus.
//!
//! A dependency of `vilicus-core` and, for the audit log alone, of `vilicus-audit` (D171): modules reach their file through the typed record API
//! and read handles the Core gives them, never through this crate (`doc/architecture-spine.md`,
//! AD-3, AD-5, AD-9 and AD-23). Unsafe code is allowed here for the SQLite calls D140 names,
//! per block and with a `// SAFETY:` comment, all in one private module.
//!
//! One SQLCipher file per module per partition, `<module>.<partition>.db`, keyed with its raw
//! 256-bit key ([`ModuleFile`], [`open`], [`create`]), whose text the caller lends for the call
//! that keys each connection ([`FileKeying`]): the Core lends it from its locked key pool, and
//! this crate builds no key text. Every connection is set up before its authorizer goes on and
//! reads every setting back ([`Settings`]); a [`Handle`] then runs in one
//! role, [`Read`] (`SELECT` only), [`Write`] (rows only) or [`Migration`] (closed outside
//! [`Handle::apply_module_migrations`] and [`Handle::apply_core_migrations`], which record each
//! track's schema version in `_meta` and the frozen hash of each migration in `_migrations`,
//! [`FrozenMigration`]).
//! Read and write handles also read the file's [`Schema`], which the module registry compares
//! with its declarations, and the confirmed labels of its reviewed vocabularies, which a write
//! handle records in the Core table `_vocabulary` (D104). Copies and VACUUM run on the Core
//! maintenance path ([`maintenance`]). SQLCipher is compiled by this crate's build script from
//! the amalgamation in `sqlcipher/` (D143).
//!
//! The Core tables of a file ([`CORE_TABLES`]) other than `_meta` are made by the Core migration
//! track, before the module's (AD-26). A write handle writes their rows with the Core's own
//! statements only: the journal of each record a call changes and its retention purge
//! ([`JournalEntry`], [`Handle::purge_journal`]), effect intents and their outcomes
//! ([`EffectIntent`], AD-28), events and link requests with the state of each event's delivery
//! to each consumer, its dead letters and the outbox's retention purge ([`EventIntent`],
//! [`LinkIntent`], [`Handle::purge_outbox`], AD-10, AD-29), consumed events, and wrapped record
//! keys, whose destruction shreds a record ([`Handle::destroy_wrapped_record_key`], D132).
//!
//! `wrappers.db` ([`WrapperStore`]) holds every member DEK wrapper and member public key, in a
//! file of its own that no instance key opens, with the counter and the MAC that authenticate its
//! record set as a whole (gate AD36-1); the caller computes the MAC.
//!
//! `core.db` ([`CoreStore`]) holds the Core's own metadata under a key of the instance key: the
//! durable deadlines, the alert queue and the runtime policy (AD-22, AD-30, AD-32).
//!
//! `audit.db` ([`AuditLog`]) holds the audit log under a key of the audit key: records that are added and
//! never changed, each with the hash the caller computes (AD-17, D22).
//!
//! The audit spool ([`AuditSpoolFile`]) holds the sealed audit entries that wait for the audit writer, in a
//! file of its own that is no database (D173).

mod audit_db;
mod audit_entry;
mod audit_spool;
mod authorizer;
mod connection;
mod core_db;
mod core_schema;
mod error;
mod event;
mod failure_mark;
mod ffi;
mod file;
mod handle;
mod journal;
pub mod maintenance;
mod migration;
mod migration_copy;
mod outbox;
mod record_key;
mod rekeyed_copy;
mod schema;
mod wrappers;

pub use audit_db::{
    AUDIT_DB_SCHEMA_VERSION, AUDIT_FILE_NAME, AUDIT_FILES, AuditChain, AuditCheck, AuditChecked,
    AuditHead, AuditLog, NEW_LOG_PERMIT, check_audit, create_audit, open_audit,
};
pub use audit_entry::{AuditIntent, AuditIntentRow};
pub use audit_spool::{
    AUDIT_SPOOL_ENTRY_MAX_LEN, AUDIT_SPOOL_FILE_NAME, AuditSpoolFile, AuditSpoolIdentity,
};
pub use authorizer::{CORE_PRIVATE_TABLES, CORE_TABLES};
pub use connection::initialise;
pub use core_db::{
    Acknowledger, AdditionRow, AdministratorRow, AlertDeliveryRow, AlertId, AlertPushRow,
    AlertRecipient, AlertRow, AuditCheckResult, AuditCheckRow, AuditDifferenceRow, AuditLossRow,
    AuditSinkRow, AuditSpoolRow, AuditWatchRow, CORE_DB_SCHEMA_VERSION, CORE_FILE_NAME, ClockMove,
    ClockRow, CoreStore, CoreTables, DeadlineId, DeadlineRow, DeviceRow, EnrollmentIntentRow,
    FormerDestinationId, FormerDestinationRow, KillSwitchRow, MemberRow, Moment, NewAlert,
    NewDeadline, PasskeyRow, PassphraseIntentRow, PrivateDestinationRow, PushDestinationRow,
    PushId, PushTimeRow, Refused, RowSeal, SetupChoiceRow, SuspensionId, SuspensionRow, WipedText,
    WrapperCounterRow, create_core, open_core,
};
pub use core_schema::{CORE_SCHEMA_VERSION, core_migrations};
pub use error::{CommitError, Error, Result, is_refusal};
pub use event::{
    DeadLetter, DeliveryRow, DeliveryState, EventIntent, EventRow, LinkIntent, LinkRow, OutboxKind,
    OutboxPurge, OutboxRow, OutboxState, PendingRow,
};
pub use ffi::rename_to_new_name;
pub use file::{KeyEpoch, ModuleFile, read_epoch};
pub use handle::{
    BUSY_TIMEOUT, CHECKPOINT_ATTEMPTS, CheckpointRetryObserver, FileKeying, Handle, Inspect,
    JOURNAL_SIZE_LIMIT, KEY_TEXT_LEN, Migration, MigrationTrack, Read, Role, RoleKind, Settings,
    Write, create, open,
};
pub use journal::{AuthorityKind, CallKey, JournalEntry, JournalPurge, JournalRow};
pub use migration::FrozenMigration;
pub use outbox::{EffectIntent, EffectRow, EffectState};
pub use record_key::Shredded;
pub use rekeyed_copy::{CopiedFile, RekeyedCopies};
pub use schema::{
    ColumnInfo, ForeignKey, IndexColumn, IndexInfo, Schema, SchemaObject, TableInfo, TableKind,
};
pub use wrappers::{
    DekWrapperRow, HouseholdAccess, HouseholdAccessRow, KekKind, OwnHouseholdRecords,
    PrivateKeyRow, PublicKeyKind, PublicKeyRow, RECORD_TABLES, RecordTable, SCHEMA_TABLE,
    WRAPPERS_FILE_NAME, WRAPPERS_SCHEMA_VERSION, WrapperChange, WrapperSet, WrapperSnapshot,
    WrapperStore, WrapperWrite, create_wrappers, open_wrappers,
};

/// The partition a module file belongs to, which names the file (AD-5).
pub use vilicus_types::Partition;

/// A value in one of SQLite's storage classes, as [`Handle::execute_values`] binds it and
/// [`Handle::query_values`] reads it back.
pub use rusqlite::types::Value as SqlValue;

#[cfg(test)]
mod tests;

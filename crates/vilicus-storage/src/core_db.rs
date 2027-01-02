//! `core.db` (`doc/architecture.md` section 5.2; spine AD-22, AD-30, AD-32; Story 5.2): the Core's
//! own metadata, one SQLCipher file keyed from the instance key. It holds the household time zone and
//! the runtime policy, the accumulated uptime and the durable deadlines, the suspensions of the
//! security delays, the alert queue, the copy of the `wrappers.db` counter, the household key
//! version each member last confirmed, the audit entries of its own changes that the audit writer has not
//! acknowledged, the id of the log that has the others, what the last check of its chain found and since when the next one waits, which
//! entries of the audit spool ([`crate::AuditSpoolFile`]) wait, the name of the instance, what its operator chose for
//! it, whether its bootstrap ended, who administers it, its members by the name they chose, their passkeys and device
//! keys, who of them is suspended, whether the kill switch holds, the account that is being stored, and where the notifications of each recipient are pushed.
//!
//! This crate stores rows and decides nothing: which deadline is over, which alert is kept and what
//! a counter means is the Core's. Every operation runs in [`CoreStore::transaction`], so a decision
//! and what it was made from are one commit.
//!
//! # Rows that must agree
//!
//! SQLCipher authenticates each page alone, so a page of an older copy is a valid page of today's file.
//! The rows of [`AUTHENTICATED`] decide together when a delay is over: beside today's uptime, a
//! deadline of a month ago would be over at once. One MAC covers them ([`RowSeal`]), checked as each
//! transaction starts and written again by the one that changes them, and a file whose rows it does
//! not cover is refused ([`Error::CoreDbMixed`]). An older copy of the whole file passes: nothing in
//! the file can tell its age.
//!
//! The MAC reads the tables, and an index has pages of its own, which an older copy can fill. So these
//! tables have none, and what must be unique in them is checked among the rows the MAC covers. A statement
//! that looks for one row goes by the inner pages of its table, which an older copy can fill as well while
//! a scan finds the same rows: one that does not change exactly the row meant for it fails.
//!
//! A file that is missing, damaged, under another key, of another version or of another schema is
//! refused as it is. [`open_core`] never creates one, and [`create_core`] refuses to run beside
//! anything left of one: replacing a `core.db` drops every pending delay and alert, which is a human's
//! step. SQLCipher answers a wrong key and a damaged first page alike, so [`Error::WrongKey`] means
//! either.

use std::path::{Path, PathBuf};

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior};
use vilicus_types::{
    AlertAudience, AlertDeliveryState, AuditFlaw, CertificateSource, DeadlineKind, Id,
    InstanceName, Language, RuntimePolicyKey, SuspensionCause, TimeZoneName, UtcMillis,
};

use crate::audit_db::AuditHead;
use crate::authorizer::{self, Policy};
use crate::connection;
use crate::error::{Error, Result};
use crate::file;
use crate::handle::{self, FileKeying, RoleKind, Settings, Setup};

/// The file name of `core.db` in the data directory.
pub const CORE_FILE_NAME: &str = "core.db";

/// The schema version of `core.db` this Core creates and opens.
pub const CORE_DB_SCHEMA_VERSION: i64 = 1;

const META_SCHEMA_VERSION: &str = "core_db_schema_version";

/// The tables whose rows one MAC covers, with what reads them: what is over depends on the first three
/// together, `sqlite_sequence` keeps the id of a settled deadline from being given again, and the copy
/// of the counter is what an older `wrappers.db` is found with (D155), as the versions are what an older
/// household key is (D162). Without its audit entry a change made here would be hidden, and with an older
/// id of the log so would be the log that took its place (D172), with an older place of its end what was cut
/// from it (D178), as with an older check what the last one found (D174), and with an older count since then that no
/// check ends (D195). Without the losses that nobody acknowledged,
/// their alerts would not come back. With older numbers of the audit spool, entries that were taken out of it would be
/// hidden (D173). An older passkey has an older signature counter, and may be one that was removed since; it is bound
/// to the name of the instance (D183), and an older choice of the setup would have the setup listener open again
/// (D186). Without the row that says that the bootstrap ended, whoever comes first could make themselves the
/// administrator (D185), as without the row of who that is it would be nobody (D190). An older device key may be one that
/// was removed since (D184). An older destination would have the alerts pushed where nobody reads them any more (D188).
/// With an older private destination the Core would reach a host of the household that was taken back since (D189). An
/// older remote audit sink would have the places of the log sent to somebody who was given up, and the one that is meant
/// left without them (D192). An older intent of an enrollment would be finished again, with the passkey and the device it
/// was made with (D193). An older former destination would have somebody told where they gave the place up, and an older
/// intent of a passphrase would tell the adults of a change again (D207). An older addition of a member would have their
/// delay counted from before they enrolled, or somebody taken for checked whom nobody checked (D204). Without the row that
/// says so, a member who was suspended would come in again (D208), and what the kill switch stopped would go on (D218).
/// Without the one that says who refused them, a member would be admitted whom an adult refused (D212).
const AUTHENTICATED: &[(&str, &str)] = &[
    ("clock", "SELECT * FROM clock"),
    ("deadlines", "SELECT * FROM deadlines"),
    ("suspensions", "SELECT * FROM suspensions"),
    ("wrapper_counter", "SELECT * FROM wrapper_counter"),
    (
        "household_key_versions",
        "SELECT * FROM household_key_versions",
    ),
    ("audit_entries", "SELECT * FROM audit_entries"),
    ("audit_log", "SELECT * FROM audit_log"),
    ("audit_spool", "SELECT * FROM audit_spool"),
    ("audit_check", "SELECT * FROM audit_check"),
    ("audit_watch", "SELECT * FROM audit_watch"),
    ("audit_difference", "SELECT * FROM audit_difference"),
    ("counter_findings", "SELECT * FROM counter_findings"),
    ("audit_loss", "SELECT * FROM audit_loss"),
    ("instance", "SELECT * FROM instance"),
    ("setup_choice", "SELECT * FROM setup_choice"),
    ("bootstrap", "SELECT * FROM bootstrap"),
    ("administrator", "SELECT * FROM administrator"),
    ("members", "SELECT * FROM members"),
    ("suspended_members", "SELECT * FROM suspended_members"),
    ("kill_switch", "SELECT * FROM kill_switch"),
    ("enrollment_intent", "SELECT * FROM enrollment_intent"),
    ("passphrase_intents", "SELECT * FROM passphrase_intents"),
    ("additions", "SELECT * FROM additions"),
    ("passkeys", "SELECT * FROM passkeys"),
    ("devices", "SELECT * FROM devices"),
    ("push_destinations", "SELECT * FROM push_destinations"),
    ("former_destinations", "SELECT * FROM former_destinations"),
    ("private_destinations", "SELECT * FROM private_destinations"),
    ("audit_sink", "SELECT * FROM audit_sink"),
    (
        "sqlite_sequence",
        "SELECT * FROM sqlite_sequence WHERE name = 'deadlines'",
    ),
];

/// The schema of version 1. The members of the closed sets are not repeated here: a value outside
/// them is refused as it is read ([`Error::MalformedCoreRow`]).
///
/// Ids are never used twice (`AUTOINCREMENT`): a caller that kept the id of a deadline since settled
/// must not reach a later one.
const SCHEMA: &str = "
    CREATE TABLE _meta (key TEXT PRIMARY KEY NOT NULL, value INTEGER NOT NULL) STRICT, WITHOUT ROWID;
    INSERT INTO _meta (key, value) VALUES ('core_db_schema_version', 1);
    CREATE TABLE household (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        time_zone TEXT NOT NULL
    ) STRICT;
    CREATE TABLE runtime_policy (
        key TEXT PRIMARY KEY NOT NULL,
        value INTEGER NOT NULL
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE clock (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        uptime INTEGER NOT NULL CHECK (uptime >= 0),
        wall_seen INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE deadlines (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL,
        subject BLOB NOT NULL CHECK (length(subject) = 16),
        duration INTEGER NOT NULL CHECK (duration > 0),
        wall_deadline INTEGER NOT NULL,
        uptime_start INTEGER NOT NULL CHECK (uptime_start >= 0),
        gained_by BLOB CHECK (length(gained_by) = 16),
        is_over INTEGER NOT NULL DEFAULT 0 CHECK (is_over IN (0, 1))
    ) STRICT;
    CREATE TABLE suspensions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        cause TEXT NOT NULL,
        suspended_at INTEGER NOT NULL,
        clock_before INTEGER,
        clock_after INTEGER NOT NULL,
        is_measured INTEGER NOT NULL CHECK (is_measured IN (0, 1)),
        acknowledged_at INTEGER,
        acknowledged_by BLOB CHECK (length(acknowledged_by) IN (0, 16)),
        CHECK ((acknowledged_at IS NULL) = (acknowledged_by IS NULL)),
        CHECK (is_measured = 0 OR clock_before IS NOT NULL)
    ) STRICT;
    CREATE TABLE alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        audience TEXT NOT NULL,
        kind TEXT NOT NULL,
        parameters TEXT NOT NULL,
        cause TEXT NOT NULL,
        is_security INTEGER NOT NULL CHECK (is_security IN (0, 1)),
        raised_at INTEGER NOT NULL,
        last_raised_at INTEGER NOT NULL,
        times INTEGER NOT NULL CHECK (times >= 1),
        over_at INTEGER,
        UNIQUE (cause, kind, audience)
    ) STRICT;
    CREATE TABLE alert_deliveries (
        alert INTEGER NOT NULL,
        recipient BLOB NOT NULL CHECK (length(recipient) IN (0, 16)),
        state TEXT NOT NULL,
        attempts INTEGER NOT NULL CHECK (attempts >= 0),
        told INTEGER NOT NULL CHECK (told >= 0),
        changed_at INTEGER NOT NULL,
        PRIMARY KEY (alert, recipient)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE alerts_seen (
        alert INTEGER NOT NULL,
        recipient BLOB NOT NULL CHECK (length(recipient) IN (0, 16)),
        times INTEGER NOT NULL CHECK (times >= 1),
        PRIMARY KEY (alert, recipient)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE alerts_withheld (
        alert INTEGER NOT NULL,
        recipient BLOB NOT NULL CHECK (length(recipient) = 16),
        times INTEGER NOT NULL CHECK (times >= 1),
        PRIMARY KEY (alert, recipient)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE wrapper_counter (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        confirmed INTEGER CHECK (confirmed >= 0),
        intended INTEGER CHECK (intended >= 0)
    ) STRICT;
    CREATE TABLE counter_findings (
        finding TEXT PRIMARY KEY NOT NULL,
        found_at INTEGER NOT NULL
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE rows_mac (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        mac BLOB NOT NULL
    ) STRICT;
    CREATE TABLE household_key_versions (
        member BLOB PRIMARY KEY NOT NULL CHECK (length(member) = 16),
        confirmed INTEGER NOT NULL CHECK (confirmed >= 1)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE audit_entries (
        seq INTEGER PRIMARY KEY,
        id BLOB NOT NULL CHECK (length(id) = 16),
        entry BLOB NOT NULL
    ) STRICT;
    CREATE TABLE audit_log (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        log BLOB NOT NULL CHECK (length(log) = 16),
        sequence INTEGER CHECK (sequence >= 0),
        hash BLOB,
        CHECK ((sequence IS NULL) = (hash IS NULL))
    ) STRICT;
    CREATE TABLE audit_spool (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        spool BLOB NOT NULL CHECK (length(spool) = 16),
        slots INTEGER NOT NULL CHECK (slots > 0),
        first INTEGER NOT NULL CHECK (first >= 0),
        next INTEGER NOT NULL CHECK (next >= first)
    ) STRICT;
    CREATE TABLE audit_check (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        checked_at INTEGER NOT NULL,
        sequence INTEGER NOT NULL CHECK (sequence >= 0),
        log BLOB CHECK (length(log) = 16),
        hash BLOB,
        flaw TEXT,
        CHECK ((log IS NULL) = (hash IS NULL) AND (log IS NULL) = (flaw IS NOT NULL))
    ) STRICT;
    CREATE TABLE audit_watch (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        waiting_since INTEGER NOT NULL,
        waiting_uptime INTEGER NOT NULL CHECK (waiting_uptime >= 0),
        failing_since INTEGER,
        failing_uptime INTEGER CHECK (failing_uptime >= 0),
        is_unchecked_told INTEGER NOT NULL CHECK (is_unchecked_told IN (0, 1)),
        is_broken_told INTEGER NOT NULL CHECK (is_broken_told IN (0, 1)),
        is_cut_since INTEGER NOT NULL CHECK (is_cut_since IN (0, 1)),
        is_replaced_since INTEGER NOT NULL CHECK (is_replaced_since IN (0, 1)),
        CHECK ((failing_since IS NULL) = (failing_uptime IS NULL))
    ) STRICT;

    CREATE TABLE audit_difference (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        found_at INTEGER NOT NULL,
        log BLOB NOT NULL CHECK (length(log) = 16),
        sequence INTEGER NOT NULL CHECK (sequence >= 0)
    ) STRICT;
    CREATE TABLE audit_loss (
        is_replaced INTEGER PRIMARY KEY CHECK (is_replaced IN (0, 1)),
        mark INTEGER NOT NULL CHECK (mark >= 0),
        entries_before INTEGER CHECK (entries_before >= 0),
        entries_now INTEGER NOT NULL CHECK (entries_now >= 0),
        times INTEGER NOT NULL CHECK (times >= 1),
        first_seen_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        told_at INTEGER NOT NULL,
        told_uptime INTEGER NOT NULL CHECK (told_uptime >= 0),
        told_times INTEGER NOT NULL CHECK (told_times BETWEEN 0 AND times),
        CHECK (is_replaced = 1 OR entries_before IS NOT NULL)
    ) STRICT;
    CREATE TABLE instance (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        name TEXT NOT NULL
    ) STRICT;
    CREATE TABLE setup_choice (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        name TEXT NOT NULL,
        certificate_source TEXT NOT NULL,
        confirmed_at INTEGER
    ) STRICT;
    CREATE TABLE bootstrap (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        ended_at INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE administrator (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        member BLOB NOT NULL CHECK (length(member) = 16),
        made_at INTEGER NOT NULL,
        recovery_code BLOB,
        recovery_code_at INTEGER CHECK ((recovery_code IS NULL) = (recovery_code_at IS NULL)),
        destination_at INTEGER,
        destination_again_at INTEGER CHECK (destination_again_at IS NULL OR destination_at IS NOT NULL),
        check_passed_over_at INTEGER CHECK (check_passed_over_at IS NULL OR recovery_code IS NOT NULL),
        sign_in_due_at INTEGER CHECK (sign_in_due_at IS NULL OR recovery_code IS NOT NULL),
        sign_in_passed_over_at INTEGER CHECK (sign_in_passed_over_at IS NULL OR recovery_code IS NOT NULL),
        backup_key BLOB,
        backup_key_at INTEGER CHECK ((backup_key IS NULL) = (backup_key_at IS NULL)),
        recovered_at INTEGER CHECK (recovered_at IS NULL OR recovery_code IS NOT NULL),
        replacing_at INTEGER CHECK (replacing_at IS NULL OR recovery_code IS NOT NULL),
        unchecked_member BLOB CHECK (unchecked_member IS NULL OR length(unchecked_member) = 16)
    ) STRICT;
    CREATE TABLE members (
        seq INTEGER PRIMARY KEY,
        id BLOB NOT NULL CHECK (length(id) = 16),
        name TEXT NOT NULL,
        language TEXT NOT NULL,
        enrolled_at INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE suspended_members (
        seq INTEGER PRIMARY KEY,
        member BLOB NOT NULL CHECK (length(member) = 16),
        suspended_at INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE kill_switch (
        one INTEGER PRIMARY KEY CHECK (one = 1),
        id BLOB NOT NULL CHECK (length(id) = 16),
        triggered_at INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE enrollment_intent (
        one INTEGER PRIMARY KEY CHECK (one = 1),
        id BLOB NOT NULL CHECK (length(id) = 16),
        name TEXT NOT NULL,
        language TEXT NOT NULL,
        enrolled_at INTEGER NOT NULL,
        enrolled_uptime INTEGER NOT NULL CHECK (enrolled_uptime >= 0),
        user_handle BLOB NOT NULL CHECK (length(user_handle) = 32),
        credential_id BLOB NOT NULL,
        public_key BLOB NOT NULL,
        sign_count INTEGER NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
        backup_eligible INTEGER NOT NULL CHECK (backup_eligible IN (0, 1)),
        backed_up INTEGER NOT NULL CHECK (backed_up IN (0, 1)),
        device BLOB NOT NULL CHECK (length(device) = 16),
        device_key BLOB NOT NULL CHECK (length(device_key) = 65),
        host TEXT NOT NULL,
        port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
        topic TEXT NOT NULL,
        token TEXT,
        from_host INTEGER NOT NULL CHECK (from_host IN (0, 1))
    ) STRICT;
    CREATE TABLE passphrase_intents (
        seq INTEGER PRIMARY KEY,
        member BLOB NOT NULL CHECK (length(member) = 16),
        wrapper BLOB NOT NULL CHECK (length(wrapper) = 16),
        with_keys INTEGER NOT NULL CHECK (with_keys IN (0, 1)),
        intended_at INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE additions (
        seq INTEGER PRIMARY KEY,
        member BLOB NOT NULL CHECK (length(member) = 16),
        added_by BLOB NOT NULL CHECK (length(added_by) = 16),
        begun_at INTEGER NOT NULL,
        enrolled_at INTEGER,
        enrolled_uptime INTEGER CHECK (enrolled_uptime >= 0),
        waits_at INTEGER,
        waits_uptime INTEGER CHECK (waits_uptime >= 0),
        is_checked INTEGER NOT NULL CHECK (is_checked IN (0, 1)),
        refused_by BLOB CHECK (length(refused_by) = 16),
        refused_at INTEGER,
        CHECK ((refused_by IS NULL) = (refused_at IS NULL)),
        CHECK (refused_at IS NULL OR enrolled_at IS NOT NULL),
        CHECK ((enrolled_at IS NULL) = (enrolled_uptime IS NULL)),
        CHECK ((waits_at IS NULL) = (waits_uptime IS NULL)),
        CHECK (waits_at IS NULL OR enrolled_at IS NOT NULL),
        CHECK (is_checked = 0 OR enrolled_at IS NOT NULL)
    ) STRICT;
    CREATE TABLE passkeys (
        seq INTEGER PRIMARY KEY,
        member BLOB NOT NULL CHECK (length(member) = 16),
        user_handle BLOB NOT NULL CHECK (length(user_handle) = 32),
        credential_id BLOB NOT NULL,
        public_key BLOB NOT NULL,
        sign_count INTEGER NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
        backup_eligible INTEGER NOT NULL CHECK (backup_eligible IN (0, 1)),
        backed_up INTEGER NOT NULL CHECK (backed_up IN (0, 1)),
        registered_at INTEGER NOT NULL,
        registered_uptime INTEGER NOT NULL CHECK (registered_uptime >= 0),
        signed_in_at INTEGER
    ) STRICT;
    CREATE TABLE devices (
        seq INTEGER PRIMARY KEY,
        id BLOB NOT NULL CHECK (length(id) = 16),
        member BLOB NOT NULL CHECK (length(member) = 16),
        public_key BLOB NOT NULL CHECK (length(public_key) = 65),
        registered_at INTEGER NOT NULL,
        unchecked INTEGER NOT NULL DEFAULT 0 CHECK (unchecked IN (0, 1)),
        signed_in_at INTEGER
    ) STRICT;
    CREATE TABLE push_destinations (
        seq INTEGER PRIMARY KEY,
        recipient BLOB NOT NULL CHECK (length(recipient) IN (0, 16)),
        place INTEGER NOT NULL CHECK (place IN (0, 1)),
        host TEXT NOT NULL,
        port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
        topic TEXT NOT NULL,
        token TEXT,
        language TEXT NOT NULL,
        confirmed_at INTEGER NOT NULL,
        failing_since INTEGER,
        failing_uptime INTEGER CHECK (failing_uptime >= 0),
        CHECK ((failing_since IS NULL) = (failing_uptime IS NULL))
    ) STRICT;
    CREATE TABLE former_destinations (
        seq INTEGER PRIMARY KEY,
        recipient BLOB NOT NULL CHECK (length(recipient) IN (0, 16)),
        host TEXT NOT NULL,
        port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
        topic TEXT NOT NULL,
        token TEXT,
        language TEXT NOT NULL,
        replaced_at INTEGER NOT NULL,
        replaced_uptime INTEGER NOT NULL CHECK (replaced_uptime >= 0)
    ) STRICT;
    CREATE TABLE private_destinations (
        seq INTEGER PRIMARY KEY,
        host TEXT NOT NULL,
        port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
        address_range TEXT NOT NULL,
        named_at INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE audit_sink (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        host TEXT NOT NULL,
        port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
        path TEXT NOT NULL,
        set_at INTEGER NOT NULL,
        taken BLOB CHECK (length(taken) = 16),
        taken_at INTEGER,
        failing_since INTEGER,
        failing_uptime INTEGER CHECK (failing_uptime >= 0),
        is_told INTEGER NOT NULL CHECK (is_told IN (0, 1)),
        CHECK ((taken IS NULL) = (taken_at IS NULL)),
        CHECK ((failing_since IS NULL) = (failing_uptime IS NULL)),
        CHECK (is_told = 0 OR failing_since IS NOT NULL)
    ) STRICT;
    CREATE TABLE alert_pushes (
        alert INTEGER NOT NULL,
        recipient BLOB NOT NULL CHECK (length(recipient) IN (0, 16)),
        pushed_at INTEGER NOT NULL,
        unanswered INTEGER NOT NULL,
        PRIMARY KEY (alert, recipient)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE push_times (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        recipient BLOB NOT NULL CHECK (length(recipient) IN (0, 16)),
        is_security INTEGER NOT NULL CHECK (is_security IN (0, 1)),
        pushed_at INTEGER NOT NULL
    ) STRICT;
";

/// Declares the id of a row of `core.db`.
macro_rules! row_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(i64);

        impl $name {
            /// The id a client gave back: it names a row, or none.
            pub const fn from_i64(id: i64) -> Self {
                Self(id)
            }

            /// The id, for a client to give back.
            pub const fn as_i64(self) -> i64 {
                self.0
            }
        }
    };
}

row_id! {
    /// A durable deadline.
    DeadlineId
}
row_id! {
    /// A suspension of the security delays.
    SuspensionId
}
row_id! {
    /// An alert of the queue.
    AlertId
}
row_id! {
    /// A push that was begun.
    PushId
}
row_id! {
    /// A destination that another one took the place of.
    FormerDestinationId
}

/// What the Core last saved of its clocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockRow {
    /// How long the Core has run with this file open, over all its processes, in milliseconds.
    pub uptime: u64,
    /// The wall clock at that moment.
    pub wall_seen: UtcMillis,
}

/// A moment from which a time is counted that must hold whatever becomes of the wall clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Moment {
    /// The wall clock.
    pub wall: UtcMillis,
    /// The uptime of [`ClockRow`], as it was last saved.
    pub uptime: u64,
}

/// A deadline to store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewDeadline {
    /// What it is for.
    pub kind: DeadlineKind,
    /// The member or the request it is about. There is one deadline of a kind per subject.
    pub subject: Id,
    /// How long it lasts, in milliseconds.
    pub duration: u64,
    /// When it ends on the wall clock.
    pub wall_deadline: UtcMillis,
    /// The uptime of [`ClockRow`] it started at: what has accumulated since is its own.
    pub uptime_start: u64,
    /// The member who gets what the delay holds back, where there is one.
    pub gained_by: Option<Id>,
}

/// A stored deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeadlineRow {
    /// Its id.
    pub id: DeadlineId,
    /// What was stored.
    pub deadline: NewDeadline,
    /// True once it was found over, until whoever waits for it settles it.
    pub is_over: bool,
}

/// How the wall clock moved as it came in doubt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockMove {
    /// What it showed before, or would show now if it had not moved. Unknown when the Core saw no such time.
    pub before: Option<UtcMillis>,
    /// What it showed then.
    pub after: UtcMillis,
    /// Whether the Core ran as it moved: only then the difference of the two is how far.
    pub is_measured: bool,
}

/// A suspension of the security delays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuspensionRow {
    /// Its id.
    pub id: SuspensionId,
    /// Why.
    pub cause: SuspensionCause,
    /// When, on the wall clock that was in doubt.
    pub suspended_at: UtcMillis,
    /// How the clock moved, in all since then.
    pub moved: ClockMove,
    /// When it was acknowledged and by whom; `None` while it lasts.
    pub acknowledged: Option<(UtcMillis, Acknowledger)>,
}

/// Who ends a suspension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Acknowledger {
    /// An adult of the household.
    Adult(Id),
    /// The instance admin, as root on the host: the way out when no adult can sign in, such as the only
    /// one in recovery.
    InstanceAdmin,
}

/// An alert to store, as the Core writes it from its closed types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewAlert<'a> {
    /// Whom it is for.
    pub audience: AlertAudience,
    /// Its kind.
    pub kind: &'a str,
    /// Its parameters.
    pub parameters: &'a str,
    /// What makes two alerts the same one raised twice, with its audience and kind: they share a row.
    pub cause: &'a str,
    /// Whether it is about security: such an alert is never dropped.
    pub is_security: bool,
}

/// Who receives an alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AlertRecipient {
    /// The instance admin.
    InstanceAdmin,
    /// A member.
    Member(Id),
}

/// Where the delivery of an alert to one recipient stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlertDeliveryRow {
    /// The recipient.
    pub recipient: AlertRecipient,
    /// The state.
    pub state: AlertDeliveryState,
    /// How many times it was begun.
    pub attempts: u32,
    /// How many times the alert had been raised when the last attempt began: what that one told.
    pub told: u32,
    /// When the state last changed.
    pub changed_at: UtcMillis,
}

/// A stored alert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertRow {
    /// Its id.
    pub id: AlertId,
    /// Whom it is for.
    pub audience: AlertAudience,
    /// Its kind.
    pub kind: String,
    /// Its parameters, the last ones raised.
    pub parameters: String,
    /// Whether it is about security.
    pub is_security: bool,
    /// When it was first raised.
    pub raised_at: UtcMillis,
    /// When it was last raised.
    pub last_raised_at: UtcMillis,
    /// How many times it was raised.
    pub times: u32,
    /// Since when what it is about is over, where the Core knows it.
    pub over_at: Option<UtcMillis>,
    /// Its deliveries, by recipient; empty until it is addressed.
    pub deliveries: Vec<AlertDeliveryRow>,
}

/// The copy of the `wrappers.db` counter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WrapperCounterRow {
    /// The counter `wrappers.db` was last known to be at; `None` in a new file.
    pub confirmed: Option<u64>,
    /// The counter a write in progress takes it to.
    pub intended: Option<u64>,
}

/// The audit spool, and which of its entries wait: from the number `first` to the one before `next`. A
/// number is used once in the life of a spool, and the entry `number` is in the slot `number` modulo
/// `slots`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditSpoolRow {
    /// Its random id.
    pub spool: [u8; 16],
    /// How many slots its file has.
    pub slots: u32,
    /// The number of the oldest entry that waits.
    pub first: u64,
    /// The number of the next entry.
    pub next: u64,
}

/// What the last check of the audit chain found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditCheckRow {
    /// When the Core was told, on the wall clock.
    pub checked_at: UtcMillis,
    /// What it was told.
    pub result: AuditCheckResult,
}

/// How the audit chain stood.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditCheckResult {
    /// Every entry held.
    Whole {
        /// The id of the log.
        log: Id,
        /// The number of its last entry.
        sequence: u64,
        /// The hash of that entry.
        hash: Vec<u8>,
    },
    /// The chain was broken.
    Broken {
        /// The number of the earliest entry that did not hold.
        sequence: u64,
        /// Why.
        flaw: AuditFlaw,
    },
}

/// What is known of the checks of the audit chain beside what the last one found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditWatchRow {
    /// Since when the chain waits for its next check: the end of the last one, or the first look at whether one is due.
    pub waiting_since: Moment,
    /// Since when each attempt fails, once one did.
    pub failing_since: Option<Moment>,
    /// The instance admin was told that none ends.
    pub is_unchecked_told: bool,
    /// It was told that the chain is broken.
    pub is_broken_told: bool,
    /// The log lost its last entries after the last check.
    pub is_cut_since: bool,
    /// Another log took the place of the one the last check was about.
    pub is_replaced_since: bool,
}

/// A place that the remote audit sink was sent and that the audit log had not (Story 11.6). A check of the chain sees
/// nothing of it, so it stays beside what one finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditDifferenceRow {
    /// When the Core was told, on the wall clock.
    pub found_at: UtcMillis,
    /// The log that the record names.
    pub log: Id,
    /// The number of the entry it names.
    pub sequence: u64,
}

/// The losses of one kind of the audit log that nobody acknowledged yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditLossRow {
    /// A random number that each further loss changes: an acknowledgement names it, and covers what was shown alone.
    pub mark: u64,
    /// Their kind: whole logs, whose place another one took, or else the last entries of one. Each has its row.
    pub is_replaced: bool,
    /// How many entries the log had at the largest of them; `None`, of a whole log alone, when that is not known.
    pub entries_before: Option<u64>,
    /// How many of its own it had after it.
    pub entries_now: u64,
    /// How many losses were seen since the last acknowledgement.
    pub times: u32,
    /// When the first of them was seen, on the wall clock.
    pub first_seen_at: UtcMillis,
    /// When the last one was.
    pub last_seen_at: UtcMillis,
    /// When the instance admin was last told of them.
    pub told: Moment,
    /// How many of them there were then; 0 when that is still to come.
    pub told_times: u32,
}

/// A passkey of a member, as the Core stores it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyRow {
    /// Whose it is.
    pub member: Id,
    /// What the authenticator gives back to say whose it is.
    pub user_handle: [u8; 32],
    /// Its credential id, which no other row has.
    pub credential_id: Vec<u8>,
    /// Its public key, in the form the authenticator gave it.
    pub public_key: Vec<u8>,
    /// The last signature counter seen.
    pub sign_count: u32,
    /// Whether it may be copied to other devices.
    pub backup_eligible: bool,
    /// Whether it was copied, when last seen.
    pub backed_up: bool,
    /// When it was registered.
    pub registered_at: Moment,
    /// When it last opened a session, on the wall clock; `None` until it did.
    pub signed_in_at: Option<UtcMillis>,
}

/// Who administers the instance (Story 8.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdministratorRow {
    /// Their id, which their passkeys and their devices have. They are no member of the household by it.
    pub member: Id,
    /// When their first passkey was stored, on the wall clock.
    pub made_at: UtcMillis,
    /// The hash of the admin recovery code, as `vilicus-crypto` writes it, and when its code was made.
    pub recovery_code: Option<(Vec<u8>, UtcMillis)>,
    /// When their out-of-browser destination was confirmed.
    pub destination_at: Option<UtcMillis>,
    /// When they came back with their recovery code, until they confirmed that destination again, or another (D196). They
    /// are alerted there meanwhile.
    pub destination_again_at: Option<UtcMillis>,
    /// When their code was stored without their passkey having been checked, until the next code is (D196).
    pub check_passed_over_at: Option<UtcMillis>,
    /// When their code was stored for a passkey that was checked, until the Core saw them sign in with a browser that is
    /// paired with them, or root went on without (D196).
    pub sign_in_due_at: Option<UtcMillis>,
    /// When root went on without that sign-in, until the next code.
    pub sign_in_passed_over_at: Option<UtcMillis>,
    /// The first member, while root had them enrolled and did not say yet that it is the person they named (D200).
    pub unchecked_member: Option<Id>,
    /// The backup public key, as `vilicus-crypto` writes it, and when its secret was made.
    pub backup_key: Option<(Vec<u8>, UtcMillis)>,
    /// When they came back with their recovery code, until the next code is stored (Story 8.5). The one they came back
    /// with is good until then.
    pub recovered_at: Option<UtcMillis>,
    /// When they asked for another code in the place of one that is good (Story 8.5), until it is stored.
    pub replacing_at: Option<UtcMillis>,
}

/// A device of a member, by its public key, as the Core stores it (D35).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRow {
    /// Its id, which no other row has.
    pub id: Id,
    /// Whose it is.
    pub member: Id,
    /// Its public key, an uncompressed point of P-256, which no other row has.
    pub public_key: [u8; 65],
    /// When it was paired, on the wall clock.
    pub registered_at: UtcMillis,
    /// When a session was last opened on it, on the wall clock; `None` while none was.
    pub signed_in_at: Option<UtcMillis>,
}

/// A member of the household (Story 9.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberRow {
    /// Their id, which no other row has.
    pub id: Id,
    /// The name the others know them by.
    pub name: String,
    /// The language they chose.
    pub language: Language,
    /// When they were enrolled, on the wall clock.
    pub enrolled_at: UtcMillis,
}

/// A whole account that is to be stored once `wrappers.db` has its keys (D193). It holds nothing that opens a key.
///
/// Its rows are of one member and of one moment, so only what tells them apart is stored:
/// [`EnrollmentIntentRow::new`] makes the others the same.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentIntentRow {
    member: MemberRow,
    passkey: PasskeyRow,
    device: DeviceRow,
    destination: PushDestinationRow,
    is_from_host: bool,
}

impl EnrollmentIntentRow {
    /// The account of `member`, with their first passkey, the device they are paired with, and where their
    /// notifications go. `is_from_host` says that root had it begun, and not the administrator in a session. Whose these are, since when and in which language is taken from `member`; the uptime of that
    /// moment is the one `passkey` has.
    pub fn new(
        member: MemberRow,
        passkey: PasskeyRow,
        device: DeviceRow,
        destination: PushDestinationRow,
        is_from_host: bool,
    ) -> Self {
        let (id, at, language) = (member.id, member.enrolled_at, member.language);
        Self {
            member,
            passkey: PasskeyRow {
                member: id,
                registered_at: Moment {
                    wall: at,
                    uptime: passkey.registered_at.uptime,
                },
                signed_in_at: None,
                ..passkey
            },
            device: DeviceRow {
                member: id,
                registered_at: at,
                ..device
            },
            destination: PushDestinationRow {
                recipient: AlertRecipient::Member(id),
                is_second: false,
                language,
                confirmed_at: at,
                failing_since: None,
                ..destination
            },
            is_from_host,
        }
    }

    /// Whether root had the enrollment begun.
    pub fn is_from_host(&self) -> bool {
        self.is_from_host
    }

    /// The member.
    pub fn member(&self) -> &MemberRow {
        &self.member
    }

    /// Their passkey.
    pub fn passkey(&self) -> &PasskeyRow {
        &self.passkey
    }

    /// Their device.
    pub fn device(&self) -> &DeviceRow {
        &self.device
    }

    /// Where their notifications go.
    pub fn destination(&self) -> &PushDestinationRow {
        &self.destination
    }
}

/// A member whom an adult had added, from the command at the host until they have the key of the household (Story 9.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdditionRow {
    /// Who is added. They have a row of their own once they enrolled.
    pub member: Id,
    /// The adult whose passphrase had it begun.
    pub added_by: Id,
    /// When that was, on the wall clock.
    pub begun_at: UtcMillis,
    /// When they enrolled; `None` until then.
    pub enrolled: Option<Moment>,
    /// From when on their delay counts: since their account was stored, or `None` since they or who added them were suspended. Nobody
    /// is admitted without it, and the lift of a suspension has to begin it anew.
    pub waits_since: Option<Moment>,
    /// Whether root said that they are the person who was named, and they were not suspended since.
    pub is_checked: bool,
    /// Who refused them, once an adult did (Story 9.6). The row stays until their keys are gone.
    pub refused: Option<Refused>,
}

/// That an adult refused a member who was added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    /// The adult.
    pub by: Id,
    /// When, on the wall clock.
    pub at: UtcMillis,
}

/// What the operator chose for the instance in its setup (Story 8.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupChoiceRow {
    /// The name it is to have. It has it once the choice is confirmed.
    pub name: InstanceName,
    /// Where the certificate of that name comes from.
    pub certificate_source: CertificateSource,
    /// When a browser of the operator reached the instance under that name, with a certificate it trusts, on the
    /// wall clock; `None` until then.
    pub confirmed_at: Option<UtcMillis>,
}

/// A text whose bytes are written over once it is dropped, such as an access token. It is for what gives access and is no
/// key: those are of `vilicus-crypto`, which wipes and locks their memory. Here nothing holds the compiler to it, and
/// what SQLite, TLS or the kernel copied is not reached.
#[derive(Clone, PartialEq, Eq)]
pub struct WipedText(String);

impl WipedText {
    /// Takes `text`, which has no spare part that an earlier text was in.
    pub fn new(text: String) -> Self {
        Self(text)
    }
}

impl std::ops::Deref for WipedText {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl Drop for WipedText {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        write_over(&mut bytes);
    }
}

fn write_over(bytes: &mut [u8]) {
    bytes.fill(0);
    // Without a reader the compiler may leave the writing out.
    std::hint::black_box(bytes);
}

/// Where the notifications of a recipient are pushed: a topic of an ntfy-type server (D188). Whoever knows the topic
/// and the token reads them, so neither is shown by `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct PushDestinationRow {
    /// Whose it is.
    pub recipient: AlertRecipient,
    /// Whether it is the second one, tried when the first fails.
    pub is_second: bool,
    /// The host name of the server.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// The topic.
    pub topic: String,
    /// The access token, where the server asks for one.
    pub token: Option<WipedText>,
    /// The language of what is pushed there.
    pub language: Language,
    /// When a test notification was confirmed, on the wall clock.
    pub confirmed_at: UtcMillis,
    /// Since when no push to it succeeds.
    pub failing_since: Option<Moment>,
}

impl std::fmt::Debug for PushDestinationRow {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PushDestinationRow")
            .field("recipient", &self.recipient)
            .field("is_second", &self.is_second)
            .field("failing_since", &self.failing_since)
            .finish_non_exhaustive()
    }
}

/// Where the notifications of a recipient went until they changed it, which is told of that once (D207).
#[derive(Clone, PartialEq, Eq)]
pub struct FormerDestinationRow {
    /// Which one it is.
    pub id: FormerDestinationId,
    /// Whose it was.
    pub recipient: AlertRecipient,
    /// The host name of the server.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// The topic.
    pub topic: String,
    /// The access token, where the server asks for one.
    pub token: Option<WipedText>,
    /// The language of what is pushed there.
    pub language: Language,
    /// When another one took its place.
    pub replaced_at: Moment,
}

impl std::fmt::Debug for FormerDestinationRow {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FormerDestinationRow")
            .field("id", &self.id)
            .field("recipient", &self.recipient)
            .finish_non_exhaustive()
    }
}

/// A passphrase that is about to take the place of another in `wrappers.db` (D207). Whoever finds it looks there for the
/// wrapper: with it the change was made, and without it nothing was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PassphraseIntentRow {
    /// Whose passphrase it is.
    pub member: Id,
    /// The id of the wrapper that the new passphrase opens.
    pub wrapper: Id,
    /// Whether the keys of the member change with it.
    pub with_keys: bool,
    /// When, on the wall clock.
    pub intended_at: UtcMillis,
}

/// A host of the household's own network that the instance admin lets the Core reach (D105, D133).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateDestinationRow {
    /// Its name.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The range its addresses must fall in, as `address/length`.
    pub range: String,
    /// When it was named, on the wall clock.
    pub named_at: UtcMillis,
}

/// The kill switch, while it holds (D218).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KillSwitchRow {
    /// Names the last time it was triggered, and no other.
    pub id: Id,
    /// When that was.
    pub triggered_at: UtcMillis,
}

/// The remote audit sink (D192), and how the sending to it goes. Whoever knows the path may be able to send there too,
/// so `Debug` does not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditSinkRow {
    /// The name of its server.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The path of its URL.
    pub path: String,
    /// When it was set, on the wall clock.
    pub set_at: UtcMillis,
    /// The last record it said it took, and when.
    pub taken: Option<(Id, UtcMillis)>,
    /// Since when it takes none.
    pub failing_since: Option<Moment>,
    /// Whether the adults were told of that.
    pub is_told: bool,
}

impl std::fmt::Debug for AuditSinkRow {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuditSinkRow")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("taken", &self.taken)
            .field("failing_since", &self.failing_since)
            .finish_non_exhaustive()
    }
}

/// The last push of an alert to a recipient that arrived, or may have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlertPushRow {
    /// When it ended, on the wall clock.
    pub pushed_at: UtcMillis,
    /// How many pushes in a row had no answer, up to this one; zero when it arrived.
    pub unanswered: u32,
}

/// A push that was begun, by which it can be [forgotten](CoreTables::forget_push).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PushTimeRow {
    /// Its id.
    pub id: PushId,
    /// Whether it told of an alert about security.
    pub is_security: bool,
    /// When it was begun, on the wall clock.
    pub pushed_at: UtcMillis,
}

/// What computes and checks the MAC of the rows that must agree, under a key this crate never holds.
pub trait RowSeal: Send {
    /// The stored form of the MAC of `rows`, whatever their order.
    fn seal(&self, rows: &[&[u8]]) -> Result<Vec<u8>>;

    /// Whether `stored` is the MAC of `rows`.
    fn verify(&self, stored: &[u8], rows: &[&[u8]]) -> Result<bool>;
}

/// An open `core.db`.
pub struct CoreStore {
    connection: Connection,
    seal: Box<dyn RowSeal>,
    settings: Settings,
}

impl core::fmt::Debug for CoreStore {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("CoreStore").finish_non_exhaustive()
    }
}

/// One row of `sqlite_master`: type, name, table name, SQL text.
pub(crate) type SchemaRow = (String, String, String, Option<String>);

pub(crate) fn schema_rows(connection: &Connection) -> Result<Vec<SchemaRow>> {
    let mut statement =
        connection.prepare("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY 1, 2")?;
    let rows = statement.query_map([], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub(crate) fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn connect(path: &Path, key: &dyn FileKeying, create: bool) -> Result<(Connection, Settings)> {
    handle::connect_path(path, key, Setup::Role(RoleKind::Write), create)
}

/// Creates `core.db` in `directory` under `key` and `seal`, for a household in `time_zone`, with
/// `wrapper_counter` as its copy of the `wrappers.db` counter, at the wall clock `now`, and opens it.
/// A human's step: refused beside a `core.db`, and beside the write-ahead log of one, whose pages
/// would be read into the new file.
///
/// The file is built under another name, synced, then renamed, so that its own name exists only once
/// it is complete; what a crash left under the other name is discarded.
pub fn create_core(
    directory: &Path,
    key: &dyn FileKeying,
    seal: Box<dyn RowSeal>,
    time_zone: &TimeZoneName,
    wrapper_counter: Option<u64>,
    now: UtcMillis,
) -> Result<CoreStore> {
    let wrapper_counter = wrapper_counter
        .map(|counter| signed(counter, malformed("wrapper_counter", "confirmed")))
        .transpose()?;
    let path = directory.join(CORE_FILE_NAME);
    for existing in [path.clone(), suffixed(&path, "-wal")] {
        if existing.try_exists()? {
            return Err(Error::AlreadyExists(existing));
        }
    }
    let staging = suffixed(&path, ".create");
    for suffix in ["", "-wal", "-shm"] {
        handle::remove_if_present(&suffixed(&staging, suffix))?;
    }
    let (connection, _) = connect(&staging, key, true)?;
    let built = handle::in_transaction(&connection, || {
        connection.execute_batch(SCHEMA)?;
        connection.execute(
            "INSERT INTO household (id, time_zone) VALUES (1, ?1)",
            [time_zone.as_str()],
        )?;
        connection.execute(
            "INSERT INTO clock (id, uptime, wall_seen) VALUES (1, 0, ?1)",
            [now.as_millis()],
        )?;
        connection.execute(
            "INSERT INTO wrapper_counter (id, confirmed) VALUES (1, ?1)",
            [wrapper_counter],
        )?;
        store_mac(&connection, &*seal, &authenticated_rows(&connection)?)
    });
    let closed = handle::checkpoint_and_close(connection);
    built.and(closed)?;
    std::fs::File::open(&staging)?.sync_all()?;
    std::fs::rename(&staging, &path)?;
    file::sync_parent(&path)?;
    open_core(directory, key, seal)
}

/// Opens `core.db` in `directory` under `key` and `seal`. A file it refuses loses nothing:
/// [`Error::CoreDbMissing`] when there is none, [`Error::WrongKey`] when the key does not open it or
/// its start is damaged, [`Error::CoreDbMixed`] when parts of it are of another moment than the rest,
/// [`Error::CoreDbSchemaVersion`] and [`Error::CoreDbSchemaChanged`] when it is not the file this version
/// makes.
pub fn open_core(
    directory: &Path,
    key: &dyn FileKeying,
    seal: Box<dyn RowSeal>,
) -> Result<CoreStore> {
    let path = directory.join(CORE_FILE_NAME);
    let length = match std::fs::metadata(&path) {
        Ok(metadata) => metadata.len(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::CoreDbMissing(path));
        }
        Err(error) => return Err(error.into()),
    };
    if length == 0 {
        // SQLite would take it for a new database, and write its first page.
        return Err(Error::CoreDbSchemaVersion { found: None });
    }
    let (connection, settings) = connect(&path, key, false)?;
    let version: Option<i64> = connection
        .query_row(
            "SELECT value FROM _meta WHERE key = ?1",
            [META_SCHEMA_VERSION],
            |row| row.get(0),
        )
        .optional()
        .or_else(|error| match Error::from(error) {
            error if error.is_environmental() => Err(error),
            _ => Ok(None),
        })?;
    if version != Some(CORE_DB_SCHEMA_VERSION) {
        return Err(Error::CoreDbSchemaVersion { found: version });
    }
    let expected = connection::open_in_memory()?;
    expected.execute_batch(SCHEMA)?;
    if schema_rows(&connection)? != schema_rows(&expected)? {
        return Err(Error::CoreDbSchemaChanged);
    }
    authorizer::install_direct(&connection, Policy::Write)?;
    let mut store = CoreStore {
        connection,
        seal,
        settings,
    };
    store.transaction(|_| Ok::<_, Error>(()))?;
    Ok(store)
}

/// Every row the MAC covers, each as its table and its columns, each part with its type and length, so
/// that no two rows have one encoding.
fn authenticated_rows(connection: &Connection) -> Result<Vec<Vec<u8>>> {
    let mut encoded = Vec::new();
    for (table, sql) in AUTHENTICATED {
        let mut statement = connection.prepare(sql)?;
        let columns = statement.column_count();
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let mut bytes = Vec::new();
            let mut part = |kind: u8, value: &[u8]| {
                bytes.push(kind);
                bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
                bytes.extend_from_slice(value);
            };
            part(0, table.as_bytes());
            for column in 0..columns {
                match row.get_ref(column)? {
                    ValueRef::Null => part(1, &[]),
                    ValueRef::Integer(value) => part(2, &value.to_be_bytes()),
                    ValueRef::Real(value) => part(3, &value.to_be_bytes()),
                    ValueRef::Text(value) => part(4, value),
                    ValueRef::Blob(value) => part(5, value),
                }
            }
            encoded.push(bytes);
        }
    }
    Ok(encoded)
}

fn slices(rows: &[Vec<u8>]) -> Vec<&[u8]> {
    rows.iter().map(Vec::as_slice).collect()
}

fn store_mac(connection: &Connection, seal: &dyn RowSeal, rows: &[Vec<u8>]) -> Result<()> {
    let mac = seal.seal(&slices(rows))?;
    connection.execute(
        "INSERT OR REPLACE INTO rows_mac (id, mac) VALUES (1, ?1)",
        [mac],
    )?;
    Ok(())
}

impl CoreStore {
    /// The settings read back at open.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// A number that is another once a row was written.
    pub fn changes(&self) -> u64 {
        self.connection.total_changes()
    }

    /// Runs `work` in one `BEGIN IMMEDIATE` transaction, committed when it returns `Ok` and rolled
    /// back otherwise, so that nothing it wrote stays. The rows that must agree are checked first, so
    /// that `work` decides nothing from a mixed file, and none is given a MAC.
    pub fn transaction<T, E: From<Error>>(
        &mut self,
        work: impl FnOnce(&CoreTables<'_>) -> core::result::Result<T, E>,
    ) -> core::result::Result<T, E> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(Error::from)?;
        let rows = authenticated_rows(&transaction)?;
        let mac: Option<Vec<u8>> = transaction
            .query_row("SELECT mac FROM rows_mac WHERE id = 1", [], |row| {
                row.get(0)
            })
            .optional()
            .map_err(Error::from)?;
        if !self.seal.verify(&mac.unwrap_or_default(), &slices(&rows))? {
            return Err(Error::CoreDbMixed.into());
        }
        let tables = CoreTables(transaction);
        let value = work(&tables)?;
        let written = authenticated_rows(&tables.0)?;
        if written != rows {
            store_mac(&tables.0, &*self.seal, &written)?;
        }
        tables.0.commit().map_err(Error::from)?;
        Ok(value)
    }

    /// Closes the file after a TRUNCATE checkpoint. The seal, and with it its key, goes first: there is
    /// no further transaction.
    pub fn close(self) -> Result<()> {
        let Self {
            connection, seal, ..
        } = self;
        drop(seal);
        handle::checkpoint_and_close(connection)
    }

    #[cfg(test)]
    pub(crate) fn raw(&self) -> &Connection {
        &self.connection
    }
}

const fn malformed(table: &'static str, column: &'static str) -> Error {
    Error::MalformedCoreRow { table, column }
}

/// The member of a closed set `text` names.
fn member_of<T: Copy>(
    all: &[T],
    name: impl Fn(T) -> &'static str,
    text: &str,
    otherwise: Error,
) -> Result<T> {
    all.iter()
        .copied()
        .find(|member| name(*member) == text)
        .ok_or(otherwise)
}

fn instant(millis: i64, otherwise: Error) -> Result<UtcMillis> {
    UtcMillis::from_millis(millis).map_err(|_| otherwise)
}

fn unsigned(value: i64, otherwise: Error) -> Result<u64> {
    u64::try_from(value).map_err(|_| otherwise)
}

fn signed(value: u64, otherwise: Error) -> Result<i64> {
    i64::try_from(value).map_err(|_| otherwise)
}

fn id_of(bytes: Vec<u8>, otherwise: impl Fn() -> Error) -> Result<Id> {
    let bytes: [u8; 16] = bytes.try_into().map_err(|_| otherwise())?;
    Id::from_bytes(bytes).map_err(|_| otherwise())
}

fn recipient_bytes(recipient: AlertRecipient) -> Vec<u8> {
    match recipient {
        AlertRecipient::InstanceAdmin => Vec::new(),
        AlertRecipient::Member(member) => member.to_bytes().to_vec(),
    }
}

fn recipient_of(bytes: Vec<u8>, otherwise: impl Fn() -> Error) -> Result<AlertRecipient> {
    if bytes.is_empty() {
        Ok(AlertRecipient::InstanceAdmin)
    } else {
        id_of(bytes, otherwise).map(AlertRecipient::Member)
    }
}

fn deadline_of(row: &Row<'_>) -> Result<DeadlineRow> {
    let column = |column| malformed("deadlines", column);
    let gained_by: Option<Vec<u8>> = row.get(6)?;
    let gained_by = gained_by.map(|member| id_of(member, || column("gained_by")));
    Ok(DeadlineRow {
        id: DeadlineId(row.get(0)?),
        deadline: NewDeadline {
            kind: member_of(
                DeadlineKind::ALL,
                DeadlineKind::as_str,
                &row.get::<_, String>(1)?,
                column("kind"),
            )?,
            subject: id_of(row.get(2)?, || column("subject"))?,
            duration: unsigned(row.get(3)?, column("duration"))?,
            wall_deadline: instant(row.get(4)?, column("wall_deadline"))?,
            uptime_start: unsigned(row.get(5)?, column("uptime_start"))?,
            gained_by: gained_by.transpose()?,
        },
        is_over: row.get(7)?,
    })
}

fn suspension_of(row: &Row<'_>) -> Result<SuspensionRow> {
    let column = |column| malformed("suspensions", column);
    let before: Option<i64> = row.get(3)?;
    let before = before.map(|before| instant(before, column("clock_before")));
    let moved = ClockMove {
        before: before.transpose()?,
        after: instant(row.get(4)?, column("clock_after"))?,
        is_measured: row.get(5)?,
    };
    let acknowledged = match (row.get(6)?, row.get(7)?) {
        (Some(at), Some(by)) => Some((
            instant(at, column("acknowledged_at"))?,
            match by {
                by if Vec::is_empty(&by) => Acknowledger::InstanceAdmin,
                adult => Acknowledger::Adult(id_of(adult, || column("acknowledged_by"))?),
            },
        )),
        _ => None,
    };
    Ok(SuspensionRow {
        id: SuspensionId(row.get(0)?),
        cause: member_of(
            SuspensionCause::ALL,
            SuspensionCause::as_str,
            &row.get::<_, String>(1)?,
            column("cause"),
        )?,
        suspended_at: instant(row.get(2)?, column("suspended_at"))?,
        moved,
        acknowledged,
    })
}

const ALERT_COLUMNS: &str =
    "id, audience, kind, parameters, is_security, raised_at, last_raised_at, times, over_at";

fn alert_of(row: &Row<'_>) -> Result<AlertRow> {
    let column = |column| malformed("alerts", column);
    let over_at: Option<i64> = row.get(8)?;
    Ok(AlertRow {
        id: AlertId(row.get(0)?),
        audience: member_of(
            AlertAudience::ALL,
            AlertAudience::as_str,
            &row.get::<_, String>(1)?,
            column("audience"),
        )?,
        kind: row.get(2)?,
        parameters: row.get(3)?,
        is_security: row.get(4)?,
        raised_at: instant(row.get(5)?, column("raised_at"))?,
        last_raised_at: instant(row.get(6)?, column("last_raised_at"))?,
        times: row.get(7)?,
        over_at: over_at
            .map(|over| instant(over, column("over_at")))
            .transpose()?,
        deliveries: Vec::new(),
    })
}

fn delivery_of(row: &Row<'_>) -> Result<AlertDeliveryRow> {
    let column = |column| malformed("alert_deliveries", column);
    Ok(AlertDeliveryRow {
        recipient: recipient_of(row.get(0)?, || column("recipient"))?,
        state: member_of(
            AlertDeliveryState::ALL,
            AlertDeliveryState::as_str,
            &row.get::<_, String>(1)?,
            column("state"),
        )?,
        attempts: row.get(2)?,
        told: row.get(3)?,
        changed_at: instant(row.get(4)?, column("changed_at"))?,
    })
}

/// The moment of the columns `wall` and `uptime`.
fn moment(wall: i64, uptime: i64, malformed: Error) -> Result<Moment> {
    match (UtcMillis::from_millis(wall), u64::try_from(uptime)) {
        (Ok(wall), Ok(uptime)) => Ok(Moment { wall, uptime }),
        _ => Err(malformed),
    }
}

fn passkey_of(row: &Row<'_>) -> Result<PasskeyRow> {
    let column = |column| malformed("passkeys", column);
    Ok(PasskeyRow {
        member: id_of(row.get(0)?, || column("member"))?,
        user_handle: row
            .get::<_, Vec<u8>>(1)?
            .try_into()
            .map_err(|_| column("user_handle"))?,
        credential_id: row.get(2)?,
        public_key: row.get(3)?,
        sign_count: row.get(4)?,
        backup_eligible: row.get(5)?,
        backed_up: row.get(6)?,
        registered_at: moment(row.get(7)?, row.get(8)?, column("registered_at"))?,
        signed_in_at: row
            .get::<_, Option<i64>>(9)?
            .map(|at| instant(at, column("signed_in_at")))
            .transpose()?,
    })
}

fn administrator_of(row: &Row<'_>) -> Result<AdministratorRow> {
    let column = |column| malformed("administrator", column);
    let at = |index, name| {
        let at: Option<i64> = row.get(index)?;
        at.map(|at| instant(at, column(name))).transpose()
    };
    let made = |index, name| {
        let made: Option<Vec<u8>> = row.get(index)?;
        Ok::<_, Error>(made.zip(at(index + 1, name)?))
    };
    Ok(AdministratorRow {
        member: id_of(row.get(0)?, || column("member"))?,
        made_at: instant(row.get(1)?, column("made_at"))?,
        recovery_code: made(2, "recovery_code_at")?,
        destination_at: at(4, "destination_at")?,
        backup_key: made(5, "backup_key_at")?,
        recovered_at: at(7, "recovered_at")?,
        replacing_at: at(8, "replacing_at")?,
        destination_again_at: at(9, "destination_again_at")?,
        check_passed_over_at: at(10, "check_passed_over_at")?,
        sign_in_due_at: at(11, "sign_in_due_at")?,
        sign_in_passed_over_at: at(12, "sign_in_passed_over_at")?,
        unchecked_member: row
            .get::<_, Option<Vec<u8>>>(13)?
            .map(|id| id_of(id, || column("unchecked_member")))
            .transpose()?,
    })
}

fn device_of(row: &Row<'_>) -> Result<DeviceRow> {
    let column = |column| malformed("devices", column);
    Ok(DeviceRow {
        id: id_of(row.get(0)?, || column("id"))?,
        member: id_of(row.get(1)?, || column("member"))?,
        public_key: row
            .get::<_, Vec<u8>>(2)?
            .try_into()
            .map_err(|_| column("public_key"))?,
        registered_at: instant(row.get(3)?, column("registered_at"))?,
        signed_in_at: row
            .get::<_, Option<i64>>(4)?
            .map(|at| instant(at, column("signed_in_at")))
            .transpose()?,
    })
}

/// The member in the first columns of a row of `table`: id, name, language and when they were enrolled.
fn household_member_of(row: &Row<'_>, table: &'static str) -> Result<MemberRow> {
    let column = |column| malformed(table, column);
    Ok(MemberRow {
        id: id_of(row.get(0)?, || column("id"))?,
        name: row.get(1)?,
        language: member_of(
            Language::ALL,
            Language::as_str,
            &row.get::<_, String>(2)?,
            column("language"),
        )?,
        enrolled_at: instant(row.get(3)?, column("enrolled_at"))?,
    })
}

fn enrollment_intent_of(row: &Row<'_>) -> Result<EnrollmentIntentRow> {
    let column = |column| malformed("enrollment_intent", column);
    let member = household_member_of(row, "enrollment_intent")?;
    let (id, at, language) = (member.id, member.enrolled_at, member.language);
    let passkey = PasskeyRow {
        member: id,
        user_handle: row
            .get::<_, Vec<u8>>(4)?
            .try_into()
            .map_err(|_| column("user_handle"))?,
        credential_id: row.get(5)?,
        public_key: row.get(6)?,
        sign_count: row.get(7)?,
        backup_eligible: row.get(8)?,
        backed_up: row.get(9)?,
        registered_at: moment(at.as_millis(), row.get(16)?, column("enrolled_uptime"))?,
        signed_in_at: None,
    };
    let device = DeviceRow {
        id: id_of(row.get(10)?, || column("device"))?,
        member: id,
        public_key: row
            .get::<_, Vec<u8>>(11)?
            .try_into()
            .map_err(|_| column("device_key"))?,
        registered_at: at,
        signed_in_at: None,
    };
    let destination = PushDestinationRow {
        recipient: AlertRecipient::Member(id),
        is_second: false,
        host: row.get(12)?,
        port: row.get(13)?,
        topic: row.get(14)?,
        token: row.get::<_, Option<String>>(15)?.map(WipedText::new),
        language,
        confirmed_at: at,
        failing_since: None,
    };
    Ok(EnrollmentIntentRow::new(
        member,
        passkey,
        device,
        destination,
        row.get(17)?,
    ))
}

fn addition_of(row: &Row<'_>) -> Result<AdditionRow> {
    let column = |column| malformed("additions", column);
    let refused_by: Option<Vec<u8>> = row.get(8)?;
    let refused_at: Option<i64> = row.get(9)?;
    let at = |wall: Option<i64>, uptime: Option<i64>, name| {
        let both = wall.zip(uptime);
        both.map(|(wall, uptime)| moment(wall, uptime, column(name)))
            .transpose()
    };
    Ok(AdditionRow {
        member: id_of(row.get(0)?, || column("member"))?,
        added_by: id_of(row.get(1)?, || column("added_by"))?,
        begun_at: instant(row.get(2)?, column("begun_at"))?,
        enrolled: at(row.get(3)?, row.get(4)?, "enrolled_at")?,
        waits_since: at(row.get(5)?, row.get(6)?, "waits_at")?,
        is_checked: row.get(7)?,
        refused: refused_by
            .zip(refused_at)
            .map(|(by, at)| {
                Ok::<_, Error>(Refused {
                    by: id_of(by, || column("refused_by"))?,
                    at: instant(at, column("refused_at"))?,
                })
            })
            .transpose()?,
    })
}

fn setup_choice_of(row: &Row<'_>) -> Result<SetupChoiceRow> {
    let column = |column| malformed("setup_choice", column);
    let confirmed_at: Option<i64> = row.get(2)?;
    Ok(SetupChoiceRow {
        name: InstanceName::new(&row.get::<_, String>(0)?).ok_or(column("name"))?,
        certificate_source: member_of(
            CertificateSource::ALL,
            CertificateSource::as_str,
            &row.get::<_, String>(1)?,
            column("certificate_source"),
        )?,
        confirmed_at: confirmed_at
            .map(|at| instant(at, column("confirmed_at")))
            .transpose()?,
    })
}

fn push_destination_of(row: &Row<'_>) -> Result<PushDestinationRow> {
    let column = |column| malformed("push_destinations", column);
    let failing_since: Option<i64> = row.get(8)?;
    let failing_uptime: Option<i64> = row.get(9)?;
    Ok(PushDestinationRow {
        recipient: recipient_of(row.get(0)?, || column("recipient"))?,
        is_second: row.get(1)?,
        host: row.get(2)?,
        port: row.get(3)?,
        topic: row.get(4)?,
        token: row.get::<_, Option<String>>(5)?.map(WipedText::new),
        language: member_of(
            Language::ALL,
            Language::as_str,
            &row.get::<_, String>(6)?,
            column("language"),
        )?,
        confirmed_at: instant(row.get(7)?, column("confirmed_at"))?,
        failing_since: failing_since
            .zip(failing_uptime)
            .map(|(wall, uptime)| moment(wall, uptime, column("failing_since")))
            .transpose()?,
    })
}

fn former_destination_of(row: &Row<'_>) -> Result<FormerDestinationRow> {
    let column = |column| malformed("former_destinations", column);
    Ok(FormerDestinationRow {
        id: FormerDestinationId(row.get(0)?),
        recipient: recipient_of(row.get(1)?, || column("recipient"))?,
        host: row.get(2)?,
        port: row.get(3)?,
        topic: row.get(4)?,
        token: row.get::<_, Option<String>>(5)?.map(WipedText::new),
        language: member_of(
            Language::ALL,
            Language::as_str,
            &row.get::<_, String>(6)?,
            column("language"),
        )?,
        replaced_at: moment(row.get(7)?, row.get(8)?, column("replaced_at"))?,
    })
}

fn passphrase_intent_of(row: &Row<'_>) -> Result<PassphraseIntentRow> {
    let column = |column| malformed("passphrase_intents", column);
    Ok(PassphraseIntentRow {
        member: id_of(row.get(0)?, || column("member"))?,
        wrapper: id_of(row.get(1)?, || column("wrapper"))?,
        with_keys: row.get(2)?,
        intended_at: instant(row.get(3)?, column("intended_at"))?,
    })
}

fn private_destination_of(row: &Row<'_>) -> Result<PrivateDestinationRow> {
    Ok(PrivateDestinationRow {
        host: row.get(0)?,
        port: row.get(1)?,
        range: row.get(2)?,
        named_at: instant(row.get(3)?, malformed("private_destinations", "named_at"))?,
    })
}

fn audit_sink_of(row: &Row<'_>) -> Result<AuditSinkRow> {
    let column = |column| malformed("audit_sink", column);
    let taken: Option<Vec<u8>> = row.get(4)?;
    let taken_at: Option<i64> = row.get(5)?;
    let taken_at = taken_at.map(|at| instant(at, column("taken_at")));
    let (failing_since, failing_uptime): (Option<i64>, Option<i64>) = (row.get(6)?, row.get(7)?);
    let taken = taken.map(|id| id_of(id, || column("taken"))).transpose()?;
    Ok(AuditSinkRow {
        host: row.get(0)?,
        port: row.get(1)?,
        path: row.get(2)?,
        set_at: instant(row.get(3)?, column("set_at"))?,
        taken: taken.zip(taken_at.transpose()?),
        failing_since: failing_since
            .zip(failing_uptime)
            .map(|(wall, uptime)| moment(wall, uptime, column("failing_since")))
            .transpose()?,
        is_told: row.get(8)?,
    })
}

impl AdministratorRow {
    /// The administrator `member`, who made themselves that at `made_at` and has done nothing else yet.
    pub const fn new(member: Id, made_at: UtcMillis) -> Self {
        Self {
            member,
            made_at,
            recovery_code: None,
            destination_at: None,
            backup_key: None,
            recovered_at: None,
            replacing_at: None,
            destination_again_at: None,
            check_passed_over_at: None,
            sign_in_due_at: None,
            sign_in_passed_over_at: None,
            unchecked_member: None,
        }
    }
}

/// The tables of `core.db` inside one transaction.
#[derive(Debug)]
pub struct CoreTables<'a>(Transaction<'a>);

impl CoreTables<'_> {
    fn rows<T>(
        &self,
        sql: &str,
        parameters: impl rusqlite::Params,
        read: impl Fn(&Row<'_>) -> Result<T>,
    ) -> Result<Vec<T>> {
        let mut statement = self.0.prepare(sql)?;
        let mut rows = statement.query(parameters)?;
        let mut found = Vec::new();
        while let Some(row) = rows.next()? {
            found.push(read(row)?);
        }
        Ok(found)
    }

    /// Runs `sql`; true when it changed a row.
    fn change(&self, sql: &str, parameters: impl rusqlite::Params) -> Result<bool> {
        Ok(self.0.execute(sql, parameters)? > 0)
    }

    /// Runs `sql` on the one row of an authenticated table it names. That row was found by a scan, so a
    /// statement that misses it was led by a page of another moment.
    fn change_one(&self, sql: &str, parameters: impl rusqlite::Params) -> Result<()> {
        match self.0.execute(sql, parameters)? {
            1 => Ok(()),
            _ => Err(Error::CoreDbMixed),
        }
    }

    /// The same on the `count` rows of it that a scan found.
    fn change_all(&self, sql: &str, parameters: impl rusqlite::Params, count: usize) -> Result<()> {
        let is_whole = self.0.execute(sql, parameters)? == count;
        is_whole.then_some(()).ok_or(Error::CoreDbMixed)
    }

    /// The household time zone.
    pub fn time_zone(&self) -> Result<TimeZoneName> {
        let name: Option<String> = self
            .0
            .query_row("SELECT time_zone FROM household WHERE id = 1", [], |row| {
                row.get(0)
            })
            .optional()?;
        name.and_then(|name| TimeZoneName::parse(&name).ok())
            .ok_or(malformed("household", "time_zone"))
    }

    /// Stores the household time zone.
    pub fn set_time_zone(&self, time_zone: &TimeZoneName) -> Result<()> {
        self.change(
            "UPDATE household SET time_zone = ?1 WHERE id = 1",
            [time_zone.as_str()],
        )
        .map(drop)
    }

    /// The name of the instance, once it has one.
    pub fn instance_name(&self) -> Result<Option<InstanceName>> {
        let names = self.rows("SELECT name FROM instance", [], |row| {
            InstanceName::new(&row.get::<_, String>(0)?).ok_or(malformed("instance", "name"))
        })?;
        Ok(names.into_iter().next())
    }

    /// Stores the name of the instance, in place of any other.
    pub fn set_instance_name(&self, name: &InstanceName) -> Result<()> {
        self.change(
            "INSERT OR REPLACE INTO instance (id, name) VALUES (1, ?1)",
            [name.as_str()],
        )
        .map(drop)
    }

    /// What was chosen for the instance in its setup.
    pub fn setup_choice(&self) -> Result<Option<SetupChoiceRow>> {
        let rows = self.rows(
            "SELECT name, certificate_source, confirmed_at FROM setup_choice",
            [],
            setup_choice_of,
        )?;
        Ok(rows.into_iter().next())
    }

    /// Stores a choice, not confirmed, in place of any other. The instance is named by none of it.
    pub fn set_setup_choice(&self, name: &InstanceName, source: CertificateSource) -> Result<()> {
        self.change(
            "INSERT OR REPLACE INTO setup_choice (id, name, certificate_source) VALUES (1, ?1, ?2)",
            [name.as_str(), source.as_str()],
        )
        .map(drop)
    }

    /// Confirms the choice at `at`, and gives the instance its name; fails when there is no choice.
    pub fn confirm_setup_choice(&self, at: UtcMillis) -> Result<()> {
        self.change_one(
            "UPDATE setup_choice SET confirmed_at = ?1",
            [at.as_millis()],
        )?;
        self.change_one(
            "INSERT OR REPLACE INTO instance (id, name) SELECT 1, name FROM setup_choice",
            [],
        )
    }

    /// Forgets the choice, and with it the name of the instance.
    pub fn forget_setup_choice(&self) -> Result<()> {
        self.change("DELETE FROM setup_choice", [])?;
        self.change("DELETE FROM instance", []).map(drop)
    }

    /// Whether the bootstrap of the instance ended.
    pub fn has_bootstrap_ended(&self) -> Result<bool> {
        let rows = self.rows("SELECT ended_at FROM bootstrap", [], |row| {
            instant(row.get(0)?, malformed("bootstrap", "ended_at"))
        })?;
        Ok(!rows.is_empty())
    }

    /// Ends the bootstrap of the instance, at `at`. Nothing takes that back, and one that ended stays as it did.
    pub fn end_bootstrap(&self, at: UtcMillis) -> Result<()> {
        self.change(
            "INSERT OR IGNORE INTO bootstrap (id, ended_at) VALUES (1, ?1)",
            [at.as_millis()],
        )
        .map(drop)
    }

    /// Every passkey, in the order they were registered.
    pub fn passkeys(&self) -> Result<Vec<PasskeyRow>> {
        self.rows(
            "SELECT member, user_handle, credential_id, public_key, sign_count, backup_eligible, backed_up, \
             registered_at, registered_uptime, signed_in_at FROM passkeys ORDER BY seq",
            [],
            passkey_of,
        )
    }

    /// Stores a passkey; false when one has its credential id, or its member is suspended.
    pub fn insert_passkey(&self, passkey: &PasskeyRow) -> Result<bool> {
        let is_same = |row: &PasskeyRow| row.credential_id == passkey.credential_id;
        if self.passkeys()?.iter().any(is_same) || self.is_suspended(passkey.member)? {
            return Ok(false);
        }
        self.change_one(
            "INSERT INTO passkeys (member, user_handle, credential_id, public_key, sign_count, backup_eligible, \
             backed_up, registered_at, registered_uptime, signed_in_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            rusqlite::params![
                passkey.member.to_bytes(),
                passkey.user_handle,
                passkey.credential_id,
                passkey.public_key,
                passkey.sign_count,
                passkey.backup_eligible,
                passkey.backed_up,
                passkey.registered_at.wall.as_millis(),
                signed(
                    passkey.registered_at.uptime,
                    malformed("passkeys", "registered_uptime")
                )?,
                passkey.signed_in_at.map(UtcMillis::as_millis),
            ],
        )?;
        Ok(true)
    }

    /// Removes the passkey of that credential id; false when none has it.
    pub fn remove_passkey(&self, credential_id: &[u8]) -> Result<bool> {
        let is_it = |row: &PasskeyRow| row.credential_id == credential_id;
        if !self.passkeys()?.iter().any(is_it) {
            return Ok(false);
        }
        self.change_one(
            "DELETE FROM passkeys WHERE credential_id = ?1",
            [credential_id],
        )?;
        Ok(true)
    }

    /// Stores that the passkey of that credential id opened a session at `at`; fails when none has it.
    pub fn passkey_signed_in(&self, credential_id: &[u8], at: UtcMillis) -> Result<()> {
        self.change_one(
            "UPDATE passkeys SET signed_in_at = ?2 WHERE credential_id = ?1",
            rusqlite::params![credential_id, at.as_millis()],
        )
    }

    /// Who administers the instance, once somebody does.
    pub fn administrator(&self) -> Result<Option<AdministratorRow>> {
        let rows = self.rows(
            "SELECT member, made_at, recovery_code, recovery_code_at, destination_at, backup_key, backup_key_at, \
             recovered_at, replacing_at, destination_again_at, check_passed_over_at, sign_in_due_at, sign_in_passed_over_at, \
             unchecked_member FROM administrator",
            [],
            administrator_of,
        )?;
        Ok(rows.into_iter().next())
    }

    /// Stores the hash of a recovery code of the administrator, made at `at`, in the place of the one before.
    pub fn set_recovery_code(&self, hash: &[u8], at: UtcMillis) -> Result<()> {
        self.change_one(
            "UPDATE administrator SET recovery_code = ?1, recovery_code_at = ?2, recovered_at = NULL, \
             replacing_at = NULL, check_passed_over_at = NULL, sign_in_due_at = NULL,
             sign_in_passed_over_at = NULL",
            rusqlite::params![hash, at.as_millis()],
        )
    }

    /// Stores that the recovery code there is was made at `at` without the passkey of the administrator having been
    /// checked. The next code takes it away.
    pub fn set_check_passed_over(&self, at: UtcMillis) -> Result<()> {
        self.change_one(
            "UPDATE administrator SET check_passed_over_at = ?1",
            rusqlite::params![at.as_millis()],
        )
    }

    /// Stores that the administrator is to sign in with their own browser, since the recovery code there is was made at `at`
    /// for their passkey alone.
    pub fn set_sign_in_due(&self, at: UtcMillis) -> Result<()> {
        self.change_one(
            "UPDATE administrator SET sign_in_due_at = ?1",
            rusqlite::params![at.as_millis()],
        )
    }

    /// Stores that nothing waits for that any more, and when root went on without it, if they did.
    pub fn end_sign_in_due(&self, passed_over_at: Option<UtcMillis>) -> Result<()> {
        self.change_one(
            "UPDATE administrator SET sign_in_due_at = NULL, sign_in_passed_over_at = ?1",
            rusqlite::params![passed_over_at.map(UtcMillis::as_millis)],
        )
    }

    /// Stores that root did not say yet who the first member `member` is, or that they did.
    pub fn set_unchecked_member(&self, member: Option<Id>) -> Result<()> {
        self.change_one(
            "UPDATE administrator SET unchecked_member = ?1",
            rusqlite::params![member.map(Id::to_bytes)],
        )
    }

    /// Stores that the administrator asked at `at` for another recovery code. The one they have is good until then.
    pub fn replace_recovery_code(&self, at: UtcMillis) -> Result<()> {
        self.change_one(
            "UPDATE administrator SET replacing_at = ?1",
            rusqlite::params![at.as_millis()],
        )
    }

    /// Has the administrator come back at `at` with `passkey` and `device`, which are theirs and take the place of every
    /// passkey and device they had. No alert counts as seen by them any more. Whatever else is stored of them stays, and a destination that they had is to be
    /// confirmed again. False, and nothing changes, when `passkey` or `device` is there already.
    pub fn recover_administrator(
        &self,
        passkey: &PasskeyRow,
        device: &DeviceRow,
        at: UtcMillis,
    ) -> Result<bool> {
        let member = passkey.member.to_bytes();
        let (passkeys, devices) = (self.passkeys()?, self.devices()?);
        let has_passkey = |row: &PasskeyRow| row.credential_id == passkey.credential_id;
        let has_device =
            |row: &DeviceRow| row.id == device.id || row.public_key == device.public_key;
        if passkeys.iter().any(has_passkey) || devices.iter().any(has_device) {
            return Ok(false);
        }
        let own = passkeys.iter().filter(|row| row.member == passkey.member);
        self.change_all(
            "DELETE FROM passkeys WHERE member = ?1",
            [member],
            own.count(),
        )?;
        let own = devices.iter().filter(|row| row.member == passkey.member);
        self.change_all(
            "DELETE FROM devices WHERE member = ?1",
            [member],
            own.count(),
        )?;
        self.insert_passkey(passkey)?;
        self.insert_device(device)?;
        // Somebody else may have had the account and have marked what tells of it.
        self.forget_alerts_seen(AlertRecipient::InstanceAdmin)?;
        self.change_one(
            "UPDATE administrator SET recovered_at = ?2, \
             destination_again_at = CASE WHEN destination_at IS NULL THEN NULL ELSE ?2 END WHERE member = ?1",
            rusqlite::params![member, at.as_millis()],
        )?;
        Ok(true)
    }

    /// Stores that the out-of-browser destination of the administrator was confirmed at `at`.
    pub fn set_destination_confirmed(&self, at: UtcMillis) -> Result<()> {
        self.change_one(
            "UPDATE administrator SET destination_at = ?1, destination_again_at = NULL",
            rusqlite::params![at.as_millis()],
        )
    }

    /// Stores the public key backups are made for, whose secret was made at `at`.
    pub fn set_backup_key(&self, public_key: &[u8], at: UtcMillis) -> Result<()> {
        self.change_one(
            "UPDATE administrator SET backup_key = ?1, backup_key_at = ?2",
            rusqlite::params![public_key, at.as_millis()],
        )
    }

    /// Stores who administers the instance, with nothing else of them; false when somebody does already.
    pub fn insert_administrator(&self, administrator: &AdministratorRow) -> Result<bool> {
        if self.administrator()?.is_some() {
            return Ok(false);
        }
        self.change_one(
            "INSERT INTO administrator (id, member, made_at) VALUES (1, ?1, ?2)",
            rusqlite::params![
                administrator.member.to_bytes(),
                administrator.made_at.as_millis()
            ],
        )?;
        Ok(true)
    }

    /// Every member of the household, in the order they were enrolled.
    pub fn members(&self) -> Result<Vec<MemberRow>> {
        self.rows(
            "SELECT id, name, language, enrolled_at FROM members ORDER BY seq",
            [],
            |row| household_member_of(row, "members"),
        )
    }

    /// Stores a member; false when one has that id.
    pub fn insert_member(&self, member: &MemberRow) -> Result<bool> {
        if self.members()?.iter().any(|row| row.id == member.id) {
            return Ok(false);
        }
        self.change_one(
            "INSERT INTO members (id, name, language, enrolled_at) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                member.id.to_bytes(),
                member.name,
                member.language.as_str(),
                member.enrolled_at.as_millis(),
            ],
        )?;
        Ok(true)
    }

    /// Stores the language that the member `id` chose; false when there is no such member.
    pub fn set_member_language(&self, id: Id, language: Language) -> Result<bool> {
        if !self.members()?.iter().any(|row| row.id == id) {
            return Ok(false);
        }
        self.change_one(
            "UPDATE members SET language = ?2 WHERE id = ?1",
            rusqlite::params![id.to_bytes(), language.as_str()],
        )?;
        Ok(true)
    }

    /// The passphrases that are about to take the place of others, in the order that was intended.
    pub fn passphrase_intents(&self) -> Result<Vec<PassphraseIntentRow>> {
        self.rows(
            "SELECT member, wrapper, with_keys, intended_at FROM passphrase_intents ORDER BY seq",
            [],
            passphrase_intent_of,
        )
    }

    /// Stores that a passphrase is about to change; false when one of its member is already.
    pub fn insert_passphrase_intent(&self, intent: &PassphraseIntentRow) -> Result<bool> {
        let is_theirs = |row: &PassphraseIntentRow| row.member == intent.member;
        if self.passphrase_intents()?.iter().any(is_theirs) {
            return Ok(false);
        }
        self.change_one(
            "INSERT INTO passphrase_intents (member, wrapper, with_keys, intended_at) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                intent.member.to_bytes(),
                intent.wrapper.to_bytes(),
                intent.with_keys,
                intent.intended_at.as_millis(),
            ],
        )?;
        Ok(true)
    }

    /// Forgets that the passphrase of `member` was about to change; fails when it was not.
    pub fn remove_passphrase_intent(&self, member: Id) -> Result<()> {
        self.change_one(
            "DELETE FROM passphrase_intents WHERE member = ?1",
            [member.to_bytes()],
        )
    }

    /// Whether `member` is suspended. Whatever lets a member in, or stores something that would, asks this in the
    /// transaction that does so: an answer from before it may be older than the suspension.
    pub fn is_suspended(&self, member: Id) -> Result<bool> {
        Ok(self.suspended_members()?.contains(&member))
    }

    /// Every member who is suspended, in the order they were.
    pub fn suspended_members(&self) -> Result<Vec<Id>> {
        self.rows(
            "SELECT member FROM suspended_members ORDER BY seq",
            [],
            |row| id_of(row.get(0)?, || malformed("suspended_members", "member")),
        )
    }

    /// Suspends `member` at `at`: their devices are gone, and nobody has to say any more whether they are who they
    /// should be. Their passkeys and all else that is stored of them stays. Whoever was added and has no key of the household
    /// is unchecked again, and the delay ends of them and of all whom the suspended one added. False, and nothing changes,
    /// when they are no member or are suspended already.
    pub fn suspend_member(&self, member: Id, at: UtcMillis) -> Result<bool> {
        let is_member = self.members()?.iter().any(|row| row.id == member);
        if !is_member || self.is_suspended(member)? {
            return Ok(false);
        }
        self.change_one(
            "INSERT INTO suspended_members (member, suspended_at) VALUES (?1, ?2)",
            rusqlite::params![member.to_bytes(), at.as_millis()],
        )?;
        let devices = self.devices()?;
        let own = devices.iter().filter(|row| row.member == member);
        self.change_all(
            "DELETE FROM devices WHERE member = ?1",
            [member.to_bytes()],
            own.count(),
        )?;
        let administrator = self.administrator()?;
        if administrator.is_some_and(|row| row.unchecked_member == Some(member)) {
            self.set_unchecked_member(None)?;
        }
        for row in self.additions()? {
            if row.enrolled.is_some() && (row.member == member || row.added_by == member) {
                let is_checked = row.is_checked && row.member != member;
                self.change_one(
                    "UPDATE additions SET is_checked = ?2, waits_at = NULL, waits_uptime = NULL WHERE member = ?1",
                    rusqlite::params![row.member.to_bytes(), is_checked],
                )?;
            }
        }
        Ok(true)
    }

    /// The kill switch, while it holds.
    pub fn kill_switch(&self) -> Result<Option<KillSwitchRow>> {
        let rows = self.rows("SELECT id, triggered_at FROM kill_switch", [], |row| {
            Ok(KillSwitchRow {
                id: id_of(row.get(0)?, || malformed("kill_switch", "id"))?,
                triggered_at: instant(row.get(1)?, malformed("kill_switch", "triggered_at"))?,
            })
        })?;
        Ok(rows.into_iter().next())
    }

    /// Has the kill switch hold, whether or not it did.
    pub fn set_kill_switch(&self, row: &KillSwitchRow) -> Result<()> {
        self.change_one(
            "INSERT OR REPLACE INTO kill_switch (one, id, triggered_at) VALUES (1, ?1, ?2)",
            rusqlite::params![row.id.to_bytes(), row.triggered_at.as_millis()],
        )
    }

    /// Lifts the kill switch, whether or not it held.
    pub fn lift_kill_switch(&self) -> Result<()> {
        self.0.execute("DELETE FROM kill_switch", [])?;
        Ok(())
    }

    /// The account that is to be stored once `wrappers.db` has its keys, if one is.
    pub fn enrollment_intent(&self) -> Result<Option<EnrollmentIntentRow>> {
        let rows = self.rows(
            "SELECT id, name, language, enrolled_at, user_handle, credential_id, public_key, sign_count, \
             backup_eligible, backed_up, device, device_key, host, port, topic, token, enrolled_uptime, \
             from_host FROM enrollment_intent",
            [],
            enrollment_intent_of,
        )?;
        Ok(rows.into_iter().next())
    }

    /// Stores the account that is to be stored; false when there is one already.
    pub fn insert_enrollment_intent(&self, intent: &EnrollmentIntentRow) -> Result<bool> {
        if self.enrollment_intent()?.is_some() {
            return Ok(false);
        }
        let EnrollmentIntentRow {
            member,
            passkey,
            device,
            destination,
            is_from_host,
        } = intent;
        self.change_one(
            "INSERT INTO enrollment_intent (one, id, name, language, enrolled_at, user_handle, credential_id, \
             public_key, sign_count, backup_eligible, backed_up, device, device_key, host, port, topic, token, \
             enrolled_uptime, from_host) \
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            rusqlite::params![
                member.id.to_bytes(),
                member.name,
                member.language.as_str(),
                member.enrolled_at.as_millis(),
                passkey.user_handle,
                passkey.credential_id,
                passkey.public_key,
                passkey.sign_count,
                passkey.backup_eligible,
                passkey.backed_up,
                device.id.to_bytes(),
                device.public_key,
                destination.host,
                destination.port,
                destination.topic,
                destination.token.as_deref(),
                signed(
                    passkey.registered_at.uptime,
                    malformed("enrollment_intent", "enrolled_uptime"),
                )?,
                is_from_host,
            ],
        )?;
        Ok(true)
    }

    /// Forgets the account that was to be stored; fails when there is none.
    pub fn remove_enrollment_intent(&self) -> Result<()> {
        self.change_one("DELETE FROM enrollment_intent WHERE one = 1", [])
    }

    /// Every member who is being added, in the order it was begun.
    pub fn additions(&self) -> Result<Vec<AdditionRow>> {
        self.rows(
            "SELECT member, added_by, begun_at, enrolled_at, enrolled_uptime, waits_at, waits_uptime, is_checked, \
             refused_by, refused_at \
             FROM additions ORDER BY seq",
            [],
            addition_of,
        )
    }

    /// Stores that `added_by` had the addition of `member` begun at `at`; false when that member is being added already.
    pub fn insert_addition(&self, member: Id, added_by: Id, at: UtcMillis) -> Result<bool> {
        if self.additions()?.iter().any(|row| row.member == member) {
            return Ok(false);
        }
        self.change_one(
            "INSERT INTO additions (member, added_by, begun_at, is_checked) VALUES (?1, ?2, ?3, 0)",
            rusqlite::params![member.to_bytes(), added_by.to_bytes(), at.as_millis()],
        )?;
        Ok(true)
    }

    /// Stores that `member`, who is being added, enrolled at `at`. They wait from `now` on, unless the one who added them was
    /// suspended meanwhile; fails when they are not being added, or enrolled already.
    pub fn set_addition_enrolled(&self, member: Id, at: Moment, now: Moment) -> Result<()> {
        let suspended = self.suspended_members()?;
        let additions = self.additions()?;
        let mut of_suspended = additions
            .iter()
            .filter(|row| suspended.contains(&row.added_by));
        let waits = (!of_suspended.any(|row| row.member == member)).then_some(now);
        let uptime = |at: Moment| signed(at.uptime, malformed("additions", "enrolled_uptime"));
        self.change_one(
            "UPDATE additions SET enrolled_at = ?2, enrolled_uptime = ?3, waits_at = ?4, waits_uptime = ?5
             WHERE member = ?1 AND enrolled_at IS NULL",
            rusqlite::params![
                member.to_bytes(),
                at.wall.as_millis(),
                uptime(at)?,
                waits.map(|now| now.wall.as_millis()),
                waits.map(uptime).transpose()?,
            ],
        )
    }

    /// Stores that root said that `member`, who enrolled, is the person who was named; fails when they did already.
    pub fn set_addition_checked(&self, member: Id) -> Result<()> {
        self.change_one(
            "UPDATE additions SET is_checked = 1 WHERE member = ?1 AND is_checked = 0",
            rusqlite::params![member.to_bytes()],
        )
    }

    /// Has `by` answer for the addition of `member`, who enrolled and whom nobody refused, and who waits since `at` now;
    /// fails otherwise.
    pub fn set_addition_adder(&self, member: Id, by: Id, at: Moment) -> Result<()> {
        self.change_one(
            "UPDATE additions SET added_by = ?2, waits_at = ?3, waits_uptime = ?4 \
             WHERE member = ?1 AND enrolled_at IS NOT NULL AND refused_at IS NULL",
            rusqlite::params![
                member.to_bytes(),
                by.to_bytes(),
                at.wall.as_millis(),
                signed(at.uptime, malformed("additions", "waits_uptime"))?,
            ],
        )
    }

    /// Stores that an adult refused `member`, who enrolled, and takes every way in from them: their passkeys, their
    /// devices, and where their notifications go. Their name stays with the addition until it is forgotten. Fails when they
    /// were refused already, or are not being added.
    pub fn refuse_addition(&self, member: Id, refused: Refused) -> Result<()> {
        self.change_one(
            "UPDATE additions SET refused_by = ?2, refused_at = ?3 \
             WHERE member = ?1 AND enrolled_at IS NOT NULL AND refused_at IS NULL",
            rusqlite::params![
                member.to_bytes(),
                refused.by.to_bytes(),
                refused.at.as_millis()
            ],
        )?;
        self.remove_ways_in(member)
    }

    /// Takes every passkey, device and destination of `member` away, the one they gave up for it too, and what waits for
    /// them: a delivery to somebody who has no destination is never done, and its alert would never make room.
    fn remove_ways_in(&self, member: Id) -> Result<()> {
        let passkeys = self.passkeys()?;
        let passkeys = passkeys.iter().filter(|row| row.member == member).count();
        self.change_all(
            "DELETE FROM passkeys WHERE member = ?1",
            [member.to_bytes()],
            passkeys,
        )?;
        let devices = self.devices()?;
        let devices = devices.iter().filter(|row| row.member == member).count();
        self.change_all(
            "DELETE FROM devices WHERE member = ?1",
            [member.to_bytes()],
            devices,
        )?;
        for is_second in [false, true] {
            self.remove_push_destination(AlertRecipient::Member(member), is_second)?;
        }
        let of_them = recipient_bytes(AlertRecipient::Member(member));
        for theirs in [
            "DELETE FROM former_destinations WHERE recipient = ?1",
            "DELETE FROM alerts_seen WHERE recipient = ?1",
            "DELETE FROM alerts_withheld WHERE recipient = ?1",
            "DELETE FROM passphrase_intents WHERE member = ?1",
        ] {
            self.change(theirs, [&of_them])?;
        }
        self.change(
            "DELETE FROM alert_deliveries WHERE recipient = ?1 AND state <> ?2",
            rusqlite::params![of_them, AlertDeliveryState::Delivered.as_str()],
        )
        .map(drop)
    }

    /// Forgets `member`, whom an adult refused, with their addition: their keys are gone. Fails when nobody refused them.
    pub fn remove_refused_member(&self, member: Id) -> Result<()> {
        self.change_one(
            "DELETE FROM additions WHERE member = ?1 AND refused_at IS NOT NULL",
            [member.to_bytes()],
        )?;
        // What was stored by a request that was under way as they were refused.
        self.remove_ways_in(member)?;
        self.remove_household_key_version(member)?;
        let is_suspended = self.is_suspended(member)?;
        self.change_all(
            "DELETE FROM suspended_members WHERE member = ?1",
            [member.to_bytes()],
            usize::from(is_suspended),
        )?;
        self.change_one("DELETE FROM members WHERE id = ?1", [member.to_bytes()])
    }

    /// Forgets the addition of `member`; fails when there is none.
    pub fn remove_addition(&self, member: Id) -> Result<()> {
        self.change_one(
            "DELETE FROM additions WHERE member = ?1",
            rusqlite::params![member.to_bytes()],
        )
    }

    /// Stores what an assertion says of the passkey of that credential id; fails when none has it.
    pub fn passkey_used(
        &self,
        credential_id: &[u8],
        sign_count: u32,
        backed_up: bool,
    ) -> Result<()> {
        self.change_one(
            "UPDATE passkeys SET sign_count = ?2, backed_up = ?3 WHERE credential_id = ?1",
            rusqlite::params![credential_id, sign_count, backed_up],
        )
    }

    /// Every device, in the order they were paired.
    pub fn devices(&self) -> Result<Vec<DeviceRow>> {
        self.rows(
            "SELECT id, member, public_key, registered_at, signed_in_at FROM devices ORDER BY seq",
            [],
            device_of,
        )
    }

    /// Stores a device; false when one has its id or its key, or its member is suspended.
    pub fn insert_device(&self, device: &DeviceRow) -> Result<bool> {
        let is_same = |row: &DeviceRow| row.id == device.id || row.public_key == device.public_key;
        if self.devices()?.iter().any(is_same) || self.is_suspended(device.member)? {
            return Ok(false);
        }
        self.change_one(
            "INSERT INTO devices (id, member, public_key, registered_at, signed_in_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                device.id.to_bytes(),
                device.member.to_bytes(),
                device.public_key,
                device.registered_at.as_millis(),
                device.signed_in_at.map(UtcMillis::as_millis),
            ],
        )?;
        Ok(true)
    }

    /// Stores that a session is opened on the device `id` at `at`. One that was removed meanwhile is passed over: its
    /// removal ends the login.
    pub fn device_signed_in(&self, id: Id, at: UtcMillis) -> Result<()> {
        if !self.devices()?.iter().any(|row| row.id == id) {
            return Ok(());
        }
        self.change_one(
            "UPDATE devices SET signed_in_at = ?2 WHERE id = ?1",
            rusqlite::params![id.to_bytes(), at.as_millis()],
        )
    }

    /// Removes the device `id`; false when there is none.
    pub fn remove_device(&self, id: Id) -> Result<bool> {
        if !self.devices()?.iter().any(|row| row.id == id) {
            return Ok(false);
        }
        self.change_one("DELETE FROM devices WHERE id = ?1", [id.to_bytes()])?;
        Ok(true)
    }

    /// The device that was paired from the host while nobody said yet that it is the one in front of its member, if there
    /// is one (Story 9.7).
    pub fn unchecked_devices(&self) -> Result<Vec<DeviceRow>> {
        self.rows(
            "SELECT id, member, public_key, registered_at, signed_in_at FROM devices WHERE unchecked = 1 ORDER BY seq",
            [],
            device_of,
        )
    }

    /// Stores that root did not say yet whose the device `id` is, or that they did.
    pub fn set_device_unchecked(&self, id: Id, is_unchecked: bool) -> Result<()> {
        self.change_one(
            "UPDATE devices SET unchecked = ?2 WHERE id = ?1",
            rusqlite::params![id.to_bytes(), is_unchecked],
        )
    }

    /// Every destination, in the order they were set.
    pub fn push_destinations(&self) -> Result<Vec<PushDestinationRow>> {
        self.rows(
            "SELECT recipient, place, host, port, topic, token, language, confirmed_at, failing_since, \
             failing_uptime FROM push_destinations ORDER BY seq",
            [],
            push_destination_of,
        )
    }

    /// Stores `destination` in place of the one its recipient has there.
    pub fn set_push_destination(&self, destination: &PushDestinationRow) -> Result<()> {
        self.remove_push_destination(destination.recipient, destination.is_second)?;
        self.change_one(
            "INSERT INTO push_destinations (recipient, place, host, port, topic, token, language, confirmed_at, \
             failing_since, failing_uptime) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            rusqlite::params![
                recipient_bytes(destination.recipient),
                destination.is_second,
                destination.host,
                destination.port,
                destination.topic,
                destination.token.as_deref(),
                destination.language.as_str(),
                destination.confirmed_at.as_millis(),
                destination.failing_since.map(|since| since.wall.as_millis()),
                destination
                    .failing_since
                    .map(|since| signed(
                        since.uptime,
                        malformed("push_destinations", "failing_uptime")
                    ))
                    .transpose()?,
            ],
        )
    }

    /// Removes a destination of `recipient`; false when there is none.
    pub fn remove_push_destination(
        &self,
        recipient: AlertRecipient,
        is_second: bool,
    ) -> Result<bool> {
        let is_it =
            |row: &PushDestinationRow| row.recipient == recipient && row.is_second == is_second;
        if !self.push_destinations()?.iter().any(is_it) {
            return Ok(false);
        }
        self.change_one(
            "DELETE FROM push_destinations WHERE recipient = ?1 AND place = ?2",
            rusqlite::params![recipient_bytes(recipient), is_second],
        )?;
        Ok(true)
    }

    /// The destinations that others took the place of and that are to be told of it, in that order.
    pub fn former_destinations(&self) -> Result<Vec<FormerDestinationRow>> {
        self.rows(
            "SELECT seq, recipient, host, port, topic, token, language, replaced_at, replaced_uptime \
             FROM former_destinations ORDER BY seq",
            [],
            former_destination_of,
        )
    }

    /// Stores that `destination`, whatever place it had, was replaced at `at` and is to be told.
    pub fn insert_former_destination(
        &self,
        destination: &PushDestinationRow,
        at: Moment,
    ) -> Result<()> {
        self.change_one(
            "INSERT INTO former_destinations (recipient, host, port, topic, token, language, replaced_at, \
             replaced_uptime) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                recipient_bytes(destination.recipient),
                destination.host,
                destination.port,
                destination.topic,
                destination.token.as_deref(),
                destination.language.as_str(),
                at.wall.as_millis(),
                signed(
                    at.uptime,
                    malformed("former_destinations", "replaced_uptime")
                )?,
            ],
        )
    }

    /// Forgets `former`; false when it is forgotten already. It is looked for whole: the id of one that is gone may be
    /// that of a later one.
    pub fn remove_former_destination(&self, former: &FormerDestinationRow) -> Result<bool> {
        if !self.former_destinations()?.contains(former) {
            return Ok(false);
        }
        self.change_one(
            "DELETE FROM former_destinations WHERE seq = ?1",
            [former.id.as_i64()],
        )?;
        Ok(true)
    }

    /// The account of the instance admin, once there is one.
    pub fn instance_admin(&self) -> Result<Option<Id>> {
        Ok(self.administrator()?.map(|admin| admin.member))
    }

    /// Every private destination, in the order they were named.
    pub fn private_destinations(&self) -> Result<Vec<PrivateDestinationRow>> {
        self.rows(
            "SELECT host, port, address_range, named_at FROM private_destinations ORDER BY seq",
            [],
            private_destination_of,
        )
    }

    /// Stores `destination` in place of the one of its host and port.
    pub fn set_private_destination(&self, destination: &PrivateDestinationRow) -> Result<()> {
        self.remove_private_destination(&destination.host, destination.port)?;
        self.change_one(
            "INSERT INTO private_destinations (host, port, address_range, named_at) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                destination.host,
                destination.port,
                destination.range,
                destination.named_at.as_millis(),
            ],
        )
    }

    /// Removes the private destination `host`, `port`; false when there is none.
    pub fn remove_private_destination(&self, host: &str, port: u16) -> Result<bool> {
        let is_it = |row: &PrivateDestinationRow| row.host == host && row.port == port;
        if !self.private_destinations()?.iter().any(is_it) {
            return Ok(false);
        }
        self.change_one(
            "DELETE FROM private_destinations WHERE host = ?1 AND port = ?2",
            rusqlite::params![host, port],
        )?;
        Ok(true)
    }

    /// The remote audit sink, once there is one.
    pub fn audit_sink(&self) -> Result<Option<AuditSinkRow>> {
        let rows = self.rows(
            "SELECT host, port, path, set_at, taken, taken_at, failing_since, failing_uptime, is_told FROM audit_sink",
            [],
            audit_sink_of,
        )?;
        Ok(rows.into_iter().next())
    }

    /// Stores `sink` in place of the one there is.
    pub fn set_audit_sink(&self, sink: &AuditSinkRow) -> Result<()> {
        self.change_one(
            "INSERT OR REPLACE INTO audit_sink
             (id, host, port, path, set_at, taken, taken_at, failing_since, failing_uptime, is_told)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            rusqlite::params![
                sink.host,
                sink.port,
                sink.path,
                sink.set_at.as_millis(),
                sink.taken.map(|(id, _)| id.to_bytes()),
                sink.taken.map(|(_, at)| at.as_millis()),
                sink.failing_since.map(|since| since.wall.as_millis()),
                sink.failing_since
                    .map(|since| signed(since.uptime, malformed("audit_sink", "failing_uptime")))
                    .transpose()?,
                sink.is_told,
            ],
        )
    }

    /// Removes the remote audit sink; false when there is none.
    pub fn remove_audit_sink(&self) -> Result<bool> {
        if self.audit_sink()?.is_none() {
            return Ok(false);
        }
        self.change_one("DELETE FROM audit_sink", [])?;
        Ok(true)
    }

    /// The last push of the alert `id` to `recipient` that arrived, or may have.
    pub fn alert_push(
        &self,
        id: AlertId,
        recipient: AlertRecipient,
    ) -> Result<Option<AlertPushRow>> {
        let pushed = self.rows(
            "SELECT pushed_at, unanswered FROM alert_pushes WHERE alert = ?1 AND recipient = ?2",
            rusqlite::params![id.0, recipient_bytes(recipient)],
            |row| {
                Ok(AlertPushRow {
                    pushed_at: instant(row.get(0)?, malformed("alert_pushes", "pushed_at"))?,
                    unanswered: row.get(1)?,
                })
            },
        )?;
        Ok(pushed.into_iter().next())
    }

    /// Stores a push of the alert `id` to `recipient`, in place of the last one.
    pub fn set_alert_push(
        &self,
        id: AlertId,
        recipient: AlertRecipient,
        push: AlertPushRow,
    ) -> Result<()> {
        self.change(
            "INSERT OR REPLACE INTO alert_pushes (alert, recipient, pushed_at, unanswered) \
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                id.0,
                recipient_bytes(recipient),
                push.pushed_at.as_millis(),
                push.unanswered
            ],
        )
        .map(drop)
    }

    /// Counts a push without an answer for each delivery that is being sent, as of when it began.
    pub fn count_unanswered_deliveries(&self) -> Result<()> {
        self.change(
            "INSERT INTO alert_pushes (alert, recipient, pushed_at, unanswered) \
             SELECT alert, recipient, changed_at, 1 FROM alert_deliveries WHERE state = ?1 \
             ON CONFLICT (alert, recipient) DO UPDATE SET \
             pushed_at = excluded.pushed_at, unanswered = min(unanswered + 1, ?2)",
            rusqlite::params![AlertDeliveryState::Sending.as_str(), u32::MAX],
        )
        .map(drop)
    }

    /// The pushes to `recipient` that are kept, in the order they were begun.
    pub fn pushes(&self, recipient: AlertRecipient) -> Result<Vec<PushTimeRow>> {
        self.rows(
            "SELECT seq, is_security, pushed_at FROM push_times WHERE recipient = ?1 ORDER BY seq",
            [recipient_bytes(recipient)],
            |row| {
                Ok(PushTimeRow {
                    id: PushId(row.get(0)?),
                    is_security: row.get(1)?,
                    pushed_at: instant(row.get(2)?, malformed("push_times", "pushed_at"))?,
                })
            },
        )
    }

    /// Stores that a push to `recipient` begins.
    pub fn begin_push(
        &self,
        recipient: AlertRecipient,
        is_security: bool,
        at: UtcMillis,
    ) -> Result<PushId> {
        self.change(
            "INSERT INTO push_times (recipient, is_security, pushed_at) VALUES (?1, ?2, ?3)",
            rusqlite::params![recipient_bytes(recipient), is_security, at.as_millis()],
        )?;
        Ok(PushId(self.0.last_insert_rowid()))
    }

    /// Forgets a push: it is too old to count, or nobody got it.
    pub fn forget_push(&self, id: PushId) -> Result<()> {
        self.change("DELETE FROM push_times WHERE seq = ?1", [id.0])
            .map(drop)
    }

    /// The value the runtime policy holds for `key`, if one was set.
    pub fn policy(&self, key: RuntimePolicyKey) -> Result<Option<u64>> {
        self.0
            .query_row(
                "SELECT value FROM runtime_policy WHERE key = ?1",
                [key.as_str()],
                |row| row.get(0),
            )
            .optional()?
            .map(|value| unsigned(value, malformed("runtime_policy", "value")))
            .transpose()
    }

    /// Sets the value of the runtime policy for `key`.
    pub fn set_policy(&self, key: RuntimePolicyKey, value: u64) -> Result<()> {
        let value = signed(value, malformed("runtime_policy", "value"))?;
        self.change(
            "INSERT OR REPLACE INTO runtime_policy (key, value) VALUES (?1, ?2)",
            rusqlite::params![key.as_str(), value],
        )
        .map(drop)
    }

    /// What was last saved of the clocks.
    pub fn clock(&self) -> Result<ClockRow> {
        let row: Option<(i64, i64)> = self
            .0
            .query_row(
                "SELECT uptime, wall_seen FROM clock WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (uptime, wall_seen) = row.ok_or(malformed("clock", "id"))?;
        Ok(ClockRow {
            uptime: unsigned(uptime, malformed("clock", "uptime"))?,
            wall_seen: instant(wall_seen, malformed("clock", "wall_seen"))?,
        })
    }

    /// `now`, with the uptime that was last saved: what the Core ran since is not in it.
    pub fn moment(&self, now: UtcMillis) -> Result<Moment> {
        let ClockRow { uptime, .. } = self.clock()?;
        Ok(Moment { wall: now, uptime })
    }

    /// Saves the clocks.
    pub fn set_clock(&self, clock: ClockRow) -> Result<()> {
        self.change_one(
            "UPDATE clock SET uptime = ?1, wall_seen = ?2 WHERE id = 1",
            [
                signed(clock.uptime, malformed("clock", "uptime"))?,
                clock.wall_seen.as_millis(),
            ],
        )
    }

    /// Every deadline, by id.
    pub fn deadlines(&self) -> Result<Vec<DeadlineRow>> {
        self.rows(
            "SELECT id, kind, subject, duration, wall_deadline, uptime_start, gained_by, is_over \
             FROM deadlines ORDER BY id",
            [],
            deadline_of,
        )
    }

    /// Stores `deadline`; `None` when one of its kind is stored for its subject.
    pub fn insert_deadline(&self, deadline: &NewDeadline) -> Result<Option<DeadlineId>> {
        let is_same = |row: &DeadlineRow| {
            (row.deadline.kind, row.deadline.subject) == (deadline.kind, deadline.subject)
        };
        if self.deadlines()?.iter().any(is_same) {
            return Ok(None);
        }
        self.change_one(
            "INSERT INTO deadlines (kind, subject, duration, wall_deadline, uptime_start, gained_by) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                deadline.kind.as_str(),
                deadline.subject.to_bytes(),
                signed(deadline.duration, malformed("deadlines", "duration"))?,
                deadline.wall_deadline.as_millis(),
                signed(
                    deadline.uptime_start,
                    malformed("deadlines", "uptime_start")
                )?,
                deadline.gained_by.map(|member| member.to_bytes()),
            ],
        )?;
        Ok(Some(DeadlineId(self.0.last_insert_rowid())))
    }

    /// Marks a deadline over; fails when none has this id.
    pub fn end_deadline(&self, id: DeadlineId) -> Result<()> {
        self.change_one("UPDATE deadlines SET is_over = 1 WHERE id = ?1", [id.0])
    }

    /// Moves the end of a deadline on the wall clock; fails when none has this id.
    pub fn move_deadline(&self, id: DeadlineId, wall_deadline: UtcMillis) -> Result<()> {
        self.change_one(
            "UPDATE deadlines SET wall_deadline = ?2 WHERE id = ?1",
            [id.0, wall_deadline.as_millis()],
        )
    }

    /// Removes a deadline; fails when none has this id.
    pub fn remove_deadline(&self, id: DeadlineId) -> Result<()> {
        self.change_one("DELETE FROM deadlines WHERE id = ?1", [id.0])
    }

    /// Every suspension, by id: at most one of them is not acknowledged.
    pub fn suspensions(&self) -> Result<Vec<SuspensionRow>> {
        self.rows(
            "SELECT id, cause, suspended_at, clock_before, clock_after, is_measured, acknowledged_at, \
             acknowledged_by FROM suspensions ORDER BY id",
            [],
            suspension_of,
        )
    }

    /// The suspension that lasts, if one does.
    pub fn open_suspension(&self) -> Result<Option<SuspensionRow>> {
        let every = self.suspensions()?;
        Ok(every.into_iter().find(|one| one.acknowledged.is_none()))
    }

    /// Records a suspension, from when the clock had `moved`; fails while one lasts.
    pub fn suspend(&self, cause: SuspensionCause, moved: ClockMove) -> Result<SuspensionId> {
        if self.open_suspension()?.is_some() {
            return Err(Error::AlreadySuspended);
        }
        self.change_one(
            "INSERT INTO suspensions (cause, suspended_at, clock_before, clock_after, is_measured) \
             VALUES (?1, ?3, ?2, ?3, ?4)",
            rusqlite::params![
                cause.as_str(),
                moved.before.map(UtcMillis::as_millis),
                moved.after.as_millis(),
                moved.is_measured,
            ],
        )?;
        Ok(SuspensionId(self.0.last_insert_rowid()))
    }

    /// Stores how the clock moved in all, once it did again during the suspension `id`; fails when there is none.
    pub fn clock_moved(&self, id: SuspensionId, moved: ClockMove) -> Result<()> {
        self.change_one(
            "UPDATE suspensions SET clock_before = ?2, clock_after = ?3, is_measured = ?4 WHERE id = ?1",
            rusqlite::params![
                id.0,
                moved.before.map(UtcMillis::as_millis),
                moved.after.as_millis(),
                moved.is_measured,
            ],
        )
    }

    /// Ends a suspension, acknowledged by `by`; false when it does not last.
    pub fn acknowledge(&self, id: SuspensionId, at: UtcMillis, by: Acknowledger) -> Result<bool> {
        if self.open_suspension()?.is_none_or(|open| open.id != id) {
            return Ok(false);
        }
        let by = match by {
            Acknowledger::Adult(adult) => adult.to_bytes().to_vec(),
            Acknowledger::InstanceAdmin => Vec::new(),
        };
        self.change_one(
            "UPDATE suspensions SET acknowledged_at = ?2, acknowledged_by = ?3 WHERE id = ?1",
            rusqlite::params![id.0, at.as_millis(), by],
        )?;
        Ok(true)
    }

    fn with_deliveries(&self, mut alerts: Vec<AlertRow>) -> Result<Vec<AlertRow>> {
        for alert in &mut alerts {
            alert.deliveries = self.rows(
                "SELECT recipient, state, attempts, told, changed_at FROM alert_deliveries \
                 WHERE alert = ?1 ORDER BY recipient",
                [alert.id.0],
                delivery_of,
            )?;
        }
        Ok(alerts)
    }

    /// Every alert of the queue, the oldest first.
    pub fn alerts(&self) -> Result<Vec<AlertRow>> {
        let alerts = self.rows(
            &format!("SELECT {ALERT_COLUMNS} FROM alerts ORDER BY id"),
            [],
            alert_of,
        )?;
        self.with_deliveries(alerts)
    }

    /// The alert `id`, if the queue holds it.
    pub fn alert(&self, id: AlertId) -> Result<Option<AlertRow>> {
        let alerts = self.rows(
            &format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE id = ?1"),
            [id.0],
            alert_of,
        )?;
        Ok(self.with_deliveries(alerts)?.pop())
    }

    /// The alert of the same audience, kind and cause as `alert`, if the queue holds it.
    pub fn alert_like(&self, alert: &NewAlert<'_>) -> Result<Option<AlertRow>> {
        let alerts = self.rows(
            &format!(
                "SELECT {ALERT_COLUMNS} FROM alerts \
                 WHERE cause = ?1 AND kind = ?2 AND audience = ?3"
            ),
            [alert.cause, alert.kind, alert.audience.as_str()],
            alert_of,
        )?;
        Ok(self.with_deliveries(alerts)?.pop())
    }

    /// The alert that was raised last the longest ago among those every recipient has. One about security is only given
    /// when there is no other, and once its recipients marked it as seen since it was last raised: each of them who can
    /// come in, and one of them at least, so that a suspension does not let it go unseen. Who has no account any more, or
    /// is not admitted to the household yet, counts for nothing here, nor does one from whom the alert is withheld: they
    /// cannot mark what they are not shown.
    pub fn oldest_delivered_alert(&self) -> Result<Option<AlertId>> {
        const RECIPIENT: &str = "SELECT 1 FROM alert_deliveries AS sent WHERE sent.alert = alerts.id \
             AND (length(sent.recipient) = 0 OR sent.recipient IN (SELECT id FROM members)) \
             AND sent.recipient NOT IN (SELECT member FROM additions) \
             AND NOT EXISTS (SELECT 1 FROM alerts_withheld AS hidden WHERE hidden.alert = sent.alert \
                 AND hidden.recipient = sent.recipient AND hidden.times >= alerts.times)";
        const SAW_IT: &str = "EXISTS (SELECT 1 FROM alerts_seen AS seen \
             WHERE seen.alert = sent.alert AND seen.recipient = sent.recipient AND seen.times >= alerts.times)";
        self.oldest_alert(
            &format!(
                "SELECT id, times FROM alerts \
                 WHERE id IN (SELECT alert FROM alert_deliveries) \
                 AND id NOT IN (SELECT alert FROM alert_deliveries WHERE state <> ?1) \
                 AND (is_security = 0 OR NOT EXISTS ({RECIPIENT}) OR ( \
                     EXISTS ({RECIPIENT} AND {SAW_IT}) \
                     AND NOT EXISTS ({RECIPIENT} AND NOT {SAW_IT} \
                         AND sent.recipient NOT IN (SELECT member FROM suspended_members)))) \
                 ORDER BY is_security, last_raised_at, id LIMIT 1"
            ),
            [AlertDeliveryState::Delivered.as_str()],
        )
        .map(|oldest| oldest.map(|(id, _)| id))
    }

    /// The alert that was raised last the longest ago among those not about security, with how many
    /// times it was raised.
    pub fn oldest_ordinary_alert(&self) -> Result<Option<(AlertId, u32)>> {
        self.oldest_alert(
            "SELECT id, times FROM alerts WHERE is_security = 0 \
             ORDER BY last_raised_at, id LIMIT 1",
            [],
        )
    }

    fn oldest_alert(
        &self,
        sql: &str,
        parameters: impl rusqlite::Params,
    ) -> Result<Option<(AlertId, u32)>> {
        Ok(self
            .0
            .query_row(sql, parameters, |row| {
                Ok((AlertId(row.get(0)?), row.get(1)?))
            })
            .optional()?)
    }

    /// How many alerts the queue holds.
    pub fn alert_count(&self) -> Result<u64> {
        let count = self
            .0
            .query_row("SELECT count(*) FROM alerts", [], |row| row.get(0))?;
        unsigned(count, malformed("alerts", "id"))
    }

    /// Adds `alert` to the queue, raised `times` times up to `at`; fails when the queue holds one like it.
    pub fn insert_alert(&self, alert: &NewAlert<'_>, times: u32, at: UtcMillis) -> Result<AlertId> {
        self.change(
            "INSERT INTO alerts \
             (audience, kind, parameters, cause, is_security, raised_at, last_raised_at, times) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7)",
            rusqlite::params![
                alert.audience.as_str(),
                alert.kind,
                alert.parameters,
                alert.cause,
                alert.is_security,
                at.as_millis(),
                times
            ],
        )?;
        Ok(AlertId(self.0.last_insert_rowid()))
    }

    /// Counts the alert `id` `times` times more, raised again up to `at` with `parameters`. The count
    /// stays at the most it can hold.
    pub fn repeat_alert(
        &self,
        id: AlertId,
        parameters: &str,
        times: u32,
        at: UtcMillis,
    ) -> Result<()> {
        self.change(
            "UPDATE alerts SET times = min(times + ?4, ?5), last_raised_at = ?2, parameters = ?3, \
             over_at = NULL WHERE id = ?1",
            rusqlite::params![id.0, at.as_millis(), parameters, times, u32::MAX],
        )
        .map(drop)
    }

    /// Removes the deliveries of the alert `id`, which is to be addressed again.
    pub fn remove_deliveries(&self, id: AlertId) -> Result<()> {
        self.change("DELETE FROM alert_deliveries WHERE alert = ?1", [id.0])
            .map(drop)
    }

    /// Removes the delivery of the alert `id` to `recipient`.
    pub fn remove_delivery(&self, id: AlertId, recipient: AlertRecipient) -> Result<()> {
        self.change(
            "DELETE FROM alert_deliveries WHERE alert = ?1 AND recipient = ?2",
            rusqlite::params![id.0, recipient_bytes(recipient)],
        )
        .map(drop)
    }

    /// What the alert `id` is about is over at `at`, unless it is so already.
    pub fn end_alert(&self, id: AlertId, at: UtcMillis) -> Result<()> {
        self.change(
            "UPDATE alerts SET over_at = ?2 WHERE id = ?1 AND over_at IS NULL",
            rusqlite::params![id.0, at.as_millis()],
        )
        .map(drop)
    }

    /// The alerts `recipient` marked as seen, each with how many times it had been raised then.
    pub fn alerts_seen(&self, recipient: AlertRecipient) -> Result<Vec<(AlertId, u32)>> {
        self.rows(
            "SELECT alert, times FROM alerts_seen WHERE recipient = ?1 ORDER BY alert",
            [recipient_bytes(recipient)],
            |row| Ok((AlertId(row.get(0)?), row.get(1)?)),
        )
    }

    /// Stores that `recipient` saw the alert `id` when it had been raised `times` times, or more if that is stored.
    pub fn set_alert_seen(&self, id: AlertId, recipient: AlertRecipient, times: u32) -> Result<()> {
        self.change(
            "INSERT INTO alerts_seen (alert, recipient, times) VALUES (?1, ?2, ?3) \
             ON CONFLICT (alert, recipient) DO UPDATE SET times = max(times, excluded.times)",
            rusqlite::params![id.0, recipient_bytes(recipient), times],
        )
        .map(drop)
    }

    /// Forgets what `recipient` marked as seen: somebody else may have done it in their name.
    pub fn forget_alerts_seen(&self, recipient: AlertRecipient) -> Result<()> {
        self.change(
            "DELETE FROM alerts_seen WHERE recipient = ?1",
            [recipient_bytes(recipient)],
        )
        .map(drop)
    }

    /// The alerts that `recipient` is not shown, each with how many times it had been raised then.
    pub fn alerts_withheld(&self, recipient: AlertRecipient) -> Result<Vec<(AlertId, u32)>> {
        self.rows(
            "SELECT alert, times FROM alerts_withheld WHERE recipient = ?1 ORDER BY alert",
            [recipient_bytes(recipient)],
            |row| Ok((AlertId(row.get(0)?), row.get(1)?)),
        )
    }

    /// Stores that `member` is not shown the alert `id` as it is, raised `times` times.
    pub fn withhold_alert(&self, id: AlertId, member: Id, times: u32) -> Result<()> {
        self.change(
            "INSERT INTO alerts_withheld (alert, recipient, times) VALUES (?1, ?2, ?3) \
             ON CONFLICT (alert, recipient) DO UPDATE SET times = max(times, excluded.times)",
            rusqlite::params![id.0, member.to_bytes(), times],
        )
        .map(drop)
    }

    /// Numbers of which one is another once an alert was added, raised again, over, addressed or marked as seen, or once
    /// others are told of some: somebody has their first passkey, is suspended or no more, or is added or admitted.
    pub fn alerts_mark(&self) -> Result<[i64; 8]> {
        Ok(self.0.query_row(
            "SELECT (SELECT coalesce(max(id), 0) FROM alerts), \
             (SELECT coalesce(sum(times), 0) FROM alerts), \
             (SELECT count(over_at) FROM alerts), \
             (SELECT coalesce(sum(times), 0) FROM alerts_seen), \
             (SELECT count(DISTINCT member) FROM passkeys), \
             (SELECT count(*) FROM alert_deliveries), \
             (SELECT count(*) FROM suspended_members), \
             (SELECT count(*) FROM additions)",
            [],
            |row| {
                Ok([
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ])
            },
        )?)
    }

    /// Removes an alert, its deliveries and who saw it.
    pub fn remove_alert(&self, id: AlertId) -> Result<()> {
        self.remove_deliveries(id)?;
        self.change("DELETE FROM alerts_seen WHERE alert = ?1", [id.0])?;
        self.change("DELETE FROM alerts_withheld WHERE alert = ?1", [id.0])?;
        self.change("DELETE FROM alert_pushes WHERE alert = ?1", [id.0])?;
        self.change("DELETE FROM alerts WHERE id = ?1", [id.0])
            .map(drop)
    }

    /// Writes the delivery of the alert `id` to its recipient, in place of the one stored.
    pub fn put_delivery(&self, id: AlertId, delivery: &AlertDeliveryRow) -> Result<()> {
        self.change(
            "INSERT OR REPLACE INTO alert_deliveries \
             (alert, recipient, state, attempts, told, changed_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                id.0,
                recipient_bytes(delivery.recipient),
                delivery.state.as_str(),
                delivery.attempts,
                delivery.told,
                delivery.changed_at.as_millis()
            ],
        )
        .map(drop)
    }

    /// Moves every delivery in the state `from` to `to`; returns how many there were.
    pub fn move_deliveries(
        &self,
        from: AlertDeliveryState,
        to: AlertDeliveryState,
        at: UtcMillis,
    ) -> Result<usize> {
        Ok(self.0.execute(
            "UPDATE alert_deliveries SET state = ?2, changed_at = ?3 WHERE state = ?1",
            rusqlite::params![from.as_str(), to.as_str(), at.as_millis()],
        )?)
    }

    /// The copy of the `wrappers.db` counter.
    pub fn wrapper_counter(&self) -> Result<WrapperCounterRow> {
        let row: Option<(Option<i64>, Option<i64>)> = self
            .0
            .query_row(
                "SELECT confirmed, intended FROM wrapper_counter WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (confirmed, intended) = row.ok_or(malformed("wrapper_counter", "id"))?;
        let read = |value: Option<i64>, column| {
            value
                .map(|value| unsigned(value, malformed("wrapper_counter", column)))
                .transpose()
        };
        Ok(WrapperCounterRow {
            confirmed: read(confirmed, "confirmed")?,
            intended: read(intended, "intended")?,
        })
    }

    /// Stores the copy of the `wrappers.db` counter.
    pub fn set_wrapper_counter(&self, counter: WrapperCounterRow) -> Result<()> {
        let stored = |value: Option<u64>, column| {
            value
                .map(|value| signed(value, malformed("wrapper_counter", column)))
                .transpose()
        };
        self.change_one(
            "UPDATE wrapper_counter SET confirmed = ?1, intended = ?2 WHERE id = 1",
            [
                stored(counter.confirmed, "confirmed")?,
                stored(counter.intended, "intended")?,
            ],
        )
    }

    /// Notes that a comparison of the counter found `finding`, a word of the Core's, at `found_at`. The last time of each
    /// is kept.
    pub fn set_counter_finding(&self, finding: &str, found_at: UtcMillis) -> Result<()> {
        self.change_one(
            "INSERT OR REPLACE INTO counter_findings (finding, found_at) VALUES (?1, ?2)",
            rusqlite::params![finding, found_at.as_millis()],
        )
    }

    /// What such comparisons found, each with the last time.
    pub fn counter_findings(&self) -> Result<Vec<(String, UtcMillis)>> {
        self.rows(
            "SELECT finding, found_at FROM counter_findings ORDER BY finding",
            [],
            |row| {
                let found_at = instant(row.get(1)?, malformed("counter_findings", "found_at"))?;
                Ok((row.get(0)?, found_at))
            },
        )
    }

    /// The household key version `member` last confirmed; `None` when none was stored.
    pub fn household_key_version(&self, member: Id) -> Result<Option<u32>> {
        let every = self.rows(
            "SELECT member, confirmed FROM household_key_versions",
            [],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
        )?;
        every
            .into_iter()
            .find(|(stored, _)| *stored == member.to_bytes())
            .map(|(_, version)| {
                u32::try_from(version).map_err(|_| malformed("household_key_versions", "confirmed"))
            })
            .transpose()
    }

    /// Stores `version` as the household key version of `member`, in place of any other.
    pub fn replace_household_key_version(&self, member: Id, version: u32) -> Result<()> {
        self.change(
            "INSERT OR REPLACE INTO household_key_versions (member, confirmed) VALUES (?1, ?2)",
            rusqlite::params![member.to_bytes(), version],
        )
        .map(drop)
    }

    /// Forgets the household key version of `member`, who was never given that key; fails when none is stored.
    pub fn remove_household_key_version(&self, member: Id) -> Result<()> {
        self.change_one(
            "DELETE FROM household_key_versions WHERE member = ?1",
            [member.to_bytes()],
        )
    }

    /// Stores that `member` confirmed the household key version `version`, unless a later one is
    /// stored: it is never lowered.
    pub fn raise_household_key_version(&self, member: Id, version: u32) -> Result<()> {
        self.change(
            "INSERT INTO household_key_versions (member, confirmed) VALUES (?1, ?2)
             ON CONFLICT (member) DO UPDATE SET confirmed = max(confirmed, excluded.confirmed)",
            rusqlite::params![member.to_bytes(), version],
        )
        .map(drop)
    }

    /// Stores the audit entry `entry`, whose id is `id`, of a change this transaction makes: it is removed
    /// once the audit writer acknowledged it.
    pub fn append_audit_entry(&self, id: Id, entry: &[u8]) -> Result<()> {
        self.change(
            "INSERT INTO audit_entries (id, entry) VALUES (?1, ?2)",
            rusqlite::params![id.to_bytes(), entry],
        )
        .map(drop)
    }

    /// The audit entries that wait for their acknowledgement, the oldest first, each with its id.
    pub fn audit_entries(&self) -> Result<Vec<(Id, Vec<u8>)>> {
        self.rows(
            "SELECT id, entry FROM audit_entries ORDER BY seq",
            [],
            |row| {
                let id = id_of(row.get(0)?, || malformed("audit_entries", "id"))?;
                Ok((id, row.get(1)?))
            },
        )
    }

    /// Removes the audit entry `id`, which the audit writer acknowledged. One that is gone is none.
    pub fn remove_audit_entry(&self, id: Id) -> Result<()> {
        self.change("DELETE FROM audit_entries WHERE id = ?1", [id.to_bytes()])
            .map(drop)
    }

    /// Stores `log` as the id of the audit log that acknowledges entries, and gives the one before. Of another
    /// one than before no place is known.
    pub fn replace_audit_log(&self, log: Id) -> Result<Option<Id>> {
        let before = self
            .rows("SELECT log FROM audit_log", [], |row| {
                id_of(row.get(0)?, || malformed("audit_log", "log"))
            })?
            .pop();
        if before != Some(log) {
            self.change(
                "INSERT OR REPLACE INTO audit_log (id, log) VALUES (1, ?1)",
                [log.to_bytes()],
            )?;
        }
        Ok(before)
    }

    /// The audit log that acknowledges entries and the last place known of it; `None` when none is.
    pub fn audit_end(&self) -> Result<Option<(Id, AuditHead)>> {
        let column = |column| malformed("audit_log", column);
        let mut found = self.rows(
            "SELECT log, sequence, hash FROM audit_log WHERE sequence IS NOT NULL",
            [],
            |row| {
                let place = AuditHead {
                    sequence: unsigned(row.get(1)?, column("sequence"))?,
                    hash: row.get(2)?,
                };
                Ok((id_of(row.get(0)?, || column("log"))?, place))
            },
        )?;
        Ok(found.pop())
    }

    /// Stores `end` as the last place known of `log`, wherever the one before was. Nothing changes when another
    /// log acknowledges entries.
    pub fn set_audit_end(&self, log: Id, end: &AuditHead) -> Result<()> {
        self.write_audit_end(log, end, None)
    }

    /// As [`set_audit_end`](Self::set_audit_end), when `end` is after the last place known: an entry sent again
    /// is acknowledged at the place it has.
    pub fn advance_audit_end(&self, log: Id, end: &AuditHead) -> Result<()> {
        let sequence = signed(end.sequence, malformed("audit_log", "sequence"))?;
        self.write_audit_end(log, end, Some(sequence))
    }

    /// Stores `end`, when the last place known of `log` is before `before` if there is one.
    fn write_audit_end(&self, log: Id, end: &AuditHead, before: Option<i64>) -> Result<()> {
        let sequence = signed(end.sequence, malformed("audit_log", "sequence"))?;
        self.change(
            "UPDATE audit_log SET sequence = ?2, hash = ?3
             WHERE log = ?1 AND (sequence IS NULL OR ?4 IS NULL OR sequence < ?4)",
            rusqlite::params![log.to_bytes(), sequence, end.hash, before],
        )
        .map(drop)
    }

    /// What is known of the audit spool; `None` when there never was one.
    pub fn audit_spool(&self) -> Result<Option<AuditSpoolRow>> {
        let column = |column| malformed("audit_spool", column);
        let read = |row: &Row<'_>| {
            let spool: Vec<u8> = row.get(0)?;
            Ok(AuditSpoolRow {
                spool: spool.try_into().map_err(|_| column("spool"))?,
                slots: row.get(1)?,
                first: unsigned(row.get(2)?, column("first"))?,
                next: unsigned(row.get(3)?, column("next"))?,
            })
        };
        let sql = "SELECT spool, slots, first, next FROM audit_spool";
        Ok(self.rows(sql, [], read)?.pop())
    }

    /// Stores what is known of the audit spool.
    pub fn set_audit_spool(&self, row: AuditSpoolRow) -> Result<()> {
        let column = |column| malformed("audit_spool", column);
        self.change_one(
            "INSERT OR REPLACE INTO audit_spool (id, spool, slots, first, next) \
             VALUES (1, ?1, ?2, ?3, ?4)",
            rusqlite::params![
                row.spool,
                row.slots,
                signed(row.first, column("first"))?,
                signed(row.next, column("next"))?
            ],
        )
    }

    /// The losses of the audit log that nobody acknowledged, one row for each kind: lost ends first.
    pub fn audit_losses(&self) -> Result<Vec<AuditLossRow>> {
        let column = |column| malformed("audit_loss", column);
        self.rows(
            "SELECT mark, is_replaced, entries_before, entries_now, times, first_seen_at, last_seen_at,
                    told_at, told_uptime, told_times
             FROM audit_loss ORDER BY is_replaced",
            [],
            |row| {
                Ok(AuditLossRow {
                    mark: unsigned(row.get(0)?, column("mark"))?,
                    is_replaced: row.get(1)?,
                    entries_before: row
                        .get::<_, Option<i64>>(2)?
                        .map(|count| unsigned(count, column("entries_before")))
                        .transpose()?,
                    entries_now: unsigned(row.get(3)?, column("entries_now"))?,
                    times: row.get(4)?,
                    first_seen_at: instant(row.get(5)?, column("first_seen_at"))?,
                    last_seen_at: instant(row.get(6)?, column("last_seen_at"))?,
                    told: moment(row.get(7)?, row.get(8)?, column("told_at"))?,
                    told_times: row.get(9)?,
                })
            },
        )
    }

    /// Stores `loss` in the place of the one of its kind, if any.
    pub fn set_audit_loss(&self, loss: &AuditLossRow) -> Result<()> {
        let column = |column| malformed("audit_loss", column);
        self.change_one(
            "INSERT OR REPLACE INTO audit_loss
             (mark, is_replaced, entries_before, entries_now, times, first_seen_at, last_seen_at, told_at,
              told_uptime, told_times)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            rusqlite::params![
                signed(loss.mark, column("mark"))?,
                loss.is_replaced,
                loss.entries_before
                    .map(|count| signed(count, column("entries_before")))
                    .transpose()?,
                signed(loss.entries_now, column("entries_now"))?,
                loss.times,
                loss.first_seen_at.as_millis(),
                loss.last_seen_at.as_millis(),
                loss.told.wall.as_millis(),
                signed(loss.told.uptime, column("told_uptime"))?,
                loss.told_times,
            ],
        )
    }

    /// Removes the loss there is of a kind, which was acknowledged.
    pub fn remove_audit_loss(&self, is_replaced: bool) -> Result<()> {
        self.change_one(
            "DELETE FROM audit_loss WHERE is_replaced = ?1",
            [is_replaced],
        )
    }

    /// Stores `check` in the place of the last one.
    pub fn set_audit_check(&self, check: &AuditCheckRow) -> Result<()> {
        let (sequence, log, hash, flaw) = match &check.result {
            AuditCheckResult::Whole {
                log,
                sequence,
                hash,
            } => (*sequence, Some(log.to_bytes()), Some(hash), None),
            AuditCheckResult::Broken { sequence, flaw } => {
                (*sequence, None, None, Some(flaw.as_str()))
            }
        };
        let sequence = signed(sequence, malformed("audit_check", "sequence"))?;
        self.change(
            "INSERT OR REPLACE INTO audit_check (id, checked_at, sequence, log, hash, flaw)
             VALUES (1, ?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![check.checked_at.as_millis(), sequence, log, hash, flaw],
        )
        .map(drop)
    }

    /// What the last check of the audit chain found; `None` when there was none.
    pub fn audit_check(&self) -> Result<Option<AuditCheckRow>> {
        let column = |column| malformed("audit_check", column);
        let mut found = self.rows(
            "SELECT checked_at, sequence, log, hash, flaw FROM audit_check",
            [],
            |row| {
                let sequence = unsigned(row.get(1)?, column("sequence"))?;
                Ok(AuditCheckRow {
                    checked_at: instant(row.get(0)?, column("checked_at"))?,
                    result: match (row.get(2)?, row.get(3)?, row.get::<_, Option<String>>(4)?) {
                        (Some(log), Some(hash), None) => AuditCheckResult::Whole {
                            log: id_of(log, || column("log"))?,
                            sequence,
                            hash,
                        },
                        (None, None, Some(flaw)) => AuditCheckResult::Broken {
                            sequence,
                            flaw: member_of(
                                AuditFlaw::ALL,
                                AuditFlaw::as_str,
                                &flaw,
                                column("flaw"),
                            )?,
                        },
                        _ => return Err(column("flaw")),
                    },
                })
            },
        )?;
        Ok(found.pop())
    }

    /// What is known of the checks of the audit chain; `None` before the first look.
    pub fn audit_watch(&self) -> Result<Option<AuditWatchRow>> {
        let column = |column| malformed("audit_watch", column);
        let mut found = self.rows(
            "SELECT waiting_since, waiting_uptime, failing_since, failing_uptime, is_unchecked_told, is_broken_told,
                    is_cut_since, is_replaced_since
             FROM audit_watch",
            [],
            |row| {
                let failing: Option<i64> = row.get(2)?;
                Ok(AuditWatchRow {
                    waiting_since: moment(row.get(0)?, row.get(1)?, column("waiting_since"))?,
                    failing_since: failing
                        .zip(row.get(3)?)
                        .map(|(wall, uptime)| moment(wall, uptime, column("failing_since")))
                        .transpose()?,
                    is_unchecked_told: row.get(4)?,
                    is_broken_told: row.get(5)?,
                    is_cut_since: row.get(6)?,
                    is_replaced_since: row.get(7)?,
                })
            },
        )?;
        Ok(found.pop())
    }

    /// Stores `difference` in the place of the one there is.
    pub fn set_audit_difference(&self, difference: &AuditDifferenceRow) -> Result<()> {
        let sequence = signed(
            difference.sequence,
            malformed("audit_difference", "sequence"),
        )?;
        self.change(
            "INSERT OR REPLACE INTO audit_difference (id, found_at, log, sequence) VALUES (1, ?1, ?2, ?3)",
            rusqlite::params![
                difference.found_at.as_millis(),
                difference.log.to_bytes(),
                sequence
            ],
        )
        .map(drop)
    }

    /// The difference with the remote audit sink that nothing took back yet.
    pub fn audit_difference(&self) -> Result<Option<AuditDifferenceRow>> {
        let column = |column| malformed("audit_difference", column);
        let mut found = self.rows(
            "SELECT found_at, log, sequence FROM audit_difference",
            [],
            |row| {
                Ok(AuditDifferenceRow {
                    found_at: instant(row.get(0)?, column("found_at"))?,
                    log: id_of(row.get(1)?, || column("log"))?,
                    sequence: unsigned(row.get(2)?, column("sequence"))?,
                })
            },
        )?;
        Ok(found.pop())
    }

    /// Stores `watch` in the place of what was known.
    pub fn set_audit_watch(&self, watch: &AuditWatchRow) -> Result<()> {
        let uptime = |since: Moment| signed(since.uptime, malformed("audit_watch", "uptime"));
        self.change_one(
            "INSERT OR REPLACE INTO audit_watch
             (id, waiting_since, waiting_uptime, failing_since, failing_uptime, is_unchecked_told, is_broken_told,
              is_cut_since, is_replaced_since)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                watch.waiting_since.wall.as_millis(),
                uptime(watch.waiting_since)?,
                watch.failing_since.map(|since| since.wall.as_millis()),
                watch.failing_since.map(uptime).transpose()?,
                watch.is_unchecked_told,
                watch.is_broken_told,
                watch.is_cut_since,
                watch.is_replaced_since,
            ],
        )
    }

    /// Forgets the difference there is.
    pub fn remove_audit_difference(&self) -> Result<()> {
        self.change_one("DELETE FROM audit_difference", [])
    }
}

#[cfg(test)]
mod tests;

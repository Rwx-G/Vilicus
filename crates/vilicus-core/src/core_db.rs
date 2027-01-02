//! `core.db` in the running Core (spine AD-22, AD-30, AD-32; Story 5.2).
//!
//! # Opening
//!
//! The Core opens `core.db` as it starts, under a key it derives from the instance key, its unit's
//! credential. When it cannot, it starts all the same, without it: members unlock from `wrappers.db`
//! (`doc/architecture.md` sections 5.2 and 17). What the host may stop preventing is tried again
//! ([`opening`]). It says why in the log, and no durable deadline can be
//! started or found over, since [`Execution::core_db`](crate::execution::Execution::core_db) gives
//! nothing to do it with. Nothing here creates the file: a new one would hold no pending veto, no
//! suspension and no alert, so putting one in the place of the old is a human's step ([`crate::instance`]).
//!
//! # The writer
//!
//! One thread owns the connection, as one owns each module file (AD-9), and runs the jobs it is sent
//! in order. The main loop sends it a turn at each of its own and never waits for it: the alerts that
//! wait are stored and the deadlines looked at, in one commit. What cannot be written changes nothing:
//! no deadline ends, and the next turn tries again. Every other operation waits a bounded time to be
//! begun, then is refused as [`CoreDbError::Busy`] and never runs; an alert is not one, and waits in
//! memory instead ([`Alerts`]). The same thread has the audit entries that wait for the audit writer
//! ([`spool`]).
//!
//! It is the last to stop, so that the alerts of the end are stored, and then saves the uptime. The key
//! its transactions need outlives the wipe of SIGTERM until then (`vilicus_crypto::CoreRowsKey`).

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::mpsc::error::SendTimeoutError;
use tokio::sync::{OwnedMutexGuard, mpsc, oneshot, watch as tokio_watch};
use tokio::time::{Instant, timeout, timeout_at};
use vilicus_crypto::{
    CoreRowsKey, CryptoError, DatabaseKey, InstanceKey, PluginStateRoot, os_random,
};
use vilicus_proto::audit::{AuditHash, AuditOutcome, AuditPosition, AuditReceipt};
use vilicus_proto::health::{CounterFinding, KeptHealth, WrappersState};
use vilicus_storage::{
    Acknowledger, AlertId, AlertRecipient, AuditCheckResult, AuditCheckRow, AuditDifferenceRow,
    AuditHead, AuditLossRow, AuditSinkRow, CoreStore, CoreTables, DeadlineId, FileKeying,
    FormerDestinationRow, Moment, PrivateDestinationRow, PushDestinationRow, RowSeal, SuspensionId,
    SuspensionRow, WrapperCounterRow,
};
use vilicus_types::{
    ActionName, Id, RuntimePolicyKey, Tier, TimeZoneName, UNLOCK_WINDOW_DEFAULT, UtcMillis,
};

use crate::alert::queue::{self, Attempt, AttemptOutcome, DeliveryRefused, QueuedAlert};
use crate::alert::{AdultsAlert, Alert, Alerts, InstanceAdminAlert};
use crate::audit::watch;
use crate::audit::{Audited, Event, OwedEntry, ParameterHashes, Standing, Trail};
use crate::audit_sink::seal::Seal;
use crate::clock::{ClockReading, Clocks};
use crate::deadlines::{
    Deadline, Delays, RecoveryDeadlines, StartDeadline, Timekeeper, UnlockWindowLength, has_lasted,
};
use crate::execution::Threads;
use crate::keys::{KeyError, Verified, Wrappers};
use crate::log;
use crate::member_keys::LastConfirmedVersion;
use crate::push::destinations::Along;
use crate::push::{self, Push, Reached, Sent, former};
use crate::sockets::admin::health;
use crate::suspension::Part;

mod opening;
mod spool;
pub(crate) use opening::Opening;
use spool::Spool;
pub(crate) use spool::{NO_EFFECT_SHARE, NoEntry, SpoolRefused, SpoolSize, SpoolState, Spooled};

/// Jobs the writer keeps waiting beside the one it runs; a further caller waits for room.
/// `[ASSUMPTION]`, as for a module file.
const QUEUED_JOBS: usize = 64;

/// The version of the instance key: the one version there is.
pub(crate) const INSTANCE_KEY_VERSION: u32 = 1;

const INSTANCE_CREATED: ActionName = ActionName::from_static("instance.create");

/// Where the Core finds its instance key and its data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorePaths {
    /// The instance key, as systemd hands it to the Core's unit.
    pub instance_key: PathBuf,
    /// The data directory.
    pub data: PathBuf,
}

impl CorePaths {
    /// The paths of the installed package (AD-22). The credential directory is the one systemd makes
    /// for a unit of this name (Story 5.4), written out because the Core reads nothing from its
    /// environment.
    pub fn installed() -> Self {
        Self {
            instance_key: "/run/credentials/vilicus-core.service/vilicus.instance-key".into(),
            data: "/var/lib/vilicus".into(),
        }
    }
}

/// Why `core.db` is not open.
#[derive(Debug)]
#[non_exhaustive]
pub enum CoreDbUnavailable {
    /// The instance key cannot be read from its credential, or no key be derived from it.
    NoInstanceKey(CryptoError),
    /// The file was refused, or cannot be read or written.
    Refused(vilicus_storage::Error),
    /// Its thread did not start.
    Thread(io::Error),
    /// The audit entry that says it was made could not be.
    NoAuditEntry(io::Error),
    /// Another Core runs on the data directory.
    DataInUse(PathBuf),
    /// The data directory could not be locked against another Core.
    DataNotLocked(io::Error),
    /// It is open.
    AlreadyOpen,
}

impl CoreDbUnavailable {
    /// True when the state of the host is what prevented the opening, so that a later one may succeed on
    /// the same file. A wrong key is not: SQLCipher answers it for a damaged file as well.
    pub fn may_pass(&self) -> bool {
        match self {
            Self::NoInstanceKey(error) => matches!(
                error,
                CryptoError::Credential { .. } | CryptoError::KeyMemory(_)
            ),
            Self::Refused(error) => {
                error.is_environmental() && !matches!(error, vilicus_storage::Error::WrongKey)
            }
            Self::Thread(_) | Self::DataInUse(_) | Self::DataNotLocked(_) => true,
            Self::NoAuditEntry(_) | Self::AlreadyOpen => false,
        }
    }
}

impl fmt::Display for CoreDbUnavailable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoInstanceKey(error) => write!(formatter, "no instance key: {error}"),
            Self::Refused(vilicus_storage::Error::WrongKey) => formatter
                .write_str("the instance key does not open it, or its first page is damaged"),
            Self::Refused(error) => write!(formatter, "{error}"),
            Self::Thread(error) => write!(formatter, "its thread did not start: {error}"),
            Self::NoAuditEntry(error) => write!(formatter, "no audit entry could be made: {error}"),
            Self::DataInUse(data) => write!(formatter, "{} is another Core's", data.display()),
            Self::DataNotLocked(error) => {
                write!(formatter, "the data directory cannot be locked: {error}")
            }
            Self::AlreadyOpen => formatter.write_str("it is open already"),
        }
    }
}

impl std::error::Error for CoreDbUnavailable {}

impl From<vilicus_storage::Error> for CoreDbUnavailable {
    fn from(error: vilicus_storage::Error) -> Self {
        Self::Refused(error)
    }
}

/// The key of `core.db`, whose text is lent for the call that keys the connection.
struct CoreKey(DatabaseKey);

/// The key of the MAC over the rows that must agree, held until the file closes, past the wipe of SIGTERM.
struct CoreRowSeal(CoreRowsKey);

fn instance_key_at(paths: &CorePaths) -> Result<InstanceKey, CoreDbUnavailable> {
    InstanceKey::from_credential(&paths.instance_key, INSTANCE_KEY_VERSION)
        .map_err(CoreDbUnavailable::NoInstanceKey)
}

/// Both keys, derived from the instance key of `paths`, which is wiped as this returns.
#[cfg(any(test, feature = "testing"))]
fn keys_at(paths: &CorePaths) -> Result<(CoreKey, Box<dyn RowSeal>), CoreDbUnavailable> {
    instance_key_at(paths).and_then(keys_of)
}

/// Both keys, derived from `instance`, which is wiped as this returns.
fn keys_of(instance: InstanceKey) -> Result<(CoreKey, Box<dyn RowSeal>), CoreDbUnavailable> {
    let derive = || Ok((instance.core_metadata_key()?, instance.core_rows_key()?));
    let (database, rows) = derive().map_err(CoreDbUnavailable::NoInstanceKey)?;
    Ok((CoreKey(database), Box::new(CoreRowSeal(rows))))
}

impl RowSeal for CoreRowSeal {
    fn seal(&self, rows: &[&[u8]]) -> vilicus_storage::Result<Vec<u8>> {
        let mac = self.0.seal(rows);
        mac.map(|mac| mac.to_vec())
            .map_err(|_| vilicus_storage::Error::KeyUnavailable)
    }

    fn verify(&self, stored: &[u8], rows: &[&[u8]]) -> vilicus_storage::Result<bool> {
        match self.0.verify(stored, rows) {
            Ok(()) => Ok(true),
            Err(CryptoError::Mac) => Ok(false),
            Err(_) => Err(vilicus_storage::Error::KeyUnavailable),
        }
    }
}

impl FileKeying for CoreKey {
    fn lend_key_text(
        &self,
        key_with: &mut dyn FnMut(&[u8]) -> vilicus_storage::Result<()>,
    ) -> vilicus_storage::Result<()> {
        self.0
            .with_sqlcipher_key_text(|text| key_with(text))
            .map_err(|_| vilicus_storage::Error::KeyUnavailable)?
    }
}

/// What is beside a `core.db` being created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BesideNewCoreDb {
    /// A `wrappers.db` made with it, that no write has reached: the household is new.
    NewWrappers,
    /// The `wrappers.db` of a household that lost its `core.db`: its counter is not known, and every
    /// adult is alerted once a member's unlock has verified it.
    ExistingWrappers,
}

/// Creates `core.db` in `directory`, under `instance`, for a household in `time_zone`: the step of a human,
/// who knows what is lost with the one it replaces ([`crate::instance`]). Refused beside a `core.db` or its
/// write-ahead log, whatever state they are in: moving those away is a human's step as well.
pub(crate) fn create_under(
    instance: InstanceKey,
    directory: &Path,
    time_zone: &TimeZoneName,
    beside: BesideNewCoreDb,
    clocks: &dyn Clocks,
) -> Result<(), CoreDbUnavailable> {
    let hashes = ParameterHashes::unkeyed();
    hashes
        .key_from(&instance)
        .map_err(CoreDbUnavailable::NoInstanceKey)?;
    let (key, seal) = keys_of(instance)?;
    let counter = match beside {
        BesideNewCoreDb::NewWrappers => Some(0),
        BesideNewCoreDb::ExistingWrappers => None,
    };
    let now = clocks.read().wall;
    let mut store = vilicus_storage::create_core(directory, &key, seal, time_zone, counter, now)?;
    // No audit writer runs now. The Core sends the entry once it starts.
    let owed = creation_entry(time_zone, now, &hashes).map_err(CoreDbUnavailable::NoAuditEntry)?;
    store.transaction(|tables| {
        if beside == BesideNewCoreDb::ExistingWrappers {
            // The household has members, so its instance had its administrator (D185).
            tables.end_bootstrap(now)?;
        }
        keep_entry(tables, &owed)
    })?;
    Ok(store.close()?)
}

/// The audit entry of `vilicus instance create`, for a household in `time_zone`.
fn creation_entry(
    time_zone: &TimeZoneName,
    now: UtcMillis,
    hashes: &ParameterHashes,
) -> io::Result<OwedEntry> {
    let mut random = [0; 10];
    os_random(&mut random).map_err(io::Error::other)?;
    let zone = time_zone.as_str().to_owned();
    let audited =
        Audited::new(INSTANCE_CREATED, Tier::HumanOnly, &zone).map_err(io::Error::other)?;
    let event = Event::Command {
        audited: &audited,
        standing: Standing::Ordinary,
        outcome: AuditOutcome::Done,
    };
    event.entry(now, random, hashes).map_err(io::Error::other)
}

/// Stores `owed`, the entry of what this transaction changes.
pub(crate) fn keep_entry(
    tables: &CoreTables<'_>,
    owed: &OwedEntry,
) -> Result<(), vilicus_storage::Error> {
    let stored = owed
        .to_stored()
        .map_err(|error| io::Error::other(error.to_string()))?;
    tables.append_audit_entry(owed.entry().id, stored.as_bytes())
}

/// Has the audit log take `owed`, the entry of something that is done, which `core_db` keeps until it did.
pub(crate) async fn record_owed(trail: &Trail, core_db: &CoreDb, owed: &OwedEntry) {
    record_owed_as(trail, core_db, owed, Standing::Ordinary).await;
}

/// The same for the entry of something of `standing`, which says what part of the spool it may take.
pub(crate) async fn record_owed_as(
    trail: &Trail,
    core_db: &CoreDb,
    owed: &OwedEntry,
    standing: Standing,
) {
    let is_recorded = trail.append(owed, standing).await.is_ok()
        && core_db.entry_recorded(owed.entry().id).await.is_ok();
    if !is_recorded {
        trail.owes_core_entry();
    }
}

/// Whether the `core.db` of `directory` opens under `instance`.
pub(crate) fn opens_under(
    instance: InstanceKey,
    directory: &Path,
) -> Result<(), CoreDbUnavailable> {
    let (key, seal) = keys_of(instance)?;
    Ok(vilicus_storage::open_core(directory, &key, seal)?.close()?)
}

/// [`create_under`] the instance key of `paths`, in its data directory.
#[cfg(any(test, feature = "testing"))]
pub(crate) fn create(
    paths: &CorePaths,
    time_zone: &TimeZoneName,
    beside: BesideNewCoreDb,
    clocks: &dyn Clocks,
) -> Result<(), CoreDbUnavailable> {
    create_under(
        instance_key_at(paths)?,
        &paths.data,
        time_zone,
        beside,
        clocks,
    )
}

/// The file of `paths`, opened outside a Core.
#[cfg(any(test, feature = "testing"))]
pub(crate) fn store_of(paths: &CorePaths) -> CoreStore {
    let (key, seal) = keys_at(paths).expect("the keys");
    vilicus_storage::open_core(&paths.data, &key, seal).expect("opened")
}

/// Why an operation on `core.db` was refused. Nothing changed.
#[derive(Debug)]
#[non_exhaustive]
pub enum CoreDbError {
    /// The storage layer failed.
    Storage(vilicus_storage::Error),
    /// The Core is stopping: the job did not run.
    Closed,
    /// The jobs before it took all of [`HANDLER_TIME_BUDGET`]: the job did not run, and will not.
    Busy,
    /// The job panicked, and what it was writing was rolled back.
    Panicked,
    /// A deadline of that kind already runs for that subject, or is over and not settled.
    DeadlineExists,
    /// The member whose unlock window it is was suspended (D208).
    MemberSuspended,
    /// No such deadline.
    UnknownDeadline,
    /// The deadline is over: it is too late to cancel it.
    DeadlineOver,
    /// The deadline still runs: there is nothing to settle.
    DeadlinePending,
    /// That suspension does not last: none does, or another one, or it was acknowledged.
    NotSuspended,
    /// The clocks came in doubt again, or the Core was restarted, since the state that was to be
    /// acknowledged.
    DoubtedAgain,
    /// Their account is being recovered, or is of no adult, or what they were shown of their own delays has changed.
    NotTheirs,
    /// The kill switch was triggered again, or lifted, since the time that was to be lifted.
    KillSwitchChanged,
    /// No loss of the audit log waits to be acknowledged.
    NothingLost,
    /// The audit log lost entries again since the loss that was to be acknowledged was shown, and the Core does not
    /// know them apart any more.
    LostAgain,
    /// A step of an alert's delivery was refused.
    Delivery(DeliveryRefused),
    /// `wrappers.db` is behind the counter kept here, or a write of it does not follow the counter.
    WrapperCounter,
    /// Another write of `wrappers.db` was made since the copy of the counter was read, so the two cannot
    /// be compared, and nothing is wrong: read the copy and open `wrappers.db` verified again.
    VerifyAgain,
}

impl fmt::Display for CoreDbError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Storage(error) => return write!(formatter, "core.db: {error}"),
            Self::Closed => "the writer of core.db is closed",
            Self::Busy => "the writer of core.db has too many jobs waiting",
            Self::Panicked => "a job of the writer of core.db panicked",
            Self::DeadlineExists => "such a deadline is already kept for this subject",
            Self::MemberSuspended => "its member is suspended",
            Self::UnknownDeadline => "no such deadline",
            Self::DeadlineOver => "the deadline is over",
            Self::DeadlinePending => "the deadline still runs",
            Self::NotSuspended => "no such suspension lasts",
            Self::DoubtedAgain => {
                "the clocks came in doubt again, or the Core was restarted, since they were shown"
            }
            Self::KillSwitchChanged => "the kill switch was triggered again, or lifted",
            Self::NotTheirs => "it is not theirs to acknowledge as it was shown",
            Self::NothingLost => "no loss of the audit log waits to be acknowledged",
            Self::LostAgain => "the audit log lost entries again since its loss was shown",
            Self::Delivery(refused) => {
                return write!(formatter, "the delivery of the alert: {refused:?}");
            }
            Self::WrapperCounter => "the counter does not follow the one core.db keeps",
            Self::VerifyAgain => "wrappers.db was written meanwhile, and is to be verified again",
        })
    }
}

impl std::error::Error for CoreDbError {}

impl From<vilicus_storage::Error> for CoreDbError {
    fn from(error: vilicus_storage::Error) -> Self {
        Self::Storage(error)
    }
}

/// Whether the clocks of the host are trusted
/// ([`Execution::clock_trust`](crate::execution::Execution::clock_trust)). While they are not, no
/// security delay ends and no tier 2 action may run (AD-30).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum ClockTrust {
    /// They are, as far as the Core can tell.
    Trusted,
    /// A suspension of the security delays lasts, until it is acknowledged.
    Suspended,
    /// `core.db` is not open: nobody looks at the clocks, and a suspension may last. It is the strict
    /// case. A member can still unlock then, and the window of that unlock, which no deadline ends, ends on
    /// the monotonic clock with the shortest length there is a reason for (Story 9.3).
    Unknown,
}

impl ClockTrust {
    /// True in the one case in which a tier 2 action may run.
    pub fn is_trusted(self) -> bool {
        match self {
            Self::Trusted => true,
            Self::Suspended | Self::Unknown => false,
        }
    }
}

/// The Core's runtime policy (AD-22, D113).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimePolicy {
    /// The unlock window proposed at unlock (PRD FR-12).
    pub proposed_unlock_window: UnlockWindowLength,
}

impl RuntimePolicy {
    fn read(tables: &CoreTables<'_>) -> Result<Self, vilicus_storage::Error> {
        let length = match tables.policy(RuntimePolicyKey::ProposedUnlockWindow)? {
            Some(seconds) => Duration::from_secs(seconds),
            None => UNLOCK_WINDOW_DEFAULT,
        };
        let proposed_unlock_window =
            UnlockWindowLength::new(length).ok_or(vilicus_storage::Error::MalformedCoreRow {
                table: "runtime_policy",
                column: "value",
            })?;
        Ok(Self {
            proposed_unlock_window,
        })
    }

    fn write(self, tables: &CoreTables<'_>) -> Result<(), vilicus_storage::Error> {
        tables.set_policy(
            RuntimePolicyKey::ProposedUnlockWindow,
            self.proposed_unlock_window.as_duration().as_secs(),
        )
    }
}

/// A write to `wrappers.db` that `core.db` expects ([`CoreDb::intend_wrapper_write`]). While it is held,
/// no other write is intended and no cross-check runs. It is confirmed, or withdrawn when `wrappers.db`
/// was not written; dropped, when nobody knows which, the intent stays and the next cross-check settles
/// it.
#[derive(Debug)]
#[must_use = "the write is confirmed once wrappers.db committed it, or withdrawn"]
pub struct IntendedWrapperWrite {
    counter: u64,
    /// `None` once it is confirmed or withdrawn.
    alone: Option<OwnedMutexGuard<()>>,
}

/// The copy of the `wrappers.db` counter as [`CoreDb::wrapper_counter`] read it, for a verified opening
/// and its cross-check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrapperCounterCopy(WrapperCounterRow);

impl WrapperCounterCopy {
    /// The counter, for [`Wrappers::open_verified`]; `None` when a new `core.db` has not seen one yet.
    pub fn counter(self) -> Option<u64> {
        self.0.confirmed
    }
}

/// What `row`, the copy, says of `wrappers.db` found at `counter`, no lower than the copy. Every write
/// is intended here first, so the counter is ahead of the copy only by the write a crash kept from
/// being confirmed.
fn counter_finding(row: WrapperCounterRow, counter: u64) -> Option<CounterFinding> {
    let Some(confirmed) = row.confirmed else {
        return Some(CounterFinding::Unchecked);
    };
    if counter == confirmed {
        return row.intended.map(|_| CounterFinding::WriteMissing);
    }
    (row.intended != Some(counter)).then_some(CounterFinding::CoreDbBehind)
}

fn alert_of(finding: CounterFinding) -> AdultsAlert {
    match finding {
        CounterFinding::Unchecked => AdultsAlert::WrappersUnchecked,
        CounterFinding::WriteMissing => AdultsAlert::WrapperWriteMissing,
        CounterFinding::CoreDbBehind => AdultsAlert::CoreDbBehind,
    }
}

/// What [`CoreDb::clock_state`] gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockState {
    /// The wall clock.
    pub now: UtcMillis,
    /// The suspension that lasts, if one does.
    pub suspension: Option<SuspensionRow>,
    /// Names the last time the clocks came in doubt, for [`CoreDb::acknowledge_suspension`].
    pub last_doubt: u64,
    /// Every deadline that runs, or is over and not settled, the oldest first.
    pub deadlines: Vec<Deadline>,
}

/// A random number that fits a column, and room to count up from it.
fn random_number() -> io::Result<u64> {
    let mut random = [0; 8];
    os_random(&mut random).map_err(io::Error::other)?;
    Ok(u64::from_ne_bytes(random) >> 1)
}

fn head_of(place: &AuditPosition) -> AuditHead {
    AuditHead {
        sequence: place.sequence,
        hash: place.hash.0.to_vec(),
    }
}

/// Keeps `log` as the audit log that takes the entries. When another one did before, it gives the loss of that one,
/// with how many entries it left: put back later, it is compared with nothing.
fn keep_audit_log(
    tables: &CoreTables<'_>,
    log: Id,
    last_end: &AuditEnd,
) -> Result<Option<Loss>, vilicus_storage::Error> {
    let kept = tables.audit_end()?.map(|(log, end)| (log, end.sequence));
    let Some(before) = tables.replace_audit_log(log)?.filter(|one| *one != log) else {
        return Ok(None);
    };
    // The place in memory may be of that log too, and later than the one kept.
    let last = last_end.get().map(|end| (end.log, end.position.sequence));
    let ends = [kept, last].into_iter().flatten();
    let entries_before = ends.filter(|(log, _)| *log == before).map(|(_, end)| end);
    Ok(Some(Loss::Replaced {
        entries_before: entries_before.max(),
    }))
}

/// How long after the instance admin was told of a loss of the audit log they are told again, until they acknowledge
/// it (D178).
pub(crate) const LOSS_TOLD_AGAIN: Duration = Duration::from_secs(24 * 60 * 60);

/// How long after it at the earliest they are told that there was one more: a writer that keeps losing its end, or
/// says so, does not have the alert delivered each time.
pub(crate) const FURTHER_LOSS_TOLD: Duration = Duration::from_secs(60 * 60);

/// What the audit log lost at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loss {
    /// Its last entries.
    End {
        entries_before: u64,
        entries_now: u64,
    },
    /// Everything: another log took its place.
    Replaced { entries_before: Option<u64> },
}

impl Loss {
    fn is_replaced(self) -> bool {
        matches!(self, Self::Replaced { .. })
    }

    /// The alert of it, as the largest of `times` of its kind.
    fn alert(self, times: u32) -> Alert {
        let alert = match self {
            Self::End {
                entries_before,
                entries_now,
            } => InstanceAdminAlert::AuditEndLost {
                entries_before,
                entries_now,
            },
            Self::Replaced { entries_before } => InstanceAdminAlert::AuditLogReplaced {
                entries_before,
                logs: times,
            },
        };
        alert.into()
    }

    /// The larger of two losses of one kind is the one with the greater size. The largest lost end is that of an older
    /// copy that grew: how many of its entries are others than before is not known.
    fn size(self) -> (u8, u64) {
        match self {
            Self::Replaced { entries_before } => (0, entries_before.unwrap_or(0)),
            Self::End {
                entries_before,
                entries_now,
            } => match entries_before.checked_sub(entries_now) {
                Some(lost @ 1..) => (0, lost),
                Some(0) | None => (1, entries_before),
            },
        }
    }

    /// The largest loss that `row` holds.
    fn of(row: &AuditLossRow) -> Self {
        match (row.is_replaced, row.entries_before) {
            (false, Some(entries_before)) => Self::End {
                entries_before,
                entries_now: row.entries_now,
            },
            (_, entries_before) => Self::Replaced { entries_before },
        }
    }

    /// What waits to be acknowledged once this one, seen at `now`, joins `kept`, those of its kind. `mark` names it. Of
    /// several the numbers of the largest are kept: a small one would hide it.
    fn joins(self, kept: Option<AuditLossRow>, mark: u64, now: Moment) -> AuditLossRow {
        let largest = match kept.as_ref().map(Self::of) {
            Some(kept) if self.size() < kept.size() => kept,
            _ => self,
        };
        let (is_replaced, entries_before, entries_now) = match largest {
            Self::End {
                entries_before,
                entries_now,
            } => (false, Some(entries_before), entries_now),
            Self::Replaced { entries_before } => (true, entries_before, 0),
        };
        AuditLossRow {
            mark,
            is_replaced,
            entries_before,
            entries_now,
            times: kept.map_or(0, |kept| kept.times).saturating_add(1),
            first_seen_at: kept.map_or(now.wall, |kept| kept.first_seen_at),
            last_seen_at: now.wall,
            told: kept.map_or(now, |kept| kept.told),
            told_times: kept.map_or(0, |kept| kept.told_times),
        }
    }
}

/// The losses of the kind of `loss` that wait to be acknowledged. A cut end and a replaced log wait apart: root may
/// expect the second, and would take the first for a part of it.
fn waiting_with(
    tables: &CoreTables<'_>,
    loss: Loss,
) -> Result<Option<AuditLossRow>, vilicus_storage::Error> {
    let mut rows = tables.audit_losses()?.into_iter();
    Ok(rows.find(|row| row.is_replaced == loss.is_replaced()))
}

/// Tells the instance admin of `loss` if they were not yet, if there was one more since for [`FURTHER_LOSS_TOLD`], or if
/// they were [`LOSS_TOLD_AGAIN`] ago. It gives the row as it is then, and the alert.
///
/// Either clock says so ([`has_lasted`]). After a wall clock that was wrong the time from the last one says nothing,
/// whichever way it was: it is told, and counts from now on.
fn told_of_loss(
    tables: &CoreTables<'_>,
    loss: AuditLossRow,
    now: Moment,
) -> Result<(AuditLossRow, Option<Alert>), vilicus_storage::Error> {
    let is_due = match loss.told_times {
        0 => true,
        told if told < loss.times => has_lasted(loss.told, now, FURTHER_LOSS_TOLD),
        _ => has_lasted(loss.told, now, LOSS_TOLD_AGAIN),
    };
    if !is_due {
        return Ok((loss, None));
    }
    let alert = Loss::of(&loss).alert(loss.times);
    queue::raise(tables, &alert, 1, now.wall)?;
    let told = AuditLossRow {
        told: now,
        told_times: loss.times,
        ..loss
    };
    Ok((told, Some(alert)))
}

/// Tells the instance admin again of each kind of loss that nobody acknowledged, when that is due. It gives the alerts,
/// for the log of the operator once they are committed.
fn remind_of_losses(
    tables: &CoreTables<'_>,
    now: Moment,
) -> Result<Vec<Alert>, vilicus_storage::Error> {
    let mut alerts = Vec::new();
    for loss in tables.audit_losses()? {
        if let (told, Some(alert)) = told_of_loss(tables, loss, now)? {
            tables.set_audit_loss(&told)?;
            alerts.push(alert);
        }
    }
    Ok(alerts)
}

/// What is known of the audit log from its checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditStanding {
    /// How the chain stood when it was last checked, and when; `None` before the first time.
    pub check: Option<AuditCheckRow>,
    /// The log is not what the remote audit sink was sent, however whole its chain is. It stays until a comparison finds
    /// that place again, or root acknowledges it.
    pub not_as_sent: Option<AuditDifferenceRow>,
}

/// The losses of one kind as root was last shown them, so that an acknowledgement covers these alone while others go on.
#[derive(Clone, Copy, Debug)]
struct ShownLoss {
    shown: AuditLossRow,
    /// Those of that kind seen since then, together.
    since: Option<AuditLossRow>,
}

/// The last place of the audit log that its writer gave since the Core runs, for the next commit there is
/// ([`CoreDb::audit_end_moved`]).
#[derive(Clone, Debug, Default)]
struct AuditEnd(Arc<Mutex<Option<AuditReceipt>>>);

impl AuditEnd {
    fn set(&self, end: AuditReceipt) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(end);
    }

    fn get(&self) -> Option<AuditReceipt> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps it with what `tables` writes. The place is the word of another process: one that cannot be kept for
    /// what it is takes nothing else with it, and is not tried again.
    fn keep(&self, tables: &CoreTables<'_>) -> Result<(), vilicus_storage::Error> {
        let Some(end) = self.get() else {
            return Ok(());
        };
        match tables.advance_audit_end(end.log, &head_of(&end.position)) {
            Err(error) if !error.is_environmental() => {
                log::line(format_args!(
                    "audit: the last place the writer gave, {}, is not kept: {error}",
                    end.position.sequence
                ));
                let mut last = self.0.lock().unwrap_or_else(PoisonError::into_inner);
                *last = last.filter(|last| *last != end);
                Ok(())
            }
            kept => kept,
        }
    }
}

/// For each account that has alerts, a number that is another once what it is shown of them is ([`queue::marks`]).
pub(crate) type AlertMarks = Arc<HashMap<Id, u64>>;

/// Where the writer says that the alerts of an account changed.
#[derive(Clone, Debug)]
struct AlertNews(Arc<tokio_watch::Sender<AlertMarks>>);

impl Default for AlertNews {
    fn default() -> Self {
        Self(Arc::new(tokio_watch::Sender::new(AlertMarks::default())))
    }
}

/// What the writer thread owns.
struct Keeper {
    store: CoreStore,
    time: Timekeeper,
    clocks: Arc<dyn Clocks>,
    alerts: Arc<Alerts>,
    suspended: Arc<AtomicBool>,
    clock_news: Arc<AtomicU64>,
    alert_news: AlertNews,
    /// What the file had of the alerts when [`AlertNews`] was last told: how many rows were written, and the numbers of
    /// [`CoreTables::alerts_mark`].
    told_alerts: Option<(u64, [i64; 8])>,
    /// The last turn failed: said once, not at each turn.
    is_failing: bool,
    spool: Spool,
    audit_end: AuditEnd,
    shown_losses: Vec<ShownLoss>,
}

impl Keeper {
    /// Takes `store` over, where the process before this one left it.
    fn resume(
        mut store: CoreStore,
        clocks: Arc<dyn Clocks>,
        alerts: Arc<Alerts>,
        suspended: Arc<AtomicBool>,
        spool: Spool,
    ) -> Result<Self, vilicus_storage::Error> {
        let now = clocks.read();
        let (clock, interrupted, unknown) = store.transaction(|tables| {
            RuntimePolicy::read(tables)?;
            tables.time_zone()?;
            tables.wrapper_counter()?;
            let unknown = tables.alerts()?.len() - queue::all(tables)?.len();
            let interrupted = queue::interrupt(tables, now.wall)?;
            Ok::<_, vilicus_storage::Error>((tables.clock()?, interrupted, unknown))
        })?;
        if unknown > 0 {
            log::line(format_args!(
                "{unknown} alerts of the queue are of no kind this version knows, and are not delivered"
            ));
        }
        if interrupted > 0 {
            log::line(format_args!(
                "{interrupted} alert deliveries were interrupted: their recipients may have the \
                 alert or not"
            ));
        }
        let mut keeper = Self {
            store,
            time: Timekeeper::resume(clock, now, random_number()?),
            clocks,
            alerts,
            suspended,
            clock_news: Arc::default(),
            alert_news: AlertNews::default(),
            told_alerts: None,
            is_failing: false,
            spool,
            audit_end: AuditEnd::default(),
            shown_losses: Vec::new(),
        };
        keeper.try_turn(true)?;
        keeper.tell_of_alerts();
        Ok(keeper)
    }

    /// Says which accounts have other alerts than before, if there are any. It is asked after each job, and reads the
    /// alerts only once they changed. What cannot be read is told after the next job.
    fn tell_of_alerts(&mut self) {
        let changes = self.store.changes();
        if self.told_alerts.is_some_and(|(told, _)| told == changes) {
            return;
        }
        let told = self.told_alerts.map(|(_, mark)| mark);
        let read = self.store.transaction(|tables| {
            let mark = tables.alerts_mark()?;
            let marks = (told != Some(mark)).then(|| queue::marks(tables));
            Ok::<_, vilicus_storage::Error>((mark, marks.transpose()?))
        });
        if let Ok((mark, marks)) = read {
            self.told_alerts = Some((changes, mark));
            if let Some(marks) = marks {
                self.alert_news.0.send_replace(Arc::new(marks));
            }
        }
    }

    /// Reads the clocks. A doubt they show counts from now on, before anything is written of it.
    fn look(&mut self) -> ClockReading {
        let now = self.clocks.read();
        self.time.observe(now);
        if self.time.is_in_doubt() {
            self.suspended.store(true, Ordering::SeqCst);
        }
        now
    }

    /// Stores the waiting alerts, or the first of many, looks at the clocks and at every deadline, in one
    /// commit. It gives the reading it looked at.
    fn try_turn(&mut self, must_save: bool) -> Result<ClockReading, vilicus_storage::Error> {
        let now = self.look();
        let Self {
            store,
            time,
            alerts,
            suspended,
            audit_end,
            ..
        } = self;
        let (turn, reminders) = alerts.drain(|waiting, over| {
            store.transaction(|tables| {
                queue::take(tables, waiting, over, now.wall)?;
                let reminders = remind_of_losses(tables, time.moment(now))?;
                let turn = time.turn(tables, now, must_save)?;
                if turn.suspended {
                    // Before the commit, which may fail.
                    suspended.store(true, Ordering::SeqCst);
                }
                if turn.saved.is_some() {
                    audit_end.keep(tables)?;
                }
                Ok::<_, vilicus_storage::Error>((turn, reminders))
            })
        })?;
        self.time.committed(turn);
        self.suspended.store(turn.suspended, Ordering::SeqCst);
        if turn.doubt.is_some() {
            self.clock_news.fetch_add(1, Ordering::SeqCst);
        }
        if let Some(alert) = turn.alert() {
            log::line(format_args!("{alert}"));
        }
        for alert in reminders {
            log::line(format_args!("not acknowledged yet: {alert}"));
        }
        Ok(now)
    }

    fn turn(&mut self, must_save: bool) {
        match self.try_turn(must_save) {
            Ok(_) => self.is_failing = false,
            Err(error) => {
                if !error.is_environmental() {
                    // Not the host's: what the file says of the clocks is not known any more.
                    self.suspended.store(true, Ordering::SeqCst);
                }
                if !self.is_failing {
                    log::line(format_args!(
                        "core.db cannot be written: no deadline ends, and alerts wait in memory, \
                         until it can: {error}"
                    ));
                }
                self.is_failing = true;
            }
        }
        self.settle_spool();
        self.tell_of_alerts();
    }

    /// The clocks as they stand now, once what they show was written.
    fn clock_state(&mut self) -> Result<ClockState, CoreDbError> {
        let now = self.try_turn(false)?;
        Ok(ClockState {
            now: now.wall,
            suspension: self.store.transaction(|tables| tables.open_suspension())?,
            last_doubt: self.time.last_doubt(),
            deadlines: self.deadlines()?,
        })
    }

    fn acknowledge(
        &mut self,
        id: SuspensionId,
        last_doubt: u64,
        by: Acknowledger,
        is_own: bool,
        with: impl FnOnce(&CoreTables<'_>) -> Result<(), CoreDbError>,
    ) -> Result<(), CoreDbError> {
        // A doubt nobody was told of is written first. The clocks are acknowledged as this turn read them:
        // a movement after it is a doubt of its own.
        let now = self.try_turn(false)?;
        let Self { store, time, .. } = self;
        store.transaction(|tables| {
            if !time.acknowledge(tables, now, id, by, is_own)? {
                return Err(CoreDbError::NotSuspended);
            }
            if time.last_doubt() != last_doubt {
                return Err(CoreDbError::DoubtedAgain);
            }
            with(tables)
        })?;
        self.time.acknowledged(now);
        self.suspended.store(false, Ordering::SeqCst);
        self.clock_news.fetch_add(1, Ordering::SeqCst);
        let alert = Alert::from(AdultsAlert::SuspensionAcknowledged { by, is_own });
        log::line(format_args!("{alert}"));
        Ok(())
    }

    fn start_deadline(&mut self, start: StartDeadline) -> Result<DeadlineId, CoreDbError> {
        // A doubt from before it is not the new deadline's.
        self.try_turn(false)?;
        let now = self.clocks.read();
        let Self { store, time, .. } = self;
        store
            .transaction(|tables| time.start(tables, now, start))?
            .ok_or(CoreDbError::DeadlineExists)
    }

    fn start_recovery(&mut self, member: Id) -> Result<RecoveryDeadlines, CoreDbError> {
        self.try_turn(false)?;
        let now = self.clocks.read();
        let Self { store, time, .. } = self;
        store.transaction(|tables| {
            time.start_recovery(tables, now, member)?
                .ok_or(CoreDbError::DeadlineExists)
        })
    }

    /// Every deadline as it stands now.
    fn deadlines(&mut self) -> Result<Vec<Deadline>, CoreDbError> {
        let now = self.look();
        let Self { store, time, .. } = self;
        let rows = store.transaction(|tables| tables.deadlines())?;
        Ok(rows.iter().map(|row| time.deadline(row, now)).collect())
    }

    /// Removes the deadline `id`, which must be over, or must not be.
    fn remove_deadline(&mut self, id: DeadlineId, over: bool) -> Result<Deadline, CoreDbError> {
        let now = self.look();
        let Self { store, time, .. } = self;
        store.transaction(|tables| {
            let rows = tables.deadlines()?;
            let deadline = rows
                .iter()
                .find(|row| row.id == id)
                .map(|row| time.deadline(row, now))
                .ok_or(CoreDbError::UnknownDeadline)?;
            match (deadline.is_over, over) {
                (true, false) => return Err(CoreDbError::DeadlineOver),
                (false, true) => return Err(CoreDbError::DeadlinePending),
                (true, true) | (false, false) => tables.remove_deadline(id)?,
            }
            Ok(deadline)
        })
    }

    /// In one commit, does what `work` does and keeps the losses it gives until they are acknowledged. The
    /// instance admin is told of the first one of its kind at once, and the log of the operator has each.
    fn note_losses(
        &mut self,
        work: impl FnOnce(&CoreTables<'_>, &AuditEnd) -> Result<Vec<Loss>, vilicus_storage::Error>,
    ) -> Result<(), CoreDbError> {
        let now = self.time.moment(self.clocks.read());
        let last_end = &self.audit_end;
        let losses = self.store.transaction(|tables| {
            let mut losses = Vec::new();
            for loss in work(tables, last_end)? {
                let mark = random_number()?;
                let joined = loss.joins(waiting_with(tables, loss)?, mark, now);
                let (kept, _) = told_of_loss(tables, joined, now)?;
                tables.set_audit_loss(&kept)?;
                watch::lost(tables, loss.is_replaced(), now.wall)?;
                losses.push((loss, mark));
            }
            Ok::<_, vilicus_storage::Error>(losses)
        })?;
        for (loss, mark) in losses {
            let mut shown = self.shown_losses.iter_mut();
            if let Some(kind) = shown.find(|kind| kind.shown.is_replaced == loss.is_replaced()) {
                kind.since = Some(loss.joins(kind.since, mark, now));
            }
            log::line(format_args!("{}", loss.alert(1)));
        }
        Ok(())
    }

    /// The losses that wait for an acknowledgement, which root is about to be shown.
    fn show_losses(&mut self) -> Result<Vec<AuditLossRow>, CoreDbError> {
        let losses = self.store.transaction(|tables| tables.audit_losses())?;
        let shown = losses.iter().map(|row| ShownLoss {
            shown: *row,
            since: None,
        });
        self.shown_losses = shown.collect();
        Ok(losses)
    }

    /// Whether losses that were not shown go on waiting: those since the ones that `marks` name, and those of a kind
    /// that they do not name. The former take the place of what was shown, and are told.
    fn acknowledge_losses(&mut self, marks: &[u64], owed: &OwedEntry) -> Result<bool, CoreDbError> {
        let now = self.time.moment(self.clocks.read());
        let shown = &self.shown_losses;
        let (acknowledged, is_lost_again) = self.store.transaction(|tables| {
            let waiting = tables.audit_losses()?;
            if waiting.is_empty() {
                return Err(CoreDbError::NothingLost);
            }
            let mut acknowledged = Vec::new();
            for row in waiting {
                let kind = shown
                    .iter()
                    .find(|kind| kind.shown.is_replaced == row.is_replaced);
                let named = kind.map_or(row, |kind| kind.shown);
                if !marks.contains(&named.mark) {
                    continue;
                }
                match kind.and_then(|kind| kind.since) {
                    Some(since) => tables.set_audit_loss(&told_of_loss(tables, since, now)?.0)?,
                    None => tables.remove_audit_loss(row.is_replaced)?,
                }
                acknowledged.push(named);
            }
            if marks.is_empty() || acknowledged.len() != marks.len() {
                return Err(CoreDbError::LostAgain);
            }
            keep_entry(tables, owed)?;
            Ok((acknowledged, !tables.audit_losses()?.is_empty()))
        })?;
        self.shown_losses.clear();
        for row in acknowledged {
            log::line(format_args!(
                "the instance admin acknowledged {}, times={}",
                match Loss::of(&row) {
                    Loss::End {
                        entries_before,
                        entries_now,
                    } => format!(
                        "that the audit log lost its end: it had {entries_before} entries, and then {entries_now}"
                    ),
                    Loss::Replaced {
                        entries_before: Some(entries),
                    } => format!(
                        "that another audit log took the place of the last one, which had {entries} entries at least"
                    ),
                    Loss::Replaced {
                        entries_before: None,
                    } => "that another audit log took the place of the last one".to_owned(),
                },
                row.times,
            ));
        }
        if is_lost_again {
            log::line(format_args!(
                "the audit log lost entries that were not shown before that acknowledgement: they wait for one of \
                 their own"
            ));
        }
        Ok(is_lost_again)
    }

    fn delivery<T>(
        &mut self,
        step: impl FnOnce(
            &CoreTables<'_>,
            UtcMillis,
        ) -> Result<Result<T, DeliveryRefused>, vilicus_storage::Error>,
    ) -> Result<T, CoreDbError> {
        let now = self.clocks.read();
        self.store
            .transaction(|tables| step(tables, now.wall)?.map_err(CoreDbError::Delivery))
    }
}

type Job = Box<dyn FnOnce(&mut Keeper) + Send>;

/// How the job that replies to `result` ended. One that nobody has `taken` at `begin_by` is given up.
async fn ended<T>(
    mut result: oneshot::Receiver<Result<T, CoreDbError>>,
    begin_by: Instant,
    taken: &AtomicBool,
) -> Result<T, CoreDbError> {
    let ended = match timeout_at(begin_by, &mut result).await {
        Ok(ended) => ended,
        Err(_) if !taken.swap(true, Ordering::SeqCst) => return Err(CoreDbError::Busy),
        // Begun: its end is waited for, or the caller would not know whether it was written.
        Err(_) => result.await,
    };
    ended.map_err(|_| CoreDbError::Panicked)?
}

/// `core.db`, open in the running Core.
pub struct CoreDb {
    /// `None` once it closes.
    queue: Mutex<Option<mpsc::Sender<Job>>>,
    /// How long an operation waits to be begun.
    begun_within: Duration,
    /// Held from the intent of a write of `wrappers.db` to its end, and by a cross-check.
    wrapper_writes: Arc<tokio::sync::Mutex<()>>,
    suspended: Arc<AtomicBool>,
    clock_news: Arc<AtomicU64>,
    alert_news: AlertNews,
    audit_end: AuditEnd,
    sink_seal: Seal,
    plugin_state_root: Arc<PluginStateRoot>,
}

impl fmt::Debug for CoreDb {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("CoreDb").finish_non_exhaustive()
    }
}

impl CoreDb {
    /// Opens `core.db` at `paths` and starts its writer, one of `threads` until it has closed the file. An
    /// operation it does not begin `begun_within` is refused.
    pub(crate) fn open(
        paths: &CorePaths,
        clocks: Arc<dyn Clocks>,
        alerts: Arc<Alerts>,
        spool: SpoolSize,
        begun_within: Duration,
        threads: &Threads,
        hashes: &ParameterHashes,
    ) -> Result<Self, CoreDbUnavailable> {
        let instance = instance_key_at(paths)?;
        // Whatever becomes of the file.
        hashes
            .key_from(&instance)
            .map_err(CoreDbUnavailable::NoInstanceKey)?;
        let spool_key = instance.audit_spool_key();
        let spool_key = spool_key.map_err(CoreDbUnavailable::NoInstanceKey)?;
        let spool = Spool::new(paths.data.clone(), spool_key, spool);
        let sink_seal = Seal::under(
            instance
                .audit_sink_key()
                .map_err(CoreDbUnavailable::NoInstanceKey)?,
        );
        let plugin_state_root = instance
            .plugin_state_root()
            .map_err(CoreDbUnavailable::NoInstanceKey)?;
        let (key, seal) = keys_of(instance)?;
        let store = vilicus_storage::open_core(&paths.data, &key, seal)?;
        let suspended = Arc::new(AtomicBool::new(true));
        let of_keeper = (Arc::clone(&alerts), Arc::clone(&suspended));
        let mut keeper = Keeper::resume(store, clocks, of_keeper.0, of_keeper.1, spool)?;
        let audit_end = keeper.audit_end.clone();
        let clock_news = Arc::clone(&keeper.clock_news);
        let alert_news = keeper.alert_news.clone();
        let (queue, mut jobs) = mpsc::channel::<Job>(QUEUED_JOBS);
        threads
            .spawn("core-db".to_owned(), move || {
                while let Some(job) = jobs.blocking_recv() {
                    if catch_unwind(AssertUnwindSafe(|| job(&mut keeper))).is_err() {
                        log::line(format_args!("a job of the writer of core.db panicked"));
                    }
                }
                keeper.turn(true);
                while !keeper.is_failing && keeper.alerts.is_waiting() {
                    keeper.turn(false);
                }
                if let Err(error) = keeper.store.close() {
                    log::line(format_args!("core.db closed with a failure: {error}"));
                }
            })
            .map_err(CoreDbUnavailable::Thread)?;
        // Weak, so that the alerts do not keep the writer running.
        let woken = queue.downgrade();
        alerts.written_by(Box::new(move || {
            if let Some(queue) = woken.upgrade() {
                // With the queue full, the next turn of the main loop does it.
                let _ = queue.try_send(Box::new(|keeper| keeper.turn(false)));
            }
        }));
        Ok(Self {
            queue: Mutex::new(Some(queue)),
            begun_within,
            wrapper_writes: Arc::default(),
            suspended,
            clock_news,
            alert_news,
            audit_end,
            sink_seal,
            plugin_state_root: Arc::new(plugin_state_root),
        })
    }

    fn queue(&self) -> Option<mpsc::Sender<Job>> {
        self.queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Asks for a turn, and does not wait for it. With jobs waiting already, the next one is soon.
    pub(crate) fn tick(&self) {
        if let Some(queue) = self.queue() {
            let _ = queue.try_send(Box::new(|keeper| keeper.turn(false)));
        }
    }

    /// Takes no further job: the writer ends once it ran those it has.
    pub(crate) fn stop(&self) {
        self.queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }

    async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Keeper) -> Result<T, CoreDbError> + Send + 'static,
    ) -> Result<T, CoreDbError> {
        let queue = self.queue().ok_or(CoreDbError::Closed)?;
        let begin_by = Instant::now() + self.begun_within;
        let (reply, result) = oneshot::channel();
        // Taken once: by the writer that begins the job, or by the caller that gives it up.
        let taken = Arc::new(AtomicBool::new(false));
        let job: Job = {
            let taken = Arc::clone(&taken);
            Box::new(move |keeper| {
                if !taken.swap(true, Ordering::SeqCst) {
                    let done = job(keeper);
                    // First, so that whoever changed an alert finds it told. The caller may be gone.
                    keeper.tell_of_alerts();
                    let _ = reply.send(done);
                }
            })
        };
        queue
            .send_timeout(job, self.begun_within)
            .await
            .map_err(|error| match error {
                SendTimeoutError::Timeout(_) => CoreDbError::Busy,
                SendTimeoutError::Closed(_) => CoreDbError::Closed,
            })?;
        drop(queue);
        ended(result, begin_by, &taken).await
    }

    async fn read<T: Send + 'static>(
        &self,
        read: impl FnOnce(&CoreTables<'_>) -> Result<T, vilicus_storage::Error> + Send + 'static,
    ) -> Result<T, CoreDbError> {
        self.run(|keeper| Ok(keeper.store.transaction(read)?)).await
    }

    /// Runs `work` on the passkeys and the name of the instance, in one transaction: what it reads is what it
    /// decides on, since no other job runs between.
    pub(crate) async fn passkeys<T: Send + 'static>(
        &self,
        work: impl FnOnce(&CoreTables<'_>) -> Result<T, vilicus_storage::Error> + Send + 'static,
    ) -> Result<T, CoreDbError> {
        self.read(work).await
    }

    /// The same, with what starts the delay of an addition in that transaction.
    pub(crate) async fn with_delays<T: Send + 'static>(
        &self,
        work: impl FnOnce(&CoreTables<'_>, &Delays<'_>) -> Result<T, vilicus_storage::Error>
        + Send
        + 'static,
    ) -> Result<T, CoreDbError> {
        self.run(move |keeper| {
            // A doubt from before it is not that of a new delay.
            keeper.try_turn(false)?;
            let now = keeper.clocks.read();
            let Keeper { store, time, .. } = keeper;
            let delays = Delays { time, now };
            Ok(store.transaction(|tables| work(tables, &delays))?)
        })
        .await
    }

    /// Runs `work` on where the bootstrap of the instance stands, in one transaction.
    pub(crate) async fn bootstrap<T: Send + 'static>(
        &self,
        work: impl FnOnce(&CoreTables<'_>) -> Result<T, vilicus_storage::Error> + Send + 'static,
    ) -> Result<T, CoreDbError> {
        self.read(work).await
    }

    /// Keeps `owed`, the audit entry of something that is about to be done and changes nothing here: the caller has
    /// it recorded, then says so ([`entry_recorded`](Self::entry_recorded)).
    pub(crate) async fn owe(&self, owed: OwedEntry) -> Result<(), CoreDbError> {
        self.read(move |tables| keep_entry(tables, &owed)).await
    }

    /// Has the writer of `core.db` do nothing else, from the return of this until what it gives is dropped.
    #[cfg(test)]
    pub(crate) fn hold(&self) -> std::sync::mpsc::Sender<()> {
        let (release, released) = std::sync::mpsc::channel();
        let (begin, begun) = std::sync::mpsc::channel();
        let held = self.queue().expect("open").try_send(Box::new(move |_| {
            begin.send(()).expect("the test waits");
            // Ended by the drop of its sender.
            let _ = released.recv();
        }));
        assert!(held.is_ok(), "there is room");
        begun.recv().expect("it runs");
        release
    }

    /// How many jobs the writer has not begun.
    #[cfg(test)]
    pub(crate) fn queued_jobs(&self) -> usize {
        let queue = self.queue().expect("open");
        queue.max_capacity() - queue.capacity()
    }

    /// Whether a suspension lasts. It is said from the reading that showed the doubt, also when the
    /// suspension cannot be written.
    pub(crate) fn clock_trust(&self) -> ClockTrust {
        if self.suspended.load(Ordering::SeqCst) {
            ClockTrust::Suspended
        } else {
            ClockTrust::Trusted
        }
    }

    /// The suspension that lasts, if one does.
    pub async fn suspension(&self) -> Result<Option<SuspensionRow>, CoreDbError> {
        self.read(|tables| tables.open_suspension()).await
    }

    /// The wall clock, the suspension that lasts and every deadline, all of one moment.
    pub async fn clock_state(&self) -> Result<ClockState, CoreDbError> {
        self.run(Keeper::clock_state).await
    }

    /// Every suspension there was, the oldest first.
    pub async fn suspensions(&self) -> Result<Vec<SuspensionRow>, CoreDbError> {
        self.read(|tables| tables.suspensions()).await
    }

    /// Has every adult told what `alert` gives for the time it is, with `owed`, the audit entry of what they are told.
    pub(crate) async fn tell_adults(
        &self,
        alert: impl FnOnce(UtcMillis) -> AdultsAlert + Send + 'static,
        owed: OwedEntry,
    ) -> Result<(), CoreDbError> {
        self.run(move |keeper| {
            let now = keeper.clocks.read().wall;
            let alert = Alert::from(alert(now));
            keeper.store.transaction(|tables| {
                queue::raise(tables, &alert, 1, now)?;
                keep_entry(tables, &owed)
            })?;
            log::line(format_args!("{alert}"));
            Ok(())
        })
        .await
    }

    /// Ends the suspension `id`, acknowledged by `by`, and tells every adult. `last_doubt` came with the
    /// state `by` was shown ([`ClockState`]): refused if the clocks came in doubt, or the Core was restarted, since. The caller has
    /// checked who that is: root on the administration socket (Story 5.6). No delay ends earlier for it
    /// ([`deadlines`](crate::deadlines)). It gives every deadline as it then stands; `None` when they
    /// could not be read, which takes nothing back. `owed`, the audit entry that says it was done, is kept
    /// with it: the caller has it recorded, then says so ([`entry_recorded`](Self::entry_recorded)).
    pub async fn acknowledge_suspension(
        &self,
        id: SuspensionId,
        last_doubt: u64,
        by: Acknowledger,
        owed: OwedEntry,
    ) -> Result<Option<Vec<Deadline>>, CoreDbError> {
        self.run(move |keeper| {
            keeper.acknowledge(id, last_doubt, by, false, |tables| {
                Ok(keep_entry(tables, &owed)?)
            })?;
            Ok(keeper.deadlines().ok())
        })
        .await
    }

    /// The same for the adult `member`, who confirmed it with a step-up that has an entry of its own. They were shown
    /// whether one of the delays `is_own`: refused when that, or whether they may, is another by then.
    pub(crate) async fn acknowledge_as_adult(
        &self,
        id: SuspensionId,
        last_doubt: u64,
        member: Id,
        is_own: bool,
    ) -> Result<(), CoreDbError> {
        self.run(move |keeper| {
            let by = Acknowledger::Adult(member);
            keeper.acknowledge(id, last_doubt, by, is_own, |tables| {
                let part = Part::of(tables, member)?;
                if part
                    == (Part {
                        may_acknowledge: true,
                        is_own,
                    })
                {
                    Ok(())
                } else {
                    Err(CoreDbError::NotTheirs)
                }
            })
        })
        .await
    }

    /// The clocks as they stand now, and what `member` has to do with a suspension.
    pub(crate) async fn clock_state_for(
        &self,
        member: Id,
    ) -> Result<(ClockState, Part), CoreDbError> {
        self.run(move |keeper| {
            let state = keeper.clock_state()?;
            let part = keeper
                .store
                .transaction(|tables| Part::of(tables, member))?;
            Ok((state, part))
        })
        .await
    }

    /// The wall clock of the host moves by `millis`, as this Core sees it, for the tests that cannot set that of theirs.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) async fn move_wall_for_tests(&self, millis: i64) -> Result<(), CoreDbError> {
        self.run(move |keeper| {
            let from = Arc::clone(&keeper.clocks);
            keeper.clocks = Arc::new(crate::clock::testing::Moved { from, millis });
            Ok(())
        })
        .await
    }

    /// A number that is another once a suspension began, changed or ended while this Core runs.
    pub(crate) fn clock_news(&self) -> u64 {
        self.clock_news.load(Ordering::SeqCst)
    }

    /// The audit entries of the changes made here that the audit log is not known to have, the oldest first,
    /// and how many others are there that cannot be read.
    pub(crate) async fn owed_entries(&self) -> Result<(Vec<OwedEntry>, usize), CoreDbError> {
        let stored = self.read(|tables| tables.audit_entries()).await?;
        let count = stored.len();
        let owed: Vec<OwedEntry> = stored
            .iter()
            .filter_map(|(_, entry)| OwedEntry::from_stored(entry))
            .collect();
        let unreadable = count - owed.len();
        Ok((owed, unreadable))
    }

    /// Keeps `entry`, whatever it is, as one that is owed.
    #[cfg(test)]
    pub(crate) async fn plant_audit_entry(&self, id: Id, entry: Vec<u8>) {
        let planted = self.read(move |tables| tables.append_audit_entry(id, &entry));
        planted.await.expect("planted");
    }

    /// Forgets the audit entry `id`: the audit log has it.
    pub(crate) async fn entry_recorded(&self, id: Id) -> Result<(), CoreDbError> {
        self.run(move |keeper| {
            let Keeper {
                store, audit_end, ..
            } = keeper;
            Ok(store.transaction(|tables| {
                audit_end.keep(tables)?;
                tables.remove_audit_entry(id)
            })?)
        })
        .await
    }

    /// Keeps `log` as the audit log that takes the entries, and tells the instance admin when another one
    /// did before.
    pub(crate) async fn note_audit_log(&self, log: Id) -> Result<(), CoreDbError> {
        self.run(move |keeper| {
            keeper.note_losses(|tables, last_end| {
                Ok(keep_audit_log(tables, log, last_end)?.into_iter().collect())
            })
        })
        .await
    }

    /// The last place known of the audit log (R68). It may be behind what the writer acknowledged, never ahead of
    /// it.
    pub(crate) async fn audit_end(&self) -> Result<Option<AuditReceipt>, CoreDbError> {
        self.read(|tables| {
            let Some((log, AuditHead { sequence, hash })) = tables.audit_end()? else {
                return Ok(None);
            };
            let hash = hash.try_into().map(AuditHash);
            let hash = hash.map_err(|_| vilicus_storage::Error::MalformedCoreRow {
                table: "audit_log",
                column: "hash",
            })?;
            let position = AuditPosition { sequence, hash };
            Ok(Some(AuditReceipt { log, position }))
        })
        .await
    }

    /// The last place the audit writer gave since the Core runs, which it has on disk.
    pub(crate) fn last_audit_end(&self) -> Option<AuditReceipt> {
        self.audit_end.get()
    }

    /// The same, or the last place known from before.
    pub(crate) async fn audit_end_now(&self) -> Result<Option<AuditReceipt>, CoreDbError> {
        match self.last_audit_end() {
            Some(end) => Ok(Some(end)),
            None => self.audit_end().await,
        }
    }

    /// What the keys of the state stores of the household's plugins derive from. The instance key is wiped.
    pub(crate) fn plugin_state_root(&self) -> &Arc<PluginStateRoot> {
        &self.plugin_state_root
    }

    /// What seals the records for the remote audit sink.
    pub(crate) fn sink_seal(&self) -> &Seal {
        &self.sink_seal
    }

    /// Has `end`, the last place the audit writer acknowledged, kept with a commit that is made anyway: that of
    /// the next entry owed, of the next save of the clocks, at the latest [`SAVE_INTERVAL`] and a turn from
    /// now, or of the end of the Core. A crash before it leaves an earlier place, which the log has too.
    ///
    /// [`SAVE_INTERVAL`]: crate::deadlines::SAVE_INTERVAL
    pub(crate) fn audit_end_moved(&self, end: AuditReceipt) {
        self.audit_end.set(end);
    }

    /// Keeps `end`, how the audit log stands, in the place of what was known. `lost` is how many entries it had,
    /// when it has not the last of them any more: the instance admin is told in the same commit, and then
    /// again until they acknowledge it ([`acknowledge_audit_losses`](Self::acknowledge_audit_losses)).
    pub(crate) async fn note_audit_end(
        &self,
        end: AuditReceipt,
        lost: Option<u64>,
    ) -> Result<(), CoreDbError> {
        self.run(move |keeper| {
            keeper.note_losses(|tables, last_end| {
                let replaced = keep_audit_log(tables, end.log, last_end)?;
                tables.set_audit_end(end.log, &head_of(&end.position))?;
                let lost = lost.map(|entries_before| Loss::End {
                    entries_before,
                    entries_now: end.position.sequence,
                });
                // A log that was replaced while `core.db` could not be written may have been cut since.
                Ok(replaced.into_iter().chain(lost).collect())
            })?;
            // One that waited for a commit is of the end that was lost.
            keeper.audit_end.set(end);
            Ok(())
        })
        .await
    }

    /// The losses of the audit log that nobody acknowledged yet, one row for each kind, for root to see: what root
    /// then acknowledges are these.
    pub(crate) async fn show_audit_losses(&self) -> Result<Vec<AuditLossRow>, CoreDbError> {
        self.run(Keeper::show_losses).await
    }

    /// The instance admin acknowledges the losses they were shown, which `marks` name: they are not told of them again.
    /// True when a loss that was not shown waits for an acknowledgement of its own. Refused, all of them, when what was
    /// lost since is not known apart from what was shown, as after a restart of the Core. The caller has checked that
    /// it is root on the administration socket. `owed` is kept with it, as with
    /// [`acknowledge_suspension`](Self::acknowledge_suspension).
    pub(crate) async fn acknowledge_audit_losses(
        &self,
        marks: Vec<u64>,
        owed: OwedEntry,
    ) -> Result<bool, CoreDbError> {
        self.run(move |keeper| keeper.acknowledge_losses(&marks, &owed))
            .await
    }

    /// Keeps what a check of the audit chain found in the place of what the last one did; `None`, the chain
    /// could not be checked, leaves that. `owed`, the audit entry of the check, is kept with it, as with
    /// [`acknowledge_suspension`](Self::acknowledge_suspension).
    pub(crate) async fn note_audit_check(
        &self,
        found: Option<AuditCheckResult>,
        owed: OwedEntry,
    ) -> Result<(), CoreDbError> {
        self.run(move |keeper| {
            let checked_at = keeper.clocks.read().wall;
            let alerts = keeper.store.transaction(|tables| {
                let mut alerts = Vec::new();
                if let Some(result) = &found {
                    tables.set_audit_check(&AuditCheckRow {
                        checked_at,
                        result: result.clone(),
                    })?;
                    alerts = watch::checked(tables, result, checked_at)?;
                }
                keep_entry(tables, &owed)?;
                Ok::<_, vilicus_storage::Error>(alerts)
            })?;
            for alert in alerts {
                log::line(format_args!("{alert}"));
            }
            Ok(())
        })
        .await
    }

    /// Whether the weekly check of the audit chain is due ([`watch`]).
    pub(crate) async fn is_chain_check_due(&self, is_first: bool) -> Result<bool, CoreDbError> {
        self.run(move |keeper| {
            let now = keeper.clocks.read().wall;
            Ok(keeper.store.transaction(|tables| {
                if is_first {
                    watch::begins(tables)?;
                }
                watch::is_due(tables, now)
            })?)
        })
        .await
    }

    /// What is known of the audit log from its checks. For the health of the instance (Story 11.1).
    pub async fn audit_standing(&self) -> Result<AuditStanding, CoreDbError> {
        self.read(|tables| {
            Ok(AuditStanding {
                check: tables.audit_check()?,
                not_as_sent: tables.audit_difference()?,
            })
        })
        .await
    }

    /// What is known of the checks of the audit chain beside what the last one found.
    #[cfg(test)]
    pub(crate) async fn audit_watch(
        &self,
    ) -> Result<Option<vilicus_storage::AuditWatchRow>, CoreDbError> {
        self.read(|tables| tables.audit_watch()).await
    }

    /// Keeps that the weekly check did not end.
    pub(crate) async fn chain_check_failed(&self) -> Result<(), CoreDbError> {
        self.run(|keeper| {
            let now = keeper.clocks.read().wall;
            let alert = keeper
                .store
                .transaction(|tables| watch::failed(tables, now))?;
            if let Some(alert) = alert {
                log::line(format_args!("{alert}"));
            }
            Ok(())
        })
        .await
    }

    /// Keeps that the log has not the place of entry `sequence` of `log`, which the remote audit sink was sent. The one
    /// that is known stays, unless this one is earlier in the same log: the earliest says from where on the log is not
    /// what it was. `owed` is kept with it, as with [`note_audit_check`](Self::note_audit_check).
    pub(crate) async fn note_audit_difference(
        &self,
        log: Id,
        sequence: u64,
        owed: OwedEntry,
    ) -> Result<(), CoreDbError> {
        self.run(move |keeper| {
            let found_at = keeper.clocks.read().wall;
            Ok(keeper.store.transaction(|tables| {
                let known = tables.audit_difference()?;
                if known.is_none_or(|known| known.log == log && sequence < known.sequence) {
                    tables.set_audit_difference(&AuditDifferenceRow {
                        found_at,
                        log,
                        sequence,
                    })?;
                }
                keep_entry(tables, &owed)
            })?)
        })
        .await
    }

    /// Keeps that the chain is whole up to `end`, and that the log has every place that a file of the sink names, from
    /// entry `first` to entry `last`. A difference that is known in that part is over: the log is again what the sink was
    /// sent. It gives one that the file says nothing of, and that stays.
    pub(crate) async fn note_audit_as_sent(
        &self,
        end: AuditReceipt,
        (first, last): (u64, u64),
        owed: OwedEntry,
    ) -> Result<Option<AuditDifferenceRow>, CoreDbError> {
        self.run(move |keeper| {
            let checked_at = keeper.clocks.read().wall;
            let (known, alerts) = keeper.store.transaction(|tables| {
                let result = AuditCheckResult::Whole {
                    log: end.log,
                    sequence: end.position.sequence,
                    hash: end.position.hash.0.to_vec(),
                };
                let alerts = watch::checked(tables, &result, checked_at)?;
                tables.set_audit_check(&AuditCheckRow { checked_at, result })?;
                let known = tables.audit_difference()?;
                let is_over = |known: &AuditDifferenceRow| {
                    known.log == end.log && (first..=last).contains(&known.sequence)
                };
                if known.as_ref().is_some_and(is_over) {
                    tables.remove_audit_difference()?;
                }
                keep_entry(tables, &owed)?;
                Ok::<_, vilicus_storage::Error>((tables.audit_difference()?, alerts))
            })?;
            for alert in alerts {
                log::line(format_args!("{alert}"));
            }
            Ok(known)
        })
        .await
    }

    /// The instance admin acknowledges `shown`, the difference with the sink that they saw, and nothing else that is known
    /// by now. The caller has checked that it is root on the administration socket.
    pub(crate) async fn acknowledge_audit_difference(
        &self,
        shown: AuditDifferenceRow,
        owed: OwedEntry,
    ) -> Result<(), CoreDbError> {
        self.run(move |keeper| {
            keeper.store.transaction(|tables| {
                let known = tables.audit_difference()?;
                if known.ok_or(CoreDbError::NothingLost)? != shown {
                    return Err(CoreDbError::LostAgain);
                }
                tables.remove_audit_difference()?;
                Ok(keep_entry(tables, &owed)?)
            })?;
            log::line(format_args!(
                "the instance admin acknowledged that the audit log has not entry {} as the audit sink was sent it",
                shown.sequence
            ));
            Ok(())
        })
        .await
    }

    /// What there is to say of the instance to `vilicus status`, by a Core that runs for `running`.
    pub(crate) async fn health(
        &self,
        running: Duration,
        is_unlocked: impl Fn(Id) -> bool + Send + 'static,
    ) -> Result<KeptHealth, CoreDbError> {
        self.run(move |keeper| {
            let now = keeper.clocks.read().wall;
            Ok(keeper
                .store
                .transaction(|tables| health::kept(tables, now, running, &is_unlocked))?)
        })
        .await
    }

    /// The wall clock now.
    pub(crate) async fn now(&self) -> Result<UtcMillis, CoreDbError> {
        self.run(|keeper| Ok(keeper.clocks.read().wall)).await
    }

    /// Starts a durable deadline. It is kept once this returns.
    pub async fn start_deadline(&self, start: StartDeadline) -> Result<DeadlineId, CoreDbError> {
        self.run(move |keeper| keeper.start_deadline(start)).await
    }

    /// Starts the unlock window of `member`, in place of the one they have, with the entry `owed` of it, or neither: none
    /// of a member who is suspended. The
    /// one before may be a `former` window whose end was not stored: its entry is kept in the same commit if it is there
    /// still, and the answer says whether it was.
    pub(crate) async fn start_unlock_window(
        &self,
        member: Id,
        length: UnlockWindowLength,
        owed: OwedEntry,
        former: Option<(DeadlineId, OwedEntry)>,
    ) -> Result<(DeadlineId, bool), CoreDbError> {
        self.run(move |keeper| {
            // A doubt from before it is not the new window's.
            keeper.try_turn(false)?;
            let now = keeper.clocks.read();
            let Keeper { store, time, .. } = keeper;
            store.transaction(|tables| {
                // Whoever suspends them has this wait before it, or finds the window there.
                if tables.is_suspended(member)? {
                    return Err(CoreDbError::MemberSuspended);
                }
                let kept = tables.deadlines()?;
                let former = former.filter(|(id, _)| kept.iter().any(|row| row.id == *id));
                if let Some((_, ended)) = &former {
                    keep_entry(tables, ended)?;
                }
                let window = StartDeadline::UnlockWindow { member, length };
                let id = time.start(tables, now, window)?;
                keep_entry(tables, &owed)?;
                let id = id.ok_or(CoreDbError::DeadlineExists)?;
                Ok((id, former.is_some()))
            })
        })
        .await
    }

    /// Forgets the unlock window `id`, which ended, and keeps the entry `owed` that says so, in one commit. The window
    /// may be gone already, when the member unlocked again meanwhile.
    pub(crate) async fn end_unlock_window(
        &self,
        id: DeadlineId,
        owed: OwedEntry,
    ) -> Result<(), CoreDbError> {
        self.run(move |keeper| {
            keeper.store.transaction(|tables| {
                if tables.deadlines()?.iter().any(|row| row.id == id) {
                    tables.remove_deadline(id)?;
                }
                Ok(keep_entry(tables, &owed)?)
            })
        })
        .await
    }

    /// Starts both deadlines of the recovery of `member`, or neither. They are kept once this returns.
    pub async fn start_recovery(&self, member: Id) -> Result<RecoveryDeadlines, CoreDbError> {
        self.run(move |keeper| keeper.start_recovery(member)).await
    }

    /// Forgets both deadlines of a recovery, over or not: it was cancelled, or it is done. Which of them
    /// let it go on is read before, with [`deadline`](Self::deadline).
    pub async fn close_recovery(&self, recovery: RecoveryDeadlines) -> Result<(), CoreDbError> {
        self.run(move |keeper| {
            keeper.store.transaction(|tables| {
                let kept = tables.deadlines()?;
                for id in [recovery.wait, recovery.cap] {
                    if !kept.iter().any(|row| row.id == id) {
                        return Err(CoreDbError::UnknownDeadline);
                    }
                    tables.remove_deadline(id)?;
                }
                Ok(())
            })
        })
        .await
    }

    /// Every deadline that runs, or is over and not settled, the oldest first.
    pub async fn deadlines(&self) -> Result<Vec<Deadline>, CoreDbError> {
        self.run(Keeper::deadlines).await
    }

    /// The deadline `id`, if it is kept: what waits for one asks for the very one it started.
    pub async fn deadline(&self, id: DeadlineId) -> Result<Option<Deadline>, CoreDbError> {
        let deadlines = self.deadlines().await?;
        Ok(deadlines.into_iter().find(|deadline| deadline.id == id))
    }

    /// Cancels a deadline that is not over: a veto, a cancelled recovery, an answered request.
    pub async fn cancel_deadline(&self, id: DeadlineId) -> Result<Deadline, CoreDbError> {
        self.run(move |keeper| keeper.remove_deadline(id, false))
            .await
    }

    /// Forgets a deadline that is over, once what waited for it is done: until then it is found over
    /// again after a crash.
    pub async fn settle_deadline(&self, id: DeadlineId) -> Result<Deadline, CoreDbError> {
        self.run(move |keeper| keeper.remove_deadline(id, true))
            .await
    }

    /// The household time zone.
    pub async fn time_zone(&self) -> Result<TimeZoneName, CoreDbError> {
        self.read(|tables| tables.time_zone()).await
    }

    /// Sets the household time zone.
    pub async fn set_time_zone(&self, time_zone: TimeZoneName) -> Result<(), CoreDbError> {
        self.read(move |tables| tables.set_time_zone(&time_zone))
            .await
    }

    /// The runtime policy.
    pub async fn policy(&self) -> Result<RuntimePolicy, CoreDbError> {
        self.read(RuntimePolicy::read).await
    }

    /// Sets the runtime policy.
    pub async fn set_policy(&self, policy: RuntimePolicy) -> Result<(), CoreDbError> {
        self.read(move |tables| policy.write(tables)).await
    }

    /// The alerts of the queue, the oldest first.
    pub async fn alerts(&self) -> Result<Vec<QueuedAlert>, CoreDbError> {
        self.read(queue::all).await
    }

    /// Settles who receives the alert `id`: the members its audience holds now, or the instance
    /// admin.
    pub async fn address_alert(
        &self,
        id: AlertId,
        recipients: Vec<AlertRecipient>,
    ) -> Result<(), CoreDbError> {
        self.run(move |keeper| {
            keeper.delivery(|tables, at| queue::address(tables, id, &recipients, at))
        })
        .await
    }

    /// Records that an attempt to send the alert `id` to `recipient` begins. Send nothing before this
    /// returns.
    pub async fn begin_delivery(
        &self,
        id: AlertId,
        recipient: AlertRecipient,
    ) -> Result<Attempt, CoreDbError> {
        self.run(move |keeper| {
            keeper.delivery(|tables, at| queue::begin(tables, id, recipient, at))
        })
        .await
    }

    /// Records how the attempt begun for `recipient` ended.
    pub async fn finish_delivery(
        &self,
        id: AlertId,
        recipient: AlertRecipient,
        outcome: AttemptOutcome,
    ) -> Result<(), CoreDbError> {
        self.run(move |keeper| {
            keeper.delivery(|tables, at| queue::finish(tables, id, recipient, outcome, at))
        })
        .await
    }

    /// Stores a destination that was just confirmed, in place of the one its recipient has there, and does `along` in the
    /// same transaction.
    pub(crate) async fn confirm_push_destination(
        &self,
        destination: PushDestinationRow,
        along: Along,
    ) -> Result<(), CoreDbError> {
        self.run(move |keeper| {
            let confirmed = PushDestinationRow {
                confirmed_at: keeper.clocks.read().wall,
                failing_since: None,
                ..destination
            };
            let set = |tables: &CoreTables<'_>| {
                former::replaced(tables, &confirmed, confirmed.confirmed_at)?;
                tables.set_push_destination(&confirmed)?;
                along(tables)
            };
            Ok(keeper.store.transaction(set)?)
        })
        .await
    }

    /// Removes a destination of `recipient`; false when there is none.
    pub async fn remove_push_destination(
        &self,
        recipient: AlertRecipient,
        is_second: bool,
    ) -> Result<bool, CoreDbError> {
        self.read(move |tables| tables.remove_push_destination(recipient, is_second))
            .await
    }

    /// Runs `work` in one transaction, at the time it is.
    pub(crate) async fn transaction<T: Send + 'static>(
        &self,
        work: impl FnOnce(&CoreTables<'_>, UtcMillis) -> Result<T, vilicus_storage::Error>
        + Send
        + 'static,
    ) -> Result<T, CoreDbError> {
        self.refusable(|tables, now| Ok(work(tables, now)?)).await
    }

    /// The same for work that may refuse, and then leaves nothing of what it wrote.
    pub(crate) async fn refusable<T: Send + 'static>(
        &self,
        work: impl FnOnce(&CoreTables<'_>, UtcMillis) -> Result<T, CoreDbError> + Send + 'static,
    ) -> Result<T, CoreDbError> {
        self.run(|keeper| {
            let now = keeper.clocks.read().wall;
            keeper.store.transaction(|tables| work(tables, now))
        })
        .await
    }

    /// Where notifications are pushed, and which private destinations there are.
    pub(crate) async fn reach(
        &self,
    ) -> Result<(Vec<PushDestinationRow>, Vec<PrivateDestinationRow>), CoreDbError> {
        self.read(|tables| {
            let mut places = tables.push_destinations()?;
            let former = tables.former_destinations()?;
            places.extend(former.iter().map(former::as_destination));
            Ok((places, tables.private_destinations()?))
        })
        .await
    }

    /// The destinations that others took the place of and that are to be told still.
    pub(crate) async fn former_destinations(
        &self,
    ) -> Result<Vec<FormerDestinationRow>, CoreDbError> {
        self.run(|keeper| {
            let now = keeper.clocks.read().wall;
            Ok(keeper
                .store
                .transaction(|tables| former::still_told(tables, now))?)
        })
        .await
    }

    /// `former` was told.
    pub(crate) async fn former_is_told(
        &self,
        former: FormerDestinationRow,
    ) -> Result<(), CoreDbError> {
        self.read(move |tables| tables.remove_former_destination(&former).map(drop))
            .await
    }

    /// The remote audit sink, if there is one.
    pub(crate) async fn audit_sink(&self) -> Result<Option<AuditSinkRow>, CoreDbError> {
        self.read(|tables| tables.audit_sink()).await
    }

    /// Where it is said that the alerts of an account changed: one is raised, raised again, over or marked as seen.
    pub(crate) fn alert_news(&self) -> tokio_watch::Receiver<AlertMarks> {
        self.alert_news.0.subscribe()
    }

    /// Whether what is told to the instance admin and to each member arrives.
    pub async fn reached(&self) -> Result<Vec<Reached>, CoreDbError> {
        self.run(|keeper| {
            let now = keeper.clocks.read().wall;
            Ok(keeper
                .store
                .transaction(|tables| push::reached(tables, now))?)
        })
        .await
    }

    /// Begins what is to be pushed now, to nobody of `busy` ([`crate::push`]).
    pub(crate) async fn begin_pushes(
        &self,
        busy: Vec<AlertRecipient>,
    ) -> Result<push::Due, CoreDbError> {
        self.run(move |keeper| {
            let now = keeper.clocks.read().wall;
            let due = keeper
                .store
                .transaction(|tables| push::begin(tables, &busy, now));
            Ok(due?)
        })
        .await
    }

    /// Records how each destination that was tried for `push` answered, in their order.
    pub(crate) async fn finish_push(
        &self,
        push: Arc<Push>,
        tried: Vec<Sent>,
    ) -> Result<(), CoreDbError> {
        self.run(move |keeper| {
            let now = keeper.clocks.read().wall;
            let finish = |tables: &CoreTables<'_>| push::finish(tables, &push, &tried, now);
            Ok(keeper.store.transaction(finish)?)
        })
        .await
    }

    /// The household key version `member` last confirmed, below which their unlock accepts none
    /// (D162). For a member this file holds none of, what it knew is lost with the one it replaces.
    pub async fn last_confirmed_version(
        &self,
        member: Id,
    ) -> Result<LastConfirmedVersion, CoreDbError> {
        let stored = self
            .read(move |tables| tables.household_key_version(member))
            .await?;
        Ok(stored.map_or(
            LastConfirmedVersion::CoreDbLost,
            LastConfirmedVersion::Known,
        ))
    }

    /// Records the household key version `version` a new enrollment is about to commit `member` to, in
    /// place of any other: before `enroll` or `found_household`, and nowhere else. A higher version, left
    /// by an enrollment that did not commit, would shut them out.
    pub async fn replace_confirmed_version(
        &self,
        member: Id,
        version: u32,
    ) -> Result<(), CoreDbError> {
        self.read(move |tables| tables.replace_household_key_version(member, version))
            .await
    }

    /// Raises the version `member` confirmed to `version`, the one an accepted unlock returned; a later
    /// one stays.
    pub async fn raise_confirmed_version(
        &self,
        member: Id,
        version: u32,
    ) -> Result<(), CoreDbError> {
        self.read(move |tables| tables.raise_household_key_version(member, version))
            .await
    }

    /// The copy of the `wrappers.db` counter, read before a verified opening and given back to its
    /// cross-check. It waits for a write under way.
    pub async fn wrapper_counter(&self) -> Result<WrapperCounterCopy, CoreDbError> {
        let _alone = self.alone_on_wrappers().await?;
        let row = self.read(|tables| tables.wrapper_counter()).await?;
        Ok(WrapperCounterCopy(row))
    }

    /// Waits until no write of `wrappers.db` is under way, and keeps others from starting.
    async fn alone_on_wrappers(&self) -> Result<OwnedMutexGuard<()>, CoreDbError> {
        timeout(
            self.begun_within,
            Arc::clone(&self.wrapper_writes).lock_owned(),
        )
        .await
        .map_err(|_| CoreDbError::Busy)
    }

    /// Records that a write is about to take `wrappers.db`, verified at `counter`, one further. Write
    /// nothing before this returns, then confirm it, or withdraw it. One write is intended at a time: this
    /// waits for the one under way, whose confirmation makes `counter` stale. An intent a crash left is
    /// settled first ([`settle_wrapper_counter`](Self::settle_wrapper_counter)).
    pub async fn intend_wrapper_write(
        &self,
        counter: u64,
    ) -> Result<IntendedWrapperWrite, CoreDbError> {
        let nothing = |_: &CoreTables<'_>| Ok(Ok::<(), core::convert::Infallible>(()));
        let Ok(intended) = self.intend_wrapper_write_with(counter, nothing).await?;
        Ok(intended)
    }

    /// The same, with what `also` stores of that write in one transaction with the intent. What `also` refuses is not
    /// intended either: it stores nothing then.
    pub(crate) async fn intend_wrapper_write_with<E: Send + 'static>(
        &self,
        counter: u64,
        also: impl FnOnce(&CoreTables<'_>) -> Result<Result<(), E>, vilicus_storage::Error>
        + Send
        + 'static,
    ) -> Result<Result<IntendedWrapperWrite, E>, CoreDbError> {
        let alone = self.alone_on_wrappers().await?;
        self.run(move |keeper| {
            keeper.store.transaction(|tables| {
                let row = tables.wrapper_counter()?;
                let next = counter
                    .checked_add(1)
                    .filter(|_| row.confirmed == Some(counter) && row.intended.is_none())
                    .ok_or(CoreDbError::WrapperCounter)?;
                if let Err(refused) = also(tables)? {
                    return Ok(Err(refused));
                }
                tables.set_wrapper_counter(WrapperCounterRow {
                    intended: Some(next),
                    ..row
                })?;
                Ok(Ok(IntendedWrapperWrite {
                    counter: next,
                    alone: Some(alone),
                }))
            })
        })
        .await
    }

    /// Records that `wrappers.db` committed the intended write. After a failure the write is still
    /// intended, and the caller tries again: dropped then, it is an intent nobody knows the end of.
    pub async fn confirm_wrapper_write(
        &self,
        intended: &mut IntendedWrapperWrite,
    ) -> Result<(), CoreDbError> {
        self.end_wrapper_write(intended, true).await
    }

    /// Records that the intended write was refused before it reached `wrappers.db`, such as an enrollment
    /// whose token was wrong: the next cross-check does not look for it. After a failure the caller tries
    /// again, as for [`confirm_wrapper_write`](Self::confirm_wrapper_write).
    pub async fn withdraw_wrapper_write(
        &self,
        intended: &mut IntendedWrapperWrite,
    ) -> Result<(), CoreDbError> {
        self.end_wrapper_write(intended, false).await
    }

    async fn end_wrapper_write(
        &self,
        intended: &mut IntendedWrapperWrite,
        is_written: bool,
    ) -> Result<(), CoreDbError> {
        let counter = intended.counter;
        self.run(move |keeper| {
            keeper.store.transaction(|tables| {
                let row = tables.wrapper_counter()?;
                if row.intended != Some(counter) {
                    return Err(CoreDbError::WrapperCounter);
                }
                tables.set_wrapper_counter(WrapperCounterRow {
                    confirmed: if is_written {
                        row.intended
                    } else {
                        row.confirmed
                    },
                    intended: None,
                })?;
                Ok(())
            })
        })
        .await?;
        intended.alone = None;
        Ok(())
    }

    /// Brings the copy to the counter of `verified`, a set whose MAC was checked and whose counter was
    /// compared with `copy`, and alerts every adult when the two do not tell of an ordinary past
    /// ([`counter_finding`]). It waits for a write under way, and answers
    /// [`VerifyAgain`](CoreDbError::VerifyAgain) after one: what was verified may be from before it.
    pub async fn settle_wrapper_counter(
        &self,
        copy: WrapperCounterCopy,
        verified: &Verified,
    ) -> Result<(), CoreDbError> {
        self.settle_counter(copy, verified.counter()).await
    }

    async fn settle_counter(
        &self,
        copy: WrapperCounterCopy,
        counter: u64,
    ) -> Result<(), CoreDbError> {
        let _alone = self.alone_on_wrappers().await?;
        self.run(move |keeper| {
            let now = keeper.clocks.read();
            keeper.store.transaction(|tables| {
                let row = tables.wrapper_counter()?;
                if row != copy.0 {
                    return Err(CoreDbError::VerifyAgain);
                }
                if row.confirmed.is_some_and(|confirmed| counter < confirmed) {
                    return Err(CoreDbError::WrapperCounter);
                }
                if let Some(finding) = counter_finding(row, counter) {
                    let alert = Alert::from(alert_of(finding));
                    log::line(format_args!("{alert}"));
                    queue::raise(tables, &alert, 1, now.wall)?;
                    tables.set_counter_finding(finding.word(), now.wall)?;
                }
                tables.set_wrapper_counter(WrapperCounterRow {
                    confirmed: Some(counter),
                    intended: None,
                })?;
                Ok(())
            })
        })
        .await
    }
}

/// Looks at `wrappers.db` in `data` as the Core starts, before any member unlocks, and alerts every
/// adult when it is refused, one that is older than `core.db` knows included, or when it is missing though
/// `core.db` knows that there was one (D162). Without `core.db`, a missing one says nothing: the household
/// may be new.
pub(crate) async fn check_wrappers(data: &Path, core_db: Option<&CoreDb>, alerts: &Alerts) {
    match look_at_wrappers(data, core_db).await {
        Ok(WrappersState::Missing) => alerts.raise(AdultsAlert::WrappersMissing),
        Ok(_) => {}
        Err(NoWrappers::NotOpen(error)) => {
            log::line(format_args!(
                "wrappers.db is refused, and nobody can unlock: {error}"
            ));
            if let Some(alert) = error.alert() {
                alerts.raise(alert);
            }
        }
        Err(NoWrappers::NotKnown(Some(error))) => {
            log::line(format_args!(
                "wrappers.db could not be compared with core.db: {error}"
            ));
        }
        Err(NoWrappers::NotKnown(None)) => {}
    }
}

/// The counter of `wrappers.db` in `data`, which is opened and closed again; `None` when there is none.
async fn counter_of_wrappers(data: &Path) -> Result<Option<u64>, NoWrappers> {
    let data = data.to_owned();
    let opened = tokio::task::spawn_blocking(move || Wrappers::open(&data)?.counter()).await;
    // It ends otherwise only with the runtime, or by a panic, which aborts (D131).
    match opened.map_err(|_| NoWrappers::NotKnown(None))? {
        Ok(counter) => Ok(Some(counter)),
        Err(KeyError::Storage(vilicus_storage::Error::Io(error)))
            if error.kind() == io::ErrorKind::NotFound =>
        {
            Ok(None)
        }
        Err(error) => Err(NoWrappers::NotOpen(error)),
    }
}

/// Why it is not known how `wrappers.db` is.
enum NoWrappers {
    /// It is refused, or could not be read.
    NotOpen(KeyError),
    /// `core.db` did not say whether there should be one, nor how old it may be; `None` when that is not open.
    NotKnown(Option<CoreDbError>),
}

/// Looks at `wrappers.db` in `data`, beside what `core_db` knows of it. A file that is behind the counter confirmed
/// there is refused at every unlock, and so it is here. One that is ahead has a write that is not confirmed yet, or
/// that a crash kept from it.
async fn look_at_wrappers(
    data: &Path,
    core_db: Option<&CoreDb>,
) -> Result<WrappersState, NoWrappers> {
    // What was confirmed before the file is read is in it, also when a write ends between the two.
    let row = match core_db {
        Some(core_db) => core_db.read(|tables| tables.wrapper_counter()).await,
        None => {
            return counter_of_wrappers(data)
                .await
                .and(Err(NoWrappers::NotKnown(None)));
        }
    };
    let found = counter_of_wrappers(data).await?;
    let row = row.map_err(|error| NoWrappers::NotKnown(Some(error)))?;
    match (found, row.confirmed) {
        (Some(wrappers), Some(core)) if wrappers < core => {
            Err(NoWrappers::NotOpen(KeyError::RolledBack { wrappers, core }))
        }
        (Some(_), _) => Ok(WrappersState::Opens),
        (None, _) if row.confirmed.max(row.intended) > Some(0) => Ok(WrappersState::Missing),
        (None, _) => Ok(WrappersState::NoneYet),
    }
}

/// How `wrappers.db` in `data` is now, for `vilicus status`, with why when it is not as it should be; `None` when nobody
/// can say. One that a member's unlock would refuse for what is in it opens here: only the household key shows that.
pub(crate) async fn wrappers_state(
    data: &Path,
    core_db: Option<&CoreDb>,
) -> Option<(WrappersState, Option<KeyError>)> {
    match look_at_wrappers(data, core_db).await {
        Ok(state) => Some((state, None)),
        Err(NoWrappers::NotOpen(error)) => {
            let state = match &error {
                KeyError::RolledBack { .. } => WrappersState::Older,
                error if error.shows_tampering() => WrappersState::Refused,
                _ => WrappersState::Unreadable,
            };
            Some((state, Some(error)))
        }
        Err(NoWrappers::NotKnown(_)) => None,
    }
}

#[cfg(test)]
pub(crate) mod tests;

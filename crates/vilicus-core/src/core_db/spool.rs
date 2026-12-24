//! The audit spool (`doc/architecture.md` section 17; spine AD-17; Story 6.3): the entries that wait for the
//! audit writer, in the order they came.
//!
//! The writer thread of `core.db` owns it, because an entry and what `core.db` knows of it go together. An
//! entry is sealed under a key of the instance key, for its spool and its number there, and written in a
//! ring of slots ([`AuditSpoolFile`]); then `core.db` keeps the number of the next one, among the rows its MAC
//! covers. An entry is passed over by the number of the first one that waits, kept there as well.
//!
//! # What is found of a change made on the disk
//!
//! - An entry that was altered, or put in the place of another, does not open.
//! - One that was removed, first, last or between, is missing under a number `core.db` says waits.
//! - An older copy of the file, or another file, has other entries under these numbers, or none.
//! - A row of an older `core.db` put beside today's others is refused with the file ([`super`]).
//!
//! Each such entry is passed over with an alert, and the ones after it are sent. What is not found: an older
//! copy of `core.db` and of the spool together, as nothing of either tells its age. The entries that waited
//! then are sent again, and recorded once; those that came later are missing without a word.
//!
//! # A crash between two steps
//!
//! An entry that was written while `core.db` could not be is found as the spool is opened: it is sealed for the
//! number that comes next. One that was sent and not yet passed over is sent again, and the audit writer knows
//! it by its id.

use std::path::PathBuf;
use std::time::Duration;

use vilicus_crypto::{AuditSpoolKey, AuditSpoolPlace, CryptoError, os_random};
use vilicus_storage::{AuditSpoolFile, AuditSpoolIdentity, AuditSpoolRow, CoreStore};
use vilicus_types::UtcMillis;

use super::{CoreDb, CoreDbError, Keeper};
use crate::alert::{Alert, Alerts, InstanceAdminAlert, queue};
use crate::audit::{OwedEntry, Standing};
use crate::log;

/// Entries the spool takes beyond the operator's setting, for the emergency set alone. `[ASSUMPTION]`.
const EMERGENCY_RESERVE: u32 = 1_000;

/// Entries read at once, and passed over in one commit.
const PAGE: u64 = 64;

/// Time before another attempt to open or make the file.
const RETRY_WAIT: Duration = Duration::from_secs(60);

/// How many entries the spool takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SpoolSize {
    /// Of any kind.
    pub(crate) entries: u32,
    /// Then, of the emergency set.
    pub(crate) reserve: u32,
}

impl SpoolSize {
    /// The size for the operator's setting of `entries`.
    pub(crate) const fn of(entries: u32) -> Self {
        Self {
            entries,
            reserve: EMERGENCY_RESERVE,
        }
    }

    fn slots(self) -> u32 {
        self.entries.saturating_add(self.reserve)
    }
}

/// How the spool stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SpoolState {
    /// How many entries wait.
    pub(crate) waiting: u64,
    /// Whether it takes another one that is not of the emergency set.
    pub(crate) has_room: bool,
}

/// Why the spool did not do what was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpoolRefused {
    /// It has no room for this entry.
    Full,
    /// There is none for now: `core.db` is not open, the file cannot be made, read or written, or the Core
    /// stops and its key is wiped.
    Unavailable,
    /// Nobody knows how it stands: `core.db` has too much to do.
    Unknown,
}

impl From<CoreDbError> for SpoolRefused {
    fn from(error: CoreDbError) -> Self {
        match error {
            CoreDbError::Busy | CoreDbError::Panicked => Self::Unknown,
            _ => Self::Unavailable,
        }
    }
}

/// An entry that waits.
#[derive(Debug)]
pub(crate) struct Spooled {
    pub(crate) number: u64,
    /// `None` when what the disk has under this number is not the entry that was written there.
    pub(crate) entry: Option<OwedEntry>,
}

/// The open spool.
struct Ring {
    file: AuditSpoolFile,
    row: AuditSpoolRow,
    /// The first number as `core.db` has it: a slot is written again only once its entry is passed over there,
    /// or a crash would have it wait again.
    kept_first: u64,
}

/// The spool of the writer thread.
pub(super) struct Spool {
    directory: PathBuf,
    key: AuditSpoolKey,
    size: SpoolSize,
    ring: Option<Ring>,
    /// When the file may be tried again, on the monotonic clock.
    again: Duration,
    /// It failed last time: said once, not at each entry.
    is_failing: bool,
}

/// What failed, for the log.
type Failed = Box<dyn std::error::Error + Send + Sync>;

fn identity_of(row: &AuditSpoolRow) -> AuditSpoolIdentity {
    AuditSpoolIdentity {
        spool: row.spool,
        slots: row.slots,
    }
}

fn slot_of(row: &AuditSpoolRow, number: u64) -> u32 {
    // Below `slots`, a `u32`. A row has one slot at least.
    (number % u64::from(row.slots.max(1))) as u32
}

impl Spool {
    pub(super) fn new(directory: PathBuf, key: AuditSpoolKey, size: SpoolSize) -> Self {
        Self {
            directory,
            key,
            size,
            ring: None,
            again: Duration::ZERO,
            is_failing: false,
        }
    }

    /// What the file has as the entry `number`; `None` when that is no entry of this spool and number.
    fn sealed_at(
        &self,
        file: &AuditSpoolFile,
        row: &AuditSpoolRow,
        number: u64,
    ) -> Result<Option<Vec<u8>>, Failed> {
        match file.read(slot_of(row, number))? {
            Some((written, sealed)) if written == number => self.unsealed(row, number, &sealed),
            _ => Ok(None),
        }
    }

    fn unsealed(
        &self,
        row: &AuditSpoolRow,
        number: u64,
        sealed: &[u8],
    ) -> Result<Option<Vec<u8>>, Failed> {
        let place = AuditSpoolPlace {
            spool: row.spool,
            sequence: number,
        };
        match self.key.open(place, sealed) {
            Ok(entry) => Ok(Some(entry)),
            Err(CryptoError::Open) => Ok(None),
            Err(error) => Err(format!("{error:?}").into()),
        }
    }

    /// Opens the spool where the last process left it, or makes one.
    fn open(&mut self, keeper: &mut KeeperParts<'_>) -> Result<Ring, Failed> {
        let store = &mut *keeper.store;
        let known = store.transaction(|tables| tables.audit_spool())?;
        let file = AuditSpoolFile::open(&self.directory)?;
        // How many entries are lost with a file that is gone.
        let mut lost = 0;
        let found = match (known, file) {
            (Some(row), Some(file)) => Some((row, file)),
            (Some(row), None) => {
                lost = row.next - row.first;
                None
            }
            (None, Some(file)) => {
                let adopted = self.adopted(&file)?;
                lost = adopted.unread;
                adopted.row.map(|row| (row, file))
            }
            (None, None) => None,
        };
        if let Some((mut row, file)) = found {
            let kept = row;
            while row.next - row.first < u64::from(row.slots)
                && self.sealed_at(&file, &row, row.next)?.is_some()
            {
                row.next += 1;
            }
            if row.first < row.next || self.is_as_wanted(&file, &row)? {
                if row.first < row.next {
                    log::line(format_args!(
                        "audit: {} entries wait in the spool, {} of them unknown to core.db",
                        row.next - row.first,
                        row.next - kept.next
                    ));
                }
                let kept_first = row.first;
                let mut ring = Ring {
                    file,
                    row,
                    kept_first,
                };
                if known != Some(row) {
                    self.keep(&mut ring, 0, keeper);
                }
                return Ok(ring);
            }
        }
        self.made(store, lost, keeper.wall)
    }

    /// Whether an empty spool can be kept as it is.
    fn is_as_wanted(&self, file: &AuditSpoolFile, row: &AuditSpoolRow) -> Result<bool, Failed> {
        Ok(row.slots == self.size.slots() && file.identity()? == Some(identity_of(row)))
    }

    /// Makes a new, empty spool in the place of the one there, and tells the instance admin of the `lost`
    /// entries of that one.
    fn made(&self, store: &mut CoreStore, lost: u64, now: UtcMillis) -> Result<Ring, Failed> {
        let mut spool = [0; 16];
        os_random(&mut spool)?;
        let row = AuditSpoolRow {
            spool,
            slots: self.size.slots(),
            first: 0,
            next: 0,
        };
        let file = AuditSpoolFile::create(&self.directory, identity_of(&row))?;
        if lost > 0 {
            log::line(format_args!(
                "audit: {lost} entries of the spool are lost with its file"
            ));
        }
        store.transaction(|tables| {
            tables.set_audit_spool(row)?;
            tell_altered(tables, lost, now)
        })?;
        Ok(Ring {
            file,
            row,
            kept_first: 0,
        })
    }

    /// What the entries of `file` say of the spool, for a `core.db` that was made after it: every one that
    /// opens waits, those that were sent as well, which the audit writer knows.
    fn adopted(&self, file: &AuditSpoolFile) -> Result<Adopted, Failed> {
        let mut adopted = Adopted {
            row: None,
            unread: 0,
        };
        let Some(AuditSpoolIdentity { spool, slots }) = file.identity()? else {
            return Ok(adopted);
        };
        for slot in 0..slots {
            let Some((number, sealed)) = file.read(slot)? else {
                continue;
            };
            let row = adopted.row.unwrap_or(AuditSpoolRow {
                spool,
                slots,
                first: number,
                next: number,
            });
            let is_there = slot_of(&row, number) == slot;
            if is_there && self.unsealed(&row, number, &sealed)?.is_some() {
                adopted.row = Some(AuditSpoolRow {
                    first: row.first.min(number),
                    next: row.next.max(number + 1),
                    ..row
                });
            } else {
                adopted.unread += 1;
            }
        }
        if let Some(row) = &mut adopted.row {
            // Each is found missing in its turn. One from before the ring went round was put there again.
            adopted.unread = 0;
            row.first = row.first.max(row.next.saturating_sub(u64::from(slots)));
        }
        Ok(adopted)
    }

    /// The most entries that may wait when one of `standing` comes.
    fn limit(&self, row: &AuditSpoolRow, standing: Standing) -> u64 {
        u64::from(match standing {
            // The file has the size of an earlier setting until it is empty.
            Standing::Ordinary => self
                .size
                .entries
                .min(row.slots.saturating_sub(self.size.reserve)),
            Standing::Emergency => row.slots,
        })
    }

    fn state(&self, ring: &Ring) -> SpoolState {
        let Ring {
            row, kept_first, ..
        } = ring;
        SpoolState {
            waiting: row.next - row.first,
            has_room: row.next - kept_first < self.limit(row, Standing::Ordinary),
        }
    }

    fn failed(&mut self, what: &str, error: &dyn std::fmt::Display) {
        if !std::mem::replace(&mut self.is_failing, true) {
            log::line(format_args!("audit: {what}: {error}"));
        }
    }

    /// The spool, opened when it was not yet. It is taken out while it is worked on.
    fn take(&mut self, keeper: &mut KeeperParts<'_>) -> Result<Ring, SpoolRefused> {
        if let Some(ring) = self.ring.take() {
            return Ok(ring);
        }
        if keeper.monotonic < self.again {
            return Err(SpoolRefused::Unavailable);
        }
        match self.open(keeper) {
            Ok(ring) => {
                self.is_failing = false;
                Ok(ring)
            }
            Err(error) => {
                self.again = keeper.monotonic.saturating_add(RETRY_WAIT);
                self.failed(
                    "there is no spool, and nothing waits for the writer",
                    &error,
                );
                Err(SpoolRefused::Unavailable)
            }
        }
    }

    /// Has `core.db` keep where `ring` stands, and tells of `altered` entries in the same commit. What fails
    /// is made good by the next one, or found as the spool is opened.
    fn keep(&mut self, ring: &mut Ring, altered: u64, keeper: &mut KeeperParts<'_>) {
        let (row, now) = (ring.row, keeper.wall);
        let kept = keeper.store.transaction(|tables| {
            tables.set_audit_spool(row)?;
            tell_altered(tables, altered, now)
        });
        match kept {
            Ok(()) => {
                ring.kept_first = row.first;
                self.is_failing = false;
            }
            Err(error) => {
                if altered > 0 {
                    keeper.alerts.raise(InstanceAdminAlert::AuditSpoolAltered);
                }
                self.failed("core.db does not know where the spool stands", &error);
            }
        }
    }

    fn append(
        &mut self,
        ring: &mut Ring,
        owed: &OwedEntry,
        standing: Standing,
        keeper: &mut KeeperParts<'_>,
    ) -> Result<(), SpoolRefused> {
        let number = ring.row.next;
        if number - ring.kept_first >= self.limit(&ring.row, standing) {
            return Err(SpoolRefused::Full);
        }
        let place = AuditSpoolPlace {
            spool: ring.row.spool,
            sequence: number,
        };
        let stored = owed.to_stored().map_err(|_| SpoolRefused::Unavailable)?;
        // Refused once the Core stops, which says so.
        let sealed = self
            .key
            .seal(place, stored.as_bytes())
            .map_err(|_| SpoolRefused::Unavailable)?;
        if let Err(error) = ring.file.write(slot_of(&ring.row, number), number, &sealed) {
            self.failed("the spool cannot be written", &error);
            return Err(SpoolRefused::Unavailable);
        }
        ring.row.next += 1;
        self.keep(ring, 0, keeper);
        Ok(())
    }

    fn page(&mut self, ring: &Ring) -> Result<Vec<Spooled>, SpoolRefused> {
        let row = &ring.row;
        let mut page = Vec::new();
        for number in row.first..row.next.min(row.first + PAGE) {
            let entry = match ring.file.read(slot_of(row, number)) {
                Ok(Some((written, sealed))) if written == number => self
                    .unsealed(row, number, &sealed)
                    .map_err(|_| SpoolRefused::Unavailable)?,
                Ok(_) => None,
                Err(error) => {
                    // It would keep every other one waiting for as long as the disk is so.
                    log::line(format_args!("audit: the spool, entry {number}: {error}"));
                    None
                }
            };
            page.push(Spooled {
                number,
                entry: entry.as_deref().and_then(OwedEntry::from_stored),
            });
        }
        Ok(page)
    }

    /// The entries before `next` were recorded, or are given up: `altered` of them.
    fn passed(&mut self, ring: &mut Ring, next: u64, altered: u64, keeper: &mut KeeperParts<'_>) {
        ring.row.first = next.clamp(ring.row.first, ring.row.next);
        self.keep(ring, altered, keeper);
        if ring.row.first == ring.row.next
            && ring.kept_first == ring.row.first
            && !self.is_as_wanted(&ring.file, &ring.row).unwrap_or(false)
        {
            match self.made(keeper.store, 0, keeper.wall) {
                Ok(made) => *ring = made,
                Err(error) => self.failed("the spool keeps its size", &error),
            }
        }
    }
}

/// What an adopted file holds.
struct Adopted {
    row: Option<AuditSpoolRow>,
    /// Slots with something that is no entry under this instance key.
    unread: u64,
}

fn tell_altered(
    tables: &vilicus_storage::CoreTables<'_>,
    altered: u64,
    now: UtcMillis,
) -> Result<(), vilicus_storage::Error> {
    if altered == 0 {
        return Ok(());
    }
    let alert = Alert::from(InstanceAdminAlert::AuditSpoolAltered);
    log::line(format_args!("{alert}"));
    let times = u32::try_from(altered).unwrap_or(u32::MAX);
    queue::raise(tables, &alert, times, now)
}

/// What the spool uses of the writer thread, at one moment.
struct KeeperParts<'a> {
    store: &'a mut CoreStore,
    alerts: &'a Alerts,
    monotonic: Duration,
    wall: UtcMillis,
}

impl Keeper {
    fn with_spool<T>(
        &mut self,
        work: impl FnOnce(&mut Spool, &mut Ring, &mut KeeperParts<'_>) -> Result<T, SpoolRefused>,
    ) -> Result<(T, SpoolState), SpoolRefused> {
        let now = self.clocks.read();
        let mut parts = KeeperParts {
            store: &mut self.store,
            alerts: &self.alerts,
            monotonic: now.monotonic,
            wall: now.wall,
        };
        let spool = &mut self.spool;
        let mut ring = spool.take(&mut parts)?;
        let done = work(spool, &mut ring, &mut parts);
        let state = spool.state(&ring);
        spool.ring = Some(ring);
        Ok((done?, state))
    }
}

impl CoreDb {
    async fn with_spool<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Spool, &mut Ring, &mut KeeperParts<'_>) -> Result<T, SpoolRefused>
        + Send
        + 'static,
    ) -> Result<(T, SpoolState), SpoolRefused> {
        self.run(move |keeper| Ok(keeper.with_spool(work))).await?
    }

    /// How the spool stands.
    pub(crate) async fn spool_state(&self) -> Result<SpoolState, SpoolRefused> {
        let ((), state) = self.with_spool(|_, _, _| Ok(())).await?;
        Ok(state)
    }

    /// Has `owed` wait in the spool, after the others, on the disk once this returns.
    pub(crate) async fn spool(
        &self,
        owed: OwedEntry,
        standing: Standing,
    ) -> Result<SpoolState, SpoolRefused> {
        let append = move |spool: &mut Spool, ring: &mut Ring, keeper: &mut KeeperParts<'_>| {
            spool.append(ring, &owed, standing, keeper)
        };
        let ((), state) = self.with_spool(append).await?;
        Ok(state)
    }

    /// The first entries that wait.
    pub(crate) async fn spooled(&self) -> Result<Vec<Spooled>, SpoolRefused> {
        let (page, _) = self.with_spool(|spool, ring, _| spool.page(ring)).await?;
        Ok(page)
    }

    /// Those before the number `next` wait no more: the log has them, or refuses them for good, or they were
    /// altered, as `altered` of them were.
    pub(crate) async fn spool_passed(
        &self,
        next: u64,
        altered: u64,
    ) -> Result<SpoolState, SpoolRefused> {
        let pass = move |spool: &mut Spool, ring: &mut Ring, keeper: &mut KeeperParts<'_>| {
            spool.passed(ring, next, altered, keeper);
            Ok(())
        };
        let ((), state) = self.with_spool(pass).await?;
        Ok(state)
    }
}

#[cfg(test)]
pub(crate) mod tests;

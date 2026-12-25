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
//! - An older `core.db`, or a new one, does not know what came since: the file says it. It is read whole as it
//!   is opened, and every entry that opens at or past the first one known to wait waits, those that were sent
//!   as well. A number without its entry before the last of them is one of the above.
//! - A file that is of another spool than `core.db` says is taken for what it holds, and what `core.db` had
//!   waiting is missing. One that is no spool any more is replaced.
//!
//! Each such entry is passed over with an alert, and the ones after it are sent. What is not found is a loss
//! that both are changed for: an older `core.db`, beside an older spool, none, or one whose last entries, which
//! that `core.db` does not know, were cut or altered. Nothing of either tells its age. The entries that are
//! left are sent, and recorded once.
//!
//! # A crash between two steps
//!
//! An entry that was written while `core.db` could not be is found as the spool is opened, as above. One that
//! was written in part was promised to nobody: it is the last, and the next one takes its place. One that was
//! sent and not yet passed over is sent again, and the audit writer knows it by its id.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use vilicus_crypto::{AuditSpoolKey, AuditSpoolPlace, CryptoError, KeyMemoryError, os_random};
use vilicus_storage::{AuditSpoolFile, AuditSpoolIdentity, AuditSpoolRow, CoreStore};
use vilicus_types::UtcMillis;

use super::{CoreDb, CoreDbError, Keeper};
use crate::alert::{Alert, Alerts, InstanceAdminAlert, queue};
use crate::audit::{OwedEntry, Share, Standing};
use crate::log;

/// Entries the spool takes beyond the operator's setting, for the emergency set alone. `[ASSUMPTION]`.
const EMERGENCY_RESERVE: u32 = 1_000;

/// The part of the operator's setting that entries of what changed nothing take at most: a client that repeats
/// reads, or requests that are refused, never stops a write. `[ASSUMPTION]`.
pub(crate) const NO_EFFECT_SHARE: (u64, u64) = (4, 5);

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
    /// Whether it takes another one of a write.
    pub(crate) has_room: bool,
    /// Whether it takes another one of what changes nothing.
    pub(crate) has_room_for_reads: bool,
}

/// Why the spool did not do what was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpoolRefused {
    /// It has no room for this entry.
    Full,
    /// There is none for now: `core.db` is not open, or the file cannot be made, read or written.
    Unavailable,
    /// There is none any more: the Core stops, and its key is wiped.
    Over,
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

impl From<CryptoError> for SpoolRefused {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::KeyMemory(KeyMemoryError::Wiped) => Self::Over,
            _ => Self::Unavailable,
        }
    }
}

/// Why a place that waits has no entry to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NoEntry {
    /// What the disk has there is not what was written.
    Altered,
    /// It is, and in no form this version knows: another version of the Core wrote it.
    Unknown,
}

/// An entry that waits.
#[derive(Debug)]
pub(crate) struct Spooled {
    pub(crate) number: u64,
    pub(crate) entry: Result<OwedEntry, NoEntry>,
}

/// The open spool.
struct Ring {
    file: AuditSpoolFile,
    row: AuditSpoolRow,
    /// The row as `core.db` has it; `None` when it has none, or one that the file outlived.
    kept: Option<AuditSpoolRow>,
}

impl Ring {
    /// The first number as `core.db` has it: a slot is written again only once its entry is passed over there,
    /// or a crash would have it wait again.
    fn kept_first(&self) -> u64 {
        self.kept.map_or(self.row.first, |kept| kept.first)
    }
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
    /// Has `core.db` refuse to be told of the spool.
    #[cfg(test)]
    is_untold: bool,
}

/// What failed, for the log.
type Failed = Box<dyn std::error::Error + Send + Sync>;

fn identity_of(row: &AuditSpoolRow) -> AuditSpoolIdentity {
    AuditSpoolIdentity {
        spool: row.spool,
        slots: row.slots,
    }
}

/// How many entries wait by `row`.
fn waiting_of(row: &AuditSpoolRow) -> u64 {
    row.next - row.first
}

fn slot_of(slots: u32, number: u64) -> u32 {
    // Below `slots`, a `u32`. A spool has one slot at least.
    (number % u64::from(slots.max(1))) as u32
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
            #[cfg(test)]
            is_untold: false,
        }
    }

    fn unsealed(
        &self,
        spool: [u8; 16],
        number: u64,
        sealed: &[u8],
    ) -> Result<Option<Vec<u8>>, CryptoError> {
        let place = AuditSpoolPlace {
            spool,
            sequence: number,
        };
        match self.key.open(place, sealed) {
            Ok(entry) => Ok(Some(entry)),
            Err(CryptoError::Open) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Opens the spool as the disk has it, or makes one.
    fn open(&mut self, keeper: &mut KeeperParts<'_>) -> Result<Ring, Failed> {
        let known = keeper.store.transaction(|tables| tables.audit_spool())?;
        let missing = known.as_ref().map_or(0, waiting_of);
        let Some(file) = AuditSpoolFile::open(&self.directory)? else {
            return self.made(keeper.store, missing, keeper.wall);
        };
        // A first slot that the disk cannot read says nothing, as one that was altered.
        let said = file.identity().unwrap_or_else(|error| {
            log::line(format_args!("audit: the spool: {error}"));
            None
        });
        let known_as = known.as_ref().map(identity_of);
        let holds = |identity: Option<AuditSpoolIdentity>| match identity {
            Some(identity) => self.held(&file, identity),
            None => Ok(Held::default()),
        };
        let own = holds(known_as)?;
        let other = holds(said.filter(|said| known_as != Some(*said)))?;
        // What waits, and how many entries are missing that nobody would look for any more.
        let (row, lost) = match (known, said) {
            // Entries prove which spool the file is, whatever its first slot says.
            (Some(row), _) if own.numbers.is_some() => {
                let row = own.behind(row);
                (Some(row), other.beside(&own, &row))
            }
            (_, Some(said)) if other.numbers.is_some() => (other.row(said), missing),
            // Each of its entries is found missing in its turn.
            (Some(row), None) if missing > 0 => (Some(row), 0),
            (Some(row), Some(_)) if said == known_as => (Some(row), 0),
            (_, Some(_)) => (None, missing + other.filled.len() as u64),
            // What it held cannot be told: once.
            (_, None) => (None, 1),
        };
        let Some(row) = row else {
            return self.made(keeper.store, lost, keeper.wall);
        };
        if waiting_of(&row) == 0 && !self.is_as_wanted(&file, &row) {
            return self.made(keeper.store, lost, keeper.wall);
        }
        if waiting_of(&row) > 0 {
            let unknown = row.next - known.map_or(row.first, |known| known.next.min(row.next));
            log::line(format_args!(
                "audit: {} entries wait in the spool, {} of them unknown to core.db",
                waiting_of(&row),
                unknown.min(waiting_of(&row))
            ));
        }
        let kept = known.filter(|known| *known == row);
        let mut ring = Ring { file, row, kept };
        if kept.is_none() || lost > 0 {
            self.keep(&mut ring, lost, keeper);
        }
        Ok(ring)
    }

    /// What `file` holds for the spool `identity`: read whole, once, as the spool is opened.
    fn held(
        &self,
        file: &AuditSpoolFile,
        AuditSpoolIdentity { spool, slots }: AuditSpoolIdentity,
    ) -> Result<Held, Failed> {
        let mut held = Held::default();
        for slot in 0..slots {
            let (number, sealed) = match file.read(slot) {
                Ok(Some(written)) => written,
                Ok(None) => continue,
                Err(error) => {
                    // It would keep the spool from being opened for as long as the disk is so.
                    log::line(format_args!("audit: the spool, slot {slot}: {error}"));
                    held.filled.insert(slot);
                    continue;
                }
            };
            held.filled.insert(slot);
            if slot_of(slots, number) == slot && self.unsealed(spool, number, &sealed)?.is_some() {
                let (first, last) = held.numbers.unwrap_or((number, number));
                held.numbers = Some((first.min(number), last.max(number)));
                held.opened.insert(slot);
            }
        }
        Ok(held)
    }

    /// Whether an empty spool can be kept as it is.
    fn is_as_wanted(&self, file: &AuditSpoolFile, row: &AuditSpoolRow) -> bool {
        row.slots == self.size.slots()
            && file
                .identity()
                .is_ok_and(|said| said == Some(identity_of(row)))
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
            kept: Some(row),
        })
    }

    /// The most entries that may wait when one of `share` comes.
    fn limit(&self, row: &AuditSpoolRow, share: Share) -> u64 {
        // The file has the size of an earlier setting until it is empty.
        let of_the_file = row.slots.saturating_sub(self.size.reserve);
        let setting = u64::from(self.size.entries.min(of_the_file));
        let (part, whole) = NO_EFFECT_SHARE;
        match share {
            Share::NoEffect => setting * part / whole,
            Share::Write => setting,
            Share::Emergency => row.slots.into(),
        }
    }

    fn state(&self, ring: &Ring) -> SpoolState {
        let row = &ring.row;
        let has_room = |share| row.next - ring.kept_first() < self.limit(row, share);
        SpoolState {
            waiting: waiting_of(row),
            has_room: has_room(Share::Write),
            has_room_for_reads: has_room(Share::NoEffect),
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
    /// is made good by the next one, by [`settle`](Self::settle), or found as the spool is opened.
    fn keep(&mut self, ring: &mut Ring, altered: u64, keeper: &mut KeeperParts<'_>) {
        let (row, now) = (ring.row, keeper.wall);
        let kept = keeper.store.transaction(|tables| {
            #[cfg(test)]
            if self.is_untold {
                return Err(vilicus_storage::Error::NoTransaction);
            }
            tables.set_audit_spool(row)?;
            tell_altered(tables, altered, now)
        });
        match kept {
            Ok(()) => {
                ring.kept = Some(row);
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
        if number - ring.kept_first() >= self.limit(&ring.row, owed.share(standing)) {
            return Err(SpoolRefused::Full);
        }
        let place = AuditSpoolPlace {
            spool: ring.row.spool,
            sequence: number,
        };
        let stored = owed.to_stored().map_err(|_| SpoolRefused::Unavailable)?;
        let sealed = self.key.seal(place, stored.as_bytes())?;
        if let Err(error) = ring
            .file
            .write(slot_of(ring.row.slots, number), number, &sealed)
        {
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
            let entry = match ring.file.read(slot_of(row.slots, number)) {
                Ok(Some((written, sealed))) if written == number => {
                    self.unsealed(row.spool, number, &sealed)?
                }
                Ok(_) => None,
                Err(error) => {
                    // It would keep every other one waiting for as long as the disk is so.
                    log::line(format_args!("audit: the spool, entry {number}: {error}"));
                    None
                }
            };
            page.push(Spooled {
                number,
                entry: match entry {
                    Some(stored) => OwedEntry::from_stored(&stored).ok_or(NoEntry::Unknown),
                    None => Err(NoEntry::Altered),
                },
            });
        }
        Ok(page)
    }

    /// The entries before `next` were recorded, or are given up: `altered` of them.
    fn passed(&mut self, ring: &mut Ring, next: u64, altered: u64, keeper: &mut KeeperParts<'_>) {
        ring.row.first = next.clamp(ring.row.first, ring.row.next);
        self.keep(ring, altered, keeper);
        self.renew(ring, keeper);
    }

    /// Has `core.db` keep where the spool stands when it could not before: the places of what was sent are free
    /// again only then, and nothing else would do it once nothing waits.
    fn settle(&mut self, ring: &mut Ring, keeper: &mut KeeperParts<'_>) {
        if ring.kept != Some(ring.row) {
            self.keep(ring, 0, keeper);
            self.renew(ring, keeper);
        }
    }

    /// Gives an empty spool the size it is to have.
    fn renew(&mut self, ring: &mut Ring, keeper: &mut KeeperParts<'_>) {
        if waiting_of(&ring.row) == 0
            && ring.kept == Some(ring.row)
            && !self.is_as_wanted(&ring.file, &ring.row)
        {
            match self.made(keeper.store, 0, keeper.wall) {
                Ok(made) => *ring = made,
                Err(error) => self.failed("the spool keeps its size", &error),
            }
        }
    }
}

/// What a file holds for one spool.
#[derive(Default)]
struct Held {
    /// The lowest and the highest number of the entries that open.
    numbers: Option<(u64, u64)>,
    /// The slots of these.
    opened: BTreeSet<u32>,
    /// Slots with something in them, or that the disk cannot read.
    filled: BTreeSet<u32>,
}

impl Held {
    /// What waits by `row`, and what came after the `core.db` that has it. A slot was written again only once
    /// its entry was passed over, so none is missed that is more than a ring behind the last.
    fn behind(&self, row: AuditSpoolRow) -> AuditSpoolRow {
        let next = self.numbers.map_or(0, |(_, last)| last + 1).max(row.next);
        AuditSpoolRow {
            first: row.first.max(next.saturating_sub(row.slots.into())),
            next,
            ..row
        }
    }

    /// How many slots have something that is no entry of the spool `own` and that nobody would look for: one
    /// whose number waits by `row` is found missing in its turn.
    fn beside(&self, own: &Self, row: &AuditSpoolRow) -> u64 {
        let waiting: BTreeSet<_> = (row.first..row.next)
            .map(|number| slot_of(row.slots, number))
            .collect();
        let is_beside = |slot: &&u32| !own.opened.contains(slot) && !waiting.contains(slot);
        self.filled.iter().filter(is_beside).count() as u64
    }

    /// What waits in the spool `identity`, of which `core.db` knows nothing: all it holds.
    fn row(&self, identity: AuditSpoolIdentity) -> Option<AuditSpoolRow> {
        let (first, _) = self.numbers?;
        Some(self.behind(AuditSpoolRow {
            spool: identity.spool,
            slots: identity.slots,
            first,
            next: first,
        }))
    }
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
    /// Makes good what `core.db` could not be told of the spool, if it is open.
    pub(super) fn settle_spool(&mut self) {
        if self.spool.ring.is_some() {
            // There is one: it is not refused.
            let _ = self.with_spool(|spool, ring, keeper| {
                spool.settle(ring, keeper);
                Ok(())
            });
        }
    }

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
        let settle = |spool: &mut Spool, ring: &mut Ring, keeper: &mut KeeperParts<'_>| {
            spool.settle(ring, keeper);
            Ok(())
        };
        let ((), state) = self.with_spool(settle).await?;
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

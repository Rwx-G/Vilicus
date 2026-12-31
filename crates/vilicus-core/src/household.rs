//! The partitions that are unlocked (FR-11, FR-12, D113, D193, D198): what a member's keys open, and until when.
//!
//! An unlock opens the household's partition and the member's own, and keeps of the keys those of their files alone,
//! which the writers hold. The files that are not there yet are made: those of a new member, and those that a crash
//! left out as they were made. The unlock is done once it has the keys of the files and the window is stored. The files
//! are opened after that, by a task that the caller runs ([`Openings`]; AD-54).
//!
//! # The window
//!
//! It begins at the unlock and ends by itself, whatever the sessions of the member do (D113): a member who closes their
//! browser keeps what works for them in the background, and says so with "lock now" (FR-12). The household's partition
//! is open for as long as that of one member is, since the writers of a member's partition read it, and closes after it.
//!
//! What decides is the durable deadline in `core.db` (AD-30), which [`Household::take_ended`] reads: it is over by the wall
//! clock or by the uptime, whichever comes first, and as soon as the clocks are in doubt. Between two turns, and when
//! `core.db` cannot be read, the same two clocks count from the unlock ([`Window::left`]): a clock that is set back
//! lengthens no window, and a host that slept wakes up to windows that are over.
//!
//! # What is locked, and when
//!
//! A window is in memory for as long as its partition is unlocked. Whoever takes it out of the table locks the partition
//! before anything else, and alone stores the end: each window that was stored has one entry that ends it. A write under
//! way is finished and one that waits is refused, each whole ([`Execution::close_partition`]).
//!
//! | The Core ends | What is there then |
//! | --- | --- |
//! | before the window is stored | nothing: the member is locked, and no entry says otherwise |
//! | after it, before or while the files open | the window and its entry. The next start ends it, with an entry |
//! | while the window lasts | the same |
//! | after the partition was locked, before that is stored | the same: the entry says that the Core ended it |
//! | after that is stored | nothing is left to do |
//!
//! A restart leaves everybody locked: no key is on a disk but wrapped, and [`Household::end_former_windows`] removes the
//! windows of the process before.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use vilicus_crypto::{HouseholdKey, MemberDek, PartitionRoot, os_random};
use vilicus_proto::audit::AuditOutcome;
use vilicus_storage::{DeadlineId, ModuleFile, Partition};
use vilicus_types::{DeadlineKind, Id, ModuleName, UtcMillis};

use crate::audit::{Authentication, Event, OwedEntry, Trail};
use crate::bus::{Link, LinkTable};
use crate::clock::{ClockReading, Clocks};
use crate::core_db::{CoreDb, Opening, record_owed};
use crate::deadlines::UnlockWindowLength;
use crate::execution::{
    Execution, OpenPartitionError, PartitionBringUp, PartitionClose, PartitionOpening, ScopeFile,
};
use crate::keys::{HeldFileKey, KeyError, create_file, file_key};
use crate::log;
use crate::process::CLOSE_BOUND;
use crate::record::Stamper;
use crate::startup::NothingToRekey;

/// The generation of the key of a file that was never re-keyed.
const FIRST_GENERATION: u32 = 0;

/// Nothing was unlocked, and the log says why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StaysLocked;

/// Where the partitions are, and what opens them.
struct Place {
    /// The Core ends with it, and it is not kept from ending.
    execution: Weak<Execution>,
    data: PathBuf,
}

/// The unlock window of a member.
#[derive(Clone, Copy, Debug)]
struct Window {
    /// The durable deadline.
    id: DeadlineId,
    /// Which opening of the partition it is of: a window that is chosen anew goes on with the same one.
    opening: u64,
    /// The clocks as it began.
    from: ClockReading,
    length: UnlockWindowLength,
}

impl Window {
    /// What is left of it at `now`, by the clock that has gone further.
    fn left(&self, now: ClockReading) -> Option<Duration> {
        let length = self.length.as_duration();
        let by_uptime = now.monotonic.saturating_sub(self.from.monotonic);
        // A clock that was set back says nothing here.
        let by_wall = now
            .wall
            .as_millis()
            .saturating_sub(self.from.wall.as_millis());
        let by_wall = Duration::from_millis(u64::try_from(by_wall).unwrap_or(0));
        let left = length.checked_sub(by_uptime.max(by_wall))?;
        (!left.is_zero()).then_some(left)
    }
}

#[derive(Default)]
struct Windows {
    of: HashMap<Id, Window>,
    openings: u64,
}

struct Shared {
    place: OnceLock<Place>,
    clocks: Arc<dyn Clocks>,
    core_db: Arc<Opening>,
    trail: Trail,
    windows: Mutex<Windows>,
    /// Held while the files of a partition are looked for and made.
    making: tokio::sync::Mutex<()>,
    /// Held while the partition of the household opens or closes.
    shared: tokio::sync::Mutex<()>,
    /// Held while the windows are looked at.
    looking: tokio::sync::Mutex<()>,
}

/// The files of the partitions that an unlock opens, for [`Household::open`]. Dropped, nothing opens, and the window
/// ends at its time.
#[must_use = "the files are opened by whoever has it"]
pub(crate) struct Openings {
    member: Id,
    opening: u64,
    household: Vec<ScopeFile>,
    own: Vec<ScopeFile>,
}

/// A member who is locked, whose files close still.
pub(crate) struct Closing {
    member: Id,
    window: Window,
    files: PartitionClose,
    execution: Arc<Execution>,
}

impl Closing {
    /// Who is locked.
    pub(crate) const fn member(&self) -> Id {
        self.member
    }
}

/// The unlocked partitions of this Core. Each clone is the same.
#[derive(Clone)]
pub(crate) struct Household(Arc<Shared>);

/// No module of this version links its records to those of another: there is no table of links yet, and a request for one
/// stays in the outbox of its file.
struct NoLinks;

impl LinkTable for NoLinks {
    fn register(&mut self, _: &Link) -> Result<(), vilicus_storage::Error> {
        Err(vilicus_storage::Error::Io(std::io::Error::other(
            "there is no table of links in this version",
        )))
    }
}

/// The clock of the Core and random bits of the operating system.
struct Stamps(Arc<dyn Clocks>);

impl Stamper for Stamps {
    fn now(&mut self) -> UtcMillis {
        self.0.read().wall
    }

    fn id_random(&mut self) -> [u8; 10] {
        let mut random = [0; 10];
        // Without a random source no key was drawn either, and nothing is unlocked.
        if os_random(&mut random).is_err() {
            log::line(format_args!("the operating system gave no random bits"));
        }
        random
    }
}

/// The file of each of `modules` in the partition of `root`, each with its key, which are made where they are not there.
fn files_of(
    root: &impl PartitionRoot,
    data: &Path,
    modules: &[ModuleName],
) -> Result<Vec<ScopeFile>, KeyError> {
    let file_of = |module: &ModuleName| {
        let file = ModuleFile::new(data, module.clone(), root.partition());
        // It has its name once it is whole.
        let key = if file.path().exists() {
            file_key(root, &file)?
        } else {
            let key = root.file_key(module, FIRST_GENERATION)?;
            create_file(&file, &key)?.close()?;
            key
        };
        let key = Arc::new(HeldFileKey::for_file(key, &file)?);
        Ok(ScopeFile { file, key })
    };
    modules.iter().map(file_of).collect()
}

impl Household {
    /// Nothing is unlocked, and nothing can be before [`is_of`](Self::is_of).
    pub(crate) fn new(clocks: Arc<dyn Clocks>, core_db: Arc<Opening>, trail: Trail) -> Self {
        Self(Arc::new(Shared {
            place: OnceLock::new(),
            clocks,
            core_db,
            trail,
            windows: Mutex::default(),
            making: tokio::sync::Mutex::default(),
            shared: tokio::sync::Mutex::default(),
            looking: tokio::sync::Mutex::default(),
        }))
    }

    /// The partitions are those of `execution`, in `data`, from now on. The first counts: there is one per process.
    pub(crate) fn is_of(&self, execution: &Arc<Execution>, data: &Path) {
        let _ = self.0.place.set(Place {
            execution: Arc::downgrade(execution),
            data: data.to_owned(),
        });
    }

    /// The data directory, once it is known.
    pub(crate) fn data(&self) -> Option<&Path> {
        self.0.place.get().map(|place| place.data.as_path())
    }

    fn execution(&self) -> Option<Arc<Execution>> {
        self.0.place.get()?.execution.upgrade()
    }

    fn windows(&self) -> MutexGuard<'_, Windows> {
        self.0
            .windows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// For how long `member` stays unlocked, if they are.
    pub(crate) fn left(&self, member: Id) -> Option<Duration> {
        let now = self.0.clocks.read();
        self.windows().of.get(&member)?.left(now)
    }

    /// Whether anybody is unlocked, or was at the last turn.
    pub(crate) fn has_windows(&self) -> bool {
        !self.windows().of.is_empty()
    }

    fn entry(&self, member: Id, how: Authentication) -> Result<OwedEntry, StaysLocked> {
        let event = Event::Authentication {
            member: Some(member),
            how,
            outcome: AuditOutcome::Done,
        };
        self.0.trail.made(event).map_err(|_| StaysLocked)
    }

    /// Has the audit log take `owed`, which `core.db` keeps until it did. Nobody waits for it but the end of the process.
    fn record(&self, owed: OwedEntry) {
        let (trail, core_db) = (self.0.trail.clone(), Arc::clone(&self.0.core_db));
        let running = trail.begin();
        tokio::spawn(async move {
            let _running = running;
            if let Some(core_db) = core_db.get() {
                record_owed(&trail, core_db, &owed).await;
            }
        });
    }

    /// Unlocks the member of `dek`, whose household is that of `household_key`, for `length` from now on. The keys
    /// go as this returns, but for those of the files. Of a member who is unlocked it sets the end alone, and gives
    /// nothing to open.
    pub(crate) async fn unlock(
        &self,
        dek: Arc<MemberDek>,
        household_key: HouseholdKey,
        length: UnlockWindowLength,
    ) -> Result<Option<Openings>, StaysLocked> {
        let member = dek.member();
        let core_db = self.0.core_db.get().ok_or(StaysLocked)?;
        if self.left(member).is_some() {
            drop((dek, household_key));
            return self.extend(core_db, member, length).await.map(|()| None);
        }
        // One whose time is over, and that no turn found yet, has its end before the next one begins.
        if let Some(former) = self.begin_to_lock(member) {
            self.store_end(member, former.window.id, Authentication::WindowEnded)
                .await;
        }
        let (household, own) = self.files(dek, household_key).await?;
        let owed = self.entry(member, Authentication::Unlock)?;
        let from = self.0.clocks.read();
        let stored = core_db.start_unlock_window(member, length, owed.clone());
        let id = stored.await.map_err(|error| not_stored(&error))?;
        let opening = {
            let mut windows = self.windows();
            windows.openings += 1;
            let opening = windows.openings;
            let window = Window {
                id,
                opening,
                from,
                length,
            };
            windows.of.insert(member, window);
            opening
        };
        self.record(owed);
        Ok(Some(Openings {
            member,
            opening,
            household,
            own,
        }))
    }

    /// Sets another end to the window of `member`, who gave their passphrase again: `length` from now on. A window that
    /// ended meanwhile stays ended.
    async fn extend(
        &self,
        core_db: &CoreDb,
        member: Id,
        length: UnlockWindowLength,
    ) -> Result<(), StaysLocked> {
        let owed = self.entry(member, Authentication::Extended)?;
        let from = self.0.clocks.read();
        let stored = core_db.start_unlock_window(member, length, owed.clone());
        let id = stored.await.map_err(|error| not_stored(&error))?;
        self.record(owed);
        let is_locked = {
            let mut windows = self.windows();
            let window = windows.of.get_mut(&member);
            window
                .map(|window| {
                    *window = Window {
                        id,
                        from,
                        length,
                        ..*window
                    };
                })
                .is_none()
        };
        if is_locked {
            self.store_end(member, id, Authentication::WindowEnded)
                .await;
            return Err(StaysLocked);
        }
        Ok(())
    }

    /// The files of the household and those of the member of `dek`, each with its key. Those that are not there are made.
    async fn files(
        &self,
        dek: Arc<MemberDek>,
        household_key: HouseholdKey,
    ) -> Result<(Vec<ScopeFile>, Vec<ScopeFile>), StaysLocked> {
        let _alone = self.0.making.lock().await;
        let execution = self.execution().ok_or(StaysLocked)?;
        let data = self.data().ok_or(StaysLocked)?.to_owned();
        let registry = execution.handlers().registry();
        let modules: Vec<ModuleName> = registry
            .modules()
            .iter()
            .map(|module| ModuleName::from_static(module.name))
            .collect();
        let made = execution.pool().run(move || {
            let household = files_of(&household_key, &data, &modules)?;
            Ok::<_, KeyError>((household, files_of(&*dek, &data, &modules)?))
        });
        let not_made = |why: &dyn std::fmt::Display| {
            log::line(format_args!("the files of a partition: {why}"));
            StaysLocked
        };
        let made = made.await.map_err(|error| not_made(&error))?;
        made.map_err(|error| not_made(&error))
    }

    /// Opens the files of an unlock, and returns once they serve. False when they do not and their member is locked
    /// again for it; one who locked meanwhile, or whose time is over, is so by themselves.
    pub(crate) async fn open(&self, openings: Openings) -> bool {
        let Openings {
            member,
            opening,
            household,
            own,
        } = openings;
        let Some(execution) = self.execution() else {
            return true;
        };
        let is_open = self.open_files(&execution, member, opening, household, own);
        if is_open.await.is_ok() {
            return true;
        }
        let closing = self.begin_to_lock_if(member, |window| window.opening == opening);
        let is_ended = closing.is_some();
        if let Some(closing) = closing {
            self.finish_locking(closing, Authentication::WindowEnded)
                .await;
        }
        self.close_unused(&execution).await;
        !is_ended
    }

    async fn open_files(
        &self,
        execution: &Execution,
        member: Id,
        opening: u64,
        household: Vec<ScopeFile>,
        own: Vec<ScopeFile>,
    ) -> Result<(), StaysLocked> {
        {
            // One that another member unlocked is open already.
            let _alone = self.0.shared.lock().await;
            if execution.writers(Partition::Household).is_none() {
                let files = self.opening(Partition::Household, household.clone(), Vec::new());
                opened(files.partition, execution.open_partition(files)).await?;
            }
        }
        let partition = Partition::Member(member);
        // Whoever locks the member takes the window away under the same lock: nothing is done for it after that, and
        // what another unlock opened since is left alone.
        let ours = || {
            let windows = self.windows();
            let is_ours = |window: &Window| window.opening == opening;
            let is_there = windows.of.get(&member).is_some_and(is_ours);
            is_there.then_some(windows).ok_or(StaysLocked)
        };
        // What the member had open before closes still, perhaps.
        let former = {
            let _ours = ours()?;
            execution.close_partition(partition, CLOSE_BOUND)
        };
        former.finished().await;
        let files = self.opening(partition, own, household);
        let begun = {
            let _ours = ours()?;
            execution.open_partition(files)
        };
        opened(partition, begun).await
    }

    fn opening(
        &self,
        partition: Partition,
        files: Vec<ScopeFile>,
        household: Vec<ScopeFile>,
    ) -> PartitionOpening {
        PartitionOpening {
            partition,
            files,
            household,
            rekey: Box::new(NothingToRekey),
            links: Box::new(NoLinks),
            stamper: Box::new(Stamps(Arc::clone(&self.0.clocks))),
        }
    }

    /// Locks `member` now, if they are unlocked: when this returns, nothing of theirs is read or written any more but by
    /// a call that runs. The rest is of [`finish_locking`](Self::finish_locking).
    pub(crate) fn begin_to_lock(&self, member: Id) -> Option<Closing> {
        self.begin_to_lock_if(member, |_| true)
    }

    fn begin_to_lock_if(&self, member: Id, is_it: impl Fn(&Window) -> bool) -> Option<Closing> {
        let execution = self.execution()?;
        let mut windows = self.windows();
        let window = windows.of.get(&member).copied().filter(is_it)?;
        windows.of.remove(&member);
        let files = execution.close_partition(Partition::Member(member), CLOSE_BOUND);
        Some(Closing {
            member,
            window,
            files,
            execution,
        })
    }

    /// Stores that `closing` ended, as `how` says, and returns once its files and those of the household are closed, if
    /// nobody needs these any more.
    pub(crate) async fn finish_locking(&self, closing: Closing, how: Authentication) {
        let Closing {
            member,
            window,
            files,
            execution,
        } = closing;
        self.store_end(member, window.id, how).await;
        files.finished().await;
        self.close_unused(&execution).await;
    }

    /// Stores the end of the window `id` of `member`. When it cannot be stored now, the next start does it.
    async fn store_end(&self, member: Id, id: DeadlineId, how: Authentication) {
        let (Some(core_db), Ok(owed)) = (self.0.core_db.get(), self.entry(member, how)) else {
            return;
        };
        match core_db.end_unlock_window(id, owed.clone()).await {
            Ok(()) => self.record(owed),
            Err(error) => log::line(format_args!(
                "the end of an unlock window is stored as the Core starts again: {error}"
            )),
        }
    }

    /// Locks the members whose time is over, for [`finish_locking`](Self::finish_locking). The main loop has it run at
    /// each of its turns.
    pub(crate) async fn take_ended(&self) -> Vec<Closing> {
        // The turn before looks still.
        let Ok(_alone) = self.0.looking.try_lock() else {
            return Vec::new();
        };
        // Read before `core.db` is: who unlocks meanwhile is not taken for one without a window there.
        let unlocked: Vec<(Id, DeadlineId)> = {
            let windows = self.windows();
            let of = windows.of.iter();
            of.map(|(member, window)| (*member, window.id)).collect()
        };
        let stored = match self.0.core_db.get() {
            Some(core_db) => core_db.deadlines().await.ok(),
            None => None,
        };
        let lasts = |member: Id| {
            stored.as_ref().is_none_or(|stored| {
                let of = |one: &&crate::deadlines::Deadline| {
                    one.kind == DeadlineKind::UnlockWindow && one.subject == member
                };
                stored.iter().find(of).is_some_and(|one| !one.is_over)
            })
        };
        let mut ended = Vec::new();
        for (member, id) in unlocked {
            let now = self.0.clocks.read();
            let is_stored = lasts(member);
            let is_over =
                |window: &Window| window.left(now).is_none() || (window.id == id && !is_stored);
            ended.extend(self.begin_to_lock_if(member, is_over));
        }
        ended
    }

    /// Closes the household's partition when nobody is unlocked.
    async fn close_unused(&self, execution: &Execution) {
        let _alone = self.0.shared.lock().await;
        if !self.has_windows() && execution.writers(Partition::Household).is_some() {
            let closing = execution.close_partition(Partition::Household, CLOSE_BOUND);
            closing.finished().await;
        }
    }

    /// Ends the windows that the process before left, each with its entry: everybody is locked. It runs before anybody
    /// can unlock.
    pub(crate) async fn end_former_windows(&self, core_db: &CoreDb) -> Result<(), StaysLocked> {
        let read = core_db
            .deadlines()
            .await
            .map_err(|error| not_stored(&error))?;
        for former in read {
            if former.kind == DeadlineKind::UnlockWindow {
                let owed = self.entry(former.subject, Authentication::WindowEnded)?;
                let ended = core_db.end_unlock_window(former.id, owed.clone());
                ended.await.map_err(|error| not_stored(&error))?;
                self.record(owed);
            }
        }
        Ok(())
    }
}

fn not_stored(error: &dyn std::fmt::Display) -> StaysLocked {
    log::line(format_args!("an unlock window: {error}"));
    StaysLocked
}

async fn opened(
    partition: Partition,
    begun: Result<PartitionBringUp, OpenPartitionError>,
) -> Result<(), StaysLocked> {
    let opened = match begun {
        Ok(begun) => begun.finished().await,
        Err(refused) => Err(refused),
    };
    opened.map(drop).map_err(|error| {
        log::line(format_args!("{partition} is not open: {error}"));
        StaysLocked
    })
}

#[cfg(test)]
pub(crate) mod tests;

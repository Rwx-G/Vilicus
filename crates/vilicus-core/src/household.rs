//! The partitions that are unlocked (FR-12, D113, D193; Story 9.1): what a member's keys open, and until when.
//!
//! An unlock opens the household's partition and the member's own, and keeps of the keys those of their files alone,
//! which the writers hold. The files that are not there yet are made: those of a new member, and those that a crash
//! left out as they were made.
//!
//! The window begins at the unlock and ends by itself, whatever the sessions of the member do (D113): a member who
//! closes their browser keeps what works for them in the background, and says so with "lock now" (FR-12). So a session
//! that ends leaves the partitions open, until [`Household::turn`] finds their time over. The household's partition is
//! open for as long as that of one member is, since the writers of a member's partition read it, and closes after it.
//!
//! The window is over once either clock says so (AD-30, D194): the monotonic one stands still while the host sleeps, and
//! the wall clock can be put back. A clock that jumps ahead locks early, and none makes a window longer. A restart leaves
//! everybody locked.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use vilicus_crypto::{HouseholdKey, MemberDek, PartitionRoot, os_random};
use vilicus_storage::{ModuleFile, Partition};
use vilicus_types::{Id, ModuleName, UNLOCK_WINDOW_DEFAULT, UtcMillis};

use crate::bus::{Link, LinkTable};
use crate::clock::{ClockReading, Clocks};
use crate::execution::{Execution, PartitionOpening, ScopeFile};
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

struct Shared {
    place: OnceLock<Place>,
    clocks: Arc<dyn Clocks>,
    /// Who is unlocked, and the clocks as that began.
    windows: Mutex<HashMap<Id, ClockReading>>,
    /// Held while a partition opens or closes.
    turn: tokio::sync::Mutex<()>,
}

/// What is left at `now` of the window that began at `from`, by the clock that has gone further.
fn left_of(from: ClockReading, now: ClockReading) -> Option<Duration> {
    let by_uptime = now.monotonic.saturating_sub(from.monotonic);
    // A clock that was put back says nothing here.
    let by_wall = now.wall.as_millis().saturating_sub(from.wall.as_millis());
    let by_wall = Duration::from_millis(u64::try_from(by_wall).unwrap_or(0));
    let left = UNLOCK_WINDOW_DEFAULT.checked_sub(by_uptime.max(by_wall))?;
    (!left.is_zero()).then_some(left)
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
    pub(crate) fn new(clocks: Arc<dyn Clocks>) -> Self {
        Self(Arc::new(Shared {
            place: OnceLock::new(),
            clocks,
            windows: Mutex::default(),
            turn: tokio::sync::Mutex::default(),
        }))
    }

    /// The partitions are those of `execution`, in `data`, from now on. The first counts: there is one per process.
    pub(crate) fn is_of(&self, execution: &Arc<Execution>, data: &Path) {
        let _ = self.0.place.set(Place {
            execution: Arc::downgrade(execution),
            data: data.to_owned(),
        });
    }

    /// The execution model whose partitions these are, once it is known and while the Core runs.
    pub(crate) fn execution(&self) -> Option<Arc<Execution>> {
        self.0.place.get()?.execution.upgrade()
    }

    /// The time and the random bits of what the Core does in these partitions.
    pub(crate) fn stamper(&self) -> Box<dyn Stamper + Send> {
        Box::new(Stamps(Arc::clone(&self.0.clocks)))
    }

    /// The data directory, once it is known.
    pub(crate) fn data(&self) -> Option<&Path> {
        self.0.place.get().map(|place| place.data.as_path())
    }

    fn windows(&self) -> MutexGuard<'_, HashMap<Id, ClockReading>> {
        self.0
            .windows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// For how long `member` stays unlocked, if they are.
    pub(crate) fn left(&self, member: Id) -> Option<Duration> {
        let now = self.0.clocks.read();
        let from = self.windows().get(&member).copied()?;
        left_of(from, now)
    }

    /// Unlocks the member of `dek`, whose household is that of `household_key`, for [`UNLOCK_WINDOW_DEFAULT`]. The keys
    /// go as this returns, but for those of the files.
    pub(crate) async fn unlock(
        &self,
        dek: Arc<MemberDek>,
        household_key: HouseholdKey,
    ) -> Result<(), StaysLocked> {
        let member = dek.member();
        let _alone = self.0.turn.lock().await;
        let place = self.0.place.get().ok_or(StaysLocked)?;
        let execution = place.execution.upgrade().ok_or(StaysLocked)?;
        let registry = execution.handlers().registry();
        let modules: Vec<ModuleName> = registry
            .modules()
            .iter()
            .map(|module| ModuleName::from_static(module.name))
            .collect();
        let data = place.data.clone();
        let made = execution.pool().run(move || {
            let household = files_of(&household_key, &data, &modules)?;
            Ok::<_, KeyError>((household, files_of(&*dek, &data, &modules)?))
        });
        let not_made = |why: &dyn std::fmt::Display| {
            log::line(format_args!("the files of a partition: {why}"));
            StaysLocked
        };
        let made = made.await.map_err(|error| not_made(&error))?;
        let (household, own) = made.map_err(|error| not_made(&error))?;
        // One that another member unlocked is open already.
        if execution.writers(Partition::Household).is_none() {
            let opening = self.opening(Partition::Household, household.clone(), Vec::new());
            open(&execution, opening).await?;
        }
        let opening = self.opening(Partition::Member(member), own, household);
        if let Err(locked) = open(&execution, opening).await {
            self.close_unused(&execution).await;
            return Err(locked);
        }
        let from = self.0.clocks.read();
        self.windows().insert(member, from);
        Ok(())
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
            stamper: self.stamper(),
        }
    }

    /// Whether somebody's time is over.
    pub(crate) fn is_due(&self) -> bool {
        let now = self.0.clocks.read();
        let windows = self.windows();
        windows.values().any(|from| left_of(*from, now).is_none())
    }

    /// Locks the members whose time is over.
    pub(crate) async fn turn(&self) {
        let _alone = self.0.turn.lock().await;
        let execution = self.0.place.get();
        let Some(execution) = execution.and_then(|place| place.execution.upgrade()) else {
            return;
        };
        let now = self.0.clocks.read();
        let over: Vec<Id> = {
            let windows = self.windows();
            let over = windows.iter();
            let over = over.filter(|(_, from)| left_of(**from, now).is_none());
            over.map(|(member, _)| *member).collect()
        };
        for member in over {
            // Locked from its first moment, and closed within the bound.
            let closing = execution.close_partition(Partition::Member(member), CLOSE_BOUND);
            closing.finished().await;
            self.windows().remove(&member);
        }
        self.close_unused(&execution).await;
    }

    /// Closes the household's partition when nobody is unlocked.
    async fn close_unused(&self, execution: &Execution) {
        if self.windows().is_empty() && execution.writers(Partition::Household).is_some() {
            let closing = execution.close_partition(Partition::Household, CLOSE_BOUND);
            closing.finished().await;
        }
    }
}

async fn open(execution: &Execution, opening: PartitionOpening) -> Result<(), StaysLocked> {
    let partition = opening.partition;
    let opened = match execution.open_partition(opening) {
        Ok(begun) => begun.finished().await,
        Err(refused) => Err(refused),
    };
    opened.map(drop).map_err(|error| {
        log::line(format_args!("{partition} stays locked: {error}"));
        StaysLocked
    })
}

#[cfg(test)]
pub(crate) mod tests;

//! The partitions that are unlocked (FR-11, FR-12, D113, D193, D198): what a member's keys open, and until when.
//!
//! An unlock opens the household's partition and the member's own, and keeps of the keys those of their files, which the
//! writers hold, and what those of the state of their plugins derive from, which goes with the window. The files that
//! are not there yet are made: those of a new member, and those that a crash left out as they were made. The unlock is
//! done once it has the keys of the files and the window is stored. The files are opened after that, by
//! a task that the caller runs ([`Openings`]; AD-54).
//!
//! # The window
//!
//! It begins at the unlock and ends by itself, whatever the sessions of the member do (D113): a member who closes their
//! browser keeps what works for them in the background, and says so with "lock now" (FR-12). The household's partition
//! is open for as long as that of one member is, since the writers of a member's partition read it, and closes after it.
//!
//! A member who was added and whom no adult admitted yet has no key of the household (Story 9.5). Their unlock opens their
//! own partition alone: its writers are given no file of the household, and it keeps the household's partition open for
//! nobody. An unlock that sets another end to such a window leaves it as it is, whatever keys it brings.
//!
//! What decides is the durable deadline in `core.db` (AD-30), which [`Household::take_ended`] reads: it is over by the wall
//! clock or by the uptime, whichever comes first, and as soon as the clocks are in doubt. Between two turns, and when
//! `core.db` cannot be read, the same two clocks count from the unlock ([`Window::left`]): a clock that is set back
//! lengthens no window, and a host that slept wakes up to windows that are over.
//!
//! # A lock and an unlock at once
//!
//! The lock wins, whichever is done first: whoever asks for an unlock takes note of how the member stands before the
//! passphrase is looked at ([`Household::asked`]), and it opens nothing when they were locked since, by whatever way. Another
//! end for a window is refused as well once that window ended by itself.
//!
//! # A module that is left out
//!
//! A module whose file cannot be had is left out, and the others open. Another end for a window looks for such a file
//! again, whatever was wrong with it, and opens the partition anew once it is there. That ends the calls that wait there,
//! as a lock does. The household's partition opens anew only while nobody else is unlocked, since their files read it.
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
//! # Another key
//!
//! When a member gets another key (D207) their files are copied under it while they are locked
//! ([`Household::copy_rekeyed`]), and `wrappers.db` decides which ones count. The copies take the place of the files right
//! after, or at the next unlock ([`vilicus_storage::RekeyedCopies`]).
//!
//! An unlock beside that would open files that are being replaced, and would throw away the copies that are not those of the
//! key it has. So the member is marked with the very lock ([`Household::begin_to_rekey`]), and every way to their files
//! looks at the mark here, where they are opened, whoever asks. The files are held as those of a migration are
//! ([`ModuleStates::hold_locked`](crate::availability::ModuleStates::hold_locked)): what a call of an earlier window
//! writes late is in no copy.
//!
//! A restart leaves everybody locked: no key is on a disk but wrapped, and [`Household::end_former_windows`] removes the
//! windows of the process before.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use vilicus_crypto::{HouseholdKey, MemberDek, PartitionRoot, PluginStateRoot, os_random};
use vilicus_proto::audit::AuditOutcome;
use vilicus_storage::{CopiedFile, DeadlineId, ModuleFile, Partition, RekeyedCopies, maintenance};
use vilicus_types::{DeadlineKind, Id, ModuleName, UtcMillis};

use crate::audit::{Authentication, Event, OwedEntry, Trail};
use crate::availability::HeldFiles;
use crate::bus::{Link, LinkTable};
use crate::clock::{ClockReading, Clocks};
use crate::core_db::{CoreDb, CoreDbError, Opening, record_owed};
use crate::deadlines::UnlockWindowLength;
use crate::execution::{
    ClosedFile, Execution, OpenPartitionError, PartitionBringUp, PartitionClose, PartitionOpening,
    ScopeFile,
};
use crate::keys::{HeldFileKey, KeyError, create_file, epoch_of, file_key};
use crate::log;
use crate::plugin_state::{CopiedStores, HeldStores, KnownPlugins, RekeyedStores};
use crate::process::CLOSE_BOUND;
use crate::record::Stamper;
use crate::startup::NothingToRekey;

/// The generation of the key of a file that was never re-keyed.
const FIRST_GENERATION: u32 = 0;

/// Nothing was unlocked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StaysLocked {
    /// It could not be done, and the log says why.
    Unavailable,
    /// The member was locked since they asked for it.
    LockedMeanwhile,
    /// The member is suspended (D208).
    Suspended,
}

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
    /// Whether the partition of the household is open for it.
    has_household: bool,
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
    /// What the keys of the state of the plugins of each member in `of` derive from.
    plugin_state: HashMap<Id, PluginState>,
    openings: u64,
    /// How often each member was locked by somebody, whether or not they had a window.
    locks: HashMap<Id, u64>,
    /// The members who get other keys: nothing of theirs opens ([`Rekeying`]).
    rekeying: HashSet<Id>,
    /// How often everybody was.
    locks_of_all: u64,
    /// How many members are locked whose files close still. Their writers read the partition of the household.
    closing: usize,
    /// The ends that `core.db` did not take, for the unlock that replaces their window there.
    not_stored: HashMap<Id, (DeadlineId, OwedEntry)>,
    /// The modules that each open partition is without, as their file could not be had. One that is closed, or opens
    /// still, is not in it.
    left_out: HashMap<Partition, Vec<ModuleName>>,
    /// For each member, held while their files open.
    turns: HashMap<Id, Arc<tokio::sync::Mutex<()>>>,
}

impl Windows {
    /// Whether `member` was not locked since `asked`.
    fn is_as_asked(&self, member: Id, asked: Asked, now: ClockReading) -> bool {
        let lasts = |opening| {
            let window = self.of.get(&member);
            window.is_some_and(|one| one.opening == opening && one.left(now).is_some())
        };
        self.locks_of(member) == asked.locks && asked.opening.is_none_or(lasts)
    }

    fn locks_of(&self, member: Id) -> u64 {
        self.locks.get(&member).copied().unwrap_or(0) + self.locks_of_all
    }

    /// Whether `member` alone needs the partition of the household, which a window without its key does not.
    fn is_alone(&self, member: Id) -> bool {
        let mut of = self.of.iter();
        self.closing == 0 && of.all(|(id, window)| *id == member || !window.has_household)
    }

    /// Whether `files` has a module that `partition` is open without.
    fn lacks_any_of(&self, partition: Partition, files: &Files) -> bool {
        let is_had = |module| files.files.iter().any(|one| one.file.module() == module);
        let lacks = self.left_out.get(&partition);
        lacks.is_some_and(|lacks| lacks.iter().any(is_had))
    }

    fn is_without(&self, partition: Partition) -> bool {
        self.left_out
            .get(&partition)
            .is_some_and(|modules| !modules.is_empty())
    }
}

/// How a member stood as they asked for an unlock.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Asked {
    locks: u64,
    /// Which opening they had, if they were unlocked.
    opening: Option<u64>,
    /// Whether they ask at the terminal of root, and not in a browser.
    is_at_host: bool,
}

impl Asked {
    /// The same, asked at the terminal of root, which the entry says.
    pub(crate) fn at_host(self) -> Self {
        Self {
            is_at_host: true,
            ..self
        }
    }

    const fn unlocked(self) -> Authentication {
        match self.is_at_host {
            true => Authentication::UnlockAtHost,
            false => Authentication::Unlock,
        }
    }

    const fn extended(self) -> Authentication {
        match self.is_at_host {
            true => Authentication::ExtendedAtHost,
            false => Authentication::Extended,
        }
    }
}

/// What the keys of the state of the plugins of a member derive from, and who has it still.
struct PluginState {
    lent: LentRoot,
    given_back: mpsc::Receiver<Infallible>,
}

impl PluginState {
    fn new(root: PluginStateRoot) -> Self {
        let (user, given_back) = mpsc::channel(1);
        let root = Arc::new(root);
        let lent = LentRoot {
            root,
            _user: Some(user),
        };
        Self { lent, given_back }
    }
}

/// What the keys of the state of the plugins of one owner derive from, for one job. That of a member is waited for as
/// they are locked.
#[derive(Clone)]
pub(crate) struct LentRoot {
    root: Arc<PluginStateRoot>,
    _user: Option<mpsc::Sender<Infallible>>,
}

impl Deref for LentRoot {
    type Target = PluginStateRoot;

    fn deref(&self) -> &PluginStateRoot {
        &self.root
    }
}

/// Counts a member whose files close, until it is dropped.
struct ClosingFiles(Household);

impl Drop for ClosingFiles {
    fn drop(&mut self) {
        self.0.windows().closing -= 1;
    }
}

struct Shared {
    place: OnceLock<Place>,
    clocks: Arc<dyn Clocks>,
    core_db: Arc<Opening>,
    trail: Trail,
    windows: Mutex<Windows>,
    /// Told as each window goes, for the plugins of its member.
    locked: watch::Sender<()>,
    plugins: KnownPlugins,
    /// Held while the files of a partition are looked for and made, by what does it: whoever waits for that may give up.
    making: Arc<tokio::sync::Mutex<()>>,
    /// Held while a window is begun: a browser of a member and the host may both have the key at once, and the window that
    /// is stored last has to be the one that is in memory.
    beginning: tokio::sync::Mutex<()>,
    /// Held while the partition of the household opens or closes.
    shared: tokio::sync::Mutex<()>,
    /// Held while the windows are looked at.
    looking: tokio::sync::Mutex<()>,
    /// Copies are left where they are, as by a Core that ended.
    #[cfg(test)]
    leaves_copies: std::sync::atomic::AtomicBool,
    /// The free space of the disk, as a test says it is.
    #[cfg(test)]
    free: Mutex<Option<u64>>,
}

/// The files of the partitions that an unlock opens, for [`Household::open`]. Dropped, nothing opens, and the window
/// ends at its time.
#[must_use = "the files are opened by whoever has it"]
pub(crate) struct Openings {
    member: Id,
    opening: u64,
    /// `None` for a member without the key of the household, who neither looks for its files nor opens them.
    household: Option<Files>,
    own: Files,
}

/// The files of a partition that could be had.
struct Files {
    files: Vec<ScopeFile>,
    left_out: Vec<ModuleName>,
}

/// A member who is locked, whose files close still.
pub(crate) struct Closing {
    member: Id,
    window: Window,
    files: PartitionClose,
    /// Tells when no job at the state of a plugin has its key any more.
    plugin_state: Option<mpsc::Receiver<Infallible>>,
    execution: Arc<Execution>,
    needs_household: ClosingFiles,
}

impl Closing {
    /// Who is locked.
    pub(crate) const fn member(&self) -> Id {
        self.member
    }
}

impl Asked {
    /// Whether they were unlocked then.
    pub(crate) const fn is_unlocked(self) -> bool {
        self.opening.is_some()
    }
}

/// The copies that are made of what the keys of a member open: their module files, and the stores of their plugins.
struct Copies {
    modules: RekeyedCopies,
    stores: RekeyedStores,
}

/// What has its copy.
#[derive(Default)]
struct Copied {
    modules: Vec<CopiedFile>,
    stores: CopiedStores,
}

impl Copies {
    fn of(data: &Path, member: Id) -> vilicus_storage::Result<Self> {
        Ok(Self {
            modules: RekeyedCopies::of(data, member),
            stores: RekeyedStores::of(data, member)?,
        })
    }

    fn room(&self) -> vilicus_storage::Result<u64> {
        Ok(self.modules.room()?.saturating_add(self.stores.room()?))
    }

    fn are_whole(&self, copied: &Copied) -> vilicus_storage::Result<bool> {
        Ok(self.modules.are_whole(&copied.modules)? && self.stores.are_whole(&copied.stores)?)
    }

    fn settle(&self, version: u32) -> vilicus_storage::Result<usize> {
        Ok(self.modules.settle(version)? + self.stores.settle(version))
    }
}

impl Copied {
    fn len(&self) -> usize {
        let of_stores = self.stores.iter().map(|(_, files)| files.len());
        self.modules.len() + of_stores.sum::<usize>()
    }
}

/// A member who is locked and gets other keys. Until it is dropped, none of their files opens, whoever asks.
pub(crate) struct Rekeying {
    household: Household,
    member: Id,
    held: Option<HeldFiles>,
    copied: Arc<Copied>,
    /// From before the copies are made until they are settled.
    stores: HeldStores,
}

impl Drop for Rekeying {
    fn drop(&mut self) {
        // Before anybody opens them.
        drop(self.held.take());
        let mut windows = self.household.windows();
        windows.rekeying.remove(&self.member);
        // Whoever asked for an unlock meanwhile may have opened the key that is given up.
        *windows.locks.entry(self.member).or_default() += 1;
    }
}

impl Rekeying {
    /// Copies every file of the member of `from` and the state of their plugins, under the keys that `to` gives them.
    /// `closing` of the member is over.
    pub(crate) async fn copy(
        &mut self,
        from: Arc<MemberDek>,
        to: Arc<MemberDek>,
    ) -> Result<(), StaysLocked> {
        // An unlock that looked for the files before the mark was there is over after that.
        drop(self.household.0.making.lock().await);
        let execution = self.household.execution();
        let execution = execution.ok_or(StaysLocked::Unavailable)?;
        let partition = Partition::Member(self.member);
        let files = self
            .household
            .with_copies(self.member, |copies| Ok(copies.modules.files()?));
        let modules: Vec<ModuleName> = files
            .await?
            .iter()
            .map(|file| file.module().clone())
            .collect();
        let held = execution.states().hold_locked(partition, modules);
        let held = held.map_err(|(module, why)| {
            log::line(format_args!(
                "{partition} gets no other keys, since module {module} has its file still: {why:?}"
            ));
            StaysLocked::Unavailable
        })?;
        self.held = Some(held);
        let listed = self
            .household
            .with_copies(self.member, |copies| Ok(copies.stores.plugins()));
        let mut plugins = listed.await?;
        // A request of an earlier window may be about to make the first store of its plugin.
        plugins.extend(self.household.plugins().of_member(self.member));
        self.stores = self.household.hold_stores(self.member, plugins).await?;
        let copied = self.household.with_copies(self.member, move |copies| {
            let stores = copies.stores.copy(&from, &to)?;
            let copies = &copies.modules;
            copies.begin()?;
            let mut modules = Vec::new();
            for file in copies.files()? {
                let copy = || -> Result<CopiedFile, KeyError> {
                    let old = HeldFileKey::for_file(file_key(&*from, &file)?, &file)?;
                    let new = to.file_key(file.module(), FIRST_GENERATION)?;
                    let epoch = epoch_of(&new);
                    let new = HeldFileKey::for_file(new, &file)?;
                    Ok(copies.add(&file, &old, &new, epoch)?)
                };
                modules.push(copy().inspect_err(|_| {
                    // Left out, it would be lost with its key.
                    log::line(format_args!("{}: it has no copy", file.file_name()));
                })?);
            }
            Ok(Copied { modules, stores })
        });
        self.copied = Arc::new(copied.await?);
        Ok(())
    }

    /// That every file has its whole copy, and is as it was. It is asked right before the key they are under is given up.
    pub(crate) async fn are_copied(&self) -> Result<(), StaysLocked> {
        let copied = Arc::clone(&self.copied);
        let are_whole = self
            .household
            .with_copies(self.member, move |copies| Ok(copies.are_whole(&copied)?));
        if are_whole.await? {
            return Ok(());
        }
        log::line(format_args!(
            "the files of member {} are not as they were copied: their keys stay",
            self.member
        ));
        Err(StaysLocked::Unavailable)
    }

    /// Puts the copies in place when `wrappers.db` has the next key, as `is_next` says, and discards them otherwise. What fails here is done
    /// by the next unlock as well.
    pub(crate) async fn settle(self, is_next: bool, version: u32) {
        #[cfg(test)]
        if self
            .household
            .0
            .leaves_copies
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        let settled = self
            .household
            .with_copies(self.member, move |copies| Ok(copies.settle(version)?));
        let Ok(settled) = settled.await else {
            return;
        };
        if is_next && settled != self.copied.len() {
            log::line(format_args!(
                "the files of member {}: {settled} of {} took their next key. The others open no more",
                self.member,
                self.copied.len()
            ));
        }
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
/// One whose file is damaged or cannot be made is left out, so that the others open: the opening of the partition tells
/// the instance admin that it is not served. The last such error comes with them. Nothing here says whether it passes: the
/// member who sets another end has the file looked for again, and one that is damaged is left out again.
fn files_of(
    root: &impl PartitionRoot,
    data: &Path,
    modules: &[ModuleName],
) -> Result<(Files, Option<KeyError>), KeyError> {
    let file_of = |module: &ModuleName| -> Result<ScopeFile, KeyError> {
        let file = ModuleFile::new(data, module.clone(), root.partition());
        // It has its name once it is whole.
        let is_there = file.path().try_exists();
        let key = if is_there.map_err(vilicus_storage::Error::Io)? {
            file_key(root, &file)?
        } else {
            let key = root.file_key(module, FIRST_GENERATION)?;
            create_file(&file, &key)?.close()?;
            // Nothing says whether there was one before (R219), so the journal has each.
            log::line(format_args!(
                "{}: there was no such file, and an empty one was made",
                file.file_name()
            ));
            key
        };
        let key = Arc::new(HeldFileKey::for_file(key, &file)?);
        Ok(ScopeFile { file, key })
    };
    let (mut files, mut left_out, mut why) = (Vec::new(), Vec::new(), None);
    for module in modules {
        match file_of(module) {
            Ok(file) => files.push(file),
            // No fault of the file.
            Err(error @ KeyError::Storage(vilicus_storage::Error::KeyUnavailable)) => {
                return Err(error);
            }
            Err(error @ (KeyError::Storage(_) | KeyError::OtherEpoch { .. })) => {
                log::line(format_args!(
                    "module {module} is left out of {}: {error}",
                    root.partition()
                ));
                left_out.push(module.clone());
                why = Some(error);
            }
            Err(error) => return Err(error),
        }
    }
    Ok((Files { files, left_out }, why))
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
            locked: watch::Sender::default(),
            plugins: KnownPlugins::default(),
            making: Arc::default(),
            beginning: tokio::sync::Mutex::default(),
            shared: tokio::sync::Mutex::default(),
            looking: tokio::sync::Mutex::default(),
            #[cfg(test)]
            leaves_copies: std::sync::atomic::AtomicBool::default(),
            #[cfg(test)]
            free: Mutex::default(),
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

    /// The clocks that end the windows.
    pub(crate) fn clocks(&self) -> &dyn Clocks {
        &*self.0.clocks
    }

    /// The data directory, once it is known.
    pub(crate) fn data(&self) -> Option<&Path> {
        self.0.place.get().map(|place| place.data.as_path())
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

    /// Whether `member` has a window, also one whose time is over and that nothing ended yet.
    pub(crate) fn has_window(&self, member: Id) -> bool {
        self.windows().of.contains_key(&member)
    }

    /// Whether something may be done for `member` in `partition` now: while their own window lasts, whoever else is
    /// unlocked, and in the household only if their window came with its key. That of a member who waits to be admitted
    /// does not (Story 9.5), also while another one keeps the household open.
    pub(crate) fn serves(&self, member: Id, partition: Partition) -> bool {
        let now = self.0.clocks.read();
        let windows = self.windows();
        let window = windows.of.get(&member);
        window.is_some_and(|window| {
            let is_open = match partition {
                Partition::Member(own) => own == member,
                Partition::Household => window.has_household,
                // It is open with every member locked, and no call names it.
                Partition::Home => false,
            };
            is_open && window.left(now).is_some()
        })
    }

    /// What the keys of the state stores of the plugins of `owner` derive from, the household without one. None while that
    /// member is locked, or `core.db` is not open. For one opening of a store, not to be kept.
    pub(crate) fn plugin_state_root(&self, owner: Option<Id>) -> Option<LentRoot> {
        let Some(member) = owner else {
            return self.0.core_db.get().map(|one| LentRoot {
                root: Arc::clone(one.plugin_state_root()),
                _user: None,
            });
        };
        let now = self.0.clocks.read();
        let windows = self.windows();
        windows.of.get(&member)?.left(now)?;
        let state = windows.plugin_state.get(&member)?;
        Some(state.lent.clone())
    }

    /// Which opening of their partition `member` has now, if they are unlocked. Each unlock after a lock has another one:
    /// what runs for a member ends with the opening it began in, also when they were unlocked again before anybody
    /// looked.
    pub(crate) fn opening_of(&self, member: Id) -> Option<u64> {
        let now = self.0.clocks.read();
        let windows = self.windows();
        let window = windows.of.get(&member)?;
        window.left(now).map(|_| window.opening)
    }

    /// Hears of each window that goes, once the member is locked.
    pub(crate) fn locks(&self) -> watch::Receiver<()> {
        self.0.locked.subscribe()
    }

    /// How `member` stands as they ask for an unlock. It is read before anything is waited for.
    pub(crate) fn asked(&self, member: Id) -> Asked {
        let now = self.0.clocks.read();
        let windows = self.windows();
        let window = windows.of.get(&member);
        Asked {
            locks: windows.locks_of(member),
            opening: window
                .filter(|one| one.left(now).is_some())
                .map(|one| one.opening),
            is_at_host: false,
        }
    }

    /// Whether `member` was not locked since they `asked`, and is still unlocked if they were then.
    pub(crate) fn is_as_asked(&self, member: Id, asked: Asked) -> bool {
        let now = self.0.clocks.read();
        self.windows().is_as_asked(member, asked, now)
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
        self.0
            .trail
            .made(event)
            .map_err(|_| StaysLocked::Unavailable)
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

    /// Unlocks the member of `dek`, whose household is that of `household_key` if they were admitted to it, for `length`
    /// from now on, unless they were locked since they `asked` for it. The keys go as this returns, but for those of the
    /// files and for what the caller keeps. Of a member who is unlocked it sets the end, and gives something to open only
    /// when a module that was left out has its file again. What their window has of the household stays as it began.
    pub(crate) async fn unlock(
        &self,
        dek: Arc<MemberDek>,
        household_key: Option<Arc<HouseholdKey>>,
        length: UnlockWindowLength,
        asked: Asked,
    ) -> Result<Option<Openings>, StaysLocked> {
        let member = dek.member();
        let core_db = self.0.core_db.get().ok_or(StaysLocked::Unavailable)?;
        let _alone = self.0.beginning.lock().await;
        let now = self.0.clocks.read();
        if !self.windows().is_as_asked(member, asked, now) {
            return Err(StaysLocked::LockedMeanwhile);
        }
        if self.left(member).is_some() {
            let again = self.look_for_left_out(dek, household_key, asked).await;
            self.extend(core_db, member, length, asked).await?;
            return Ok(again.and_then(|(household, own)| self.found(member, household, own)));
        }
        // One whose time is over, and that no turn found yet, has its end before the next one begins.
        if let Some(former) = self.begin_to_lock_if(member, |window| window.left(now).is_none()) {
            self.store_end(member, former.window.id, Authentication::WindowEnded)
                .await;
            let household = self.clone();
            tokio::spawn(async move { household.close_files(former).await });
        }
        let plugin_state = dek.plugin_state_root().map_err(|error| {
            log::line(format_args!("the key of the state of plugins: {error}"));
            StaysLocked::Unavailable
        })?;
        let (household, own) = self.files(dek, household_key, asked, false).await?;
        let owed = self.entry(member, asked.unlocked())?;
        let from = self.0.clocks.read();
        let id = self.start_window(core_db, member, length, &owed).await?;
        self.record(owed);
        let opening = {
            let mut windows = self.windows();
            let now = self.0.clocks.read();
            windows.is_as_asked(member, asked, now).then(|| {
                windows.openings += 1;
                let opening = windows.openings;
                let window = Window {
                    id,
                    opening,
                    from,
                    length,
                    has_household: household.is_some(),
                };
                windows.of.insert(member, window);
                windows
                    .plugin_state
                    .insert(member, PluginState::new(plugin_state));
                opening
            })
        };
        let Some(opening) = opening else {
            self.store_end(member, id, Authentication::WindowEnded)
                .await;
            return Err(StaysLocked::LockedMeanwhile);
        };
        Ok(Some(Openings {
            member,
            opening,
            household,
            own,
        }))
    }

    /// The files of the household and of the member of `dek`, looked for once more if a module of theirs was left out. Those
    /// of the household are for a window that came with its key.
    async fn look_for_left_out(
        &self,
        dek: Arc<MemberDek>,
        household_key: Option<Arc<HouseholdKey>>,
        asked: Asked,
    ) -> Option<(Option<Files>, Files)> {
        let member = dek.member();
        let (has_household, is_without) = {
            let windows = self.windows();
            let has_household = windows.of.get(&member)?.has_household;
            let of_household = has_household && windows.is_without(Partition::Household);
            let is_without = of_household || windows.is_without(Partition::Member(member));
            (has_household, is_without)
        };
        if !is_without {
            return None;
        }
        let household_key = household_key.filter(|_| has_household);
        self.files(dek, household_key, asked, true).await.ok()
    }

    /// What there is to open anew for `member`, who is unlocked, if a module that was left out has its file again.
    fn found(&self, member: Id, household: Option<Files>, own: Files) -> Option<Openings> {
        let windows = self.windows();
        let opening = windows.of.get(&member)?.opening;
        let in_household = household
            .as_ref()
            .is_some_and(|files| windows.lacks_any_of(Partition::Household, files));
        let is_found = in_household || windows.lacks_any_of(Partition::Member(member), &own);
        is_found.then_some(Openings {
            member,
            opening,
            household,
            own,
        })
    }

    /// Stores the window of `member` with its entry `owed`, and with the end of the one before when `core.db` lacks it.
    async fn start_window(
        &self,
        core_db: &CoreDb,
        member: Id,
        length: UnlockWindowLength,
        owed: &OwedEntry,
    ) -> Result<DeadlineId, StaysLocked> {
        let former = self.windows().not_stored.remove(&member);
        let stored = core_db.start_unlock_window(member, length, owed.clone(), former.clone());
        match stored.await {
            Ok((id, is_former_ended)) => {
                if let Some((_, ended)) = former.filter(|_| is_former_ended) {
                    self.record(ended);
                }
                Ok(id)
            }
            Err(error) => {
                if let Some(former) = former {
                    self.windows().not_stored.entry(member).or_insert(former);
                }
                Err(match error {
                    CoreDbError::MemberSuspended => StaysLocked::Suspended,
                    error => not_stored(&error),
                })
            }
        }
    }

    /// Sets another end to the window of `member`, who gave their passphrase again: `length` from now on. A window that
    /// ended meanwhile stays ended.
    async fn extend(
        &self,
        core_db: &CoreDb,
        member: Id,
        length: UnlockWindowLength,
        asked: Asked,
    ) -> Result<(), StaysLocked> {
        let owed = self.entry(member, asked.extended())?;
        let from = self.0.clocks.read();
        let id = self.start_window(core_db, member, length, &owed).await?;
        self.record(owed);
        let is_locked = {
            let mut windows = self.windows();
            let is_as_asked = windows.is_as_asked(member, asked, self.0.clocks.read());
            let window = windows.of.get_mut(&member).filter(|_| is_as_asked);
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
            return Err(StaysLocked::LockedMeanwhile);
        }
        Ok(())
    }

    /// The files of the household, if its key is there, and those of the member of `dek`, each with its key. Those that are
    /// not there are made, and the damaged ones are left out ([`files_of`]). The copies that a change of the keys left take
    /// their place first, unless the partition `is_open`: no file is exchanged that somebody has open.
    async fn files(
        &self,
        dek: Arc<MemberDek>,
        household_key: Option<Arc<HouseholdKey>>,
        asked: Asked,
        is_open: bool,
    ) -> Result<(Option<Files>, Files), StaysLocked> {
        let alone = Arc::clone(&self.0.making).lock_owned().await;
        // Looked at here, where the other side waits for whoever came before it, and together: a change of the keys that
        // ends in between counts as a lock.
        let may_open = {
            let (member, now) = (dek.member(), self.0.clocks.read());
            let windows = self.windows();
            !windows.rekeying.contains(&member) && windows.is_as_asked(member, asked, now)
        };
        if !may_open {
            return Err(StaysLocked::LockedMeanwhile);
        }
        if !is_open {
            self.settle_stores(&dek).await;
        }
        let execution = self.execution().ok_or(StaysLocked::Unavailable)?;
        let data = self.data().ok_or(StaysLocked::Unavailable)?.to_owned();
        let registry = execution.handlers().registry();
        let modules: Vec<ModuleName> = registry
            .modules()
            .iter()
            .map(|module| ModuleName::from_static(module.name))
            .collect();
        let made = execution.pool().run(move || {
            let _alone = alone;
            // Those that a new key of the member was made for, and that a crash kept from their place.
            let copies = RekeyedCopies::of(&data, dek.member());
            if !is_open && copies.settle(dek.version())? > 0 {
                log::line(format_args!(
                    "the files of member {} have the key that was made for them",
                    dek.member()
                ));
            }
            let household = household_key.map(|key| files_of(&*key, &data, &modules));
            let (household, of_household) = household.transpose()?.unzip();
            let (own, of_own) = files_of(&*dek, &data, &modules)?;
            let has_none = own.files.is_empty()
                && household
                    .as_ref()
                    .is_none_or(|household| household.files.is_empty());
            match of_household.flatten().or(of_own) {
                // It is no fault of a module when there is not one file.
                Some(error) if has_none => Err(error),
                _ => Ok((household, own)),
            }
        });
        let not_made = |why: &dyn std::fmt::Display| {
            log::line(format_args!("the files of a partition: {why}"));
            StaysLocked::Unavailable
        };
        let made = made.await.map_err(|error| not_made(&error))?;
        made.map_err(|error| not_made(&error))
    }

    /// Has the state of the plugins of the member of `dek` take the key that was made for it, where a crash kept it from
    /// that. What cannot be done now keeps a plugin from its state, and nobody from this unlock.
    async fn settle_stores(&self, dek: &MemberDek) {
        let (member, version) = (dek.member(), dek.version());
        let left = self.with_copies(member, |copies| Ok(copies.stores.with_copies_left()?));
        let Ok(left) = left.await else {
            return;
        };
        if left.is_empty() {
            return;
        }
        if let Ok(held) = self.hold_stores(member, left).await {
            let settled = self.with_copies(member, move |copies| {
                let _held = held;
                Ok(copies.stores.settle(version))
            });
            // What fails has its line in the log.
            let _ = settled.await;
        }
    }

    /// Holds the stores of `plugins` of `member`, unless a job has one of them still after [`CLOSE_BOUND`].
    async fn hold_stores(
        &self,
        member: Id,
        plugins: HashSet<Id>,
    ) -> Result<HeldStores, StaysLocked> {
        let held = timeout(CLOSE_BOUND, self.0.plugins.hold(member, plugins)).await;
        held.map_err(|_| {
            log::line(format_args!(
                "the state of a plugin of member {member} is in use still, and takes no other key now"
            ));
            StaysLocked::Unavailable
        })
    }

    /// What the Core holds of each plugin.
    pub(crate) fn plugins(&self) -> &KnownPlugins {
        &self.0.plugins
    }

    /// Opens the files of an unlock, and returns once they serve. False when they do not and their member is locked
    /// again for it; one who locked meanwhile, or whose time is over, is so by themselves.
    pub(crate) async fn open(&self, openings: Openings) -> bool {
        let (member, opening) = (openings.member, openings.opening);
        let Some(execution) = self.execution() else {
            return true;
        };
        if self.open_files(&execution, openings).await.is_ok() {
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
        openings: Openings,
    ) -> Result<(), StaysLocked> {
        let Openings {
            member,
            opening,
            household,
            own,
        } = openings;
        // An unlock may open still as another end is set: the one that comes second finds what the first one opened.
        let turn = Arc::clone(self.windows().turns.entry(member).or_default());
        let _turn = turn.lock().await;
        let partition = Partition::Member(member);
        // Whoever locks the member takes the window away under the same lock: nothing is done for it after that, and
        // what another unlock opened since is left alone.
        let ours = || {
            let windows = self.windows();
            let is_ours = |window: &Window| window.opening == opening;
            let is_there = windows.of.get(&member).is_some_and(is_ours);
            is_there.then_some(windows).ok_or(StaysLocked::Unavailable)
        };
        let close = || {
            let mut windows = ours()?;
            windows.left_out.remove(&partition);
            Ok::<_, StaysLocked>(execution.close_partition(partition, CLOSE_BOUND))
        };
        let household = match household {
            Some(household) => {
                // One that another member unlocked is open already.
                let _alone = self.0.shared.lock().await;
                // The files of the others read those of the household.
                let may_close = |windows: &Windows| {
                    windows.lacks_any_of(Partition::Household, &household)
                        && windows.is_alone(member)
                };
                let is_to_close = {
                    let windows = ours()?;
                    may_close(&windows)
                };
                if is_to_close {
                    close()?.finished().await;
                    let closing = {
                        let mut windows = ours()?;
                        may_close(&windows).then(|| {
                            windows.left_out.remove(&Partition::Household);
                            execution.close_partition(Partition::Household, CLOSE_BOUND)
                        })
                    };
                    if let Some(closing) = closing {
                        closing.finished().await;
                    }
                }
                if execution.writers(Partition::Household).is_none() {
                    let files = household.files.clone();
                    let files = self.opening(Partition::Household, files, Vec::new());
                    opened(files.partition, execution.open_partition(files)).await?;
                    let lacks = household.left_out;
                    self.windows().left_out.insert(Partition::Household, lacks);
                }
                household.files
            }
            None => Vec::new(),
        };
        let is_done = {
            let windows = ours()?;
            windows.left_out.contains_key(&partition) && !windows.lacks_any_of(partition, &own)
        };
        if is_done && execution.writers(partition).is_some() {
            return Ok(());
        }
        // What the member had open before closes still, perhaps.
        close()?.finished().await;
        let files = self.opening(partition, own.files, household);
        let begun = {
            let _ours = ours()?;
            execution.open_partition(files)
        };
        opened(partition, begun).await?;
        ours()?.left_out.insert(partition, own.left_out);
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

    /// Locks `member` now, if they are unlocked: when this returns, nothing of theirs is read or written any more but by
    /// a call that runs. The rest is of [`finish_locking`](Self::finish_locking). An unlock that they asked for before
    /// opens nothing, whether or not they are unlocked now.
    pub(crate) fn begin_to_lock(&self, member: Id) -> Option<Closing> {
        *self.windows().locks.entry(member).or_default() += 1;
        self.begin_to_lock_if(member, |_| true)
    }

    /// Locks `member` for another key, unless they were locked since `asked`. Nothing of theirs opens from then on until
    /// the second of what it gives is dropped. The first is for [`finish_locking`](Self::finish_locking).
    pub(crate) fn begin_to_rekey(&self, member: Id, asked: Asked) -> Option<(Closing, Rekeying)> {
        let execution = self.execution()?;
        let now = self.0.clocks.read();
        let mut windows = self.windows();
        if !windows.is_as_asked(member, asked, now) {
            return None;
        }
        let closing = self.lock_in(&mut windows, execution, member, |_| true)?;
        *windows.locks.entry(member).or_default() += 1;
        windows.rekeying.insert(member);
        drop(windows);
        let rekeying = Rekeying {
            household: self.clone(),
            member,
            held: None,
            copied: Arc::default(),
            stores: HeldStores::default(),
        };
        Some((closing, rekeying))
    }

    /// Locks everybody now, as [`begin_to_lock`](Self::begin_to_lock) does one member. Each that it gives is for
    /// [`finish_locking`](Self::finish_locking).
    pub(crate) fn begin_to_lock_all(&self) -> Vec<Closing> {
        let unlocked: Vec<Id> = {
            let mut windows = self.windows();
            windows.locks_of_all += 1;
            windows.of.keys().copied().collect()
        };
        let lock = |member| self.begin_to_lock_if(member, |_| true);
        unlocked.into_iter().filter_map(lock).collect()
    }

    fn begin_to_lock_if(&self, member: Id, is_it: impl Fn(&Window) -> bool) -> Option<Closing> {
        let execution = self.execution()?;
        self.lock_in(&mut self.windows(), execution, member, is_it)
    }

    fn lock_in(
        &self,
        windows: &mut Windows,
        execution: Arc<Execution>,
        member: Id,
        is_it: impl Fn(&Window) -> bool,
    ) -> Option<Closing> {
        let window = windows.of.get(&member).copied().filter(is_it)?;
        windows.of.remove(&member);
        let plugin_state = windows.plugin_state.remove(&member);
        self.0.locked.send_replace(());
        windows.left_out.remove(&Partition::Member(member));
        windows.closing += 1;
        let needs_household = ClosingFiles(self.clone());
        let files = execution.close_partition(Partition::Member(member), CLOSE_BOUND);
        Some(Closing {
            member,
            window,
            files,
            plugin_state: plugin_state.map(|state| state.given_back),
            execution,
            needs_household,
        })
    }

    /// Stores that `closing` ended, as `how` says, and returns once its files and those of the household are closed, if
    /// nobody needs these any more. False when a file of the member was not closed in time, and may be written still.
    pub(crate) async fn finish_locking(&self, closing: Closing, how: Authentication) -> bool {
        // A `core.db` that hangs keeps no file open.
        let (member, id) = (closing.member, closing.window.id);
        let household = self.clone();
        let closed = tokio::spawn(async move { household.close_files(closing).await });
        self.store_end(member, id, how).await;
        // It ends with the process alone.
        closed.await.unwrap_or(false)
    }

    /// Returns once the files of `closing` are closed, and those of the household if nobody needs these any more. False
    /// when one of the first was given up, or a request for the state of a plugin of the member runs still.
    async fn close_files(&self, closing: Closing) -> bool {
        let Closing {
            files,
            plugin_state,
            execution,
            needs_household,
            ..
        } = closing;
        let closed = files.finished().await;
        let mut is_given_back = true;
        if let Some(mut given_back) = plugin_state
            && timeout(CLOSE_BOUND, given_back.recv()).await.is_err()
        {
            is_given_back = false;
            log::line(format_args!(
                "the key of the state of plugins: a request that runs still has it after the lock"
            ));
        }
        drop(needs_household);
        self.close_unused(&execution).await;
        let is_given_up =
            |(_, file): &(ModuleName, ClosedFile)| matches!(file, ClosedFile::Abandoned);
        is_given_back && closed.ended && !closed.files.iter().any(is_given_up)
    }

    /// Whether the disk has room for a copy of every file of `member`, with what is written while they are re-keyed.
    /// Everybody else writes to the same disk.
    pub(crate) async fn has_room_to_rekey(&self, member: Id) -> Result<bool, StaysLocked> {
        let data = self.data().ok_or(StaysLocked::Unavailable)?.to_owned();
        #[cfg(test)]
        let given = *self.0.free.lock().expect("the free space");
        let room = self.with_copies(member, move |copies| {
            #[cfg(test)]
            if let Some(free) = given {
                return Ok((copies.room()?, free));
            }
            Ok((copies.room()?, maintenance::available_space(&data)?))
        });
        let (room, free) = room.await?;
        if free < room {
            log::line(format_args!(
                "the files of member {member} take {room} bytes to get other keys, and {free} are free"
            ));
        }
        Ok(free >= room)
    }

    /// The disk has `free` bytes, whatever it has.
    #[cfg(test)]
    pub(crate) fn has_free_for_tests(&self, free: u64) {
        *self.0.free.lock().expect("the free space") = Some(free);
    }

    /// Every copy stays until an unlock, as after a crash.
    #[cfg(test)]
    pub(crate) fn leave_copies_for_tests(&self) {
        let leaves = &self.0.leaves_copies;
        leaves.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    async fn with_copies<T: Send + 'static>(
        &self,
        member: Id,
        work: impl FnOnce(&Copies) -> Result<T, KeyError> + Send + 'static,
    ) -> Result<T, StaysLocked> {
        let execution = self.execution().ok_or(StaysLocked::Unavailable)?;
        let data = self.data().ok_or(StaysLocked::Unavailable)?.to_owned();
        let done = execution
            .pool()
            .run(move || work(&Copies::of(&data, member)?))
            .await;
        let not_done = |why: &dyn std::fmt::Display| {
            log::line(format_args!(
                "the files of member {member} under a new key: {why}"
            ));
            StaysLocked::Unavailable
        };
        done.map_err(|error| not_done(&error))?
            .map_err(|error| not_done(&error))
    }

    /// Stores the end of the window `id` of `member`. When it cannot be stored now, the next unlock of the member or the
    /// next start does it.
    async fn store_end(&self, member: Id, id: DeadlineId, how: Authentication) {
        let (Some(core_db), Ok(owed)) = (self.0.core_db.get(), self.entry(member, how)) else {
            return;
        };
        match core_db.end_unlock_window(id, owed.clone()).await {
            Ok(()) => self.record(owed),
            Err(error) => {
                log::line(format_args!(
                    "the end of an unlock window is stored with the next unlock, or as the Core starts again: {error}"
                ));
                self.windows().not_stored.insert(member, (id, owed));
            }
        }
    }

    /// Locks the members whose time is over, for [`finish_locking`](Self::finish_locking). The main loop has it run at
    /// each of its turns.
    pub(crate) async fn take_ended(&self) -> Vec<Closing> {
        // What the clocks in memory say waits for no `core.db`, which may hang.
        let ended = self.take_ended_by_clocks();
        if !ended.is_empty() {
            return ended;
        }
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

    fn take_ended_by_clocks(&self) -> Vec<Closing> {
        let unlocked: Vec<Id> = self.windows().of.keys().copied().collect();
        let now = self.0.clocks.read();
        let is_over = |window: &Window| window.left(now).is_none();
        let take = |member| self.begin_to_lock_if(member, is_over);
        unlocked.into_iter().filter_map(take).collect()
    }

    /// Closes the household's partition when nobody is unlocked who has it, and nobody's files close still.
    async fn close_unused(&self, execution: &Execution) {
        let _alone = self.0.shared.lock().await;
        let is_unused = {
            let windows = self.windows();
            !windows.of.values().any(|window| window.has_household) && windows.closing == 0
        };
        if is_unused && execution.writers(Partition::Household).is_some() {
            self.windows().left_out.remove(&Partition::Household);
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
    StaysLocked::Unavailable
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
        StaysLocked::Unavailable
    })
}

#[cfg(test)]
pub(crate) mod tests;

//! The state stores of plugins (D95, D111, FR-25; Story 10.13): what a plugin keeps for itself between two runs.
//!
//! A plugin has no directory to write in. What it keeps, it gives to the Core, which stores it in a file of its own,
//! `plugins/<id of the plugin>.<owner>/state.<owner>.db` in the data directory of the Core, encrypted under a key that
//! derives from the key of whoever owns the plugin: the DEK of a member, or the instance key for the household
//! ([`PluginStateRoot`]). The file is one like those of the modules, so what holds for them holds for it: its key epoch
//! in a sidecar, its creation under another name, its deleted content overwritten.
//!
//! # Whose state
//!
//! The Core says which plugin asks and who owns it, from the instance at the other end of the socket. A plugin that
//! names nobody can learn nothing of the store of another, its existence included.
//!
//! # While the owner is locked
//!
//! The root of a member is in memory for as long as their window lasts ([`Household`]), and it is asked for at the
//! moment a file is opened, on the thread that opens it: a request that waited while its owner was locked is refused.
//! No file stays open between two requests. One that runs as its owner is locked ends, as the writes of a module do.
//!
//! # Another key
//!
//! A member who gets another DEK has each store copied and re-keyed with their module files, and by the same steps
//! ([`RekeyedStores`]; D111, D207): a crash leaves every one under the key that `wrappers.db` has.
//!
//! # While the kill switch holds
//!
//! Nothing is read or stored (Story 10.9), also for a request that waited as it was triggered. The plugin is cut off and
//! stopped besides; a removal goes on.
//!
//! # What a value came from
//!
//! Each value has the data types and the taint of what its plugin had been given when it stored it, and whoever reads
//! it back was given those too. Without that, a plugin could read raw mail in one task, store it, and have it back in
//! the next one as content from nowhere.

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::OwnedMutexGuard;
use vilicus_crypto::{MemberDek, PartitionRoot, PluginStateKey, PluginStateRoot};
use vilicus_proto::plugin_state::{StateName, StateReply, StateRequest, StateValue};
use vilicus_storage::{
    CopiedFile, FileKeying, FrozenMigration, Handle, KeyEpoch, Migration, MigrationTrack,
    ModuleFile, RekeyedCopies, SqlValue, Write,
};
use vilicus_types::{
    ClientFacingError, DataType, EffectiveTaint, ErrorCode, Id, MessageKey, ModuleName,
    PLUGIN_STATE_MAX_BYTES, PLUGIN_STATE_MAX_ENTRIES, PLUGIN_STATE_REQUESTS_PER_MINUTE, Partition,
    RetryClass, Taint,
};

use crate::household::Household;
use crate::keys::KeyError;
use crate::log;
use crate::record::{Consumed, data_types_text};
use crate::tokens::Tokens;

/// The directory of the stores, in the data directory.
const DIRECTORY: &str = "plugins";

/// What the file of a store is called where a module file has the name of its module.
const STORE: ModuleName = ModuleName::from_static("state");

/// The generation of the key of a store that was never re-keyed.
const FIRST_GENERATION: u32 = 0;

/// The schema of a store, version 1 first.
const MIGRATIONS: &[FrozenMigration<'static>] = &[FrozenMigration {
    sql: "CREATE TABLE entries (name TEXT NOT NULL PRIMARY KEY, value BLOB NOT NULL, \
          taint TEXT NOT NULL, data_types TEXT NOT NULL) STRICT, WITHOUT ROWID;",
    sha256: vilicus_module_api::sha256_hex(
        "d1d3636ef017bf15bba06c7c32565876cd615822511bd7a02c543f45725aa900",
    ),
}];

const MINUTE: Duration = Duration::from_secs(60);

/// A plugin, and whose it is, as the Core knows them. The same plugin of another owner is another one, with a store of
/// its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OwnedPlugin {
    /// The plugin.
    pub id: Id,
    /// The member who owns it. None for the household.
    pub owner: Option<Id>,
}

impl OwnedPlugin {
    /// The partition whose root its key derives from. That of the household is under the instance key, as the home
    /// partition is: its plugins run while every member is locked.
    fn partition(self) -> Partition {
        self.owner.map_or(Partition::Home, Partition::Member)
    }
}

/// A request for its state was refused, or failed. Nothing was changed, unless it says otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateRefused {
    /// The kill switch holds, or was triggered since it asked, or nobody knows yet whether it holds.
    KillSwitch,
    /// The owner of the plugin is locked.
    OwnerLocked,
    /// It asked too often.
    TooOften,
    /// The store would hold too many values, or too many bytes.
    Full,
    /// The plugin is of the household, and its process called a tool for the own partition of a member: what it stores
    /// could be theirs, and would be readable while they are locked. What it deletes could tell of it as well.
    Personal,
    /// The plugin was removed.
    Removed,
    /// It could not be done, and the log says why. Whether a change was made is not known.
    Unavailable,
}

impl StateRefused {
    /// What the audit log says, and the plugin is told.
    pub(crate) const fn audited(self) -> &'static str {
        match self {
            Self::KillSwitch => "state.kill_switch",
            Self::OwnerLocked => "state.owner_locked",
            Self::TooOften => "state.too_often",
            Self::Full => "state.full",
            Self::Personal => "state.personal",
            Self::Removed => "state.removed",
            Self::Unavailable => "state.unavailable",
        }
    }
}

impl ClientFacingError for StateRefused {
    fn code(&self) -> ErrorCode {
        ErrorCode::from_static(self.audited())
    }

    fn message_key(&self) -> MessageKey {
        MessageKey::from_static(match self {
            Self::KillSwitch => "error.state.kill_switch",
            Self::OwnerLocked => "error.state.owner_locked",
            Self::TooOften => "error.state.too_often",
            Self::Full => "error.state.full",
            Self::Personal => "error.state.personal",
            Self::Removed => "error.state.removed",
            Self::Unavailable => "error.state.unavailable",
        })
    }

    fn retry_class(&self) -> RetryClass {
        match self {
            Self::TooOften => RetryClass::Retryable,
            Self::KillSwitch | Self::OwnerLocked | Self::Full | Self::Personal | Self::Removed => {
                RetryClass::NotRetryable
            }
            Self::Unavailable => RetryClass::UnknownOutcome,
        }
    }
}

/// The requests of one plugin in the minute that began at `since`.
#[derive(Clone, Copy, Debug, Default)]
struct Rate {
    since: Option<Duration>,
    count: u32,
}

impl Rate {
    /// Counts a request at `now`, by the monotonic clock. False for one too many.
    fn admits(&mut self, now: Duration) -> bool {
        let lasts = |since: &Duration| now.saturating_sub(*since) < MINUTE;
        if self.since.filter(lasts).is_none() {
            *self = Self {
                since: Some(now),
                count: 0,
            };
        }
        if self.count >= PLUGIN_STATE_REQUESTS_PER_MINUTE {
            return false;
        }
        self.count += 1;
        true
    }
}

/// What the Core holds of one plugin.
#[derive(Default)]
struct OfPlugin {
    rate: Mutex<Rate>,
    /// Held by the one job at its files. Whether the plugin was removed: a request that waited meanwhile would make its
    /// store anew.
    is_removed: Arc<tokio::sync::Mutex<bool>>,
}

/// What the Core holds of each plugin that asked for its state, or was removed. Each clone is the same.
#[derive(Clone, Default)]
pub(crate) struct KnownPlugins(Arc<Mutex<HashMap<OwnedPlugin, Arc<OfPlugin>>>>);

/// Keeps every job from the files of some plugins, a removal too, until it is dropped.
#[derive(Default)]
pub(crate) struct HeldStores {
    _jobs: Vec<OwnedMutexGuard<bool>>,
}

impl KnownPlugins {
    fn of(&self, plugin: OwnedPlugin) -> Arc<OfPlugin> {
        let mut plugins = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(plugins.entry(plugin).or_default())
    }

    /// Those of `member`.
    pub(crate) fn of_member(&self, member: Id) -> Vec<Id> {
        let plugins = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let own = plugins.keys().filter(|one| one.owner == Some(member));
        own.map(|one| one.id).collect()
    }

    /// Waits for the jobs at the files of `plugins` of `member`, whichever window of theirs each began in, and holds off
    /// any other.
    pub(crate) async fn hold(&self, member: Id, plugins: HashSet<Id>) -> HeldStores {
        let mut jobs = Vec::new();
        for id in plugins {
            let owner = Some(member);
            let files = Arc::clone(&self.of(OwnedPlugin { id, owner }).is_removed);
            jobs.push(files.lock_owned().await);
        }
        HeldStores { _jobs: jobs }
    }
}

/// The state stores of the plugins of this Core. Each clone is the same.
#[derive(Clone)]
pub(crate) struct PluginStates {
    household: Household,
    tokens: Tokens,
}

impl PluginStates {
    /// Those whose owners are of `household`, for as long as nothing stops what has `tokens`.
    pub(crate) fn new(household: Household, tokens: Tokens) -> Self {
        Self { household, tokens }
    }

    fn of(&self, plugin: OwnedPlugin) -> Arc<OfPlugin> {
        self.household.plugins().of(plugin)
    }

    /// Does what `plugin` asks for, which was given `consumed` until now, and returns what it was given by it: nothing,
    /// unless it read.
    pub(crate) async fn act(
        &self,
        plugin: OwnedPlugin,
        asked: StateRequest,
        consumed: Consumed,
    ) -> Result<(StateReply, Consumed), StateRefused> {
        let run = self.tokens.run().ok_or(StateRefused::KillSwitch)?;
        let of_plugin = self.of(plugin);
        let is_admitted = {
            let mut rate = of_plugin
                .rate
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            rate.admits(self.household.clocks().read().monotonic)
        };
        if !is_admitted {
            return Err(StateRefused::TooOften);
        }
        let execution = self.household.execution();
        let execution = execution.ok_or(StateRefused::Unavailable)?;
        // One job at a time for a plugin, so that none takes the pool for itself. It keeps the lock when nobody waits
        // for it any more.
        let is_removed = Arc::clone(&of_plugin.is_removed).lock_owned().await;
        let household = self.household.clone();
        let job = move || {
            if *is_removed {
                return Err(StateRefused::Removed);
            }
            if run.has_begun() {
                return Err(StateRefused::KillSwitch);
            }
            let root = household
                .plugin_state_root(plugin.owner)
                .ok_or(StateRefused::OwnerLocked)?;
            let data = household.data().ok_or(StateRefused::Unavailable)?;
            let store = Store::of(data, plugin);
            store.act(&root, asked, &consumed)
        };
        let done = execution.pool().run(job).await;
        done.unwrap_or_else(|error| {
            log::line(format_args!("the state of plugin {}: {error}", plugin.id));
            Err(StateRefused::Unavailable)
        })
    }

    /// Removes the store of `plugin`, whose owner may be locked, with any copy of it, and refuses its requests from now
    /// on. It waits while the owner gets other keys. To be done again when it fails: what is left opens with the key of its
    /// owner still.
    pub(crate) async fn remove(&self, plugin: OwnedPlugin) -> io::Result<()> {
        let gone = || io::Error::other("the Core is stopping");
        let execution = self.household.execution().ok_or_else(gone)?;
        let data = self.household.data().ok_or_else(gone)?;
        let directory = directory_of(data, plugin);
        let mut is_removed = Arc::clone(&self.of(plugin).is_removed).lock_owned().await;
        let job = move || {
            *is_removed = true;
            remove_directory(&directory)
        };
        execution
            .pool()
            .run(job)
            .await
            .unwrap_or_else(|error| Err(io::Error::other(error)))
    }
}

/// The directory of the store of `plugin`, which is not that of the same plugin of another owner.
fn directory_of(data: &Path, plugin: OwnedPlugin) -> PathBuf {
    let OwnedPlugin { id, owner } = plugin;
    let name = owner.map_or_else(|| format!("{id}.home"), |owner| format!("{id}.{owner}"));
    data.join(DIRECTORY).join(name)
}

fn remove_directory(directory: &Path) -> io::Result<()> {
    match std::fs::remove_dir_all(directory) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => (),
    }
    match directory.parent().map(sync_directory) {
        Some(Err(error)) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

fn sync_directory(directory: &Path) -> io::Result<()> {
    std::fs::File::open(directory)?.sync_all()
}

/// Makes `directory`, whose parents are made too up to the data directory, so that it is there after a crash.
fn make_directory(directory: &Path) -> io::Result<()> {
    if directory.is_dir() {
        return Ok(());
    }
    std::fs::create_dir_all(directory)?;
    for parent in directory.ancestors().skip(1).take(2) {
        sync_directory(parent)?;
    }
    Ok(())
}

/// The copies of the stores of the plugins of one member under their next key, each beside its store
/// ([`RekeyedCopies`]). Whoever makes them or puts them in place holds the stores ([`KnownPlugins::hold`]): a request of an
/// earlier window could write a store after its copy was made, and a removal would be undone by the exchange.
pub(crate) struct RekeyedStores(Vec<(Id, RekeyedCopies)>);

/// The stores that have their copy, by the plugin.
pub(crate) type CopiedStores = Vec<(Id, Vec<CopiedFile>)>;

impl RekeyedStores {
    /// Those of every plugin of `member` that has a directory in `data`, running or not.
    pub(crate) fn of(data: &Path, member: Id) -> vilicus_storage::Result<Self> {
        let directories = match std::fs::read_dir(data.join(DIRECTORY)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self(Vec::new())),
            directories => directories?,
        };
        let mut stores = Vec::new();
        for entry in directories {
            let name = entry?.file_name();
            let id = name.to_str().and_then(|name| name.split_once('.'));
            let Some(Ok(id)) = id.map(|(id, _)| Id::parse(id)) else {
                continue;
            };
            let plugin = OwnedPlugin {
                id,
                owner: Some(member),
            };
            let directory = directory_of(data, plugin);
            if directory.file_name() == Some(name.as_os_str()) {
                stores.push((id, RekeyedCopies::of(&directory, member)));
            }
        }
        stores.sort_by_key(|(id, _)| id.to_bytes());
        Ok(Self(stores))
    }

    /// The plugins these are of.
    pub(crate) fn plugins(&self) -> HashSet<Id> {
        self.0.iter().map(|(plugin, _)| *plugin).collect()
    }

    /// The same, of those alone that have copies waiting.
    pub(crate) fn with_copies_left(&self) -> vilicus_storage::Result<HashSet<Id>> {
        let mut plugins = HashSet::new();
        for (plugin, copies) in &self.0 {
            if copies.is_begun()? {
                plugins.insert(*plugin);
            }
        }
        Ok(plugins)
    }

    /// How many bytes the copies may need while they are made.
    pub(crate) fn room(&self) -> vilicus_storage::Result<u64> {
        let rooms = self.0.iter().map(|(_, copies)| copies.room());
        rooms.sum()
    }

    /// Copies every store, which `from` opens, under the key that `to` gives it. What an unlock could not put in place
    /// goes there first, and where it cannot, nothing is copied: it may be all there is of a store under a key somebody has.
    pub(crate) fn copy(&self, from: &MemberDek, to: &MemberDek) -> Result<CopiedStores, KeyError> {
        for (_, copies) in &self.0 {
            copies.settle(from.version())?;
        }
        let (from, to) = (from.plugin_state_root()?, to.plugin_state_root()?);
        let mut copied = Vec::new();
        for (plugin, copies) in &self.0 {
            copies.begin()?;
            let mut files = Vec::new();
            for file in copies.files()? {
                let epoch = vilicus_storage::read_epoch(&file)?;
                let old = StateKeying(from.store_key(*plugin, epoch.generation)?);
                if old.epoch() != epoch {
                    return Err(KeyError::OtherEpoch {
                        key: old.epoch(),
                        file: epoch,
                    });
                }
                let new = StateKeying(to.store_key(*plugin, FIRST_GENERATION)?);
                files.push(copies.add(&file, &old, &new, new.epoch())?);
            }
            copied.push((*plugin, files));
        }
        Ok(copied)
    }

    /// Whether `copied` is every store, each as it was when it was copied, with its copy there.
    pub(crate) fn are_whole(&self, copied: &CopiedStores) -> vilicus_storage::Result<bool> {
        let plugins = self.0.iter().map(|(plugin, _)| plugin);
        if !plugins.eq(copied.iter().map(|(plugin, _)| plugin)) {
            return Ok(false);
        }
        for ((_, copies), (_, files)) in self.0.iter().zip(copied) {
            if !copies.are_whole(files)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Puts the copies of `version` in place and removes any other. Gives how many took their place. One that fails keeps
    /// its own plugin from its state and nobody from an unlock, and the next unlock does it.
    pub(crate) fn settle(&self, version: u32) -> usize {
        let settled = self.0.iter().map(|(plugin, copies)| {
            copies.settle(version).unwrap_or_else(|error| {
                log::line(format_args!(
                    "the state of plugin {plugin} under a new key: {error}"
                ));
                0
            })
        });
        settled.sum()
    }
}

/// The key of a store, lent to the storage layer for the call that keys a connection.
struct StateKeying(PluginStateKey);

impl StateKeying {
    fn epoch(&self) -> KeyEpoch {
        KeyEpoch {
            partition_root_version: self.0.root_version(),
            generation: self.0.generation(),
        }
    }
}

impl FileKeying for StateKeying {
    fn lend_key_text(
        &self,
        key_with: &mut dyn FnMut(&[u8]) -> vilicus_storage::Result<()>,
    ) -> vilicus_storage::Result<()> {
        self.0
            .with_sqlcipher_key_text(|text| key_with(text))
            .map_err(|_| vilicus_storage::Error::KeyUnavailable)?
    }
}

/// Why a store did not do it.
enum Failed {
    Full,
    Key(KeyError),
}

impl<E: Into<KeyError>> From<E> for Failed {
    fn from(error: E) -> Self {
        Self::Key(error.into())
    }
}

/// A stored value that no Core wrote.
fn malformed() -> Failed {
    let error = io::Error::other("a value of the store is not one the Core wrote");
    vilicus_storage::Error::Io(error).into()
}

/// The store of one plugin.
struct Store {
    plugin: Id,
    file: ModuleFile,
}

impl Store {
    fn of(data: &Path, plugin: OwnedPlugin) -> Self {
        let directory = directory_of(data, plugin);
        Self {
            plugin: plugin.id,
            file: ModuleFile::new(directory, STORE, plugin.partition()),
        }
    }

    fn act(
        &self,
        root: &PluginStateRoot,
        asked: StateRequest,
        consumed: &Consumed,
    ) -> Result<(StateReply, Consumed), StateRefused> {
        self.tried(root, asked, consumed).map_err(|failed| {
            let Failed::Key(error) = failed else {
                return StateRefused::Full;
            };
            log::line(format_args!("the state of plugin {}: {error}", self.plugin));
            StateRefused::Unavailable
        })
    }

    fn tried(
        &self,
        root: &PluginStateRoot,
        asked: StateRequest,
        consumed: &Consumed,
    ) -> Result<(StateReply, Consumed), Failed> {
        let handle = match (self.open(root)?, &asked) {
            (Some(handle), _) => handle,
            (None, StateRequest::Put { .. }) => self.create(root)?,
            (None, StateRequest::Get(_)) => return Ok((StateReply::Absent, Consumed::NOTHING)),
            (None, StateRequest::Delete(_)) => return Ok((StateReply::Deleted, Consumed::NOTHING)),
            (None, StateRequest::Names) => {
                return Ok((StateReply::Names(Vec::new()), Consumed::NOTHING));
            }
        };
        // One dropped for an error closes as well.
        let done = match asked {
            StateRequest::Get(name) => get(&handle, &name)?,
            StateRequest::Put { name, value } => {
                put(&handle, &name, value, consumed)?;
                (StateReply::Stored, Consumed::NOTHING)
            }
            StateRequest::Delete(name) => {
                handle.execute("DELETE FROM entries WHERE name = ?1", [name.as_str()])?;
                (StateReply::Deleted, Consumed::NOTHING)
            }
            StateRequest::Names => names(&handle)?,
        };
        handle.close()?;
        Ok(done)
    }

    /// The store, if it has one. A file that is gone while its sidecar is there is no store that is empty.
    fn open(&self, root: &PluginStateRoot) -> Result<Option<Handle<Write>>, Failed> {
        let is_there = |path: PathBuf| path.try_exists().map_err(vilicus_storage::Error::Io);
        if !is_there(self.file.path())? {
            let is_lost = is_there(self.file.epoch_path())? && !is_there(self.file.staging_path())?;
            return if is_lost {
                let sidecar = self.file.epoch_path();
                Err(vilicus_storage::Error::EpochSidecarWithoutFile(sidecar).into())
            } else {
                Ok(None)
            };
        }
        let epoch = vilicus_storage::read_epoch(&self.file)?;
        let key = self.key(root, epoch.generation)?;
        if key.epoch() != epoch {
            return Err(KeyError::OtherEpoch {
                key: key.epoch(),
                file: epoch,
            }
            .into());
        }
        let handle = vilicus_storage::open::<Write>(&self.file, &key)?;
        // A crash right after the file was made left it without its table.
        if handle.schema_version(MigrationTrack::Module)? == 0 {
            handle.close()?;
            return self.migrated(&key).map(Some);
        }
        let frozen = MIGRATIONS.iter().map(|one| one.sha256);
        if !frozen.eq(handle.migration_hashes(MigrationTrack::Module)?) {
            return Err(malformed());
        }
        Ok(Some(handle))
    }

    fn create(&self, root: &PluginStateRoot) -> Result<Handle<Write>, Failed> {
        make_directory(self.file.directory()).map_err(vilicus_storage::Error::Io)?;
        let key = self.key(root, FIRST_GENERATION)?;
        vilicus_storage::create(&self.file, &key, key.epoch())?.close()?;
        self.migrated(&key)
    }

    fn migrated(&self, key: &StateKeying) -> Result<Handle<Write>, Failed> {
        let mut handle = vilicus_storage::open::<Migration>(&self.file, key)?;
        handle.apply_module_migrations(MIGRATIONS)?;
        handle.close()?;
        Ok(vilicus_storage::open::<Write>(&self.file, key)?)
    }

    fn key(&self, root: &PluginStateRoot, generation: u32) -> Result<StateKeying, Failed> {
        if root.partition() != self.file.partition() {
            return Err(KeyError::OtherPartition {
                key: root.partition(),
                file: self.file.partition(),
            }
            .into());
        }
        Ok(StateKeying(root.store_key(self.plugin, generation)?))
    }
}

fn text(name: &StateName) -> SqlValue {
    SqlValue::Text(name.as_str().to_owned())
}

fn get(handle: &Handle<Write>, name: &StateName) -> Result<(StateReply, Consumed), Failed> {
    let rows = handle.query_values(
        "SELECT value, taint, data_types FROM entries WHERE name = ?1",
        &[text(name)],
    )?;
    let Some(row) = rows.into_iter().next() else {
        return Ok((StateReply::Absent, Consumed::NOTHING));
    };
    let Ok([SqlValue::Blob(value), taint, data_types]) = <[SqlValue; 3]>::try_from(row) else {
        return Err(malformed());
    };
    let value = StateValue::new(value).ok_or_else(malformed)?;
    Ok((StateReply::Found(value), origin(&taint, &data_types)?))
}

/// The names, whose plugin chose them from what it had been given: whoever reads them was given that of all of them.
fn names(handle: &Handle<Write>) -> Result<(StateReply, Consumed), Failed> {
    let rows = handle.query_values(
        "SELECT name, taint, data_types FROM entries ORDER BY name",
        &[],
    )?;
    let (mut names, mut given) = (Vec::new(), Consumed::NOTHING);
    for row in rows {
        let Ok([SqlValue::Text(name), taint, data_types]) = <[SqlValue; 3]>::try_from(row) else {
            return Err(malformed());
        };
        names.push(StateName::parse(&name).ok_or_else(malformed)?);
        let origin = origin(&taint, &data_types)?;
        given.join(&origin);
    }
    Ok((StateReply::Names(names), given))
}

/// Stores `value`, unless the store would hold more than it may with it.
fn put(
    handle: &Handle<Write>,
    name: &StateName,
    value: StateValue,
    consumed: &Consumed,
) -> Result<(), Failed> {
    // Nobody else writes meanwhile: one job at a time has the store.
    let (count, bytes): (i64, i64) = handle.query_row(
        "SELECT count(*), coalesce(sum(length(name) + length(value)), 0) FROM entries WHERE name <> ?1",
        [name.as_str()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let of = |number: i64| usize::try_from(number).map_err(|_| malformed());
    let bytes = of(bytes)? + name.as_str().len() + value.as_bytes().len();
    if of(count)? >= PLUGIN_STATE_MAX_ENTRIES || bytes > PLUGIN_STATE_MAX_BYTES {
        return Err(Failed::Full);
    }
    let taint = match consumed.taint {
        EffectiveTaint::Trusted => Taint::Trusted,
        EffectiveTaint::Member | EffectiveTaint::External => Taint::External,
    };
    handle.execute_values(
        "INSERT INTO entries (name, value, taint, data_types) VALUES (?1, ?2, ?3, ?4) \
         ON CONFLICT (name) DO UPDATE SET value = excluded.value, taint = excluded.taint, \
         data_types = excluded.data_types",
        &[
            text(name),
            SqlValue::Blob(value.into_bytes()),
            SqlValue::Text(taint.as_str().to_owned()),
            SqlValue::Text(data_types_text(&consumed.data_types)),
        ],
    )?;
    Ok(())
}

/// What a stored value came from.
fn origin(taint: &SqlValue, data_types: &SqlValue) -> Result<Consumed, Failed> {
    let (SqlValue::Text(taint), SqlValue::Text(data_types)) = (taint, data_types) else {
        return Err(malformed());
    };
    let taint = Taint::ALL.iter().find(|one| one.as_str() == taint);
    let of_name = |name: &str| DataType::ALL.iter().find(|one| one.as_str() == name);
    let named = data_types.split(',').filter(|name| !name.is_empty());
    let data_types: Option<Vec<DataType>> = named.map(|name| of_name(name).copied()).collect();
    Ok(Consumed {
        data_types: data_types.ok_or_else(malformed)?,
        taint: EffectiveTaint::from(*taint.ok_or_else(malformed)?),
    })
}

#[cfg(test)]
mod tests;

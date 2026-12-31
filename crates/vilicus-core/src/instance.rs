//! The creation of an instance (PRD FR-1, spine AD-22 and AD-25, D170; Story 5.7): the instance key, the
//! audit key and `core.db`, made by one command of root while the Core is stopped.
//!
//! # Where, and as whom
//!
//! All of it happens in the process of `vilicus instance create`, as root, under the same key memory as the
//! Core's. No unit is added for it and nothing runs under the Core's user (D131). A key is drawn into the
//! locked pool, handed once through a pipe to a [`Sealer`], which is systemd-creds, and wiped. `core.db` is then made under
//! the key read back from the sealed file, so a key that would not open is found out before anything
//! is in place.
//!
//! SQLCipher works in a directory of root alone, on a file system in memory. What it made is then copied
//! into the data directory, which belongs to the Core's user: root opens no name there but one it creates
//! itself, so a link planted there leads nowhere.
//!
//! # What a crash leaves
//!
//! Every file is first written whole under a name of its own ([`STAGED`]) and made durable. Then `core.db`
//! takes its name, then the audit key, and the instance key last. So as long as there is no instance
//! key, no Core ever opened that `core.db`, and the staged instance key says that a creation did not
//! end: the next run ends it if `core.db` took its name, and otherwise drops what was staged and starts again.
//! Nothing that has its name already is ever written, moved or removed.
//!
//! # The audit log
//!
//! The audit writer begins a log only where root left it a permit (D171): the file [`NEW_LOG_PERMIT`] in its
//! directory, which is made here before the instance key takes its name. A log that is there is kept, and no permit
//! is given. What SQLite keeps beside an `audit.db` that is gone is a log that was lost, and counts as one. Nor is
//! a new audit key made beside a log, which would never open with it.
//!
//! The data directory is locked as the Core locks it, so neither a Core nor a second command runs meanwhile.

mod host_secret;

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use vilicus_crypto::{AuditKey, CryptoError, InstanceKey, NewCredentialKey};
pub use vilicus_crypto::{KeyMemoryError, start_command_key_memory};
use vilicus_storage::{
    AUDIT_FILE_NAME, AUDIT_FILES, CORE_FILE_NAME, NEW_LOG_PERMIT, WRAPPERS_FILE_NAME,
    rename_to_new_name,
};
pub use vilicus_types::TimeZoneName;

pub use host_secret::{
    Copied, HEAD_LEN, HostSealer, Judged, Meant, OnHost, RESTORE_COMMAND, Restoration,
    RestoreError, Restored, TRIED_SYSTEMD, Told, Untried, check, is_kept, judge, tell,
    untried_version,
};

use crate::bootstrap::{ENDED_FILE, name::SETUP_ENDED_FILE};
use crate::clock::HostClocks;
use crate::core_db::{
    BesideNewCoreDb, CoreDbUnavailable, INSTANCE_KEY_VERSION, create_under, opens_under,
};

/// The command that makes an instance, as the Core's log names it.
pub const CREATE_COMMAND: &str = "vilicus instance create";

/// The credential of the Core's unit that is the instance key.
pub const INSTANCE_KEY: &str = "vilicus.instance-key";

/// The credential of the audit writer's unit that is the audit key.
pub const AUDIT_KEY: &str = "vilicus.audit-key";

/// The directory of the audit writer, in the data directory.
const AUDIT_DIRECTORY: &str = "audit";

/// What the name of a file ends with until it is in place.
pub const STAGED: &str = ".new";

/// More than a `core.db` just made has.
const MAX_NEW_CORE_DB_LEN: u64 = 16 << 20;

/// What seals a credential for this host and opens it again.
pub trait Sealer {
    /// The sealed form of what `write` writes, for the credential `name`.
    fn seal(
        &self,
        name: &str,
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<Vec<u8>>;

    /// Has `read` read what the file `sealed` holds for the credential `name`.
    fn open(
        &self,
        name: &str,
        sealed: &Path,
        read: &mut dyn FnMut(&mut dyn Read) -> io::Result<()>,
    ) -> io::Result<()>;
}

/// Where the files of an instance are.
#[derive(Clone, Debug)]
pub struct Places {
    /// The directories systemd takes a sealed credential from. The first is where a new one goes.
    pub sealed: Vec<PathBuf>,
    /// Those it takes a credential in clear from. Nothing here writes one.
    pub clear: Vec<PathBuf>,
    /// The data directory.
    pub data: PathBuf,
    /// A directory in memory, made and removed here.
    pub scratch: PathBuf,
    /// The secret of the host, which systemd made and reads, and deletes (D197).
    pub host_secret: PathBuf,
    /// The copy of it, in a directory of root, with those of before beside it.
    pub secret_copy: PathBuf,
    /// A directory in memory for that copy while systemd reads it.
    pub secret_scratch: PathBuf,
}

impl Places {
    /// Those of the installed package.
    pub fn installed() -> Self {
        // systemd's own list, in its order.
        let stores = |name: &str| {
            ["/etc", "/run", "/usr/local/lib", "/usr/lib"]
                .map(|parent| Path::new(parent).join(name))
                .to_vec()
        };
        Self {
            sealed: stores("credstore.encrypted"),
            clear: stores("credstore"),
            data: "/var/lib/vilicus".into(),
            scratch: "/run/vilicus-instance-create".into(),
            host_secret: "/var/lib/systemd/credential.secret".into(),
            secret_copy: "/var/lib/vilicus-host/credential.secret".into(),
            secret_scratch: "/run/vilicus-host-secret".into(),
        }
    }
}

/// What the host has of an instance.
#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    /// Nothing: a new instance can be made.
    Nothing,
    /// What a creation left that did not end, `core.db` in place.
    Unfinished,
    /// The `wrappers.db` of a household that lost its `core.db`, and its instance key, at this path.
    LostCoreDb(PathBuf),
    /// Anything else, which nothing here changes: these files.
    Files(Vec<PathBuf>),
}

/// Why no instance was made. Nothing that was in place changed.
#[derive(Debug)]
pub enum InstanceError {
    /// The caller may not read the data directory.
    NotRoot,
    /// There is no data directory of the Core's user, or none of the audit writer's in it.
    NoDataDirectory(PathBuf),
    /// A Core runs, or another such command.
    Running,
    /// The host has these files, or got them meanwhile.
    Found(Vec<PathBuf>),
    /// The credential of this name could not be sealed.
    NotSealed(&'static str, io::Error),
    /// The sealed credential of this name does not open on this host.
    NotOpened(&'static str, io::Error),
    /// The `core.db` a creation left is not of the key it left.
    OtherKey(CoreDbUnavailable),
    /// `core.db` could not be made.
    CoreDb(CoreDbUnavailable),
    /// The file or directory could not be read or written.
    File(PathBuf, io::Error),
}

impl fmt::Display for InstanceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRoot => formatter.write_str("only root can do this"),
            Self::NoDataDirectory(path) => write!(
                formatter,
                "{} is not a directory of a user of Vilicus: install the package again",
                path.display()
            ),
            Self::Running => {
                formatter.write_str("Vilicus runs. Stop it first: systemctl stop vilicus.target")
            }
            Self::Found(files) => {
                formatter.write_str("this host has")?;
                files
                    .iter()
                    .try_for_each(|file| write!(formatter, " {}", file.display()))
            }
            Self::NotSealed(name, error) => {
                write!(formatter, "systemd-creds could not seal {name}: {error}")
            }
            Self::NotOpened(name, error) => {
                write!(
                    formatter,
                    "systemd-creds could not open {name} on this host: {error}"
                )
            }
            Self::OtherKey(error) => write!(
                formatter,
                "an earlier run did not end, and the core.db of this host is not the one it made: {error}"
            ),
            Self::CoreDb(error) => write!(formatter, "core.db could not be made: {error}"),
            Self::File(path, error) => write!(formatter, "{}: {error}", path.display()),
        }
    }
}

impl std::error::Error for InstanceError {}

/// The host while an instance is made on it: nobody else has the data directory.
#[derive(Debug)]
pub struct Creation {
    places: Places,
    /// The data directory, locked for as long as this lives.
    _locked: File,
    /// The user and the group of the Core, which own the data directory.
    owner: (u32, u32),
    found: Found,
}

impl Creation {
    /// Locks the data directory and looks at what the host has.
    pub fn begin(places: Places) -> Result<Self, InstanceError> {
        let data = &places.data;
        let at_data = |error: io::Error| match error.kind() {
            io::ErrorKind::NotFound => InstanceError::NoDataDirectory(data.clone()),
            io::ErrorKind::PermissionDenied => InstanceError::NotRoot,
            _ => InstanceError::File(data.clone(), error),
        };
        let locked = File::open(data).map_err(at_data)?;
        let metadata = locked.metadata().map_err(at_data)?;
        if !metadata.is_dir() || metadata.uid() == 0 {
            return Err(InstanceError::NoDataDirectory(data.clone()));
        }
        locked.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => InstanceError::Running,
            TryLockError::Error(error) => at_data(error),
        })?;
        let owner = (metadata.uid(), metadata.gid());
        let found = look(&places)?;
        Ok(Self {
            places,
            _locked: locked,
            owner,
            found,
        })
    }

    /// What the host had.
    pub fn found(&self) -> &Found {
        &self.found
    }

    /// The files systemd may take the credential `name` from.
    pub fn credentials(&self, name: &str) -> Result<Vec<PathBuf>, InstanceError> {
        credentials(&self.places, name)
    }

    /// Makes what is missing: a new instance, the `core.db` of a household that lost it, or the end of
    /// what an earlier run began, for which `time_zone` was given then. An audit key that is there and does
    /// not open is an error before anything is made: no audit writer would ever start with it.
    ///
    /// The process has its key memory ([`start_command_key_memory`]).
    pub fn create(
        self,
        time_zone: &TimeZoneName,
        sealer: &dyn Sealer,
    ) -> Result<(), InstanceError> {
        let made = self.make(time_zone, sealer);
        self.remove_scratch();
        made
    }

    /// What is left of an audit log whose `audit.db` is gone. Its writer begins no other beside it.
    pub fn left_of_the_audit_log(&self) -> Result<Vec<PathBuf>, InstanceError> {
        let directory = self.places.data.join(AUDIT_DIRECTORY);
        let mut there = Vec::new();
        for name in AUDIT_FILES {
            let path = directory.join(name);
            if exists(&path)? {
                there.push(path);
            }
        }
        if there.first() == Some(&directory.join(AUDIT_FILE_NAME)) {
            there.clear();
        }
        Ok(there)
    }

    /// Ends what an earlier run began, as [`create`](Self::create) does.
    pub fn finish(self, sealer: &dyn Sealer) -> Result<(), InstanceError> {
        let ended = self.end(sealer);
        self.remove_scratch();
        ended
    }

    fn remove_scratch(&self) {
        // It is in memory: what stays goes with the next boot, or the next run.
        let _ = fs::remove_dir_all(&self.places.scratch);
    }

    fn make(&self, time_zone: &TimeZoneName, sealer: &dyn Sealer) -> Result<(), InstanceError> {
        match &self.found {
            Found::Nothing => {
                self.open_audit_keys(sealer)?;
                self.drop_staged()?;
                let staged = self.stage_instance(time_zone, sealer);
                if staged.is_err() {
                    // What stays is dropped by the next run.
                    let _ = self.drop_staged();
                }
                staged.and_then(|()| self.publish())
            }
            Found::LostCoreDb(key) => {
                self.open_audit_keys(sealer)?;
                remove(&self.staged_core_db())?;
                self.open_instance_key(key, sealer).and_then(|instance| {
                    self.stage_core_db(instance, time_zone, BesideNewCoreDb::ExistingWrappers)?;
                    put_in_place(&self.staged_core_db())
                })
            }
            Found::Unfinished => self.end(sealer),
            Found::Files(files) => Err(InstanceError::Found(files.clone())),
        }
    }

    fn end(&self, sealer: &dyn Sealer) -> Result<(), InstanceError> {
        self.open_audit_keys(sealer)?;
        let audit = staged(&self.new_credential(AUDIT_KEY));
        if exists(&audit)? {
            opened_audit_key(sealer, &audit)?;
        }
        let instance = opened_instance_key(sealer, &staged(&self.new_credential(INSTANCE_KEY)))?;
        // Opened as a copy: root opens no file of SQLite in a directory of the Core's user.
        let core_db = self.places.data.join(CORE_FILE_NAME);
        let content = read_new_core_db(&core_db).map_err(at(&core_db))?;
        write_new(&self.scratch()?.join(CORE_FILE_NAME), &content, None)?;
        opens_under(instance, &self.places.scratch).map_err(InstanceError::OtherKey)?;
        self.publish_keys()
    }

    fn new_credential(&self, name: &str) -> PathBuf {
        self.places.sealed[0].join(name)
    }

    fn staged_core_db(&self) -> PathBuf {
        staged(&self.places.data.join(CORE_FILE_NAME))
    }

    /// Removes what an earlier run staged and never put in place.
    fn drop_staged(&self) -> Result<(), InstanceError> {
        remove(&staged(&self.new_credential(INSTANCE_KEY)))?;
        remove(&staged(&self.new_credential(AUDIT_KEY)))?;
        remove(&self.staged_core_db())
    }

    /// Writes the new keys, sealed, and the `core.db` made under the instance key, each under its staged
    /// name.
    fn stage_instance(
        &self,
        time_zone: &TimeZoneName,
        sealer: &dyn Sealer,
    ) -> Result<(), InstanceError> {
        let store = &self.places.sealed[0];
        if !exists(store)? {
            DirBuilder::new()
                .mode(0o700)
                .create(store)
                .map_err(at(store))?;
            store.parent().map_or(Ok(()), sync_directory)?;
        }
        // An audit key that is there may be the one of an audit log.
        if self.credentials(AUDIT_KEY)?.is_empty() {
            opened_audit_key(sealer, &self.stage_key(AUDIT_KEY, sealer)?)?;
        }
        let sealed = self.stage_key(INSTANCE_KEY, sealer)?;
        let instance = opened_instance_key(sealer, &sealed)?;
        self.stage_core_db(instance, time_zone, BesideNewCoreDb::NewWrappers)?;
        sync_directory(store)
    }

    /// Makes the key `name`, and gives where it is, sealed.
    fn stage_key(&self, name: &'static str, sealer: &dyn Sealer) -> Result<PathBuf, InstanceError> {
        let not_sealed = |error| InstanceError::NotSealed(name, error);
        let mut key = Some(
            NewCredentialKey::generate()
                .map_err(io::Error::other)
                .map_err(not_sealed)?,
        );
        let sealed = sealer
            .seal(name, &mut |pipe| {
                let key = key.take().ok_or(io::ErrorKind::InvalidInput)?;
                key.hand_to(pipe).map_err(io::Error::other)
            })
            .map_err(not_sealed)?;
        let path = staged(&self.new_credential(name));
        write_new(&path, &sealed, None)?;
        Ok(path)
    }

    /// The instance key that is in place, sealed or in clear.
    fn open_instance_key(
        &self,
        credential: &Path,
        sealer: &dyn Sealer,
    ) -> Result<InstanceKey, InstanceError> {
        if self.is_in_clear(credential) {
            return InstanceKey::from_credential(credential, INSTANCE_KEY_VERSION)
                .map_err(|error| InstanceError::NotOpened(INSTANCE_KEY, io::Error::other(error)));
        }
        opened_instance_key(sealer, credential)
    }

    fn is_in_clear(&self, credential: &Path) -> bool {
        let mut stores = self.places.clear.iter();
        stores.any(|store| credential.starts_with(store))
    }

    /// Opens each audit key that is in place, sealed or in clear.
    fn open_audit_keys(&self, sealer: &dyn Sealer) -> Result<(), InstanceError> {
        for credential in self.credentials(AUDIT_KEY)? {
            if self.is_in_clear(&credential) {
                AuditKey::from_credential(&credential).map_err(|error| {
                    InstanceError::NotOpened(AUDIT_KEY, io::Error::other(error))
                })?;
            } else {
                opened_audit_key(sealer, &credential)?;
            }
        }
        Ok(())
    }

    /// The scratch directory, empty.
    fn scratch(&self) -> Result<&Path, InstanceError> {
        let scratch = &self.places.scratch;
        match fs::remove_dir_all(scratch) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(at(scratch)(error));
            }
            _ => {}
        }
        DirBuilder::new()
            .mode(0o700)
            .create(scratch)
            .map_err(at(scratch))?;
        Ok(scratch)
    }

    /// Makes a `core.db` under `instance`, and writes it into the data directory under its staged name, for
    /// the Core's user.
    fn stage_core_db(
        &self,
        instance: InstanceKey,
        time_zone: &TimeZoneName,
        beside: BesideNewCoreDb,
    ) -> Result<(), InstanceError> {
        let scratch = self.scratch()?;
        create_under(instance, scratch, time_zone, beside, &HostClocks::default())
            .map_err(InstanceError::CoreDb)?;
        let made = scratch.join(CORE_FILE_NAME);
        let content = fs::read(&made).map_err(at(&made))?;
        write_new(&self.staged_core_db(), &content, Some(self.owner))?;
        sync_directory(&self.places.data)
    }

    /// Puts all that was staged in place, the instance key last.
    fn publish(&self) -> Result<(), InstanceError> {
        put_in_place(&self.staged_core_db())?;
        self.publish_keys()
    }

    fn publish_keys(&self) -> Result<(), InstanceError> {
        permit_new_log(&self.places.data.join(AUDIT_DIRECTORY))?;
        let audit = staged(&self.new_credential(AUDIT_KEY));
        if exists(&audit)? {
            put_in_place(&audit)?;
        }
        put_in_place(&staged(&self.new_credential(INSTANCE_KEY)))
    }
}

/// Lets the audit writer begin a log in `directory`, unless there is one, or what is left of one.
fn permit_new_log(directory: &Path) -> Result<(), InstanceError> {
    let open = || {
        // The user of the Core has the directory above.
        let opened = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(directory)?;
        Ok::<_, io::Error>((opened.metadata()?, opened))
    };
    let (metadata, opened) = open().map_err(at(directory))?;
    if metadata.uid() == 0 {
        return Err(InstanceError::NoDataDirectory(directory.to_owned()));
    }
    // The directory that was opened, whatever has its name by now.
    let inside = PathBuf::from(format!("/proc/self/fd/{}", opened.as_raw_fd()));
    let permit = inside.join(NEW_LOG_PERMIT);
    for name in AUDIT_FILES.into_iter().chain([NEW_LOG_PERMIT]) {
        if exists(&inside.join(name))? {
            return Ok(());
        }
    }
    write_new(&permit, b"", Some((metadata.uid(), metadata.gid())))?;
    make_durable(&opened).map_err(at(directory))
}

/// What the host has at `places`.
fn look(places: &Places) -> Result<Found, InstanceError> {
    let present = |names: &[String]| -> Result<Vec<PathBuf>, InstanceError> {
        let mut present = Vec::new();
        for name in names {
            let path = places.data.join(name);
            if exists(&path)? {
                present.push(path);
            }
        }
        Ok(present)
    };
    let with_log = |name: &str| [name.to_owned(), format!("{name}-wal")];
    let keys = credentials(places, INSTANCE_KEY)?;
    let core_db = present(&with_log(CORE_FILE_NAME))?;
    let wrappers = present(&with_log(WRAPPERS_FILE_NAME))?;
    let is_staged = |path: PathBuf| exists(&staged(&path));
    let core_db_is_in_place = core_db == [places.data.join(CORE_FILE_NAME)]
        && !is_staged(places.data.join(CORE_FILE_NAME))?;
    // A new audit key does not open the log of another.
    let audit_log = present(&AUDIT_FILES.map(|name| format!("{AUDIT_DIRECTORY}/{name}")))?;
    // They say that this data directory had an instance with its administrator, or with its name: it is not a clean
    // one (D185, D186).
    let ended = present(&[ENDED_FILE, SETUP_ENDED_FILE].map(str::to_owned))?;
    let is_log_without_key = !audit_log.is_empty() && credentials(places, AUDIT_KEY)?.is_empty();
    Ok(match (&keys[..], &core_db[..], &wrappers[..]) {
        ([], [], []) if is_log_without_key => Found::Files(audit_log),
        ([], [], []) if !ended.is_empty() => Found::Files(ended),
        ([], [], []) => Found::Nothing,
        ([], _, []) if core_db_is_in_place && is_staged(places.sealed[0].join(INSTANCE_KEY))? => {
            Found::Unfinished
        }
        ([key], [], [first, ..]) if *first == places.data.join(WRAPPERS_FILE_NAME) => {
            Found::LostCoreDb(key.clone())
        }
        _ => Found::Files([keys, core_db, wrappers].concat()),
    })
}

/// The files systemd may take the credential `name` from.
fn credentials(places: &Places, name: &str) -> Result<Vec<PathBuf>, InstanceError> {
    let mut found = Vec::new();
    for store in places.sealed.iter().chain(&places.clear) {
        let path = store.join(name);
        if exists(&path)? {
            found.push(path);
        }
    }
    Ok(found)
}

/// Whether something has this name, a link that leads nowhere included.
fn exists(path: &Path) -> Result<bool, InstanceError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(at(path)(error)),
    }
}

fn staged(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(STAGED);
    name.into()
}

fn at(path: &Path) -> impl Fn(io::Error) -> InstanceError {
    let path = path.to_owned();
    move |error| InstanceError::File(path.clone(), error)
}

fn remove(path: &Path) -> Result<(), InstanceError> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(at(path)(error)),
        _ => Ok(()),
    }
}

/// Writes a new file, for its owner alone, and makes its content durable.
fn write_new(path: &Path, content: &[u8], owner: Option<(u32, u32)>) -> Result<(), InstanceError> {
    // `create_new` neither follows a link nor opens what is there.
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let write = || {
        let mut file = options.open(path)?;
        file.write_all(content)?;
        if let Some((user, group)) = owner {
            std::os::unix::fs::fchown(&file, Some(user), Some(group))?;
        }
        make_durable(&file)
    };
    write().map_err(at(path))
}

/// What `path`, a `core.db` an earlier run put in the directory of the Core's user, holds: that user may
/// have put something else there meanwhile, so a link is not followed, a pipe not waited for, and nothing
/// too long read.
fn read_new_core_db(path: &Path) -> io::Result<Vec<u8>> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let mut content = Vec::new();
    if file.metadata()?.is_file() {
        file.take(MAX_NEW_CORE_DB_LEN + 1)
            .read_to_end(&mut content)?;
        if content.len() as u64 <= MAX_NEW_CORE_DB_LEN {
            return Ok(content);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "it is no core.db of an earlier run",
    ))
}

fn make_durable(file: &File) -> io::Result<()> {
    #[cfg(test)]
    tests::note_durable(file);
    file.sync_all()
}

fn sync_directory(path: &Path) -> Result<(), InstanceError> {
    File::open(path)
        .and_then(|directory| make_durable(&directory))
        .map_err(at(path))
}

/// Gives the staged file its name, and makes that durable. What has the name already stays: the Core's user
/// owns the data directory, and the lock keeps no other process of it from writing there.
fn put_in_place(staged: &Path) -> Result<(), InstanceError> {
    let path = staged.with_extension("");
    rename_to_new_name(staged, &path).map_err(|error| match error.kind() {
        io::ErrorKind::AlreadyExists => InstanceError::Found(vec![path.clone()]),
        _ => at(staged)(error),
    })?;
    path.parent().map_or(Ok(()), sync_directory)
}

/// The key `read` makes of the sealed credential `name` of the file `sealed`.
fn open_key<K>(
    sealer: &dyn Sealer,
    name: &'static str,
    sealed: &Path,
    read: impl Fn(&mut dyn Read) -> Result<K, CryptoError>,
) -> Result<K, InstanceError> {
    let mut key = None;
    sealer
        .open(name, sealed, &mut |opened| {
            key = Some(read(opened).map_err(io::Error::other)?);
            Ok(())
        })
        .and_then(|()| key.ok_or(io::ErrorKind::InvalidData.into()))
        .map_err(|error| InstanceError::NotOpened(name, error))
}

fn opened_audit_key(sealer: &dyn Sealer, sealed: &Path) -> Result<AuditKey, InstanceError> {
    open_key(sealer, AUDIT_KEY, sealed, AuditKey::from_opened_credential)
}

fn opened_instance_key(sealer: &dyn Sealer, sealed: &Path) -> Result<InstanceKey, InstanceError> {
    open_key(sealer, INSTANCE_KEY, sealed, |opened| {
        InstanceKey::from_opened_credential(opened, INSTANCE_KEY_VERSION)
    })
}

#[cfg(test)]
mod tests;

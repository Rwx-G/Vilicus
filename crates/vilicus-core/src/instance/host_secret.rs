//! The secret of the host on one without a TPM, and the second copy of it (D197; Story 12.7).
//!
//! systemd seals under a file of its own, [`Places::host_secret`]. The first [`HEAD_LEN`] bytes of that file are a
//! hash of the machine id under which it was made, and systemd **deletes** the file as soon as it reads it under
//! another one. So nothing here has systemd read it before [`judge`] compared that head with the machine id of
//! today: not the check before a start ([`check`]), not the way back ([`Restoration`]).
//!
//! systemd reads another file in its place when it is told to, and deletes that one too if its head does not fit.
//! It is therefore given a copy in memory, with the head of today, and never the copy itself.
//!
//! No secret is given up that may still open something: one of before is kept beside the copy ([`set_aside`]).
//!
//! The bytes of the secret pass from file to file in the kernel. This process reads them only to compare two files,
//! and overwrites what it read.

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use vilicus_crypto::NewCredentialKey;

use super::{
    AUDIT_KEY, Creation, INSTANCE_KEY, InstanceError, Places, Sealer, at, exists, make_durable,
    remove, sync_directory, write_new,
};

/// The command that seals the keys again from the copy, as the texts name it.
pub const RESTORE_COMMAND: &str = "vilicus host-secret restore";

/// The versions of systemd with which all this was tried. What the file looks like is no promise of systemd's, so on
/// any other one a head that does not fit proves nothing, and holds no start back.
pub const TRIED_SYSTEMD: &[u32] = &[257];

/// How long the hash of the machine id is, at the beginning of the file.
pub const HEAD_LEN: usize = 16;

/// How long the file is: the head, and what systemd drew.
const SECRET_LEN: u64 = HEAD_LEN as u64 + 4096;

/// What the text of a credential begins with that is sealed under the secret of the host: the first 15 bytes of the
/// id systemd gives that kind (`CRED_AES256_GCM_BY_HOST`), in Base64.
const SEALED_UNDER_IT: &[u8] = b"Whxqht+dQJax1aZeCGLx";

/// The same of the kinds that need a TPM: with it alone, with a signed policy, and each of them with the secret of the
/// host besides.
const SEALED_TO_A_TPM: [&[u8]; 4] = [
    b"DHzAexF2RZGcSwvqCLwg",
    b"+vfrk0HjQSyhpDb5Wik2",
    b"k6iUCUh0RJCQyvL8k8q1",
    b"r0lQqEkTTrGnOEYwT/MM",
];

/// What the names of the credentials of Vilicus begin with.
const OURS: &str = "vilicus";

/// What the name of a key ends with that is sealed again, until it takes the place of the one before.
const RESEALED: &str = ".resealed";

/// What follows the name of the copy in that of a secret of before, and then a number.
const BEFORE: &str = ".before-";

/// The longest file that is copied for a secret of the host.
const MAX_LEN: u64 = 64 * 1024;

/// systemd, as this module needs it.
pub trait HostSealer: Sealer {
    /// What the secret of the host would begin with if systemd made it now.
    fn head(&self) -> io::Result<[u8; HEAD_LEN]>;

    /// The version of systemd.
    fn version(&self) -> io::Result<u32>;

    /// [`Sealer::open`] with the file `secret` for the secret of the host. Nobody is shown why it fails.
    fn open_with(
        &self,
        secret: &Path,
        name: &str,
        sealed: &Path,
        read: &mut dyn FnMut(&mut dyn Read) -> io::Result<()>,
    ) -> io::Result<()>;
}

/// Whether systemd may read the secret of the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Judged {
    /// No credential of Vilicus is sealed under it.
    Unused,
    /// It belongs to the machine id of this host.
    Fits,
    /// It belongs to another one: systemd would delete it.
    OtherMachine,
    /// There is none.
    Gone,
    /// Nobody can say, for this reason.
    Unknown(String),
}

/// Looks at the secret of the host without having systemd read it.
pub fn judge(places: &Places, sealer: &dyn HostSealer) -> Judged {
    let credentials = match credentials(places) {
        Ok(credentials) => credentials,
        Err(error) => return Judged::Unknown(error.to_string()),
    };
    if credentials.iter().any(|(_, _, kind)| *kind == Kind::Host) {
        return judge_file(places, sealer);
    }
    match credentials.iter().find(|(_, _, kind)| *kind == Kind::Other) {
        None => Judged::Unused,
        Some((_, path, _)) => Judged::Unknown(format!(
            "it is not known what {} is sealed with, so nothing was looked at: systemd may have another way than when this \
             was made",
            path.display()
        )),
    }
}

/// Why nobody can say that this systemd does with the secret of the host what Vilicus takes it to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Untried {
    /// Nobody tried this version.
    Version(u32),
    /// It did not tell its version.
    NotTold,
}

/// Whether systemd is one that nobody tried, if anything of Vilicus is sealed under the secret of the host.
pub fn untried_version(places: &Places, sealer: &dyn HostSealer) -> Option<Untried> {
    if !has_any_under_it(places) {
        return None;
    }
    match sealer.version() {
        Ok(version) if TRIED_SYSTEMD.contains(&version) => None,
        Ok(version) => Some(Untried::Version(version)),
        Err(_) => Some(Untried::NotTold),
    }
}

fn has_any_under_it(places: &Places) -> bool {
    sealed_under_it(places).is_ok_and(|sealed| !sealed.is_empty())
}

fn judge_file(places: &Places, sealer: &dyn HostSealer) -> Judged {
    let path = &places.host_secret;
    let head = match head_of(path) {
        Ok(Some(head)) => head,
        Ok(None) => {
            return Judged::Unknown(format!(
                "{} has not the form that systemd gave it when this was made",
                path.display()
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Judged::Gone,
        Err(error) => return Judged::Unknown(format!("{}: {error}", path.display())),
    };
    match sealer.head() {
        Ok(today) if today == head => Judged::Fits,
        Ok(_) => match sealer.version() {
            Ok(version) if TRIED_SYSTEMD.contains(&version) => Judged::OtherMachine,
            Ok(version) => Judged::Unknown(format!(
                "{} does not begin as this machine id has it, and that was never tried with systemd {version}",
                path.display()
            )),
            Err(error) => Judged::Unknown(format!("systemd did not tell its version: {error}")),
        },
        Err(error) => Judged::Unknown(format!(
            "systemd did not tell the hash of the machine id: {error}"
        )),
    }
}

/// The head of the secret at `path`; `None` of a file that has not its form.
fn head_of(path: &Path) -> io::Result<Option<[u8; HEAD_LEN]>> {
    let file = open_secret(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != SECRET_LEN {
        return Ok(None);
    }
    let mut head = [0; HEAD_LEN];
    file.read_exact_at(&mut head, 0)?;
    Ok(Some(head))
}

fn open_secret(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// What a credential is sealed with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// The secret of the host alone.
    Host,
    /// A TPM.
    Tpm,
    /// Nothing that is known here.
    Other,
}

/// The sealed credentials of Vilicus, each with its name.
fn credentials(places: &Places) -> io::Result<Vec<(String, PathBuf, Kind)>> {
    let mut found = Vec::new();
    for store in &places.sealed {
        let entries = match fs::read_dir(store) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            entries => entries?,
        };
        for entry in entries {
            let path = entry?.path();
            let name = path.file_name().and_then(|name| name.to_str());
            let Some(name) = name.filter(|name| name.starts_with(OURS)) else {
                continue;
            };
            let is_file = fs::metadata(&path).is_ok_and(|metadata| metadata.is_file());
            if is_file && !name.ends_with(RESEALED) {
                found.push((name.to_owned(), path.clone(), kind_of(&path)?));
            }
        }
    }
    found.sort_by(|one, other| one.1.cmp(&other.1));
    Ok(found)
}

fn kind_of(path: &Path) -> io::Result<Kind> {
    let mut start = Vec::new();
    File::open(path)?
        .take(SEALED_UNDER_IT.len() as u64)
        .read_to_end(&mut start)?;
    Ok(if start == SEALED_UNDER_IT {
        Kind::Host
    } else if SEALED_TO_A_TPM.contains(&&start[..]) {
        Kind::Tpm
    } else {
        Kind::Other
    })
}

/// Those that are sealed under the secret of the host.
fn sealed_under_it(places: &Places) -> io::Result<Vec<(String, PathBuf)>> {
    let credentials = credentials(places)?.into_iter();
    Ok(credentials
        .filter(|(_, _, kind)| *kind == Kind::Host)
        .map(|(name, path, _)| (name, path))
        .collect())
}

/// The instance key and the audit key among them: what the copy is for, and what is sealed again.
fn keys_under_it(places: &Places) -> io::Result<Vec<(&'static str, PathBuf)>> {
    let sealed = sealed_under_it(places)?.into_iter();
    Ok(sealed
        .filter_map(|(name, path)| {
            let key = [INSTANCE_KEY, AUDIT_KEY]
                .into_iter()
                .find(|key| *key == name)?;
            Some((key, path))
        })
        .collect())
}

/// Whether both files have the same bytes; no if one of them is not there.
fn is_same(one: &Path, other: &Path) -> io::Result<bool> {
    let open = |path: &Path| match open_secret(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        opened => opened.map(Some),
    };
    let (Some(mut one), Some(mut other)) = (open(one)?, open(other)?) else {
        return Ok(false);
    };
    let (first, second) = (one.metadata()?, other.metadata()?);
    let is_secret = |file: &fs::Metadata| file.is_file() && file.len() <= MAX_LEN;
    if !is_secret(&first) || !is_secret(&second) || first.len() != second.len() {
        return Ok(false);
    }
    let (mut left, mut right) = ([0_u8; 256], [0_u8; 256]);
    let mut is_same = true;
    let mut rest = first.len();
    while rest > 0 {
        let next = rest.min(256) as usize;
        one.read_exact(&mut left[..next])?;
        other.read_exact(&mut right[..next])?;
        is_same &= left[..next] == right[..next];
        rest -= next as u64;
    }
    for buffer in [&mut left, &mut right] {
        buffer.fill(0);
        // Or the compiler would leave out what nobody reads.
        std::hint::black_box(&*buffer);
    }
    Ok(is_same)
}

/// The mode of the secret. systemd reads a file of no other.
const SECRET_MODE: u32 = 0o400;

/// Copies the secret `from` to the new file `to`, for its owner alone. The kernel moves the bytes.
fn copy_secret(from: &Path, to: &Path) -> io::Result<File> {
    let mut source = open_secret(from)?;
    let metadata = source.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_LEN {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut options = OpenOptions::new();
    let mut made = options
        .write(true)
        .create_new(true)
        .mode(SECRET_MODE)
        .open(to)?;
    io::copy(&mut source, &mut made)?;
    Ok(made)
}

/// The directory of the copy, which is made if it is not there, locked against another process that writes in it.
fn directory_of_the_copy(places: &Places) -> Result<(PathBuf, File), InstanceError> {
    let directory = places.secret_copy.parent().unwrap_or(Path::new("/"));
    if !exists(directory)? {
        DirBuilder::new()
            .mode(0o700)
            .create(directory)
            .map_err(at(directory))?;
        directory.parent().map_or(Ok(()), sync_directory)?;
    }
    let locked = File::open(directory).map_err(at(directory))?;
    locked.lock().map_err(at(directory))?;
    Ok((directory.to_owned(), locked))
}

/// Copies the secret `from` durably beside the copy, and gives it its name there with `name`.
fn write_beside(
    places: &Places,
    from: &Path,
    name: &mut dyn FnMut(&Path) -> io::Result<()>,
) -> Result<(), InstanceError> {
    let next = super::staged(&places.secret_copy);
    remove(&next)?;
    let written = copy_secret(from, &next)
        .and_then(|made| make_durable(&made))
        .and_then(|()| name(&next));
    // Of a disk that is full, not half a file.
    let removed = remove(&next);
    written.map_err(at(&places.secret_copy))?;
    removed
}

/// Makes the copy of the secret of the host, in the place of the one before, which is set aside first: it may be the
/// last that opens something. If it cannot be, it stays.
fn replace_copy(places: &Places) -> Result<(), InstanceError> {
    if exists(&places.secret_copy)? {
        set_aside(places, &places.secret_copy, aside)?;
    }
    let (directory, _locked) = directory_of_the_copy(places)?;
    let host = &places.host_secret;
    if head_of(host).map_err(at(host))?.is_none() {
        return Err(at(host)(io::ErrorKind::InvalidData.into()));
    }
    write_beside(places, host, &mut |next| {
        fs::rename(next, &places.secret_copy)
    })?;
    sync_directory(&directory)
}

/// The secrets of before, which [`set_aside`] kept beside the copy.
fn aside(places: &Places) -> io::Result<Vec<PathBuf>> {
    let copy = &places.secret_copy;
    let (Some(directory), Some(name)) = (copy.parent(), copy.file_name()) else {
        return Ok(Vec::new());
    };
    let begins = format!("{}{BEFORE}", name.to_string_lossy());
    let entries = match fs::read_dir(directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries?,
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with(&begins) {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

/// Every secret that is kept: the copy if there is one, and those of before.
fn kept(places: &Places) -> io::Result<Vec<PathBuf>> {
    let mut kept = aside(places)?;
    if fs::symlink_metadata(&places.secret_copy).is_ok() {
        kept.insert(0, places.secret_copy.clone());
    }
    Ok(kept)
}

/// Copies the secret `from` beside the copy, under a name that no file has, unless one of `already` is the same. Gives
/// the file that has it.
fn set_aside(
    places: &Places,
    from: &Path,
    already: impl FnOnce(&Places) -> io::Result<Vec<PathBuf>>,
) -> Result<PathBuf, InstanceError> {
    let (directory, _locked) = directory_of_the_copy(places)?;
    for there in already(places).map_err(at(&directory))? {
        if is_same(from, &there).map_err(at(&there))? {
            return Ok(there);
        }
    }
    let mut number = 1_u32;
    let mut path = PathBuf::new();
    write_beside(places, from, &mut |next| {
        loop {
            let mut name = places.secret_copy.as_os_str().to_owned();
            name.push(format!("{BEFORE}{number}"));
            path = name.into();
            // Unlike a rename, a link takes no name that is there.
            match fs::hard_link(next, &path) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => number += 1,
                linked => return linked,
            }
        }
    })?;
    sync_directory(&directory)?;
    Ok(path)
}

/// What the check before a start found.
#[derive(Debug, PartialEq, Eq)]
pub enum OnHost {
    /// Nothing to say: the copy is as the file, or there is nothing to copy.
    AsItWas,
    /// It made the copy.
    Copied,
    /// It did not, or could not look, for this reason. That holds no start back.
    Not(String),
    /// systemd would delete the secret of the host: nothing that has it read may start.
    Held {
        /// Why this secret has no second copy, if it has none.
        unkept: Option<String>,
    },
}

/// The check before each start: may systemd read the secret of the host, and is there a copy of it? It opens the
/// keys, with systemd, only before it makes a copy, so that none is made of a secret that does not open them.
pub fn check(places: &Places, sealer: &dyn HostSealer) -> OnHost {
    match judge(places, sealer) {
        Judged::Unused => OnHost::AsItWas,
        Judged::Fits => copy_if_it_opens(places, sealer).unwrap_or_else(OnHost::Not),
        // Another service can have systemd delete it.
        Judged::OtherMachine => {
            let set_aside = set_aside(places, &places.host_secret, kept);
            OnHost::Held {
                unkept: set_aside.err().map(|error| error.to_string()),
            }
        }
        Judged::Gone => OnHost::Not(format!(
            "{} is gone: systemd opens neither key without it. {}",
            places.host_secret.display(),
            if kept(places).is_ok_and(|kept| !kept.is_empty()) {
                format!(
                    "`sudo vilicus status` says whether what this host kept opens them, and `sudo {RESTORE_COMMAND}` then \
                     uses it"
                )
            } else {
                "There is no copy of it on this host".to_owned()
            }
        )),
        // The start goes on, and systemd may delete the file.
        Judged::Unknown(why) if has_any_under_it(places) => {
            let host = &places.host_secret;
            OnHost::Not(match set_aside(places, host, kept) {
                Ok(there) => format!("{why}. {} is kept as {}", host.display(), there.display()),
                Err(error) => format!("{why}. {} could not be kept: {error}", host.display()),
            })
        }
        Judged::Unknown(why) => OnHost::Not(why),
    }
}

/// Whether the secret that the host has now is kept beside it.
pub fn is_kept(places: &Places) -> bool {
    let is_the_same = |there: &PathBuf| is_same(&places.host_secret, there).unwrap_or(false);
    kept(places).is_ok_and(|kept| kept.iter().any(is_the_same))
}

fn copy_if_it_opens(places: &Places, sealer: &dyn HostSealer) -> Result<OnHost, String> {
    let keys = keys_under_it(places).map_err(|error| error.to_string())?;
    let is_same = is_same(&places.host_secret, &places.secret_copy)
        .map_err(|error| format!("{}: {error}", places.secret_copy.display()))?;
    if keys.is_empty() || is_same {
        return Ok(OnHost::AsItWas);
    }
    for (name, sealed) in &keys {
        sealer
            .open(name, sealed, &mut |_| Ok(()))
            .map_err(|error| {
                format!(
                    "{} does not open with {}, of which no copy was made: {error}",
                    sealed.display(),
                    places.host_secret.display()
                )
            })?;
    }
    replace_copy(places)
        .map(|()| OnHost::Copied)
        .map_err(|error| format!("no copy was made of the secret of the host: {error}"))
}

/// A secret in memory with the head of today.
struct LentSecret {
    /// The file it is of.
    source: PathBuf,
    /// What that one begins with.
    head: [u8; HEAD_LEN],
    /// The one that systemd may read.
    path: PathBuf,
}

/// Every secret this host has but the one that fits, in memory with the head of today, so that systemd may read them.
struct Lent {
    directory: PathBuf,
    secrets: Vec<LentSecret>,
    /// The directory of the keys, so that no other such process has the same one in memory.
    _locked: File,
}

impl Lent {
    /// The secret of the host if it does not fit, the copy, and those of before. The keys are in the directory `keys`.
    fn of(places: &Places, today: &[u8; HEAD_LEN], keys: &Path) -> Result<Self, InstanceError> {
        let host = &places.host_secret;
        let mut sources = Vec::new();
        if fs::symlink_metadata(host).is_ok() {
            sources.push(host.clone());
        }
        sources.extend(kept(places).map_err(at(&places.secret_copy))?);

        let locked = File::open(keys).map_err(at(keys))?;
        locked.lock().map_err(at(keys))?;
        let directory = &places.secret_scratch;
        match fs::remove_dir_all(directory) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(at(directory)(error));
            }
            _ => {}
        }
        DirBuilder::new()
            .mode(0o700)
            .create(directory)
            .map_err(at(directory))?;
        let mut lent = Self {
            directory: directory.clone(),
            secrets: Vec::new(),
            _locked: locked,
        };
        for source in sources {
            let Some(head) = head_of(&source).map_err(at(&source))? else {
                continue;
            };
            if source == *host && head == *today {
                continue;
            }
            let path = directory.join(lent.secrets.len().to_string());
            copy_secret(&source, &path)
                .and_then(|made| made.write_all_at(today, 0))
                .map_err(at(&path))?;
            lent.secrets.push(LentSecret { source, head, path });
        }
        Ok(lent)
    }

    /// The first secret that opens the key.
    fn that_opens(
        &self,
        sealer: &dyn HostSealer,
        name: &str,
        sealed: &Path,
    ) -> Option<&LentSecret> {
        self.secrets
            .iter()
            .find(|secret| secret.opens(sealer, name, sealed))
    }
}

impl LentSecret {
    fn opens(&self, sealer: &dyn HostSealer, name: &str, sealed: &Path) -> bool {
        sealer
            .open_with(&self.path, name, sealed, &mut |_| Ok(()))
            .is_ok()
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        // It is in memory: what stays goes with the next boot, or the next run.
        let _ = fs::remove_dir_all(&self.directory);
    }
}

/// Why no key was sealed again. The keys that were in place are.
#[derive(Debug)]
pub enum RestoreError {
    /// Neither key is sealed under the secret of the host.
    NothingSealed,
    /// These keys do not open, and this host has no other secret to try.
    NoCopy(Vec<PathBuf>),
    /// No secret that this host has opens these keys.
    NotOfCopy(Vec<PathBuf>),
    /// systemd did not tell the hash of the machine id.
    NoMachineId(io::Error),
    /// The key at this path opens as another one once it is sealed again.
    OtherKey(PathBuf),
    /// Anything else.
    Instance(InstanceError),
}

impl From<InstanceError> for RestoreError {
    fn from(error: InstanceError) -> Self {
        Self::Instance(error)
    }
}

impl fmt::Display for RestoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut listed = |files: &[PathBuf]| {
            files
                .iter()
                .try_for_each(|file| write!(formatter, "{} ", file.display()))
        };
        match self {
            Self::NothingSealed => formatter.write_str(
                "no key of this host is sealed under a secret of the host: there is nothing to restore",
            ),
            Self::NoCopy(files) => {
                listed(files)?;
                formatter.write_str(
                    "does not open, and this host has no copy of the secret that opened it. Keep every file: a copy of the \
                     disk or a backup may still have it",
                )
            }
            Self::NotOfCopy(files) => {
                listed(files)?;
                formatter.write_str(
                    "does not open with any secret this host has, the copy included: they are of another one. Keep every \
                     file, the copy too: a backup may still have the right one",
                )
            }
            Self::NoMachineId(error) => write!(
                formatter,
                "systemd does not tell the machine id of this host, without which nothing is sealed: {error}"
            ),
            Self::OtherKey(file) => write!(
                formatter,
                "{} did not open as the same key once it was sealed again",
                file.display()
            ),
            Self::Instance(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for RestoreError {}

/// What a restoration did.
#[derive(Debug, PartialEq, Eq)]
pub enum Restored {
    /// It sealed keys again.
    Sealed {
        /// Why there is no copy of the new secret, which the next start makes then.
        without_copy: Option<String>,
        /// The secrets of before, which this host still has.
        aside: Vec<PathBuf>,
    },
    /// Both keys opened already.
    NothingToDo,
}

/// What sealing the keys again means on this host, for the operator to know before the answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meant {
    /// The secrets that open the keys.
    pub with: Vec<PathBuf>,
    /// Whether one of them was made under another machine id.
    pub is_other_machine: bool,
    /// The secret of the host, if systemd may delete it as it seals.
    pub ends: Option<PathBuf>,
    /// Credentials of Vilicus under a secret of before, which are not sealed again here.
    pub left: Vec<PathBuf>,
}

/// A key that the secret of the host does not open.
struct Closed {
    name: &'static str,
    sealed: PathBuf,
    /// The secret in memory that does.
    secret: PathBuf,
}

/// The keys of a host whose secret changed or is gone, before they are sealed again. The data directory is locked: no
/// Core runs.
pub struct Restoration<'a> {
    creation: Creation,
    sealer: &'a dyn HostSealer,
    /// Those that only a secret in memory opens.
    closed: Vec<Closed>,
    _lent: Option<Lent>,
    /// What it means.
    pub meant: Meant,
}

impl<'a> Restoration<'a> {
    /// Finds out which keys open with what. It changes nothing.
    pub fn begin(places: Places, sealer: &'a dyn HostSealer) -> Result<Self, RestoreError> {
        let creation = Creation::begin(places)?;
        let places = &creation.places;
        let looked = |error| InstanceError::File(places.sealed[0].clone(), error);
        let keys = keys_under_it(places).map_err(looked)?;
        let Some(directory) = keys.first().and_then(|(_, sealed)| sealed.parent()) else {
            return Err(RestoreError::NothingSealed);
        };
        let today = sealer.head().map_err(RestoreError::NoMachineId)?;
        let host = &places.host_secret;
        let (is_there, fits) = match head_of(host) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => (false, false),
            head => (true, head.map_err(at(host))? == Some(today)),
        };
        let opens = |name: &str, sealed: &Path| {
            fits && sealer
                .open_with(host, name, sealed, &mut |_| Ok(()))
                .is_ok()
        };
        let mut meant = Meant {
            with: Vec::new(),
            is_other_machine: false,
            ends: (is_there && !fits).then(|| host.clone()),
            left: Vec::new(),
        };
        let shut: Vec<_> = keys
            .iter()
            .filter(|(name, sealed)| !opens(name, sealed))
            .collect();
        let mut closed = Vec::new();
        let mut lent = None;
        if !shut.is_empty() {
            let lent = lent.insert(Lent::of(places, &today, directory)?);
            let mut lost = Vec::new();
            for (name, sealed) in shut {
                let Some(secret) = lent.that_opens(sealer, name, sealed) else {
                    lost.push(sealed.clone());
                    continue;
                };
                meant.is_other_machine |= secret.head != today;
                if !meant.with.contains(&secret.source) {
                    meant.with.push(secret.source.clone());
                }
                closed.push(Closed {
                    name,
                    sealed: sealed.clone(),
                    secret: secret.path.clone(),
                });
            }
            if !lost.is_empty() {
                return Err(if lent.secrets.is_empty() {
                    RestoreError::NoCopy(lost)
                } else {
                    RestoreError::NotOfCopy(lost)
                });
            }
        }
        for (name, sealed) in sealed_under_it(places).map_err(looked)? {
            if ![INSTANCE_KEY, AUDIT_KEY].contains(&name.as_str()) && !opens(&name, &sealed) {
                meant.left.push(sealed);
            }
        }
        Ok(Self {
            meant,
            sealer,
            _lent: lent,
            closed,
            creation,
        })
    }

    /// Whether there is a key to seal again.
    pub fn is_needed(&self) -> bool {
        !self.closed.is_empty()
    }

    /// Seals the keys that the secret of the host does not open under the one it has now, and copies that one.
    ///
    /// Each key is first sealed beside the one in place, and takes its place once it opened as the same key. No secret
    /// that opened a key is without a copy meanwhile: that of the host is set aside before systemd can delete it, and the
    /// copy is replaced last, once it is set aside too. So a run that is cut off can be run again.
    ///
    /// The process has its key memory ([`start_command_key_memory`](super::start_command_key_memory)).
    pub fn run(self) -> Result<Restored, RestoreError> {
        if self.closed.is_empty() {
            return Ok(Restored::NothingToDo);
        }
        let places = &self.creation.places;
        if let Some(ended) = &self.meant.ends {
            set_aside(places, ended, kept)?;
        }
        let mut again = Vec::new();
        for closed in &self.closed {
            match self.seal_again(closed) {
                Ok(resealed) => again.push((&closed.sealed, resealed)),
                Err(error) => {
                    for (_, resealed) in &again {
                        let _ = remove(resealed);
                    }
                    return Err(error);
                }
            }
        }
        for (sealed, resealed) in again {
            fs::rename(&resealed, sealed).map_err(at(sealed))?;
            sealed.parent().map_or(Ok(()), sync_directory)?;
        }
        let copied = replace_copy(places);
        Ok(Restored::Sealed {
            without_copy: copied.err().map(|error| error.to_string()),
            aside: aside(places).unwrap_or_default(),
        })
    }

    /// Seals the key under the secret of the host, and gives the file that has it.
    fn seal_again(&self, closed: &Closed) -> Result<PathBuf, RestoreError> {
        let Closed {
            name,
            sealed,
            secret,
        } = closed;
        let not_sealed = |error| InstanceError::NotSealed(name, error);
        let not_opened = |error| InstanceError::NotOpened(name, error);
        let opened = |secret: &Path, sealed: &Path| {
            let mut key = None;
            self.sealer
                .open_with(secret, name, sealed, &mut |opened| {
                    let read = NewCredentialKey::from_opened_credential(opened);
                    key = Some(read.map_err(io::Error::other)?);
                    Ok(())
                })
                .and_then(|()| key.ok_or(io::ErrorKind::InvalidData.into()))
                .map_err(not_opened)
        };
        let mut key = Some(opened(secret, sealed)?);
        let mut write = |pipe: &mut dyn Write| {
            let key = key.take().ok_or(io::ErrorKind::InvalidInput)?;
            key.hand_to(pipe).map_err(io::Error::other)
        };
        let content = self.sealer.seal(name, &mut write).map_err(not_sealed)?;
        let mut resealed = sealed.as_os_str().to_owned();
        resealed.push(RESEALED);
        let resealed = PathBuf::from(resealed);
        remove(&resealed)?;
        let is_same = write_new(&resealed, &content, None)
            .and_then(|()| {
                let again = opened(&self.creation.places.host_secret, &resealed)?;
                let before = opened(secret, sealed)?;
                again
                    .is_same_as(&before)
                    .map_err(|error| not_opened(io::Error::other(error)))
            })
            .map_err(RestoreError::from)
            .and_then(|is_same| {
                is_same
                    .then_some(())
                    .ok_or_else(|| RestoreError::OtherKey(sealed.to_owned()))
            });
        if let Err(error) = is_same {
            let _ = remove(&resealed);
            return Err(error);
        }
        Ok(resealed)
    }
}

/// What `vilicus status` tells of the secret of the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    /// Whether systemd may read it.
    pub judged: Judged,
    /// The keys that do not open. Tried only where systemd may read the secret.
    pub closed: Vec<PathBuf>,
    /// What the copy is.
    pub copy: Copied,
    /// Whether the secret that the host has now is kept beside it.
    pub is_kept: bool,
    /// Whether each key opens with a secret that this host has, so that [`Restoration`] helps.
    pub has_way: bool,
    /// Whether systemd is one that nobody tried.
    pub untried: Option<Untried>,
}

/// The copy, as [`tell`] finds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Copied {
    /// None, or one that has not its form.
    None,
    /// One that opens both keys. Also when neither is sealed under the secret of the host, which needs no copy then.
    OpensThem,
    /// One that does not.
    OpensThemNot,
    /// It could not be looked at.
    Unknown,
}

/// Looks at the secret of the host, at the keys and at the copy, and changes nothing. The caller is root.
pub fn tell(places: &Places, sealer: &dyn HostSealer) -> Told {
    let judged = judge(places, sealer);
    let keys = keys_under_it(places).unwrap_or_default();
    let mut told = Told {
        judged,
        closed: Vec::new(),
        copy: Copied::None,
        is_kept: is_kept(places),
        has_way: false,
        untried: untried_version(places, sealer),
    };
    let Some(directory) = keys.first().and_then(|(_, sealed)| sealed.parent()) else {
        if told.judged == Judged::Fits {
            told.copy = Copied::OpensThem;
        }
        return told;
    };
    let may_read = told.judged == Judged::Fits;
    let opens = |(name, sealed): &&(&'static str, PathBuf)| {
        may_read
            && sealer
                .open_with(&places.host_secret, name, sealed, &mut |_| Ok(()))
                .is_ok()
    };
    let (open, shut): (Vec<_>, Vec<_>) = keys.iter().partition(opens);
    if may_read {
        told.closed = shut.iter().map(|(_, sealed)| sealed.clone()).collect();
    }
    let lent = sealer
        .head()
        .ok()
        .and_then(|today| Lent::of(places, &today, directory).ok());
    let Some(lent) = lent else {
        told.copy = Copied::Unknown;
        return told;
    };
    told.has_way = shut
        .iter()
        .all(|(name, sealed)| lent.that_opens(sealer, name, sealed).is_some());
    let copy = lent
        .secrets
        .iter()
        .find(|secret| secret.source == places.secret_copy);
    if let Some(copy) = copy {
        let is_whole = open
            .iter()
            .chain(&shut)
            .all(|(name, sealed)| copy.opens(sealer, name, sealed));
        told.copy = if is_whole {
            Copied::OpensThem
        } else {
            Copied::OpensThemNot
        };
    }
    told
}

#[cfg(test)]
mod tests;

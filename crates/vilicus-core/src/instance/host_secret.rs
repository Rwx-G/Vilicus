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

/// What the names of the credentials of Vilicus begin with.
const OURS: &str = "vilicus";

/// What the name of a key ends with that is sealed again, until it takes the place of the one before.
const RESEALED: &str = ".resealed";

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
    match sealed_under_it(places) {
        Ok(sealed) if sealed.is_empty() => Judged::Unused,
        Ok(_) => judge_file(places, sealer),
        Err(error) => Judged::Unknown(error.to_string()),
    }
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

/// The credentials of Vilicus that are sealed under the secret of the host, each with its name.
fn sealed_under_it(places: &Places) -> io::Result<Vec<(String, PathBuf)>> {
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
            if !name.ends_with(RESEALED) && is_sealed_under_it(&path)? {
                found.push((name.to_owned(), path.clone()));
            }
        }
    }
    found.sort();
    Ok(found)
}

fn is_sealed_under_it(path: &Path) -> io::Result<bool> {
    if !fs::metadata(path).is_ok_and(|metadata| metadata.is_file()) {
        return Ok(false);
    }
    let mut start = Vec::new();
    File::open(path)?
        .take(SEALED_UNDER_IT.len() as u64)
        .read_to_end(&mut start)?;
    Ok(start == SEALED_UNDER_IT)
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
    if one.metadata()?.len() != SECRET_LEN || other.metadata()?.len() != SECRET_LEN {
        return Ok(false);
    }
    let (mut left, mut right) = ([0_u8; 256], [0_u8; 256]);
    let mut is_same = true;
    for _ in 0..SECRET_LEN / 256 {
        one.read_exact(&mut left)?;
        other.read_exact(&mut right)?;
        is_same &= left == right;
    }
    // The last bytes, which fill no buffer.
    let rest = (SECRET_LEN % 256) as usize;
    one.read_exact(&mut left[..rest])?;
    other.read_exact(&mut right[..rest])?;
    is_same &= left[..rest] == right[..rest];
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
    if source.metadata()?.len() != SECRET_LEN {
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

/// Makes the copy of the secret of the host, in the place of the one before.
fn write_copy(places: &Places) -> Result<(), InstanceError> {
    let copy = &places.secret_copy;
    let directory = copy.parent().unwrap_or(Path::new("/"));
    if !exists(directory)? {
        DirBuilder::new()
            .mode(0o700)
            .create(directory)
            .map_err(at(directory))?;
        directory.parent().map_or(Ok(()), sync_directory)?;
    }
    let next = super::staged(copy);
    remove(&next)?;
    let written = copy_secret(&places.host_secret, &next)
        .and_then(|made| make_durable(&made))
        .and_then(|()| fs::rename(&next, copy));
    if let Err(error) = written {
        // Of a disk that is full, not half a file.
        let _ = remove(&next);
        return Err(at(copy)(error));
    }
    sync_directory(directory)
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
    /// systemd would delete the secret of the host: nothing that has it read may start. Whether there is a copy.
    Held {
        /// Whether there is a copy.
        has_copy: bool,
    },
}

/// The check before each start: may systemd read the secret of the host, and is there a copy of it? It opens the
/// keys, with systemd, only before it makes a copy, so that none is made of a secret that does not open them.
pub fn check(places: &Places, sealer: &dyn HostSealer) -> OnHost {
    match judge(places, sealer) {
        Judged::Unused => OnHost::AsItWas,
        Judged::Fits => copy_if_it_opens(places, sealer).unwrap_or_else(OnHost::Not),
        Judged::OtherMachine => OnHost::Held {
            has_copy: places.secret_copy.is_file(),
        },
        Judged::Gone => OnHost::Not(format!(
            "{} is gone: systemd opens neither key without it. {}",
            places.host_secret.display(),
            if places.secret_copy.is_file() {
                format!("There is a copy: `sudo {RESTORE_COMMAND}` uses it")
            } else {
                "There is no copy of it on this host".to_owned()
            }
        )),
        Judged::Unknown(why) => OnHost::Not(why),
    }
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
    write_copy(places)
        .map(|()| OnHost::Copied)
        .map_err(|error| format!("no copy was made of the secret of the host: {error}"))
}

/// The copy in memory with the head of today, which systemd may read. Whoever has it holds the lock of the copy.
struct Lent {
    directory: PathBuf,
    secret: PathBuf,
    _locked: File,
}

impl Lent {
    /// `None` where there is no copy, or one that has not its form.
    fn of(places: &Places, today: &[u8; HEAD_LEN]) -> Result<Option<Self>, InstanceError> {
        let copy = &places.secret_copy;
        if !exists(copy)? || head_of(copy).map_err(at(copy))?.is_none() {
            return Ok(None);
        }
        let locked = open_secret(copy).map_err(at(copy))?;
        locked.lock().map_err(at(copy))?;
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
        let lent = Self {
            directory: directory.clone(),
            secret: directory.join("secret"),
            _locked: locked,
        };
        copy_secret(copy, &lent.secret)
            .and_then(|made| made.write_all_at(today, 0))
            .map_err(at(&lent.secret))?;
        Ok(Some(lent))
    }

    fn opens(&self, sealer: &dyn HostSealer, name: &str, sealed: &Path) -> bool {
        sealer
            .open_with(&self.secret, name, sealed, &mut |_| Ok(()))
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
    /// There is no copy, and these keys do not open.
    NoCopy(Vec<PathBuf>),
    /// Neither the copy nor the secret of the host opens these keys.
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
                    "does not open with the copy of the secret of the host either: the copy is of another secret. Keep every \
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
    },
    /// Both keys opened already.
    NothingToDo,
}

/// The keys of a host whose secret changed or is gone, before they are sealed again. The data directory is locked: no
/// Core runs.
pub struct Restoration<'a> {
    creation: Creation,
    sealer: &'a dyn HostSealer,
    lent: Option<Lent>,
    /// Those that only the copy opens.
    closed: Vec<(&'static str, PathBuf)>,
    /// Whether the copy was made under another machine id.
    pub is_other_machine: bool,
    /// Whether systemd deletes a secret of the host that is still there as it seals.
    pub ends_a_secret: bool,
    /// Credentials of Vilicus under the secret that is lost, which are not sealed again here.
    pub left: Vec<PathBuf>,
}

impl<'a> Restoration<'a> {
    /// Finds out which keys open with what. It changes nothing.
    pub fn begin(places: Places, sealer: &'a dyn HostSealer) -> Result<Self, RestoreError> {
        let creation = Creation::begin(places)?;
        let places = &creation.places;
        let looked = |error| InstanceError::File(places.sealed[0].clone(), error);
        let keys = keys_under_it(places).map_err(looked)?;
        if keys.is_empty() {
            return Err(RestoreError::NothingSealed);
        }
        let today = sealer.head().map_err(RestoreError::NoMachineId)?;
        let host = &places.host_secret;
        let head = match head_of(host) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            head => head.map_err(at(host))?,
        };
        let fits = head == Some(today);
        let opens = |name: &str, sealed: &Path| {
            fits && sealer
                .open_with(host, name, sealed, &mut |_| Ok(()))
                .is_ok()
        };
        let is_closed = |(name, sealed): &(&'static str, PathBuf)| !opens(name, sealed);
        let closed: Vec<_> = keys.into_iter().filter(is_closed).collect();
        let lent = if closed.is_empty() {
            None
        } else {
            Lent::of(places, &today)?
        };
        let paths = |keys: &[(&'static str, PathBuf)]| -> Vec<PathBuf> {
            keys.iter().map(|(_, sealed)| sealed.clone()).collect()
        };
        match &lent {
            None if !closed.is_empty() => return Err(RestoreError::NoCopy(paths(&closed))),
            Some(lent) => {
                let is_lost =
                    |(name, sealed): &&(&'static str, PathBuf)| !lent.opens(sealer, name, sealed);
                let lost: Vec<_> = closed.iter().filter(is_lost).cloned().collect();
                if !lost.is_empty() {
                    return Err(RestoreError::NotOfCopy(paths(&lost)));
                }
            }
            None => {}
        }
        let mut left = Vec::new();
        for (name, sealed) in sealed_under_it(places).map_err(looked)? {
            if ![INSTANCE_KEY, AUDIT_KEY].contains(&name.as_str()) && !opens(&name, &sealed) {
                left.push(sealed);
            }
        }
        let copy = &places.secret_copy;
        let is_other_machine = lent.is_some() && head_of(copy).map_err(at(copy))? != Some(today);
        Ok(Self {
            is_other_machine,
            ends_a_secret: head.is_some() && !fits,
            left,
            sealer,
            lent,
            closed,
            creation,
        })
    }

    /// Whether there is a key to seal again.
    pub fn is_needed(&self) -> bool {
        !self.closed.is_empty()
    }

    /// Seals the keys that only the copy opens under the secret the host has now, and copies that one.
    ///
    /// Each key is first sealed beside the one in place, and takes its place once it opened as the same key. So a run
    /// that is cut off leaves keys of which each opens with the secret of the host or with the copy, which is
    /// replaced last, and the next run takes the rest.
    ///
    /// The process has its key memory ([`start_command_key_memory`](super::start_command_key_memory)).
    pub fn run(self) -> Result<Restored, RestoreError> {
        let Some(lent) = &self.lent else {
            return Ok(Restored::NothingToDo);
        };
        let mut again = Vec::new();
        for (name, sealed) in &self.closed {
            match self.seal_again(lent, name, sealed) {
                Ok(resealed) => again.push((sealed, resealed)),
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
        let copied = write_copy(&self.creation.places);
        Ok(Restored::Sealed {
            without_copy: copied.err().map(|error| error.to_string()),
        })
    }

    /// Seals the key `name` of the file `sealed` under the secret of the host, and gives the file that has it.
    fn seal_again(
        &self,
        lent: &Lent,
        name: &'static str,
        sealed: &Path,
    ) -> Result<PathBuf, RestoreError> {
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
        let mut key = Some(opened(&lent.secret, sealed)?);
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
                let before = opened(&lent.secret, sealed)?;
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
}

/// The copy, as [`tell`] finds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Copied {
    /// None, or one that has not its form.
    None,
    /// One that opens both keys.
    OpensThem,
    /// One that does not.
    OpensThemNot,
}

/// Looks at the secret of the host, at the keys and at the copy, and changes nothing. The caller is root.
pub fn tell(places: &Places, sealer: &dyn HostSealer) -> Told {
    let judged = judge(places, sealer);
    let keys = keys_under_it(places).unwrap_or_default();
    if judged == Judged::Unused || keys.is_empty() {
        return Told {
            judged,
            closed: Vec::new(),
            copy: Copied::None,
        };
    }
    let opens = |(name, sealed): &(&'static str, PathBuf)| {
        sealer
            .open_with(&places.host_secret, name, sealed, &mut |_| Ok(()))
            .is_ok()
    };
    let may_read = judged == Judged::Fits;
    let closed = keys.iter().filter(|key| may_read && !opens(key));
    let closed: Vec<PathBuf> = closed.map(|(_, sealed)| sealed.clone()).collect();
    let lent = sealer
        .head()
        .ok()
        .and_then(|today| Lent::of(places, &today).ok().flatten());
    let copy = match lent {
        None => Copied::None,
        Some(lent)
            if keys
                .iter()
                .all(|(name, sealed)| lent.opens(sealer, name, sealed)) =>
        {
            Copied::OpensThem
        }
        Some(_) => Copied::OpensThemNot,
    };
    Told {
        judged,
        closed,
        copy,
    }
}

#[cfg(test)]
mod tests;

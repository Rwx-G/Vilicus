//! The Core's runtime directory, the directories of its peers, and the sockets it makes in both (AD-55, D125,
//! D175).
//!
//! systemd makes the runtime directory for the Core's unit, and it is kept over a restart. In it:
//!
//! - `admin/`, mode 0700, holds `admin.sock`: root and the Core's own user, which runs nothing else;
//! - `new/`, mode 0700, is where that socket is made and gets its mode, before it is moved to its path.
//!
//! The directories of the peers are elsewhere, [`PEERS_DIRECTORY`], since systemd mounts each into its unit: a
//! Core that could put a link in the place of one would choose what root mounts there (R57). That directory is
//! root's, and nobody but root and the group of the Core gets through it. systemd makes one directory in it for
//! an instance, before the instance starts, and removes it afterwards. The Core makes files there, no more than the
//! file system they are on holds, and cannot replace the directory. It makes `core.sock` under another name first,
//! as in `new/`: a move from one of its mounts to the other is none the kernel does. The socket is open to every
//! user, since a peer runs under another one: what keeps the others out is the directory of root.
//!
//! The move takes the place of whatever has that name, a socket the last Core left or a link, without
//! following it, and in one step: at no time does the path lead to a socket with another mode.
//!
//! One Core at a time has the directory: it holds a lock on `new/`, which the kernel releases as the
//! process ends, however it ends. A second one would take the paths of the first, whose clients would
//! no longer reach it.
//!
//! Only the Core's user, or root, can change any of this: the runtime directory is refused when
//! others may write in it, and so is a directory in it that is a link or another user's. The directory of a
//! peer is refused where somebody else than root could have made it.

use std::fmt;
use std::fs::{self, DirBuilder, File, Metadata, Permissions, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use vilicus_peer::PeerUnit;

use crate::log;

/// The Core's runtime directory, `RuntimeDirectory=vilicus/core` of its unit (Story 5.4).
pub const RUNTIME_DIRECTORY: &str = "/run/vilicus/core";

/// The directory of the peers' directories, which `packaging/systemd/run-vilicus-peer.mount` has systemd mount.
pub const PEERS_DIRECTORY: &str = "/run/vilicus/peer";

/// The administration socket, in the runtime directory.
pub(super) const ADMIN_SOCKET_PATH: &str = "admin/admin.sock";

const PRIVATE: u32 = 0o700;
/// A peer runs under another user than the Core.
const PEER_SOCKET: u32 = 0o666;
const ADMIN_SOCKET: u32 = 0o600;

/// The mode bits, of all that a mode holds.
const MODE_BITS: u32 = 0o7777;
const WRITABLE_BY_OTHERS: u32 = 0o022;
/// Of the directory of a peer, in which the group of the Core writes.
const WRITABLE_BY_ALL: u32 = 0o002;

/// Where the directories of the peers are, and whose they are.
#[derive(Clone, Copy, Debug)]
pub struct Peers<'a> {
    /// The directory that holds them.
    pub path: &'a Path,
    /// The user who alone makes them.
    pub owner: u32,
}

impl Peers<'static> {
    /// Those of a host, which root makes.
    pub fn of_host() -> Self {
        Self {
            path: Path::new(PEERS_DIRECTORY),
            owner: 0,
        }
    }
}

/// Why a socket was not made.
#[derive(Debug)]
#[non_exhaustive]
pub enum SocketError {
    /// The runtime directory, or that of a peer, does not exist: systemd did not make it.
    NoDirectory(PathBuf),
    /// It, or a directory in it, is a link, no directory, another user's, or open to the writes of
    /// others.
    UnsafeDirectory(PathBuf),
    /// Another Core runs on it.
    InUse(PathBuf),
    /// The unit has a socket already.
    AlreadyListening(PeerUnit),
    /// The system refused.
    Io {
        /// What was being made.
        path: PathBuf,
        /// Why not.
        error: io::Error,
    },
}

impl fmt::Display for SocketError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoDirectory(path) => write!(formatter, "{} does not exist", path.display()),
            Self::UnsafeDirectory(path) => write!(
                formatter,
                "{} is not a directory that only who must may change",
                path.display()
            ),
            Self::InUse(path) => write!(formatter, "{} is another Core's", path.display()),
            Self::AlreadyListening(unit) => write!(formatter, "{unit} has a socket already"),
            Self::Io { path, error } => write!(formatter, "{}: {error}", path.display()),
        }
    }
}

impl std::error::Error for SocketError {}

fn at(path: &Path) -> impl FnOnce(io::Error) -> SocketError {
    |error| SocketError::Io {
        path: path.to_owned(),
        error,
    }
}

/// The runtime directory, once it was checked and holds the Core's own directories.
pub(super) struct Directory {
    path: PathBuf,
    peers: PathBuf,
    peers_owner: u32,
    /// `new/`, locked for as long as this lives.
    _lock: File,
}

impl Directory {
    pub(super) fn open(path: &Path, peers: Peers<'_>) -> Result<Self, SocketError> {
        let found = match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(SocketError::NoDirectory(path.to_owned()));
            }
            found => found.map_err(at(path))?,
        };
        if !found.is_dir() || found.mode() & WRITABLE_BY_OTHERS != 0 {
            return Err(SocketError::UnsafeDirectory(path.to_owned()));
        }
        let owner = found.uid();
        let new = path.join("new");
        make(&new, PRIVATE, owner)?;
        let lock = File::open(&new).map_err(at(&new))?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => SocketError::InUse(path.to_owned()),
            TryLockError::Error(error) => at(&new)(error),
        })?;
        make(&path.join("admin"), PRIVATE, owner)?;
        Ok(Self {
            path: path.to_owned(),
            peers: peers.path.to_owned(),
            peers_owner: peers.owner,
            _lock: lock,
        })
    }

    /// The administration socket.
    pub(super) fn admin(&self) -> Result<UnixListener, SocketError> {
        let new = self.path.join("new/socket");
        listen(&new, &self.path.join(ADMIN_SOCKET_PATH), ADMIN_SOCKET)
    }

    /// The socket of `unit`, in the directory `unit` bind-mounts, which systemd made.
    pub(super) fn peer(&self, unit: &PeerUnit) -> Result<UnixListener, SocketError> {
        self.check_made_by_owner(&self.peers, WRITABLE_BY_OTHERS)?;
        let directory = self.peers.join(unit.as_str());
        self.check_made_by_owner(&directory, WRITABLE_BY_ALL)?;
        let new = directory.join("new.sock");
        listen(&new, &directory.join("core.sock"), PEER_SOCKET)
    }

    /// Whether the directory `unit` has now holds a socket.
    pub(super) fn has_socket(&self, unit: &PeerUnit) -> bool {
        let socket = self.peers.join(unit.as_str()).join("core.sock");
        fs::symlink_metadata(socket).is_ok_and(|found| found.file_type().is_socket())
    }

    /// Whether `path` is a directory of who makes those of the peers, without a bit of `refused`.
    fn check_made_by_owner(&self, path: &Path, refused: u32) -> Result<(), SocketError> {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Err(SocketError::NoDirectory(path.to_owned()))
            }
            Err(error) => Err(at(path)(error)),
            Ok(found)
                if found.is_dir()
                    && found.uid() == self.peers_owner
                    && found.mode() & refused == 0 =>
            {
                Ok(())
            }
            Ok(_) => Err(SocketError::UnsafeDirectory(path.to_owned())),
        }
    }
}

/// A socket of `mode` at `path`, made at `new` in the same mount.
fn listen(new: &Path, path: &Path, mode: u32) -> Result<UnixListener, SocketError> {
    match fs::remove_file(new) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(at(new)(error)),
        _ => {}
    }
    let listener = UnixListener::bind(new).map_err(at(new))?;
    fs::set_permissions(new, Permissions::from_mode(mode)).map_err(at(new))?;
    if fs::symlink_metadata(path).is_ok_and(|found| !found.file_type().is_socket()) {
        log::line(format_args!("{} was no socket: replaced", path.display()));
    }
    fs::rename(new, path).map_err(at(path))?;
    listener.set_nonblocking(true).map_err(at(path))?;
    Ok(listener)
}

/// Makes `path` for `owner`, in a directory the Core alone may write in, or takes the one that is there.
fn make(path: &Path, mode: u32, owner: u32) -> Result<(), SocketError> {
    match DirBuilder::new().mode(PRIVATE).create(path) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(at(path)(error)),
        _ => {}
    }
    let found = fs::symlink_metadata(path).map_err(at(path))?;
    if !found.is_dir() || found.uid() != owner {
        return Err(SocketError::UnsafeDirectory(path.to_owned()));
    }
    if mode_of(&found) != mode {
        fs::set_permissions(path, Permissions::from_mode(mode)).map_err(at(path))?;
    }
    Ok(())
}

pub(super) fn mode_of(metadata: &Metadata) -> u32 {
    metadata.mode() & MODE_BITS
}

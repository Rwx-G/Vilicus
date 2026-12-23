//! The Core's runtime directory and the sockets it makes there (AD-55, D125).
//!
//! systemd makes the directory for the Core's unit, and it is kept over a restart, so that the
//! directory a running peer has bind-mounted stays the one the next Core uses. In it:
//!
//! - `peer/`, mode 0700, holds a directory for each peer unit, which that unit alone bind-mounts, with
//!   its `core.sock`. The two are open to every user, since a peer runs under another one: what keeps
//!   the others out is `peer/`;
//! - `admin/`, mode 0700, holds `admin.sock`: root and the Core's own user, which runs nothing else;
//! - `new/`, mode 0700, is where a socket is made and gets its mode, before it is moved to its path.
//!
//! The move takes the place of whatever has that name, a socket the last Core left or a link, without
//! following it, and in one step: at no time does the path lead to a socket with another mode. It also
//! lets the path be longer than an address of a socket may be.
//!
//! One Core at a time has the directory: it holds a lock on `new/`, which the kernel releases as the
//! process ends, however it ends. A second one would take the paths of the first, whose clients would
//! no longer reach it.
//!
//! Only the Core's user, or root, can change any of this: the runtime directory is refused when
//! others may write in it, and so is a directory in it that is a link or another user's.

use std::fmt;
use std::fs::{self, DirBuilder, File, Metadata, Permissions, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use super::identity::PeerUnit;
use crate::log;

/// The Core's runtime directory, `RuntimeDirectory=vilicus/core` of its unit (Story 5.4).
pub const RUNTIME_DIRECTORY: &str = "/run/vilicus/core";

/// The administration socket, in that directory.
pub(super) const ADMIN_SOCKET_PATH: &str = "admin/admin.sock";

const PRIVATE: u32 = 0o700;
/// A peer runs under another user than the Core, and enters its directory and its socket.
const PEER_DIRECTORY: u32 = 0o755;
const PEER_SOCKET: u32 = 0o666;
const ADMIN_SOCKET: u32 = 0o600;

/// The mode bits, of all that a mode holds.
const MODE_BITS: u32 = 0o7777;
pub(super) const WRITABLE_BY_OTHERS: u32 = 0o022;

/// Why a socket was not made.
#[derive(Debug)]
#[non_exhaustive]
pub enum SocketError {
    /// The runtime directory does not exist: systemd did not make it.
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
                "{} is not a directory that its owner alone may change",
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
    owner: u32,
    /// `new/`, locked for as long as this lives.
    _lock: File,
}

impl Directory {
    pub(super) fn open(path: &Path) -> Result<Self, SocketError> {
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
        for name in ["peer", "admin"] {
            make(&path.join(name), PRIVATE, owner)?;
        }
        Ok(Self {
            path: path.to_owned(),
            owner,
            _lock: lock,
        })
    }

    /// The administration socket.
    pub(super) fn admin(&self) -> Result<UnixListener, SocketError> {
        self.listen(&self.path.join(ADMIN_SOCKET_PATH), ADMIN_SOCKET)
    }

    /// The socket of `unit`, in the directory `unit` bind-mounts.
    pub(super) fn peer(&self, unit: &PeerUnit) -> Result<UnixListener, SocketError> {
        let directory = self.path.join("peer").join(unit.as_str());
        make(&directory, PEER_DIRECTORY, self.owner)?;
        self.listen(&directory.join("core.sock"), PEER_SOCKET)
    }

    fn listen(&self, path: &Path, mode: u32) -> Result<UnixListener, SocketError> {
        let new = self.path.join("new/socket");
        match fs::remove_file(&new) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(at(&new)(error)),
            _ => {}
        }
        let listener = UnixListener::bind(&new).map_err(at(&new))?;
        fs::set_permissions(&new, Permissions::from_mode(mode)).map_err(at(&new))?;
        if fs::symlink_metadata(path).is_ok_and(|found| !found.file_type().is_socket()) {
            log::line(format_args!("{} was no socket: replaced", path.display()));
        }
        fs::rename(&new, path).map_err(at(path))?;
        listener.set_nonblocking(true).map_err(at(path))?;
        Ok(listener)
    }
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

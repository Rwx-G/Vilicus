//! How the Core learns the cgroup of a unit: it asks the units helper, `vilicus-units` (D166).
//!
//! The Core speaks no D-Bus and starts no process. It connects to a socket systemd listens on, and
//! systemd starts the helper, as root, for this one question. One line goes out, one comes back:
//!
//! ```text
//! cgroup vilicus-plugin@tasks.service
//! active /system.slice/system-vilicus\x2dplugin.slice/vilicus-plugin@tasks.service
//! ```
//!
//! or `inactive`, `refused` and `failed`. Whatever is wrong is an error, on which the Core lets nobody
//! in; it never makes a path up. That the helper cannot be reached is said once in the log, and that it is
//! back: it is away while the package is upgraded, and for longer when its socket unit failed.
//!
//! An answer decides who is a peer, so who gives it is checked first: the directory of the socket is
//! root's and nobody else may write in it, what is there is a socket and no link, and the process that
//! listens is of root.

use std::fs::{self, Metadata};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::net::UnixStream;

use super::directory::WRITABLE_BY_OTHERS;
use super::identity::{ControlGroup, PeerUnit, UnitCgroups};
use super::thread::is_passing;
use crate::log;

/// The socket of the helper, in a directory systemd makes for its unit.
pub(crate) const SOCKET: &str = "/run/vilicus/units/units.sock";

const ROOT: u32 = 0;

/// Longest answer: a word, a path of the kernel's longest and the end of the line.
const MAX_ANSWER_LEN: usize = 4096 + 64;

/// The units helper of the host.
#[derive(Debug)]
pub struct UnitsHelper {
    socket: PathBuf,
    owner: u32,
    is_away: AtomicBool,
}

impl UnitsHelper {
    /// The one the package installs. Whether it is there shows when a question is asked.
    pub fn installed() -> Self {
        Self {
            socket: SOCKET.into(),
            owner: ROOT,
            is_away: AtomicBool::new(false),
        }
    }

    /// One at `socket`, run by `owner`.
    #[cfg(test)]
    pub(super) fn at(socket: PathBuf, owner: u32) -> Self {
        Self {
            socket,
            owner,
            is_away: AtomicBool::new(false),
        }
    }

    async fn ask(&self, unit: &PeerUnit) -> io::Result<String> {
        let reached = self.reach().await;
        self.tell(reached.as_ref().err());
        let stream = reached?;
        write(&stream, format!("cgroup {unit}\n").as_bytes()).await?;
        parse(&read(&stream).await?)
    }

    /// A connection to the helper, once it is sure who listens.
    async fn reach(&self) -> io::Result<UnixStream> {
        self.check_path()?;
        let stream = UnixStream::connect(&self.socket).await?;
        if stream.peer_cred()?.uid() != self.owner {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(stream)
    }

    /// Says in the log when the helper goes away or is back.
    fn tell(&self, error: Option<&io::Error>) {
        let was_away = self.is_away.swap(error.is_some(), Ordering::Relaxed);
        let socket = self.socket.display();
        match error {
            Some(error) if !was_away => log::line(format_args!(
                "the units helper is away: {socket}: {error}. No unit whose cgroup is not known yet is \
                 served until it is back (vilicus-units.socket)"
            )),
            None if was_away => log::line(format_args!("the units helper is back: {socket}")),
            _ => {}
        }
    }

    /// Reads the memory of `/run`, never a disk.
    fn check_path(&self) -> io::Result<()> {
        let directory = self.socket.parent().unwrap_or(Path::new("/"));
        let is_private = |found: &Metadata| {
            found.is_dir() && found.uid() == self.owner && found.mode() & WRITABLE_BY_OTHERS == 0
        };
        let is_safe = is_private(&fs::symlink_metadata(directory)?)
            && fs::symlink_metadata(&self.socket)?.file_type().is_socket();
        is_safe
            .then_some(())
            .ok_or(io::ErrorKind::PermissionDenied.into())
    }
}

impl UnitCgroups for UnitsHelper {
    fn control_group<'a>(&'a self, unit: &'a PeerUnit) -> ControlGroup<'a> {
        Box::pin(self.ask(unit))
    }
}

async fn write(stream: &UnixStream, mut left: &[u8]) -> io::Result<()> {
    while !left.is_empty() {
        stream.writable().await?;
        match stream.try_write(left) {
            Ok(count) => left = &left[count..],
            Err(error) if is_passing(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// All the helper sends until it closes, which is its one answer. A longer one than any it has loses its
/// end, and is no line then.
async fn read(stream: &UnixStream) -> io::Result<Vec<u8>> {
    let mut buffer = vec![0; MAX_ANSWER_LEN];
    let mut length = 0;
    loop {
        stream.readable().await?;
        match stream.try_read(&mut buffer[length..]) {
            Ok(0) => {
                buffer.truncate(length);
                return Ok(buffer);
            }
            Ok(count) => length += count,
            Err(error) if is_passing(&error) => {}
            Err(error) => return Err(error),
        }
    }
}

/// The path of an answer, empty for a unit that is not active.
fn parse(answer: &[u8]) -> io::Result<String> {
    let line = str::from_utf8(answer)
        .ok()
        .and_then(|text| text.strip_suffix('\n'))
        .filter(|line| !line.contains(char::is_control));
    match line.map(|line| line.split_once(' ').unwrap_or((line, ""))) {
        Some(("active", path)) if !path.is_empty() => Ok(path.to_owned()),
        Some(("inactive", "")) => Ok(String::new()),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_whole_line_is_an_answer_and_nothing_else() {
        let path = r"/system.slice/system-vilicus\x2dplugin.slice/vilicus-plugin@a.service";
        let active = parse(format!("active {path}\n").as_bytes());
        assert_eq!(active.expect("a path"), path);
        assert_eq!(parse(b"inactive\n").expect("none"), "");
        for answer in [
            &b""[..],
            b"\n",
            b"active /x",
            b"active\n",
            b"active \n",
            b"active /x\n\n",
            b"active /x\nactive /y\n",
            b"active /x\0\n",
            b"active /\xff\n",
            b"inactive /x\n",
            b"Active /x\n",
            b"/x\n",
            b"refused\n",
            b"failed\n",
        ] {
            assert!(parse(answer).is_err(), "{answer:?}");
        }
    }
}

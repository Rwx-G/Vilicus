//! How the cgroup of a unit is learnt, and an instance started or stopped: by the units helper,
//! `vilicus-units` (D166).
//!
//! The caller speaks no D-Bus and starts no process. It connects to a socket systemd listens on, and
//! systemd starts the helper, as root, for this one question. One line goes out, one comes back:
//!
//! ```text
//! cgroup vilicus-plugin@tasks.service
//! active /system.slice/system-vilicus\x2dplugin.slice/vilicus-plugin@tasks.service
//! ```
//!
//! or `changing` with a path for a unit that starts or ends, `inactive`, `refused` and `failed`. Whatever is wrong is
//! an error, on which nobody is let in; no path is made up. `start` and `stop` with the name of an instance are answered `queued`, `refused` or
//! `failed`: none of them says that the instance runs or ended, which its cgroup alone tells ([`Changed`]). That
//! the helper cannot be reached is told once, and that it is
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

use crate::identity::{ControlGroup, PeerUnit, UnitCgroups};
use crate::thread::is_passing;

const WRITABLE_BY_OTHERS: u32 = 0o022;

/// Longest answer: a word, a path of the kernel's longest and the end of the line.
const MAX_ANSWER_LEN: usize = 4096 + 64;

/// What the Core may have done to an instance of an AI process or a plugin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// systemd starts it.
    Start,
    /// systemd stops it.
    Stop,
}

impl Change {
    /// The verb of the helper.
    fn verb(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
        }
    }
}

/// What became of a [`Change`], as far as the helper's answer says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Changed {
    /// systemd has the job. Whether the instance then runs, or ended, is another question.
    Queued,
    /// The helper does not do this, so nothing was done.
    Refused,
    /// The helper answered `failed`, something else or nothing: systemd may have the job all the same.
    Unknown,
}

/// Whether an instance runs, as systemd has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Running {
    /// It is up.
    Yes,
    /// It has processes, and starts or ends.
    Changing,
    /// It has none.
    No,
}

/// The units helper, on one of its sockets.
#[derive(Debug)]
pub struct UnitsHelper {
    socket: PathBuf,
    owner: u32,
    tell: fn(&str),
    is_away: AtomicBool,
}

impl UnitsHelper {
    /// The one that listens at `socket` as the user `owner`, which is root on a host. Whether it is
    /// there shows when a question is asked. `tell` takes the lines for the operator.
    pub fn at(socket: PathBuf, owner: u32, tell: fn(&str)) -> Self {
        Self {
            socket,
            owner,
            tell,
            is_away: AtomicBool::new(false),
        }
    }

    /// Has systemd start or stop the instance `unit`. The caller bounds the wait: when it ends it, the outcome
    /// is as little known as after [`Changed::Unknown`].
    pub async fn change(&self, change: Change, unit: &PeerUnit) -> Changed {
        match self.ask(change.verb(), unit).await.as_deref() {
            Ok(b"queued\n") => Changed::Queued,
            Ok(b"refused\n") => Changed::Refused,
            _ => Changed::Unknown,
        }
    }

    /// Whether `unit` runs. The caller bounds the wait.
    pub async fn running(&self, unit: &PeerUnit) -> io::Result<Running> {
        parse(&self.ask("cgroup", unit).await?).map(|(running, _)| running)
    }

    /// All the helper answers to `verb` with `unit`.
    async fn ask(&self, verb: &str, unit: &PeerUnit) -> io::Result<Vec<u8>> {
        let reached = self.reach().await;
        self.tell_change(reached.as_ref().err());
        let stream = reached?;
        write(&stream, format!("{verb} {unit}\n").as_bytes()).await?;
        read(&stream).await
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
    fn tell_change(&self, error: Option<&io::Error>) {
        let was_away = self.is_away.swap(error.is_some(), Ordering::Relaxed);
        let socket = self.socket.display();
        match error {
            Some(error) if !was_away => (self.tell)(&format!(
                "the units helper is away: {socket}: {error}. No unit whose cgroup is not known yet is \
                 served until it is back"
            )),
            None if was_away => (self.tell)(&format!("the units helper is back: {socket}")),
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
        // A unit that starts or ends has processes that connect, the Core among them.
        Box::pin(async move { parse(&self.ask("cgroup", unit).await?).map(|(_, path)| path) })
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

/// What an answer says of the unit, and its path, empty for one that does not run.
fn parse(answer: &[u8]) -> io::Result<(Running, String)> {
    let line = str::from_utf8(answer)
        .ok()
        .and_then(|text| text.strip_suffix('\n'))
        .filter(|line| !line.contains(char::is_control));
    match line.map(|line| line.split_once(' ').unwrap_or((line, ""))) {
        Some(("active", path)) if !path.is_empty() => Ok((Running::Yes, path.to_owned())),
        Some(("changing", path)) if !path.is_empty() => Ok((Running::Changing, path.to_owned())),
        Some(("inactive", "")) => Ok((Running::No, String::new())),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_whole_line_is_an_answer_and_nothing_else() {
        let path = r"/system.slice/system-vilicus\x2dplugin.slice/vilicus-plugin@a.service";
        for (word, running) in [("active", Running::Yes), ("changing", Running::Changing)] {
            let told = parse(format!("{word} {path}\n").as_bytes());
            assert_eq!(told.expect("a path"), (running, path.to_owned()));
        }
        let none = parse(b"inactive\n").expect("none");
        assert_eq!(none, (Running::No, String::new()));
        for answer in [
            &b""[..],
            b"\n",
            b"active /x",
            b"active\n",
            b"changing\n",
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

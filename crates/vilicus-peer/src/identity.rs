//! Which systemd unit a client of a peer socket is a process of (AD-24, D125).
//!
//! The order of the steps is the check. At accept, the kernel gives the pidfd and the pid of the
//! process that connected. The pid must then be listed in the unit's own cgroup, at the path systemd
//! gives for the unit. Only then is the pidfd asked whether its process still runs: if it does, its
//! pid was not free to be reused while the list was read, so the process listed is the one that
//! connected. Asked before, a process of another unit could exit in between and leave its pid to one of
//! the expected unit.
//!
//! Nothing is read under `/proc/<pid>`, which the sandbox of a service hides, and nothing is judged by the last
//! part of a cgroup's path, which any owner of a delegated subtree can choose.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::net::UnixStream;
use tokio::sync::OnceCell;
use tokio::time::{sleep, timeout};

use crate::pidfd::{self, ProcessEnd};

/// Where the control groups are mounted.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// The most that is read of a unit's list of processes: far more than a unit's `TasksMax=` allows.
const PROCS_MAX: u64 = 64 * 1024;

/// The name of the service unit a peer socket belongs to, such as `vilicus-gateway.service` or
/// `vilicus-plugin@tasks.service`. It names a directory, so it is held to the characters of a systemd
/// unit name, among which is no slash.
///
/// ```
/// use vilicus_peer::PeerUnit;
///
/// assert!(PeerUnit::parse("vilicus-plugin@tasks.service").is_some());
/// assert!(PeerUnit::parse("../vilicus-gateway.service").is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PeerUnit(String);

impl PeerUnit {
    /// Longest name systemd accepts.
    pub const MAX_LEN: usize = 255;

    /// Reads a unit name; anything else is `None`.
    pub fn parse(name: &str) -> Option<Self> {
        let stem = name.strip_suffix(".service")?;
        let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b":-_.\\@".contains(&byte);
        let starts_well = !stem.starts_with(['.', '@']);
        (!stem.is_empty()
            && starts_well
            && name.len() <= Self::MAX_LEN
            && name.bytes().all(allowed))
        .then(|| Self(name.to_owned()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PeerUnit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// What [`UnitCgroups::control_group`] gives, once awaited.
pub type ControlGroup<'a> = Pin<Box<dyn Future<Output = io::Result<String>> + Send + 'a>>;

/// Where the cgroup of a unit is learnt: systemd, and nobody else. The Core asks through
/// [`UnitsHelper`](crate::UnitsHelper), and tells the egress proxy those of its callers.
pub trait UnitCgroups: Send + Sync + 'static {
    /// The `ControlGroup` property of `unit` as systemd states it now, such as
    /// `/system.slice/vilicus-gateway.service`, or an empty text while the unit is not active. Never
    /// derived from the name. It does not block the runtime.
    fn control_group<'a>(&'a self, unit: &'a PeerUnit) -> ControlGroup<'a>;
}

/// Why nobody could say that a client is a process of the unit: a closed set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotVerified {
    /// The kernel gave no pidfd of the peer, whatever its error.
    NoPidfd,
    /// The kernel gave no pid or user of the peer, or a pid that names no process here.
    NoCredentials,
    /// Nobody said the unit's cgroup in time, or what was said is none.
    CgroupUnknown,
    /// The unit is not active.
    UnitNotActive,
    /// The unit's list of processes could not be read.
    CgroupUnreadable,
    /// The peer is no process of the unit.
    OtherUnit,
    /// The process that connected exited before it was verified: its pid may name another by now.
    PeerExited,
    /// The host gave no descriptor or memory: no fault of the client.
    HostShortage,
}

/// [`NotVerified`], with the kernel's error number where one is its cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unverified {
    /// Why.
    pub why: NotVerified,
    /// The kernel's error.
    pub errno: Option<i32>,
}

impl Unverified {
    fn by_kernel(why: NotVerified, error: &io::Error) -> Self {
        let errno = error.raw_os_error();
        let why = if is_shortage(error) {
            NotVerified::HostShortage
        } else {
            why
        };
        Self { why, errno }
    }
}

impl From<NotVerified> for Unverified {
    fn from(why: NotVerified) -> Self {
        Self { why, errno: None }
    }
}

/// Whether `error` says that the host, or the limits of this process, has no descriptor or memory left.
pub fn is_shortage(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM)
    )
}

/// The process of a client as the kernel names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Client {
    /// Its pid.
    pub pid: i32,
    /// Its user.
    pub uid: u32,
}

/// How long the check waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waits {
    /// For the word on a unit's cgroup.
    pub answer: Duration,
    /// After a question that got none, before it is asked again.
    pub again: Duration,
}

/// A question without an answer.
#[derive(Clone, Copy)]
struct Unanswered {
    asked: Instant,
    refused_at: Instant,
    refused: Unverified,
}

/// The unit a socket belongs to, with its cgroup once systemd said it: asked when a first client comes,
/// since a unit has none before it is active, and kept for the life of this value. A restart of the unit
/// leaves it as it is.
///
/// Until there is an answer, nobody is let in. After a question without one, no other is asked for a while, so that
/// a process that connects again and again does not keep the helper, which all units share, busy. The next clients are
/// refused for the same reason meanwhile. Those of a unit that was not active wait for the next question instead: it
/// may have been started since, and the answer was about the process before it. They are checked against the new
/// answer as any other, and wait no longer than [`Waits::answer`] in all.
pub struct ExpectedUnit {
    unit: PeerUnit,
    cgroups: std::sync::Arc<dyn UnitCgroups>,
    root: PathBuf,
    procs: OnceCell<PathBuf>,
    /// The last question without an answer, by the moment it was asked and that of the refusal.
    unanswered: Mutex<Option<Unanswered>>,
}

impl ExpectedUnit {
    /// `unit`, whose cgroup `cgroups` tells, under `root`, where the control groups are mounted:
    /// [`CGROUP_ROOT`] on a host.
    pub fn new(unit: PeerUnit, cgroups: std::sync::Arc<dyn UnitCgroups>, root: PathBuf) -> Self {
        Self {
            unit,
            cgroups,
            root,
            procs: OnceCell::new(),
            unanswered: Mutex::new(None),
        }
    }

    /// The unit.
    pub fn unit(&self) -> &PeerUnit {
        &self.unit
    }

    /// The unit's list of processes, at the path pinned by the first call that got one.
    async fn procs(&self, waits: &Waits) -> Result<&Path, Unverified> {
        let unknown = Unverified::from(NotVerified::CgroupUnknown);
        let came = Instant::now();
        let ask = async || {
            if let Some(last) = self.recently_unanswered(waits.again) {
                if last.asked >= came || last.refused.why != NotVerified::UnitNotActive {
                    return Err(last.refused);
                }
                sleep(waits.again.saturating_sub(last.refused_at.elapsed())).await;
            }
            let asked = Instant::now();
            let answer = timeout(waits.answer, self.cgroups.control_group(&self.unit)).await;
            let procs = match answer {
                Ok(Ok(path)) => procs_file(&self.root, &path).map_err(Unverified::from),
                Ok(Err(error)) => Err(Unverified::by_kernel(NotVerified::CgroupUnknown, &error)),
                Err(_) => Err(unknown),
            };
            if let Err(refused) = procs {
                *self.unanswered() = Some(Unanswered {
                    asked,
                    refused_at: Instant::now(),
                    refused,
                });
            }
            procs
        };
        // The bound covers the wait for another client's question too.
        timeout(waits.answer, self.procs.get_or_try_init(ask))
            .await
            .unwrap_or(Err(unknown))
            .map(PathBuf::as_path)
    }

    fn unanswered(&self) -> std::sync::MutexGuard<'_, Option<Unanswered>> {
        self.unanswered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn recently_unanswered(&self, within: Duration) -> Option<Unanswered> {
        (*self.unanswered()).filter(|last| last.refused_at.elapsed() < within)
    }

    /// Whether `evidence` is of a process of the unit that still runs: the last two steps of the check,
    /// in their order.
    pub async fn verify(&self, evidence: &Evidence, waits: &Waits) -> Result<(), Unverified> {
        let procs = self.procs(waits).await?;
        if !is_listed(procs, evidence.client.pid)
            .map_err(|error| Unverified::by_kernel(NotVerified::CgroupUnreadable, &error))?
        {
            // The kernel takes a process that exits off the list: one of the unit that crashed is no
            // intruder.
            return Err(evidence
                .still_runs()
                .err()
                .unwrap_or(NotVerified::OtherUnit)
                .into());
        }
        Ok(evidence.still_runs()?)
    }
}

/// `cgroup.procs` of the cgroup systemd named `path`, under `root`. The root group is no unit's.
fn procs_file(root: &Path, path: &str) -> Result<PathBuf, NotVerified> {
    if path.is_empty() {
        return Err(NotVerified::UnitNotActive);
    }
    let relative = Path::new(path.strip_prefix('/').ok_or(NotVerified::CgroupUnknown)?);
    let is_plain = |part| matches!(part, Component::Normal(_));
    if relative.as_os_str().is_empty() || !relative.components().all(is_plain) {
        return Err(NotVerified::CgroupUnknown);
    }
    Ok(root.join(relative).join("cgroup.procs"))
}

/// Whether the kernel lists `pid` in `procs`. It is a read of kernel memory that waits for no disk, so
/// it runs on the runtime.
fn is_listed(procs: &Path, pid: i32) -> io::Result<bool> {
    let mut text = String::new();
    let read = File::open(procs)?
        .take(PROCS_MAX)
        .read_to_string(&mut text)?;
    if read as u64 == PROCS_MAX {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut is_listed = false;
    for line in text.lines() {
        let listed: i32 = line.parse().map_err(|_| io::ErrorKind::InvalidData)?;
        is_listed |= listed == pid;
    }
    Ok(is_listed)
}

/// What the kernel says of the process that connected, taken at accept.
pub struct Evidence {
    /// Its pid and user, for the log.
    pub client: Client,
    /// Its end, to watch for as long as it is served.
    pub end: ProcessEnd,
}

impl Evidence {
    /// The first step of the check. Without a pidfd there is no evidence: the pid alone may name another
    /// process by now, and the user alone another unit's.
    pub fn of(stream: &UnixStream) -> Result<Self, Unverified> {
        let no_pidfd = |error| Unverified::by_kernel(NotVerified::NoPidfd, &error);
        let pidfd = pidfd::of_peer(stream).map_err(no_pidfd)?;
        let client = client(stream)?;
        let end = ProcessEnd::watch(pidfd).map_err(no_pidfd)?;
        Ok(Self { client, end })
    }

    /// Refuses a process that exited, and one nothing can be said of, which is not known to run.
    fn still_runs(&self) -> Result<(), NotVerified> {
        match self.end.has_come() {
            Ok(false) => Ok(()),
            Ok(true) | Err(_) => Err(NotVerified::PeerExited),
        }
    }
}

/// The pid and the user of the process that connected (`SO_PEERCRED`). A pid of 0 is that of a process
/// this pid namespace does not see; the kernel lists every such process as 0, so it is refused.
pub fn client(stream: &UnixStream) -> Result<Client, NotVerified> {
    let credentials = stream.peer_cred().map_err(|_| NotVerified::NoCredentials)?;
    let uid = credentials.uid();
    match credentials.pid() {
        Some(pid) if pid > 0 => Ok(Client { pid, uid }),
        _ => Err(NotVerified::NoCredentials),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_unit_name_never_leads_out_of_its_directory() {
        let longest = format!("{}.service", "a".repeat(PeerUnit::MAX_LEN - 8));
        for name in [
            "vilicus-gateway.service",
            "vilicus-ai@assistant-0190-local.service",
            r"vilicus-plugin@a\x2db.service",
            &longest,
        ] {
            assert_eq!(PeerUnit::parse(name).expect(name).as_str(), name);
        }
        for name in [
            "",
            ".service",
            "..service",
            "../x.service",
            "a/b.service",
            "vilicus-gateway",
            "vilicus-gateway.socket",
            "@x.service",
            "a b.service",
            "a\n.service",
            "\u{e9}.service",
            &format!("a{longest}"),
        ] {
            assert_eq!(PeerUnit::parse(name), None, "{name}");
        }
    }

    #[test]
    fn only_a_whole_cgroup_path_is_taken_from_systemd() {
        let root = Path::new("/cgroups");
        assert_eq!(
            procs_file(root, r"/system.slice/system-a\x2db.slice/a-b@c.service"),
            Ok(PathBuf::from(
                r"/cgroups/system.slice/system-a\x2db.slice/a-b@c.service/cgroup.procs"
            ))
        );
        assert_eq!(procs_file(root, ""), Err(NotVerified::UnitNotActive));
        for path in ["/", "//", "a.service", "/../a", "/a/../b", "/./a", "//a"] {
            assert_eq!(
                procs_file(root, path),
                Err(NotVerified::CgroupUnknown),
                "{path}"
            );
        }
    }
}

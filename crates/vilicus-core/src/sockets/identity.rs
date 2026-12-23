//! Which systemd unit a client of a peer socket is a process of (AD-24, D125).
//!
//! The order of the steps is the check. At accept, the kernel gives the pidfd and the pid of the
//! process that connected. The pid must then be listed in the unit's own cgroup, at the path systemd
//! gives for the unit. Only then is the pidfd asked whether its process still runs: if it does, its
//! pid was not free to be reused while the list was read, so the process listed is the one that
//! connected. Asked before, a process of another unit could exit in between and leave its pid to one of
//! the expected unit.
//!
//! The Core reads nothing under `/proc/<pid>`, which its sandbox hides, and never judges by the last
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
use tokio::time::timeout;

use super::Limits;
use super::refusal::{Client, Refusal, Refused};
use crate::pidfd::{self, ProcessEnd};

/// Where the control groups are mounted.
pub(super) const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// The most the Core reads of a unit's list of processes: far more than a unit's `TasksMax=` allows.
const PROCS_MAX: u64 = 64 * 1024;

/// The name of the service unit a peer socket belongs to, such as `vilicus-gateway.service` or
/// `vilicus-plugin@tasks.service`. It names a directory, so it is held to the characters of a systemd
/// unit name, among which is no slash.
///
/// ```
/// use vilicus_core::sockets::PeerUnit;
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

/// Where the Core learns the cgroup of a unit: systemd, and nobody else. The product asks through
/// [`UnitsHelper`](super::UnitsHelper).
pub trait UnitCgroups: Send + Sync + 'static {
    /// The `ControlGroup` property of `unit` as systemd states it now, such as
    /// `/system.slice/vilicus-gateway.service`, or an empty text while the unit is not active. Never
    /// derived from the name. It does not block the runtime.
    fn control_group<'a>(&'a self, unit: &'a PeerUnit) -> ControlGroup<'a>;
}

/// The unit a socket belongs to, with its cgroup once systemd said it: asked when a first client comes,
/// since a unit has none before it is active, and kept for the life of the Core. A restart of the unit
/// leaves it as it is.
///
/// Until there is an answer, nobody is let in. After a question without one, the next clients are refused
/// for the same reason and without a question for a while, so that a process that connects again and
/// again does not keep the helper, which all units share, busy.
pub(super) struct ExpectedUnit {
    unit: PeerUnit,
    cgroups: std::sync::Arc<dyn UnitCgroups>,
    root: PathBuf,
    procs: OnceCell<PathBuf>,
    /// The last question without an answer.
    unanswered: Mutex<Option<(Instant, Refused)>>,
}

impl ExpectedUnit {
    pub(super) fn new(
        unit: PeerUnit,
        cgroups: std::sync::Arc<dyn UnitCgroups>,
        root: PathBuf,
    ) -> Self {
        Self {
            unit,
            cgroups,
            root,
            procs: OnceCell::new(),
            unanswered: Mutex::new(None),
        }
    }

    pub(super) fn unit(&self) -> &PeerUnit {
        &self.unit
    }

    /// The unit's list of processes, at the path pinned by the first call that got one.
    async fn procs(&self, limits: &Limits) -> Result<&Path, Refused> {
        let unknown = Refused::from(Refusal::CgroupUnknown);
        let ask = async || {
            if let Some(refused) = self.recently_unanswered(limits.cgroup_again) {
                return Err(refused);
            }
            let answer = timeout(limits.cgroup, self.cgroups.control_group(&self.unit)).await;
            let procs = match answer {
                Ok(Ok(path)) => procs_file(&self.root, &path).map_err(Refused::from),
                Ok(Err(error)) => Err(Refused::by_kernel(Refusal::CgroupUnknown, &error)),
                Err(_) => Err(unknown),
            };
            if let Err(refused) = procs {
                *self.unanswered() = Some((Instant::now(), refused));
            }
            procs
        };
        // The bound covers the wait for another client's question too.
        timeout(limits.cgroup, self.procs.get_or_try_init(ask))
            .await
            .unwrap_or(Err(unknown))
            .map(PathBuf::as_path)
    }

    fn unanswered(&self) -> std::sync::MutexGuard<'_, Option<(Instant, Refused)>> {
        self.unanswered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn recently_unanswered(&self, within: Duration) -> Option<Refused> {
        let (when, refused) = (*self.unanswered())?;
        (when.elapsed() < within).then_some(refused)
    }

    /// Whether `evidence` is of a process of the unit that still runs: the last two steps of the check,
    /// in their order.
    pub(super) async fn verify(&self, evidence: &Evidence, limits: &Limits) -> Result<(), Refused> {
        let procs = self.procs(limits).await?;
        if !is_listed(procs, evidence.client.pid)
            .map_err(|error| Refused::by_kernel(Refusal::CgroupUnreadable, &error))?
        {
            // The kernel takes a process that exits off the list: one of the unit that crashed is no
            // intruder.
            return Err(evidence
                .still_runs()
                .err()
                .unwrap_or(Refusal::OtherUnit)
                .into());
        }
        Ok(evidence.still_runs()?)
    }
}

/// `cgroup.procs` of the cgroup systemd named `path`, under `root`. The root group is no unit's.
fn procs_file(root: &Path, path: &str) -> Result<PathBuf, Refusal> {
    if path.is_empty() {
        return Err(Refusal::UnitNotActive);
    }
    let relative = Path::new(path.strip_prefix('/').ok_or(Refusal::CgroupUnknown)?);
    let is_plain = |part| matches!(part, Component::Normal(_));
    if relative.as_os_str().is_empty() || !relative.components().all(is_plain) {
        return Err(Refusal::CgroupUnknown);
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
pub(super) struct Evidence {
    pub(super) client: Client,
    pub(super) end: ProcessEnd,
}

impl Evidence {
    /// The first step of the check. Without a pidfd there is no evidence: the pid alone may name another
    /// process by now, and the user alone another unit's.
    pub(super) fn of(stream: &UnixStream) -> Result<Self, Refused> {
        let no_pidfd = |error| Refused::by_kernel(Refusal::NoPidfd, &error);
        let pidfd = pidfd::of_peer(stream).map_err(no_pidfd)?;
        let client = client(stream)?;
        let end = ProcessEnd::watch(pidfd).map_err(no_pidfd)?;
        Ok(Self { client, end })
    }

    /// Refuses a process that exited, and one nothing can be said of, which is not known to run.
    fn still_runs(&self) -> Result<(), Refusal> {
        match self.end.has_come() {
            Ok(false) => Ok(()),
            Ok(true) | Err(_) => Err(Refusal::PeerExited),
        }
    }
}

/// The pid and the user of the process that connected (`SO_PEERCRED`). A pid of 0 is that of a process
/// the Core's pid namespace does not see; the kernel lists every such process as 0, so it is refused.
pub(super) fn client(stream: &UnixStream) -> Result<Client, Refusal> {
    let credentials = stream.peer_cred().map_err(|_| Refusal::NoCredentials)?;
    let uid = credentials.uid();
    match credentials.pid() {
        Some(pid) if pid > 0 => Ok(Client { pid, uid }),
        _ => Err(Refusal::NoCredentials),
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
        assert_eq!(procs_file(root, ""), Err(Refusal::UnitNotActive));
        for path in ["/", "//", "a.service", "/../a", "/a/../b", "/./a", "//a"] {
            assert_eq!(
                procs_file(root, path),
                Err(Refusal::CgroupUnknown),
                "{path}"
            );
        }
    }
}

//! The runtime directory of the proxy, and the sockets of its callers in it.
//!
//! systemd makes the directory for the proxy's unit and keeps it over a restart, so that a caller which
//! has `data/` mounted finds the sockets of the next proxy there. In it:
//!
//! - `control.sock`, for the Core;
//! - `data/`, mode 0711: a socket for each caller, named after its unit. Whoever may enter `/run/vilicus`
//!   can connect to any of them, and is refused unless it is a process of that unit;
//! - `new`, a socket being made.
//!
//! A socket is made under a short name and moved to its own, since the address of a socket is shorter
//! than a unit's name may be.

use std::collections::HashMap;
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::net::UnixListener;
use tokio::task::JoinHandle;
use vilicus_peer::identity::{ControlGroup, UnitCgroups};
use vilicus_peer::thread::SocketThread;
use vilicus_peer::{ExpectedUnit, PeerUnit};

use crate::proxy::Proxy;
use crate::rules::{Caller, Rules};

/// The modes of the sockets and of `data/`: a caller runs under another user than the proxy.
const SOCKET: u32 = 0o666;
const DATA: u32 = 0o711;
const WRITABLE_BY_OTHERS: u32 = 0o022;

/// The runtime directory.
pub(crate) struct Directory(PathBuf);

impl Directory {
    /// Takes `path`, and clears `data/` of the sockets of the last proxy, which nobody answers.
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let found = fs::symlink_metadata(path)?;
        if !found.is_dir() || found.mode() & WRITABLE_BY_OTHERS != 0 {
            let error = "the runtime directory is not one its owner alone may change";
            return Err(io::Error::other(error));
        }
        let data = path.join("data");
        match DirBuilder::new().mode(DATA).create(&data) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
            _ => {}
        }
        // Whatever the umask took off.
        fs::set_permissions(&data, Permissions::from_mode(DATA))?;
        for left in fs::read_dir(&data)? {
            fs::remove_file(left?.path())?;
        }
        Ok(Self(path.to_owned()))
    }

    pub(crate) fn control(&self) -> io::Result<UnixListener> {
        self.listen(&self.0.join("control.sock"))
    }

    fn data(&self, unit: &PeerUnit) -> PathBuf {
        let name = unit.as_str();
        let name = name.strip_suffix(".service").unwrap_or(name);
        self.0.join("data").join(format!("{name}.sock"))
    }

    fn listen(&self, path: &Path) -> io::Result<UnixListener> {
        let new = self.0.join("new");
        match fs::remove_file(&new) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let listener = StdUnixListener::bind(&new)?;
        fs::set_permissions(&new, Permissions::from_mode(SOCKET))?;
        fs::rename(&new, path)?;
        listener.set_nonblocking(true)?;
        UnixListener::from_std(listener)
    }
}

/// The cgroup of a caller's unit, as the Core gave it with the rules.
struct Told(String);

impl UnitCgroups for Told {
    fn control_group<'a>(&'a self, _: &'a PeerUnit) -> ControlGroup<'a> {
        Box::pin(async { Ok(self.0.clone()) })
    }
}

/// The socket of a caller, served until this is dropped.
struct Serving {
    control_group: Option<String>,
    accepting: JoinHandle<()>,
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

/// The callers' sockets.
pub(crate) struct Callers {
    proxy: Arc<Proxy>,
    directory: Directory,
    /// Tells the cgroup of the Core's unit.
    helper: Arc<dyn UnitCgroups>,
    cgroup_root: PathBuf,
    serving: HashMap<PeerUnit, Serving>,
}

impl Callers {
    pub(crate) fn new(
        proxy: Arc<Proxy>,
        directory: Directory,
        helper: Arc<dyn UnitCgroups>,
        cgroup_root: PathBuf,
    ) -> Self {
        Self {
            proxy,
            directory,
            helper,
            cgroup_root,
            serving: HashMap::new(),
        }
    }

    /// Puts `rules` in force: a socket for each of their callers and for nobody else. After an error the
    /// last ones stand.
    pub(crate) fn set(&mut self, rules: Rules) -> io::Result<()> {
        let is_served = |caller: &&Caller| {
            self.serving.get(&caller.unit).is_some_and(|serving| {
                serving.control_group == caller.control_group && !serving.accepting.is_finished()
            })
        };
        let mut made = Vec::new();
        for caller in rules.callers.iter().filter(|caller| !is_served(caller)) {
            let thread = SocketThread::start()?;
            let listener = self.directory.listen(&self.directory.data(&caller.unit))?;
            made.push((caller.clone(), listener, thread));
        }
        let gone: Vec<_> = self
            .serving
            .keys()
            .filter(|unit| rules.caller(unit).is_none())
            .cloned()
            .collect();
        for unit in gone {
            self.serving.remove(&unit);
            // Nobody answers there any more, whether it goes or not.
            let _ = fs::remove_file(self.directory.data(&unit));
        }
        self.proxy.set_rules(rules);
        for (caller, listener, thread) in made {
            let cgroups = match &caller.control_group {
                Some(path) => Arc::new(Told(path.clone())),
                None => Arc::clone(&self.helper),
            };
            let expected =
                ExpectedUnit::new(caller.unit.clone(), cgroups, self.cgroup_root.clone());
            let serve = Arc::clone(&self.proxy).serve(expected, listener, thread);
            let serving = Serving {
                control_group: caller.control_group,
                accepting: tokio::spawn(serve),
            };
            self.serving.insert(caller.unit, serving);
        }
        Ok(())
    }

    /// Whether every caller's socket is served.
    pub(crate) fn are_served(&self) -> bool {
        let mut serving = self.serving.values();
        serving.all(|serving| !serving.accepting.is_finished())
    }
}

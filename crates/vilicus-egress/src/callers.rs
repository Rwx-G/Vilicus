//! The runtime directory of the proxy, and the sockets of its callers in it.
//!
//! systemd makes the directory for the proxy's unit and keeps it over a restart, so that a caller which
//! has `data/` mounted finds the sockets of the next proxy there. In it:
//!
//! - `control.sock`, for the Core;
//! - `data/`, a socket for each caller, named after its unit;
//! - `new`, a socket being made.
//!
//! All of it is open to the group of the proxy, which the units of the callers have: nobody else can
//! connect, so nobody else can keep a socket waiting (`vilicus_peer::thread`). Who may use which socket is
//! not said by a mode: the proxy serves each to the processes of one unit.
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
use std::time::{Duration, Instant};

use tokio::net::UnixListener;
use tokio::task::JoinHandle;
use vilicus_peer::identity::{ControlGroup, UnitCgroups};
use vilicus_peer::thread::SocketThread;
use vilicus_peer::{ExpectedUnit, PeerUnit};
use vilicus_proto::egress::EgressRefusal;

use crate::proxy::Proxy;
use crate::rules::{Caller, Rules};

/// The modes of the sockets and of `data/`, whose group is the proxy's. No caller lists the others.
const SOCKET: u32 = 0o660;
const DATA: u32 = 0o710;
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

/// How long the thread of a socket may do one thing before nobody counts as served there: longer than any
/// read or honest close. `[ASSUMPTION]`, the time after which the Core tells the same of its own sockets.
const STUCK: Duration = Duration::from_secs(5);

/// The socket of a caller, served until this is dropped.
struct Serving {
    control_group: Option<String>,
    /// Reads and closes its clients. One of them can make it wait ([`vilicus_peer::thread`]).
    thread: Arc<SocketThread>,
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
            let serve = Arc::clone(&self.proxy).serve(expected, listener, Arc::clone(&thread));
            let serving = Serving {
                control_group: caller.control_group,
                thread,
                accepting: tokio::spawn(serve),
            };
            self.serving.insert(caller.unit, serving);
        }
        Ok(())
    }

    /// Whom the proxy refused since this was last asked.
    pub(crate) fn take_refusals(&self) -> Vec<EgressRefusal> {
        self.proxy.take_refusals()
    }

    /// Whether every caller's socket is accepted on. New rules serve one that is not again.
    pub(crate) fn are_served(&self) -> bool {
        let mut serving = self.serving.values();
        serving.all(|serving| !serving.accepting.is_finished())
    }

    /// The callers that nobody serves at `now`, because a client keeps the thread of their socket waiting.
    pub(crate) fn stuck(&self, now: Instant) -> impl Iterator<Item = &PeerUnit> {
        let is_stuck = move |began: Instant| now.duration_since(began) >= STUCK;
        self.serving
            .iter()
            .filter(move |(_, serving)| serving.thread.behind_since().is_some_and(is_stuck))
            .map(|(unit, _)| unit)
    }
}

#[cfg(test)]
mod tests {
    use tokio::runtime::{Builder, Runtime};
    use vilicus_peer::thread::ClosedThere;
    use vilicus_proto::egress::{EgressCaller, EgressRules};

    use super::*;
    use crate::dial::Direct;
    use crate::dns::DnsClient;
    use crate::household::{Household, KernelTables};
    use crate::proxy::Limits;

    const PLUGIN: &str = "vilicus-plugin@a.service";

    /// A directory of its own, removed at the end.
    struct Made(PathBuf);

    impl Made {
        fn new(name: &str) -> Self {
            let name = format!("vilicus-callers-{name}-{}", std::process::id());
            let path = std::env::temp_dir().join(name);
            DirBuilder::new().mode(0o755).create(&path).expect("made");
            Self(path)
        }
    }

    impl Drop for Made {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn rules(control_group: Option<&str>) -> Rules {
        let callers = control_group.map(|path| EgressCaller {
            unit: PLUGIN.to_owned(),
            control_group: Some(path.to_owned()),
            allow: vec![],
            private: vec![],
        });
        let given = EgressRules {
            callers: callers.into_iter().collect(),
            ..EgressRules::default()
        };
        Rules::check(&given).expect("rules")
    }

    fn callers(directory: &Path) -> Callers {
        let limits = Limits::EGRESS;
        let resolver = Arc::new(DnsClient::of_host());
        let household = Household::new(KernelTables::of_host(), resolver.clone(), limits.lookup);
        let proxy = Proxy::new(resolver, Arc::new(Direct), household, limits);
        let directory = Directory::open(directory).expect("a directory");
        let helper = Arc::new(Told(String::new()));
        Callers::new(Arc::new(proxy), directory, helper, "/nowhere".into())
    }

    fn runtime() -> Runtime {
        let mut builder = Builder::new_current_thread();
        builder.enable_all().build().expect("a runtime")
    }

    fn inode(path: &Path) -> u64 {
        fs::symlink_metadata(path).expect("a socket").ino()
    }

    #[test]
    fn a_directory_others_can_change_is_refused() {
        let made = Made::new("modes");
        for (mode, is_taken) in [(0o755, true), (0o775, false), (0o757, false), (0o700, true)] {
            fs::set_permissions(&made.0, Permissions::from_mode(mode)).expect("a mode");
            assert_eq!(Directory::open(&made.0).is_ok(), is_taken, "{mode:o}");
        }
        let link = made.0.join("link");
        std::os::unix::fs::symlink(&made.0, &link).expect("a link");
        assert!(Directory::open(&link).is_err());
    }

    /// The directory outlives the proxy (`RuntimeDirectoryPreserve=yes`).
    #[test]
    fn what_an_earlier_proxy_left_is_removed_and_nobody_lists_the_callers() {
        let made = Made::new("left");
        Directory::open(&made.0).expect("a directory");
        let left = made.0.join("data/vilicus-plugin@gone.sock");
        drop(StdUnixListener::bind(&left).expect("bound"));
        Directory::open(&made.0).expect("a directory");
        assert!(!left.exists());
        let data = fs::metadata(made.0.join("data")).expect("a directory");
        assert_eq!(data.mode() & 0o777, DATA);
    }

    /// The cgroup of an instance says who may connect: another one makes another socket.
    #[test]
    fn a_caller_is_served_as_its_last_rules_say_and_not_after() {
        let runtime = runtime();
        let _entered = runtime.enter();
        let made = Made::new("served");
        let mut callers = callers(&made.0);
        let socket = made.0.join("data/vilicus-plugin@a.sock");
        callers
            .set(rules(Some("/system.slice/one/vilicus-plugin@a.service")))
            .expect("set");
        let first = inode(&socket);
        for path in [&socket, &made.0.join("data")] {
            let mode = fs::metadata(path).expect("made").mode();
            assert_eq!(mode & 0o007, 0, "{path:?} is closed to other users");
        }
        callers
            .set(rules(Some("/system.slice/one/vilicus-plugin@a.service")))
            .expect("set");
        assert_eq!(inode(&socket), first, "the same rules leave it");
        callers
            .set(rules(Some("/system.slice/two/vilicus-plugin@a.service")))
            .expect("set");
        assert_ne!(inode(&socket), first);
        callers.set(rules(None)).expect("set");
        assert!(!socket.exists());
    }

    /// Closes when it is told to.
    struct Waits(std::sync::mpsc::Receiver<()>);

    impl Drop for Waits {
        fn drop(&mut self) {
            let _ = self.0.recv();
        }
    }

    #[test]
    fn a_socket_whose_thread_waits_is_told_and_only_for_that_time() {
        let runtime = runtime();
        let _entered = runtime.enter();
        let made = Made::new("stuck");
        let mut callers = callers(&made.0);
        callers
            .set(rules(Some("/system.slice/one/vilicus-plugin@a.service")))
            .expect("set");
        let stuck = |now| callers.stuck(now).map(PeerUnit::as_str).collect::<Vec<_>>();
        let later = Instant::now() + 2 * STUCK;
        assert!(stuck(later).is_empty(), "nothing to do is no wait");
        let thread = &callers.serving.values().next().expect("one").thread;
        let (go_on, waits) = std::sync::mpsc::channel();
        drop(ClosedThere::new(Waits(waits), Arc::clone(thread)));
        while thread.behind_since().is_none() {
            std::thread::yield_now();
        }
        assert!(stuck(Instant::now()).is_empty(), "not for long");
        assert_eq!(stuck(Instant::now() + STUCK), [PLUGIN]);
        drop(go_on);
        while thread.behind_since().is_some() {
            std::thread::yield_now();
        }
        assert!(stuck(Instant::now() + STUCK).is_empty());
    }

    #[test]
    fn a_socket_served_no_more_is_told_and_served_again_with_the_next_rules() {
        let runtime = runtime();
        let _entered = runtime.enter();
        let made = Made::new("ended");
        let mut callers = callers(&made.0);
        callers
            .set(rules(Some("/system.slice/one/vilicus-plugin@a.service")))
            .expect("set");
        assert!(callers.are_served());
        for serving in callers.serving.values_mut() {
            serving.accepting.abort();
            let _ = runtime.block_on(&mut serving.accepting);
        }
        assert!(!callers.are_served());
        callers
            .set(rules(Some("/system.slice/one/vilicus-plugin@a.service")))
            .expect("set");
        assert!(callers.are_served());
    }
}

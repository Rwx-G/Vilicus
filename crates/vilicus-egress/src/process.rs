//! The proxy's process.

use std::fmt;
use std::io;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use sd_notify::NotifyState;
use tokio::runtime::Builder;
use vilicus_peer::identity::CGROUP_ROOT;
use vilicus_peer::thread::SocketThread;
use vilicus_peer::{UnitCgroups, UnitsHelper};

use crate::callers::{Callers, Directory};
use crate::control::Control;
use crate::dial::Direct;
use crate::dns::DnsClient;
use crate::household::{Household, KernelTables};
use crate::log;
use crate::proxy::{Limits, Proxy};

/// `RuntimeDirectory=vilicus/egress` of its unit.
const RUNTIME_DIRECTORY: &str = "/run/vilicus/egress";

/// Where the units helper answers the proxy, on the Core's cgroup only (D168).
const HELPER_SOCKET: &str = "/run/vilicus/units/egress.sock";

/// The user of the units helper.
const ROOT: u32 = 0;

/// Threads of the runtime: the proxy waits for sockets, and computes next to nothing.
const WORKERS: usize = 2;

/// Why the proxy ended.
struct Failed(&'static str, io::Error);

impl fmt::Display for Failed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.0, self.1)
    }
}

/// Runs the egress proxy role until it is stopped. It returns only when it cannot work: it could not start,
/// or its control socket is served no more, and systemd starts it again. SIGTERM ends it at once: it keeps
/// nothing.
pub fn run() -> ExitCode {
    let Err(failed) = serve();
    log::line(format_args!("ended: {failed}"));
    ExitCode::FAILURE
}

fn serve() -> Result<std::convert::Infallible, Failed> {
    vilicus_peer::check_kernel().map_err(|error| {
        let why = "the kernel gives no pidfd of a socket's peer, which Linux does since 6.5";
        Failed(why, error)
    })?;
    let runtime = Builder::new_multi_thread()
        .worker_threads(WORKERS)
        .enable_all()
        .build()
        .map_err(|error| Failed("the runtime", error))?;
    let _entered = runtime.enter();
    let in_directory = |error| Failed(RUNTIME_DIRECTORY, error);
    let directory = Directory::open(Path::new(RUNTIME_DIRECTORY)).map_err(in_directory)?;
    let listener = directory.control().map_err(in_directory)?;
    let thread = SocketThread::start().map_err(|error| Failed("a thread", error))?;

    let limits = Limits::EGRESS;
    let resolver = Arc::new(DnsClient::of_host());
    let household = Household::new(KernelTables::of_host(), resolver.clone(), limits.lookup);
    let proxy = Proxy::new(resolver, Arc::new(Direct), household, limits);
    let helper: Arc<dyn UnitCgroups> =
        Arc::new(UnitsHelper::at(HELPER_SOCKET.into(), ROOT, |line| {
            log::line(format_args!("{line}"));
        }));
    let root = Path::new(CGROUP_ROOT);
    let callers = Callers::new(Arc::new(proxy), directory, helper.clone(), root.into());
    let control = Control::new(callers, helper, root.into(), limits.waits())
        .ok_or_else(|| Failed("the Core's unit", io::ErrorKind::InvalidInput.into()))?;
    let serving = runtime.spawn(Arc::new(control).serve(listener, thread));
    log::line(format_args!(
        "ready: nobody goes out until the Core gives the rules"
    ));
    if let Err(error) = sd_notify::notify(&[NotifyState::Ready]) {
        log::line(format_args!(
            "systemd was not told that the proxy is ready: {error}"
        ));
    }
    let ended = runtime.block_on(serving);
    let error = ended
        .err()
        .map_or(io::ErrorKind::BrokenPipe.into(), io::Error::other);
    Err(Failed("the control socket", error))
}

//! The writer's process.
//!
//! The key memory comes first, while there is one thread: the audit key is read into the locked pool, the
//! keys of the log are derived from it, and it is dropped. SIGTERM wipes every key but that of the chain,
//! under which the last entries of the Core are still recorded; an open file needs no key text again. One that
//! is not open yet stays closed, as it was.
//!
//! Without a key or a log the process still runs, and says so to the Core and to root: a unit that fails
//! again and again would say less.

use std::fmt;
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sd_notify::NotifyState;
use tokio::runtime::Builder;
use vilicus_peer::identity::CGROUP_ROOT;
use vilicus_peer::{UnitsHelper, Waits};

use crate::log;
use crate::race::Stop;
use crate::sockets::{LAST_ENTRIES, Sockets, Writer};
use crate::store::{Keys, Store, is_of_a_stop};

/// `RuntimeDirectory=vilicus/audit` of its unit.
const RUNTIME_DIRECTORY: &str = "/run/vilicus/audit";

/// Where the log is: a directory of the writer's user alone.
const DATA_DIRECTORY: &str = "/var/lib/vilicus/audit";

/// Where the units helper answers the writer, on the Core's cgroup only (D171).
const HELPER_SOCKET: &str = "/run/vilicus/units/audit.sock";

/// The audit key, as systemd hands it to the writer's unit: written out, since no source of Vilicus reads the
/// environment.
const AUDIT_KEY: &str = "/run/credentials/vilicus-audit.service/vilicus.audit-key";

/// The user of the units helper, and the one the administration socket serves.
const ROOT: u32 = 0;

/// Threads of the runtime: the writer waits for sockets, and computes next to nothing.
const WORKERS: usize = 2;

/// Threads that wait for the disk: one writes an entry while the other checks the chain.
const WRITERS: usize = 2;

/// Waits for the units helper: longer than it takes at most, and a pause after a question without an
/// answer. `[ASSUMPTION]`, those of the egress proxy.
const WAITS: Waits = Waits {
    answer: Duration::from_secs(5),
    again: Duration::from_secs(1),
};

/// Why the writer did not run.
struct Failed(&'static str, String);

impl fmt::Display for Failed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.0, self.1)
    }
}

fn failed<E: fmt::Display>(what: &'static str) -> impl Fn(E) -> Failed {
    move |error| Failed(what, error.to_string())
}

/// Runs the audit writer role until SIGTERM. A failure means that it could not start: systemd starts it
/// again.
pub fn run() -> ExitCode {
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(failed) => {
            log::line(format_args!("not started: {failed}"));
            ExitCode::FAILURE
        }
    }
}

fn serve() -> Result<(), Failed> {
    let stop = Stop::default();
    let at_sigterm = stop.clone();
    vilicus_crypto::start_key_memory(move || at_sigterm.begin(), || false)
        .map_err(failed("the key memory"))?;
    vilicus_peer::check_kernel().map_err(failed(
        "the kernel gives no pidfd of a socket's peer, which Linux does since 6.5",
    ))?;
    let keys = keys();
    vilicus_storage::initialise().map_err(failed("SQLCipher"))?;
    let mut store = Store::new(DATA_DIRECTORY.into(), keys);
    // What came of it is said, and answered to whoever asks.
    let _ = store.open();
    let store = Arc::new(Mutex::new(store));

    let runtime = Builder::new_multi_thread()
        .worker_threads(WORKERS)
        .max_blocking_threads(WRITERS)
        .enable_all()
        .build()
        .map_err(failed("the runtime"))?;
    let _entered = runtime.enter();
    let sockets = Sockets::listen(Path::new(RUNTIME_DIRECTORY)).map_err(failed("the sockets"))?;
    let helper = Arc::new(UnitsHelper::at(HELPER_SOCKET.into(), ROOT, |line| {
        log::line(format_args!("{line}"));
    }));
    let writer = Writer::new(
        Arc::clone(&store),
        helper,
        CGROUP_ROOT.into(),
        WAITS,
        ROOT,
        stop.clone(),
    )
    .ok_or_else(|| Failed("the Core's unit", "no unit name".to_owned()))?;
    let serving = runtime.spawn(Arc::new(writer).serve(sockets, LAST_ENTRIES));
    tell(&NotifyState::Ready);
    runtime.block_on(stop.begun());
    log::line(format_args!("stopping: no new connection is taken"));
    tell(&NotifyState::Stopping);
    let served = runtime.block_on(serving);
    // An entry still being written ends first. A check of the chain that goes on ends without an answer.
    Store::held(&store).close();
    served
        .map_err(failed("the sockets"))?
        .map_err(failed("the sockets"))
}

/// The keys of the log, or `None`, which the operator is told.
fn keys() -> Option<Keys> {
    match Keys::read(Path::new(AUDIT_KEY)) {
        Ok(keys) => Some(keys),
        Err(why) if is_of_a_stop(&why) => {
            log::line(format_args!(
                "the log is not opened: this process is told to stop"
            ));
            None
        }
        Err(why) => {
            log::line(format_args!(
                "nothing is recorded: there is no audit key at {AUDIT_KEY}: {why}. On a new host, vilicus \
                 instance create makes it; then restart this service"
            ));
            None
        }
    }
}

fn tell(state: &NotifyState<'_>) {
    if let Err(error) = sd_notify::notify(std::slice::from_ref(state)) {
        log::line(format_args!("systemd was not told {state:?}: {error}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit_file(name: &str) -> String {
        let units = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/systemd");
        std::fs::read_to_string(units.join(name)).expect("a unit file")
    }

    /// What this process has written out is what its unit gives it.
    #[test]
    fn the_paths_are_those_of_the_unit() {
        let unit = unit_file("vilicus-audit.service");
        let socket = unit_file("vilicus-units-audit.socket");
        let has = |text: &str, line: String| assert!(text.lines().any(|one| one == line), "{line}");
        let runtime = RUNTIME_DIRECTORY.strip_prefix("/run/");
        has(
            &unit,
            format!("RuntimeDirectory={}", runtime.expect("in /run")),
        );
        has(&unit, format!("ReadWritePaths={DATA_DIRECTORY}"));
        let key = AUDIT_KEY.strip_prefix("/run/credentials/vilicus-audit.service/");
        has(
            &unit,
            format!("ImportCredential={}", key.expect("of the unit")),
        );
        has(&socket, format!("ListenStream={HELPER_SOCKET}"));
    }
}

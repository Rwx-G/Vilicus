//! The Core process, from its start to its end (spine AD-2, AD-9, D131, D154; Story 5.1).
//!
//! # Start
//!
//! [`run`] sets the key memory up first ([`vilicus_crypto::start_key_memory`]), before any thread,
//! any file and any secret, and the order matters:
//!
//! - until the process is non-dumpable, a crash could write its memory to a core dump and another
//!   process of the same user could read it, so nothing worth reading exists before;
//! - SIGTERM is blocked in the one thread there is, and every later thread inherits the mask; a
//!   thread made earlier would take the signal and end the process with the keys unwiped, so
//!   `start_key_memory` refuses to run beside one;
//! - the panic hook is in place before the first thread that could panic.
//!
//! Then the kernel is asked for a pidfd of a socket's peer, which Linux has since 6.5: without it the
//! Core could not know who talks to it, and does not start (AD-24).
//!
//! Then the operator's settings are read ([`crate::settings`]), and a file that is refused ends the
//! start. This is the place where the least is exposed to the file and its parser: the process is
//! hardened, a panic of the parser meets the hook, there is one thread, and no key is in memory. So
//! whatever loads a key, the instance key first, comes after.
//!
//! Then the storage library is initialised: when SQLCipher cannot be, the Core does not start, and
//! never reports readiness, since no file could be opened until a restart. Then the runtime and the
//! pool ([`Execution`]), the lock on the runtime directory ([`crate::sockets`]), `core.db` under a key
//! of the instance key ([`crate::core_db`]), without which the Core goes on, a look at `wrappers.db`,
//! the sockets, the watch on the egress proxy ([`crate::egress`]), and the main loop, which reports readiness: what systemd starts after the Core finds
//! them there. A Core that cannot make them does not start, except where its runtime directory does not
//! exist outside its unit, as in a test: it then says so and serves nobody. Under [`UNIT`] a missing
//! directory ends the start. A second Core does not start either, and opens no file of the first: the
//! runtime directory is locked, and so is the data directory, which is all there is where the first does
//! not exist. A start that fails once there are threads ends as an
//! orderly stop does.
//!
//! # The main loop and the watchdog
//!
//! The loop runs on the process's first thread, on that thread's own clock. Every [`TICK`] it stops
//! waiting for the calls of module code that outlived their budget (D151), has the writer of `core.db`
//! look at the durable deadlines, without waiting for it (AD-30), and, when systemd set
//! `WatchdogSec=`, asks the runtime to run an empty task: the keep-alive leaves at the turn that
//! finds the task of the turn before done. So a blocked loop stops the keep-alives, and so does a
//! runtime whose workers are all blocked. One blocked worker does not while another is free, nor
//! does a handler that blocks its writer: the task comes from outside the runtime, which wakes a
//! free worker for it, even when the blocked worker is the one that kept the runtime's timers. On a
//! host with one core the runtime has one worker, and blocking it blocks them all.
//!
//! The keep-alives must outpace the watchdog by far, since a restart locks every partition. With
//! [`WATCHDOG`], the value for the Core's unit, a turn or its task may come 28 seconds late before
//! systemd acts. A shorter `WatchdogSec=` shortens the tick to a tenth of it.
//!
//! # End
//!
//! On SIGTERM the key pool is wiped first, by a thread that waits for nobody (D154), but for the MAC key
//! of the `core.db` rows, which the writer of that file wipes as it closes it. That thread then has the
//! sockets accept nobody and serve no request any more: until that wipe ends, at most [`WIPE_WAIT`]
//! after the signal, a client may still be accepted and served. The loop then
//! tells systemd, and the Core stops ([`Execution`]): no job, opening or action starts any more,
//! queued calls of module code are answered `module_unavailable`, the calls that run end their
//! transactions, whose connections need no key of the pool any more, the files close, and the actions in
//! progress append their audit entries, and those that wait in memory are sent, all within
//! [`CLOSE_BOUND`]. `core.db` then takes the last alerts, saves the uptime and closes. Beside that, in what is left of
//! that time, the remote audit sink is sent where the log ends ([`crate::audit_sink`]). The threads left,
//! its own among them, have [`POOL_BOUND`]. A key operation that overlaps the wipe fails with an error that says so.
//!
//! When every thread that may use a database is joined and no job runs, the process returns from `main`.
//! Otherwise it aborts: the exit handlers of SQLCipher and OpenSSL free memory that such a thread still uses, or that
//! its destructors free once its work is over (`execution/threads.rs`). The abort
//! runs none; SQLite rolls an open transaction back at the next open. The process is not dumpable,
//! so no core is written, and systemd reports the unit as failed, killed by SIGABRT. The key left is wiped
//! before it.
//!
//! What an abort loses of `core.db` depends on its writer. When another thread is the one that did not
//! end, the writer was told to stop and lost nothing. When it is stuck itself, or the runtime could not
//! run the end and never told it, the uptime since its last save is lost, and the alerts it had not
//! stored are in the log only. Its last commit stands.
//!
//! [`STOP_BOUND`] is the longest all this takes, also when every worker of the runtime is blocked:
//! the first thread keeps the time.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::Thread;
use std::time::Duration;

use sd_notify::NotifyState;
use tokio::runtime::{Handle, Runtime};
use tokio::time::Instant;
use vilicus_crypto::{CryptoError, KeyMemoryError, WIPE_WAIT};

use crate::alert::{Alerts, InstanceAdminAlert, Over};
use crate::audit::view::{Reader, Times as ReadTimes};
use crate::audit::watch::{ChainWatch, Times};
use crate::audit::{APPEND_SOCKET, Trail};
use crate::audit_sink::sender::{Pace, Sender, ThroughProxy};
use crate::availability::ModuleStates;
use crate::bootstrap::Bootstrap;
use crate::bootstrap::name::NameSetup;
use crate::boundary::in_module_code;
use crate::clock::HostClocks;
use crate::core_db::{CoreDbUnavailable, CorePaths, check_wrappers};
use crate::egress::{CONTROL_SOCKET, EgressProxy};
use crate::execution::Execution;
use crate::gateway::{self, GatewayService, Setup};
use crate::handlers::Handlers;
use crate::https::Servers;
use crate::instance::CREATE_COMMAND;
use crate::log;
use crate::passkeys::access::Access;
use crate::push::Stage;
use crate::push::server::PushServers;
use crate::settings::{SETTINGS_FILE, Settings, SettingsError};
use crate::sockets::admin::AdminService;
use crate::sockets::admin::health::Parts;
use crate::sockets::{
    Limits, PeerUnit, Peers, RUNTIME_DIRECTORY, SocketError, Sockets, Stop, UnitCgroups,
    units_helper,
};

/// Time between two turns of the main loop.
pub const TICK: Duration = Duration::from_secs(1);

/// The `WatchdogSec=` of the Core's unit (Story 5.4). `[ASSUMPTION]`.
pub const WATCHDOG: Duration = Duration::from_secs(30);

/// The Core's unit, which `packaging/systemd/` ships. The checks of that file against what this module
/// states are its tests.
pub const UNIT: &str = "vilicus-core.service";

/// What `MemoryMax=` of the Core's unit gives the Core beside the memory of its Argon2id derivations
/// ([`vilicus_types::ARGON2ID_MEMORY_BUDGET_KIB`]): the page caches of the files it has open first, 2 MiB
/// for each of the 128 the key pool is planned for, then its threads and their buffers. `[ASSUMPTION]`.
pub const MEMORY_BASELINE: u64 = 512 * 1024 * 1024;

/// What `LimitMEMLOCK=` of the Core's unit gives beside the same memory, for the key pool
/// ([`vilicus_crypto::KEY_POOL_LEN`]), which takes a small part of it. `[ASSUMPTION]`.
pub const LOCKED_BASELINE: u64 = 16 * 1024 * 1024;

/// Beside the pool, the passphrases the CLI sends (Story 5.6), each in a page of its own: one for each
/// request in progress on the administration socket, and one a connection reads before its request has a
/// place.
const _: () = {
    let secrets = Limits::CORE.connections * (Limits::CORE.requests + 1);
    let locked = vilicus_crypto::KEY_POOL_LEN + secrets * 4096;
    assert!(vilicus_crypto::SecretText::MAX_LEN < 4096 && locked as u64 * 4 <= LOCKED_BASELINE);
};

/// Keep-alives that fit in `WatchdogSec=` at least, whatever its value.
const TICKS_PER_WATCHDOG: u32 = 10;

const _: () = assert!(TICK.as_secs() * TICKS_PER_WATCHDOG as u64 <= WATCHDOG.as_secs());

/// How long the end of the process waits for the partitions to close and the actions to end: a call
/// of module code at its budget ([`vilicus_types::HANDLER_TIME_BUDGET`]), then its commit, the last
/// checkpoint and the audit entry.
pub const CLOSE_BOUND: Duration = Duration::from_secs(10);

/// How long the end of the process then waits for the threads left, the jobs of the blocking pool
/// among them.
pub const POOL_BOUND: Duration = Duration::from_secs(5);

/// The longest an orderly end takes after SIGTERM: the wipe of the keys, then the two bounds above.
/// `TimeoutStopSec=` of the Core's unit is longer (Story 5.4).
pub const STOP_BOUND: Duration =
    Duration::from_secs(WIPE_WAIT.as_secs() + CLOSE_BOUND.as_secs() + POOL_BOUND.as_secs());

const _: () = assert!(
    WIPE_WAIT.subsec_nanos() == 0,
    "STOP_BOUND counts whole seconds"
);

const _: () = assert!(CLOSE_BOUND.as_secs() > vilicus_types::HANDLER_TIME_BUDGET.as_secs());

/// Why the Core did not start.
#[derive(Debug)]
#[non_exhaustive]
pub enum StartError {
    /// The key memory could not be protected.
    KeyMemory(KeyMemoryError),
    /// The kernel does not say which process is at the other end of a socket: it is older than 6.5.
    Kernel(io::Error),
    /// The operator's settings file was refused.
    Settings(SettingsError),
    /// SQLite or SQLCipher could not be initialised: no file could be opened.
    Storage(vilicus_storage::Error),
    /// The threads of the runtime did not start.
    Runtime(io::Error),
    /// Another Core runs on the data directory.
    DataInUse(PathBuf),
    /// The sockets could not be made as they must be.
    Sockets(SocketError),
}

impl fmt::Display for StartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyMemory(error) => write!(formatter, "the key memory: {error}"),
            Self::Kernel(error) => write!(
                formatter,
                "the kernel gives no pidfd of a socket's peer, which Linux does since 6.5: {error}"
            ),
            Self::Settings(error) => {
                write!(formatter, "the settings file {SETTINGS_FILE}: {error}")
            }
            Self::Storage(error) => write!(formatter, "the storage library: {error}"),
            Self::Runtime(error) => write!(formatter, "the runtime: {error}"),
            Self::DataInUse(data) => write!(formatter, "{} is another Core's", data.display()),
            Self::Sockets(error) => write!(formatter, "the sockets: {error}"),
        }
    }
}

impl std::error::Error for StartError {}

/// Runs the Core with the modules of `handlers` until SIGTERM. The process must have one thread, and
/// read nothing secret before.
pub fn run(handlers: Handlers) -> Result<(), StartError> {
    let paths = CorePaths::installed();
    let initialise = vilicus_storage::initialise;
    serve(
        handlers,
        paths,
        None,
        initialise,
        |sockets, execution, names| {
            let cgroups = Arc::new(units_helper());
            listen_gateway(sockets, cgroups, names, execution, APPEND_SOCKET.into());
        },
        |_, _, _| {},
    )
}

/// The setup of the instance at `paths`, for its Gateway and for root.
fn setup_of(execution: &Execution, paths: &CorePaths, settings: &Settings) -> NameSetup {
    let bootstrap = Bootstrap::new(
        execution.core_db_opening(),
        execution.trail().clone(),
        paths.data.clone(),
        Arc::new(HostClocks::default()),
    );
    let setup = Setup::telling(settings.certificate_alert_lead_time());
    NameSetup::new(bootstrap, access_of(execution), Arc::new(setup))
}

/// The logins, sessions and step-ups of this Core.
fn access_of(execution: &Execution) -> Access {
    let clocks = Arc::new(HostClocks::default());
    Access::new(
        execution.core_db_opening(),
        execution.trail().clone(),
        Arc::clone(execution.alerts()),
        clocks,
        execution.pool().clone(),
    )
}

/// Makes the Gateway's socket, in the directory `packaging/systemd/vilicus-gateway-directory.service` has systemd
/// make before the Core starts. Without it the Core serves its CLI all the same, says so and alerts the instance
/// admin. What members read of the audit log is asked of the writer that listens on `audit`.
fn listen_gateway(
    sockets: &Sockets,
    cgroups: Arc<dyn UnitCgroups>,
    names: &NameSetup,
    execution: &Execution,
    audit: PathBuf,
) {
    let (trail, alerts) = (execution.trail().clone(), execution.alerts());
    let unit = PeerUnit::parse(gateway::UNIT).expect("the name of a unit");
    let clocks = Arc::new(HostClocks::default());
    let not_started = |error| SocketError::Io {
        path: audit.clone(),
        error,
    };
    let reader = Reader::new(audit.clone(), ReadTimes::CORE).map_err(not_started);
    let listened = reader.and_then(|reader| {
        let service = GatewayService::new(names.clone(), Arc::clone(alerts), trail, clocks, reader);
        sockets.listen_peer(unit, cgroups, Arc::new(service))
    });
    names.setup.has_socket(listened.is_ok());
    tell_listening(listened, alerts);
}

/// Says that the Gateway has no socket, or that this is over.
fn tell_listening(listened: Result<(), SocketError>, alerts: &Alerts) {
    if let Err(error) = listened {
        log::line(format_args!(
            "the Gateway has no socket, and nobody is served over the network: {error}. Once that is settled, \
             restart vilicus.target"
        ));
        alerts.raise(InstanceAdminAlert::GatewaySocketMissing);
    } else {
        alerts.end(Over::GatewaySocketMissing);
    }
}

/// [`run`], with a storage library that cannot be initialised.
#[cfg(feature = "testing")]
pub fn run_without_storage(handlers: Handlers) -> Result<(), StartError> {
    let refused = || Err(vilicus_storage::Error::KeyUnavailable);
    let paths = CorePaths::installed();
    serve(handlers, paths, None, refused, |_, _, _| {}, |_, _, _| {})
}

/// What a release gate makes the Core do wrong, to see systemd restart it (Story 5.1, AC3).
#[cfg(feature = "testing")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hang {
    /// The main loop never comes back.
    MainLoop,
    /// Every worker of the runtime is blocked.
    Workers,
}

/// [`run`], which hangs as `hang` says at its third turn.
#[cfg(feature = "testing")]
pub fn run_until_hang(handlers: Handlers, hang: Hang) -> Result<(), StartError> {
    const NEVER: Duration = Duration::from_secs(24 * 60 * 60);
    serve(
        handlers,
        CorePaths::installed(),
        None,
        vilicus_storage::initialise,
        |_, _, _| {},
        move |turn, execution, _| {
            if turn != 3 {
                return;
            }
            log::line(format_args!("hanging for a release gate: {hang:?}"));
            match hang {
                Hang::MainLoop => std::thread::sleep(NEVER),
                Hang::Workers => {
                    // More tasks than workers, so that each worker takes one.
                    for _ in 0..4 * execution.workers().get() {
                        tokio::spawn(async { std::thread::sleep(NEVER) });
                    }
                }
            }
        },
    )
}

/// [`run`] on the files of `paths`, with the task `work` makes run beside the loop once the Core is
/// ready: what a gate makes it do before it stops it. Its audit entries go to the socket `audit`, or to that of
/// the host.
#[cfg(feature = "testing")]
pub fn run_with<F: Future<Output = ()> + Send + 'static>(
    handlers: Handlers,
    paths: CorePaths,
    audit: Option<PathBuf>,
    work: impl FnOnce(Arc<Execution>) -> F,
) -> Result<(), StartError> {
    let mut work = Some(work);
    serve(
        handlers,
        paths,
        audit,
        vilicus_storage::initialise,
        |_, _, _| {},
        move |_, execution, _| {
            if let Some(work) = work.take() {
                tokio::spawn(work(Arc::clone(execution)));
            }
        },
    )
}

/// [`run_with`], with the Gateway's socket too, whose cgroup `cgroups` tells, of an instance whose setup is done, and
/// with the logins of this Core given to `work`: what the stories that enroll a member and that have an action to
/// confirm call is reached here alone. `work` runs on a thread of its own, which it may block.
#[cfg(feature = "testing")]
pub fn run_with_access<F: Future<Output = ()>>(
    handlers: Handlers,
    paths: CorePaths,
    audit: PathBuf,
    cgroups: Arc<dyn UnitCgroups>,
    work: impl FnOnce(Access) -> F + Send + 'static,
) -> Result<(), StartError> {
    run_with_gateway(handlers, paths, audit, cgroups, true, |host| {
        work(host.access().clone())
    })
}

/// The same, of an instance that has its name and no administrator yet. `work` is what root does at the host.
#[cfg(feature = "testing")]
pub fn run_with_setup<F: Future<Output = ()>>(
    handlers: Handlers,
    paths: CorePaths,
    audit: PathBuf,
    cgroups: Arc<dyn UnitCgroups>,
    work: impl FnOnce(crate::testing::Host) -> F + Send + 'static,
) -> Result<(), StartError> {
    run_with_gateway(handlers, paths, audit, cgroups, false, work)
}

/// What root does at the host of the Core that [`run_with`] runs over `paths` as `execution`. It needs no runtime
/// directory, without which [`run_with_setup`] has no socket and begins no work.
#[cfg(feature = "testing")]
pub fn root_at(execution: &Arc<Execution>, paths: &CorePaths) -> crate::testing::Host {
    let names = setup_of(execution, paths, &Settings::default());
    names.access.household().is_of(execution, &paths.data);
    let (core_db, trail) = (execution.core_db_opening(), execution.trail().clone());
    let service = AdminService::new(core_db, trail, names.clone());
    crate::testing::Host::new(service, names.access, crate::testing::PushServer::default())
}

#[cfg(feature = "testing")]
fn run_with_gateway<F: Future<Output = ()>>(
    handlers: Handlers,
    paths: CorePaths,
    audit: PathBuf,
    cgroups: Arc<dyn UnitCgroups>,
    is_set_up: bool,
    work: impl FnOnce(crate::testing::Host) -> F + Send + 'static,
) -> Result<(), StartError> {
    let (given, taken) = mpsc::channel();
    let mut work = Some(work);
    let writer = audit.clone();
    serve(
        handlers,
        paths,
        Some(audit),
        vilicus_storage::initialise,
        move |sockets, execution, names| {
            let service = AdminService::new(
                execution.core_db_opening(),
                execution.trail().clone(),
                names.clone(),
            );
            let phone = crate::testing::PushServer::default();
            let stage = Stage::of(execution, phone.clone(), Stop::default());
            names.access.destinations().are_of(&Arc::new(stage));
            let host = crate::testing::Host::new(service, names.access.clone(), phone);
            let _ = given.send((host, names.bootstrap.clone()));
            if is_set_up {
                names.bootstrap.skip();
            }
            names.setup.certificate_installed();
            listen_gateway(sockets, cgroups, names, execution, writer);
        },
        move |_, _, _| {
            if let (Some(work), Ok((host, bootstrap))) = (work.take(), taken.try_recv()) {
                let runtime = Handle::current();
                std::thread::spawn(move || {
                    runtime.block_on(async move {
                        if !is_set_up {
                            return work(host).await;
                        }
                        // A passkey of a member comes after that of the first administrator.
                        match bootstrap.end_in_core_db().await {
                            Ok(()) => work(host).await,
                            Err(error) => {
                                log::line(format_args!("the setup did not end: {error}"));
                            }
                        }
                    });
                });
            }
        },
    )
}

/// Time between two looks of a release gate at what it waits for.
#[cfg(feature = "testing")]
const LOOK_AGAIN: Duration = Duration::from_millis(100);

/// [`run`], with a socket for each of `units`, whose cgroups `cgroups` tells: the doubles of the peers
/// whose stories are not built connect to them in the release gate of Story 5.3. They serve the
/// handshake and `Ping`. The gate has systemd start the units, and each socket is made once its directory is,
/// and again once systemd made another one, for a unit that it started again.
#[cfg(feature = "testing")]
pub fn run_with_peers(
    handlers: Handlers,
    units: Vec<crate::sockets::PeerUnit>,
    cgroups: Arc<dyn crate::sockets::UnitCgroups>,
) -> Result<(), StartError> {
    run_with_sockets(handlers, |_, sockets, _| async move {
        let has_directory = |unit: &crate::sockets::PeerUnit| {
            Path::new(crate::sockets::PEERS_DIRECTORY)
                .join(unit.as_str())
                .is_dir()
        };
        loop {
            for unit in &units {
                // Without a directory nothing is cut off: the gate looks at how a connection ends by itself.
                if sockets.is_listening(unit) || !has_directory(unit) {
                    continue;
                }
                sockets.cut_off(unit).await;
                let service = Arc::new(crate::sockets::PeerGreeting);
                match sockets.listen_peer(unit.clone(), Arc::clone(&cgroups), service) {
                    Ok(()) | Err(SocketError::NoDirectory(_)) => {}
                    Err(error) => log::line(format_args!("{unit}: no socket: {error}")),
                }
            }
            tokio::time::sleep(LOOK_AGAIN).await;
        }
    })
}

/// [`run`], which starts `instances`, has `issuer` give them their tokens, unlocks the member `unlocked.0` once the file
/// `unlocked.1` exists, and stops the instances once the file `until` exists, for the release gate of Story 10.1. The log
/// says how each went.
#[cfg(feature = "testing")]
pub fn run_with_instances(
    handlers: Handlers,
    instances: Vec<crate::instances::Instance>,
    issuer: impl crate::pipeline::Issuer,
    unlocked: (vilicus_types::Id, PathBuf),
    until: PathBuf,
) -> Result<(), StartError> {
    run_with_sockets(handlers, |_, sockets, access| {
        async move {
            let mut unlocked = Some(unlocked);
            let helper = Arc::new(crate::sockets::units_helper());
            let tools = Arc::new(crate::pipeline::Pipeline::new(&access, issuer));
            let tokens = access.tokens().clone();
            // An instance that is greeted before would get no token.
            while !tokens.knows_who_is_suspended() {
                tokio::time::sleep(LOOK_AGAIN).await;
            }
            let running = crate::instances::Instances::new(sockets, helper, tools, &access);
            // Each outcome is in the log.
            for one in &instances {
                let _ = running.start(one).await;
            }
            while !until.exists() {
                if let Some((member, _)) = unlocked.take_if(|(_, file)| file.exists()) {
                    crate::testing::unlock_anew(&access, member).await;
                }
                tokio::time::sleep(LOOK_AGAIN).await;
            }
            for one in &instances {
                let _ = running.stop(one).await;
            }
        }
    })
}

/// [`run`], with the task `work` makes of its execution model, its sockets and its logins run beside the loop.
#[cfg(feature = "testing")]
fn run_with_sockets<F: Future<Output = ()> + Send + 'static>(
    handlers: Handlers,
    work: impl FnOnce(Arc<Execution>, Arc<Sockets>, crate::passkeys::access::Access) -> F,
) -> Result<(), StartError> {
    let (given, taken) = mpsc::channel();
    let mut work = Some(work);
    serve(
        handlers,
        CorePaths::installed(),
        None,
        vilicus_storage::initialise,
        move |_, _, names| {
            let _ = given.send(names.access.clone());
        },
        move |_, execution, sockets| {
            if let (Some(work), Some(sockets), Ok(access)) =
                (work.take(), sockets, taken.try_recv())
            {
                tokio::spawn(work(Arc::clone(execution), Arc::clone(sockets), access));
            }
        },
    )
}

/// [`run`] on the files of `paths`, with `audit` in the place of the audit writer's socket,
/// `initialise_storage` in the place of the storage layer's, the peer sockets `listen` makes before systemd is told
/// that the Core is ready, and `at_turn` called at each turn of the loop with its number, from 1, and the sockets.
fn serve(
    handlers: Handlers,
    paths: CorePaths,
    audit: Option<PathBuf>,
    initialise_storage: impl FnOnce() -> Result<(), vilicus_storage::Error>,
    listen: impl FnOnce(&Sockets, &Execution, &NameSetup),
    mut at_turn: impl FnMut(u64, &Arc<Execution>, Option<&Arc<Sockets>>),
) -> Result<(), StartError> {
    let (sigterm, stop) = mpsc::channel();
    let sockets_stop = Stop::default();
    let on_sigterm = at_sigterm(sockets_stop.clone(), sigterm);
    vilicus_crypto::start_key_memory(on_sigterm, in_module_code).map_err(StartError::KeyMemory)?;
    vilicus_peer::check_kernel().map_err(StartError::Kernel)?;
    let (settings, given) = Settings::of_host().map_err(StartError::Settings)?;
    let origin = if given { "of" } else { "by default, without" };
    log::line(format_args!(
        "settings {origin} {SETTINGS_FILE}: {settings}"
    ));
    initialise_storage().map_err(StartError::Storage)?;
    let states = Arc::new(ModuleStates::new());
    let spool = settings.audit_spool_entries();
    let audit = audit.unwrap_or_else(|| APPEND_SOCKET.into());
    let append = audit.clone();
    let (runtime, execution) = Execution::start_on_host(handlers, states, Some(audit), spool)
        .map_err(StartError::Runtime)?;
    let execution = Arc::new(execution);
    let names = setup_of(&execution, &paths, &settings);
    names.access.household().is_of(&execution, &paths.data);
    let started = |runtime: &Runtime| {
        let directory = RuntimeDirectory {
            path: Path::new(RUNTIME_DIRECTORY),
            is_needed: is_under_its_unit(),
        };
        let parts = Parts {
            files: Some(Arc::clone(execution.states())),
            proxy: Arc::default(),
        };
        let prepared = prepare(
            runtime,
            &execution,
            &paths,
            &directory,
            &sockets_stop,
            &names,
            &parts,
        );
        if prepared.is_err() {
            // Those already made serve nobody while the Core ends.
            sockets_stop.begin();
        }
        let sockets = prepared?.map(Arc::new);
        if let Some(sockets) = &sockets {
            listen(sockets, &execution, &names);
            runtime.spawn(names.clone().begin());
            ChainWatch::start(
                runtime.handle(),
                append,
                execution.core_db_opening(),
                execution.trail().clone(),
                Times::CORE,
                sockets_stop.clone(),
            )
            .map_err(StartError::Runtime)?;
        }
        // Without a runtime directory there is no systemd, which makes the proxy's.
        if sockets.is_some() {
            let proxy = CONTROL_SOCKET.into();
            let (proxy, servers) = reach_out(runtime, &execution, proxy, &sockets_stop)
                .map_err(StartError::Runtime)?;
            // Set once.
            let _ = parts.proxy.set(Arc::clone(proxy.health()));
            let servers = PushServers::through(proxy, servers);
            let stage = Arc::new(Stage::of(&execution, servers, sockets_stop.clone()));
            names.access.destinations().are_of(&stage);
            runtime.spawn(stage.run());
        }
        // What a gate makes the loop do starts tasks.
        let _entered = runtime.enter();
        main_loop(
            runtime.handle(),
            &execution,
            &stop,
            sd_notify::watchdog_enabled(),
            &mut tell_systemd,
            |turn| {
                names.access.turn(runtime.handle());
                at_turn(turn, &execution, sockets.as_ref());
            },
        );
        Ok(sockets)
    };
    until_ended(runtime, &execution, started)?;
    log::line(format_args!("stopped"));
    Ok(())
}

/// Watches the egress proxy that listens at `proxy`, and has the remote audit sink sent its records through it. The way
/// outlasts `sockets_stop`: it is closed once the last record is away, which goes after the last audit entries.
fn reach_out(
    runtime: &Runtime,
    execution: &Execution,
    proxy: PathBuf,
    sockets_stop: &Stop,
) -> io::Result<(Arc<EgressProxy>, Arc<Servers>)> {
    let way_stop = Stop::default();
    let proxy = Arc::new(EgressProxy::watch(
        proxy,
        runtime.handle(),
        Arc::clone(execution.alerts()),
        execution.trail().clone(),
        sockets_stop.clone(),
        way_stop.clone(),
    )?);
    let servers = Arc::new(Servers::of_host()?);
    let sender = Arc::new(Sender::new(
        ThroughProxy {
            proxy: Arc::clone(&proxy),
            servers: Arc::clone(&servers),
        },
        execution.core_db_opening(),
        Arc::new(HostClocks::default()),
        Pace::CORE,
        sockets_stop.clone(),
    ));
    // Waited for as an action is, so that `core.db` is still open when the sender looks at the stop which sink there is.
    let running = execution.trail().begin();
    let sending = Arc::clone(&sender).run();
    runtime.spawn(async move {
        sending.await;
        drop(running);
    });
    execution.do_last(async move {
        sender.last().await;
        way_stop.begin();
    });
    Ok((proxy, servers))
}

/// Runs `work` and then the orderly end of `execution`, whatever `work` returned: a thread that may use a
/// database must not be left beside the exit of the process (the module documentation).
fn until_ended<T>(
    runtime: Runtime,
    execution: &Execution,
    work: impl FnOnce(&Runtime) -> Result<T, StartError>,
) -> Result<(), StartError> {
    // Held until the files are closed: the lock on the runtime directory is in it.
    let done = work(&runtime);
    let left = end(runtime, execution, CLOSE_BOUND, POOL_BOUND);
    if left > 0 {
        if let Err(error) = &done {
            log::line(format_args!("not started: {error}"));
        }
        abort_beside(left);
    }
    done.map(drop)
}

/// Where the sockets are made.
struct RuntimeDirectory<'a> {
    path: &'a Path,
    /// Whether the Core does not start without it.
    is_needed: bool,
}

/// Whether this process is one of [`UNIT`], as the kernel lists its cgroup. When it cannot be told, it is.
fn is_under_its_unit() -> bool {
    std::fs::read_to_string("/proc/self/cgroup").map_or(true, |cgroups| names_the_unit(&cgroups))
}

/// Whether the last part of a path in `cgroups` is [`UNIT`]. Anybody can give a cgroup that name, and
/// gains a refused start.
fn names_the_unit(cgroups: &str) -> bool {
    cgroups
        .lines()
        .any(|line| line.rsplit('/').next() == Some(UNIT))
}

/// Everything between the first threads and the main loop. Both locks come before the first look at a
/// file: that on `directory`, and the one on the data directory, which `core.db` is opened behind.
fn prepare(
    runtime: &Runtime,
    execution: &Execution,
    paths: &CorePaths,
    directory: &RuntimeDirectory<'_>,
    stop: &Stop,
    names: &NameSetup,
    parts: &Parts,
) -> Result<Option<Sockets>, StartError> {
    log::line(format_args!(
        "{} runtime workers, {} blocking permits",
        execution.workers(),
        execution.pool().size()
    ));
    let sockets = open_directory(
        runtime.handle(),
        directory,
        stop.clone(),
        execution.alerts(),
        execution.trail(),
    )
    .map_err(StartError::Sockets)?;
    let clocks = Arc::new(HostClocks::default());
    if let Err(reason) = execution.open_core_db(paths, clocks) {
        if let CoreDbUnavailable::DataInUse(data) = reason {
            return Err(StartError::DataInUse(data));
        }
        if let CoreDbUnavailable::NoInstanceKey(CryptoError::Credential { .. })
        | CoreDbUnavailable::Refused(vilicus_storage::Error::CoreDbMissing(_)) = reason
        {
            log::line(format_args!(
                "a new installation needs its instance made: stop vilicus.target, run `{CREATE_COMMAND}` as \
                 root at a terminal, start it again. On any other the command replaces nothing, and says \
                 what this host has"
            ));
        }
        let next = if reason.may_pass() {
            "it is tried again"
        } else {
            "nothing replaces it by itself"
        };
        log::line(format_args!(
            "core.db is not open: {reason}. No waiting delay ends and no alert is kept until it is; \
             {next}"
        ));
    }
    execution.send_core_entries();
    runtime.block_on(check_wrappers(
        &paths.data,
        execution.core_db(),
        execution.alerts(),
    ));
    if let Some(sockets) = &sockets {
        let admin = AdminService::new(
            execution.core_db_opening(),
            execution.trail().clone(),
            names.clone(),
        )
        .with_parts(parts.clone());
        sockets
            .listen_admin(Arc::new(admin))
            .map_err(StartError::Sockets)?;
    }
    Ok(sockets)
}

/// What the thread that took SIGTERM does once it wiped the keys: the sockets stop there and then, not
/// at the next turn of the loop.
fn at_sigterm(sockets: Stop, main_loop: mpsc::Sender<()>) -> impl FnOnce() + Send + 'static {
    move || {
        sockets.begin();
        // The loop may have ended.
        let _ = main_loop.send(());
    }
}

/// Takes `directory` for the sockets. Only systemd makes it, for the Core's unit. Without it there is no
/// socket: where it is needed that is an error, and it is said otherwise.
fn open_directory(
    runtime: &Handle,
    directory: &RuntimeDirectory<'_>,
    stop: Stop,
    alerts: &Arc<Alerts>,
    trail: &Trail,
) -> Result<Option<Sockets>, SocketError> {
    let sockets = Sockets::open(
        runtime.clone(),
        directory.path,
        Peers::of_host(),
        stop,
        Limits::CORE,
        Arc::clone(alerts),
        trail.clone(),
    );
    match sockets {
        Err(missing @ SocketError::NoDirectory(_)) if !directory.is_needed => {
            log::line(format_args!("no socket is open: {missing}"));
            Ok(None)
        }
        sockets => sockets.map(Some),
    }
}

/// Stops the Core within `close`, then waits for the threads left within `pool`. Returns how many are left
/// then, jobs included. The calling thread keeps the time: the runtime's timers fire on
/// its workers, which may all be blocked.
fn end(runtime: Runtime, execution: &Execution, close: Duration, pool: Duration) -> usize {
    let latest = Instant::now() + close + pool;
    let stopping = async {
        execution.stop(close).await;
        let deadline = Instant::now() + pool;
        execution.threads_ended(deadline).await;
        deadline
    };
    let deadline = {
        let _entered = runtime.enter();
        wait_until(latest, stopping).unwrap_or_else(|| {
            log::line(format_args!("the runtime did not run the end in time"));
            latest
        })
    };
    runtime.shutdown_timeout(deadline.saturating_duration_since(Instant::now()));
    match execution.threads_left() {
        // The runtime joined its own threads, or had no time to: it does not say which.
        0 => usize::from(Instant::now() >= deadline),
        left => left,
    }
}

/// Polls `future` on this thread until it ends; `None` when it did not at `deadline`.
fn wait_until<F: Future>(deadline: Instant, future: F) -> Option<F::Output> {
    struct Unpark(Thread);

    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }

    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut future = std::pin::pin!(future);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
            return Some(output);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        std::thread::park_timeout(left);
    }
}

/// Ends the process while `left` threads are left, without the exit handlers that would free what they use
/// (the module documentation).
fn abort_beside(left: usize) -> ! {
    log::line(format_args!(
        "aborting: {left} threads did not end within {} s; what they had not \
         committed is rolled back at the next open",
        STOP_BOUND.as_secs()
    ));
    vilicus_crypto::wipe_key_memory_before_abort();
    // Done at the start (D131), and once more so that nothing in between lets a core be written. A
    // failure leaves what the start set.
    let _ = vilicus_crypto::harden_process();
    std::process::abort();
}

/// Sends `state` to systemd; without systemd, to nobody.
fn tell_systemd(state: NotifyState<'_>) {
    if let Err(error) = sd_notify::notify(&[state]) {
        log::line(format_args!("systemd was not notified: {error}"));
    }
}

/// The time between two turns under `watchdog`, the `WatchdogSec=` systemd set.
fn tick_under(watchdog: Option<Duration>) -> Duration {
    watchdog.map_or(TICK, |watchdog| TICK.min(watchdog / TICKS_PER_WATCHDOG))
}

/// Turns until `stop` is told, or can no longer be (the module documentation). It says `Ready` once
/// the runtime ran a first task, `Watchdog` at each turn that finds the task of the turn before done
/// when `watchdog` is set, and `Stopping` at its end.
fn main_loop(
    runtime: &Handle,
    execution: &Execution,
    stop: &Receiver<()>,
    watchdog: Option<Duration>,
    tell: &mut dyn FnMut(NotifyState<'_>),
    mut at_turn: impl FnMut(u64),
) {
    if runtime.block_on(runtime.spawn(async {})).is_ok() {
        tell(NotifyState::Ready);
    }
    let tick = tick_under(watchdog);
    let mut turn = 0;
    let mut probe = runtime.spawn(async {});
    while let Err(RecvTimeoutError::Timeout) = stop.recv_timeout(tick) {
        turn += 1;
        execution.expire_overdue();
        // An attempt to open it ends by itself, and is counted among the threads the end waits for.
        execution.turn_core_db();
        if watchdog.is_some() && probe.is_finished() {
            tell(NotifyState::Watchdog);
            probe = runtime.spawn(async {});
        }
        at_turn(turn);
    }
    tell(NotifyState::Stopping);
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod unit_file;

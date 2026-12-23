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
//! Then the settings, then the runtime and the pool ([`Execution`]), then the main loop, which
//! reports readiness.
//!
//! # The main loop and the watchdog
//!
//! The loop runs on the process's first thread. Every [`TICK`] it stops waiting for the calls of
//! module code that outlived their budget (D151), and, when systemd set `WatchdogSec=`, sends the
//! keep-alive. The ticks are timers of the runtime, which only its workers fire, so a blocked loop
//! and a runtime whose workers are all blocked both stop the keep-alives, and systemd restarts the
//! Core; one blocked worker, or a handler that blocks its writer, does not.
//!
//! The keep-alives must outpace the watchdog by far, since a restart locks every partition. With
//! [`WATCHDOG`], the value for the Core's unit, a tick may come 29 seconds late before systemd
//! acts. A shorter `WatchdogSec=` shortens the tick to a tenth of it.
//!
//! # End
//!
//! On SIGTERM the key pool is wiped first, by a thread that waits for nobody (D154). The loop then
//! tells systemd, the pool takes no new job, and each partition is closed: queued calls of module
//! code are answered `module_unavailable`, the call that runs ends its transaction, whose
//! connection needs no key any more, and the files close. Every wait is bounded ([`CLOSE_BOUND`],
//! [`POOL_BOUND`]): what still runs then ends with the process, and SQLite rolls its transaction back
//! at the next open. A key operation that overlaps the wipe fails with an error that says so.

use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use sd_notify::NotifyState;
use tokio::sync::Notify;
use tokio::time::timeout;
use vilicus_crypto::KeyMemoryError;

use crate::availability::ModuleStates;
use crate::boundary::in_module_code;
use crate::execution::Execution;
use crate::handlers::Handlers;
use crate::log;
use crate::settings::{self, SETTINGS_FILE};

/// Time between two turns of the main loop.
pub const TICK: Duration = Duration::from_secs(1);

/// The `WatchdogSec=` of the Core's unit (Story 5.4). `[ASSUMPTION]`.
pub const WATCHDOG: Duration = Duration::from_secs(30);

/// Keep-alives that fit in `WatchdogSec=` at least, whatever its value.
const TICKS_PER_WATCHDOG: u32 = 10;

const _: () = assert!(TICK.as_secs() * TICKS_PER_WATCHDOG as u64 <= WATCHDOG.as_secs());

/// How long the end of the process waits for the partitions to close: a call of module code at its
/// budget ([`vilicus_types::HANDLER_TIME_BUDGET`]), then its commit and the last checkpoint.
pub const CLOSE_BOUND: Duration = Duration::from_secs(10);

/// How long the end of the process then waits for the jobs of the blocking pool.
pub const POOL_BOUND: Duration = Duration::from_secs(5);

const _: () = assert!(CLOSE_BOUND.as_secs() > vilicus_types::HANDLER_TIME_BUDGET.as_secs());

/// Why the Core did not start.
#[derive(Debug)]
#[non_exhaustive]
pub enum StartError {
    /// The key memory could not be protected.
    KeyMemory(KeyMemoryError),
    /// The threads of the runtime did not start.
    Runtime(io::Error),
}

impl fmt::Display for StartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyMemory(error) => write!(formatter, "the key memory: {error}"),
            Self::Runtime(error) => write!(formatter, "the runtime: {error}"),
        }
    }
}

impl std::error::Error for StartError {}

/// Runs the Core with the modules of `handlers` until SIGTERM. The process must have one thread, and
/// read nothing secret before.
pub fn run(handlers: Handlers) -> Result<(), StartError> {
    serve(handlers, |_, _| {})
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
    serve(handlers, move |turn, execution| {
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
    })
}

/// [`run`], with the task `work` makes run beside the loop once the Core is ready: what a gate makes
/// it do before it stops it.
#[cfg(feature = "testing")]
pub fn run_with<F: Future<Output = ()> + Send + 'static>(
    handlers: Handlers,
    work: impl FnOnce(Arc<Execution>) -> F,
) -> Result<(), StartError> {
    let mut work = Some(work);
    serve(handlers, move |_, execution| {
        if let Some(work) = work.take() {
            tokio::spawn(work(Arc::clone(execution)));
        }
    })
}

/// [`run`], with `at_turn` called at each turn of the loop with its number, from 1.
fn serve(
    handlers: Handlers,
    mut at_turn: impl FnMut(u64, &Arc<Execution>),
) -> Result<(), StartError> {
    let stop = Arc::new(Notify::new());
    let stopping = Arc::clone(&stop);
    vilicus_crypto::start_key_memory(move || stopping.notify_one(), in_module_code)
        .map_err(StartError::KeyMemory)?;
    if let Some(warning) = settings::unread_file_warning(Path::new(SETTINGS_FILE)) {
        log::line(format_args!("{warning}"));
    }
    let states = Arc::new(ModuleStates::new());
    let (runtime, execution) =
        Execution::start_on_host(handlers, states).map_err(StartError::Runtime)?;
    let execution = Arc::new(execution);
    log::line(format_args!(
        "{} runtime workers, {} blocking permits",
        execution.workers(),
        execution.pool().size()
    ));
    log::line(format_args!(
        "this version is not finished: it opens no socket and no partition, and serves nobody"
    ));
    runtime.block_on(async {
        main_loop(
            &execution,
            &stop,
            sd_notify::watchdog_enabled(),
            &mut tell_systemd,
            |turn| at_turn(turn, &execution),
        )
        .await;
        execution.pool().stop();
        execution.close_partitions(CLOSE_BOUND).await;
    });
    runtime.shutdown_timeout(POOL_BOUND);
    log::line(format_args!("stopped"));
    Ok(())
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

/// Turns until `stop` is notified (the module documentation). It says `Ready` once the runtime ran
/// a first task, `Watchdog` at each turn when `watchdog` is set, and `Stopping` at its end.
async fn main_loop(
    execution: &Execution,
    stop: &Notify,
    watchdog: Option<Duration>,
    tell: &mut dyn FnMut(NotifyState<'_>),
    mut at_turn: impl FnMut(u64),
) {
    if tokio::spawn(async {}).await.is_ok() {
        tell(NotifyState::Ready);
    }
    let tick = tick_under(watchdog);
    let mut turn = 0;
    while timeout(tick, stop.notified()).await.is_err() {
        turn += 1;
        for alert in execution.states().expire_overdue() {
            log::line(format_args!("alert to the instance admin: {alert}"));
        }
        if watchdog.is_some() {
            tell(NotifyState::Watchdog);
        }
        at_turn(turn);
    }
    tell(NotifyState::Stopping);
}

#[cfg(test)]
mod tests;

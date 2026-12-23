//! Story 5.1, AC3: readiness, the keep-alives of the main loop and what stops them. The process as
//! a whole, its signals included, is tested from its executable (`crates/vilicus/tests/roles.rs`,
//! `testing/vilicus-testbed/tests/watchdog.rs`).

use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use tokio::runtime::Runtime;
use vilicus_types::{ModuleName, Partition};

use super::*;
use crate::clock::testing::SetClocks;
use crate::core_db::{self, BesideNewCoreDb};
use crate::deadlines::StartDeadline;
use crate::keys::tests::key_memory;
use crate::record::tests::{noon, scratch_dir};
use crate::record::tests_call::ella;
use crate::registry::Registry;
use crate::sockets::tests::{runtime, scratch};

const WATCHDOG_OF_TESTS: Duration = Duration::from_millis(500);

fn started() -> (Runtime, Execution) {
    let registry = Registry::new(&[]).expect("no module");
    let handlers = Handlers::new(registry, &[]).expect("no code");
    let cores = NonZeroUsize::new(2).expect("two");
    Execution::start(handlers, Arc::new(ModuleStates::new()), cores).expect("started")
}

// The sockets at the start (Story 5.3)

/// They are there when the function returns, which is before readiness: the administration socket, then
/// what the caller adds.
#[test]
fn the_sockets_are_made_before_the_loop() {
    let (runtime, directory) = (runtime(), scratch());
    let mut listened = false;
    let listen = |_: &Sockets| {
        listened = directory.join("admin/admin.sock").exists();
        Ok(())
    };
    open_sockets(runtime.handle(), &directory, Stop::default(), listen).expect("made");
    assert!(listened);
}

/// The signal stops the sockets, also when the loop is over.
#[test]
fn sigterm_stops_the_sockets_and_the_loop() {
    let stop = Stop::default();
    let (sender, main_loop) = mpsc::channel();
    at_sigterm(stop.clone(), sender.clone())();
    assert!(stop.has_begun());
    main_loop.try_recv().expect("told");
    drop(main_loop);
    let stop = Stop::default();
    at_sigterm(stop.clone(), sender)();
    assert!(stop.has_begun());
}

/// Without its directory the Core opens no socket and goes on; with one it cannot trust, it does not
/// start.
#[test]
fn a_core_without_its_directory_goes_on_and_one_with_another_s_does_not() {
    let (runtime, directory) = (runtime(), scratch());
    let open = |path: &Path| {
        open_sockets(runtime.handle(), path, Stop::default(), |_| {
            panic!("no peer socket is made")
        })
    };
    open(&directory.join("absent")).expect("goes on");
    std::fs::write(directory.join("admin"), "planted").expect("written");
    assert!(matches!(
        open(&directory),
        Err(SocketError::UnsafeDirectory(_))
    ));
}

/// What systemd was told, and when.
type Told = Vec<(&'static str, Instant)>;

/// Runs the loop for `duration` with `at_turn`, and returns what it told systemd.
fn run_for(
    duration: Duration,
    watchdog: Option<Duration>,
    mut at_turn: impl FnMut(u64, &Execution),
) -> Told {
    let (runtime, execution) = started();
    let (stopping, stop) = mpsc::channel();
    let stopper = std::thread::spawn(move || {
        std::thread::sleep(duration);
        stopping.send(()).expect("the loop turns");
    });
    let told = Mutex::new(Told::new());
    let entered = runtime.enter();
    main_loop(
        runtime.handle(),
        &execution,
        &stop,
        watchdog,
        &mut |state| {
            let state = match state {
                NotifyState::Ready => "ready",
                NotifyState::Watchdog => "watchdog",
                NotifyState::Stopping => "stopping",
                other => panic!("{other}"),
            };
            told.lock().expect("told").push((state, Instant::now()));
        },
        |turn| at_turn(turn, &execution),
    );
    drop(entered);
    stopper.join().expect("stopped");
    runtime.shutdown_background();
    told.into_inner().expect("told")
}

fn count(told: &Told, state: &str) -> usize {
    told.iter().filter(|(told, _)| *told == state).count()
}

/// The longest time without a keep-alive between the first and the end.
fn longest_gap(told: &Told) -> Duration {
    told.windows(2)
        .map(|pair| pair[1].1.duration_since(pair[0].1))
        .max()
        .expect("two messages")
}

#[test]
fn the_loop_reports_ready_then_keeps_alive_then_stops() {
    let told = run_for(Duration::from_secs(1), Some(WATCHDOG_OF_TESTS), |_, _| {});
    assert_eq!(told.first().map(|(state, _)| *state), Some("ready"));
    assert_eq!(told.last().map(|(state, _)| *state), Some("stopping"));
    assert_eq!(count(&told, "ready"), 1);
    assert!(count(&told, "watchdog") >= 5, "{told:?}");
}

#[test]
fn without_a_watchdog_no_keep_alive_is_sent() {
    let told = run_for(Duration::from_millis(1500), None, |_, _| {});
    let states: Vec<&str> = told.iter().map(|(state, _)| *state).collect();
    assert_eq!(states, ["ready", "stopping"]);
}

/// The margin: ten keep-alives fit in `WatchdogSec=` at least, and the unit's value holds
/// thirty.
#[test]
fn the_tick_leaves_the_watchdog_a_wide_margin() {
    assert_eq!(tick_under(None), TICK);
    assert_eq!(tick_under(Some(WATCHDOG)), TICK);
    for seconds in [1, 5, 10, 30, 300] {
        let watchdog = Duration::from_secs(seconds);
        assert!(10 * tick_under(Some(watchdog)) <= watchdog, "{seconds}");
    }
    assert!(WATCHDOG >= 30 * TICK);
}

/// A loop that never comes back sends nothing more: here it blocks for four times the watchdog.
#[test]
fn a_blocked_loop_stops_the_keep_alives() {
    let told = run_for(4 * WATCHDOG_OF_TESTS, Some(WATCHDOG_OF_TESTS), |turn, _| {
        if turn == 3 {
            std::thread::sleep(4 * WATCHDOG_OF_TESTS);
        }
    });
    assert!(longest_gap(&told) > WATCHDOG_OF_TESTS, "{told:?}");
}

/// A runtime whose workers are all blocked stops the keep-alives, though the loop has a thread of
/// its own, and SIGTERM still ends the loop.
#[test]
fn blocked_workers_stop_the_keep_alives_and_not_the_end() {
    let blocked = AtomicBool::new(false);
    let told = run_for(
        4 * WATCHDOG_OF_TESTS,
        Some(WATCHDOG_OF_TESTS),
        |turn, execution| {
            if turn == 3 && !blocked.swap(true, Ordering::SeqCst) {
                for _ in 0..4 * execution.workers().get() {
                    tokio::spawn(async { std::thread::sleep(8 * WATCHDOG_OF_TESTS) });
                }
            }
        },
    );
    assert_eq!(told.last().map(|(state, _)| *state), Some("stopping"));
    assert!(longest_gap(&told) > WATCHDOG_OF_TESTS, "{told:?}");
    assert!(count(&told, "watchdog") <= 4, "{told:?}");
}

/// One blocked worker does not, not even the one that keeps the runtime's timers: a task that blocks
/// as a timer wakes it runs on that worker, which has no time to hand the timers over.
#[test]
fn a_blocked_worker_does_not_stop_the_keep_alives() {
    let told = run_for(
        4 * WATCHDOG_OF_TESTS,
        Some(WATCHDOG_OF_TESTS),
        |turn, execution| {
            assert!(execution.workers().get() >= 2);
            if turn == 3 {
                tokio::spawn(async {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    std::thread::sleep(8 * WATCHDOG_OF_TESTS);
                });
            }
        },
    );
    assert!(count(&told, "watchdog") >= 10, "{told:?}");
    assert!(longest_gap(&told) < WATCHDOG_OF_TESTS, "{told:?}");
}

/// A slow but healthy runtime keeps its keep-alives: every worker is blocked again and again for a
/// fifth of the watchdog, and no gap comes near it.
#[test]
fn a_slow_runtime_is_kept_alive() {
    let told = run_for(
        6 * WATCHDOG_OF_TESTS,
        Some(WATCHDOG_OF_TESTS),
        |_, execution| {
            for _ in 0..execution.workers().get() {
                tokio::spawn(async { std::thread::sleep(WATCHDOG_OF_TESTS / 10) });
            }
        },
    );
    assert!(count(&told, "watchdog") >= 5, "{told:?}");
    assert!(longest_gap(&told) < WATCHDOG_OF_TESTS, "{told:?}");
}

/// The bound of the end needs no worker: with every one blocked, no timer of the runtime fires.
#[test]
fn the_end_is_bounded_when_every_worker_is_blocked() {
    const BOUND: Duration = Duration::from_millis(100);
    const BLOCKED: Duration = Duration::from_secs(20);
    let (runtime, execution) = started();
    // A job the end waits for, on a thread of the pool.
    let (finish, finished) = mpsc::channel::<()>();
    let (runs, running) = mpsc::channel();
    let pool = execution.pool().clone();
    runtime.spawn(async move {
        let job = move || {
            runs.send(()).expect("the test waits");
            finished.recv()
        };
        pool.run(job).await
    });
    running.recv().expect("the job runs");
    let (blocked, workers) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let released = Arc::new(Mutex::new(released));
    for _ in 0..execution.workers().get() {
        let (blocked, released) = (blocked.clone(), Arc::clone(&released));
        runtime.spawn(async move {
            blocked.send(()).expect("the test waits");
            // The first holds the lock, the others wait for it; all for as long as the test runs.
            let _ = released
                .lock()
                .map(|released| released.recv_timeout(BLOCKED));
        });
    }
    for _ in 0..execution.workers().get() {
        workers.recv().expect("a worker is blocked");
    }
    let asked = Instant::now();
    assert_eq!(end(runtime, &execution, BOUND, BOUND), 1, "the job");
    assert!(asked.elapsed() < BLOCKED / 2, "{:?}", asked.elapsed());
    drop((finish, release));
}

/// D151: the loop is the supervisor of the time budgets, so a call that never returns faults its
/// module within a tick of its budget.
#[test]
fn the_loop_expires_calls_past_their_budget() {
    let (runtime, execution) = started();
    let states = Arc::clone(execution.states());
    let module = ModuleName::from_static("tasks");
    let generation = states.generation(Partition::Household);
    states
        .set_stage(generation, &module, crate::availability::Stage::Ready)
        .expect("no call runs");
    let ticket = states
        .begin_call(&module, Partition::Household)
        .expect("ready");
    states.start_budget(&ticket, Duration::from_millis(1));
    let (stopping, stop) = mpsc::channel();
    main_loop(
        runtime.handle(),
        &execution,
        &stop,
        Some(WATCHDOG_OF_TESTS),
        &mut |_| {},
        |turn| {
            if turn == 2 {
                stopping.send(()).expect("the loop turns");
            }
        },
    );
    assert_eq!(
        states.fault(&module, Partition::Household),
        Some(crate::availability::Fault::TimeBudget)
    );
    assert!(
        crate::log::captured::lines()
            .iter()
            .any(|line| line.contains("alert to the instance admin"))
    );
}

/// AD-30: the loop has the deadlines looked at, and the end of the Core leaves `core.db` closed. It is
/// opened once.
#[test]
fn the_loop_ends_the_deadlines_that_are_over() {
    key_memory();
    let data = scratch_dir("loop-core-db");
    let instance_key = data.join("instance-key");
    std::fs::write(&instance_key, [0x42; 32]).expect("written");
    let paths = CorePaths { instance_key, data };
    let clocks = Arc::new(SetClocks::at(noon()));
    let zone = vilicus_types::TimeZoneName::parse("UTC").expect("a name");
    core_db::create(&paths, &zone, BesideNewCoreDb::NewWrappers, &*clocks).expect("created");

    let (runtime, execution) = started();
    assert!(execution.core_db().is_none());
    let open = || execution.open_core_db(&paths, Arc::<SetClocks>::clone(&clocks));
    open().expect("opened");
    assert!(matches!(
        open(),
        Err(core_db::CoreDbUnavailable::AlreadyOpen)
    ));
    let core_db = execution.core_db().expect("open");
    let veto = StartDeadline::AdultVeto { change: ella() };
    runtime
        .block_on(core_db.start_deadline(veto))
        .expect("started");
    clocks.pass(vilicus_types::ADULT_VETO_DELAY);

    let (stopping, stop) = mpsc::channel();
    main_loop(
        runtime.handle(),
        &execution,
        &stop,
        Some(WATCHDOG_OF_TESTS),
        &mut |_| {},
        |turn| {
            if turn == 2 {
                stopping.send(()).expect("the loop turns");
            }
        },
    );
    let deadlines = runtime.block_on(core_db.deadlines()).expect("read");
    assert!(deadlines[0].is_over);
    runtime.block_on(async {
        execution.stop(CLOSE_BOUND).await;
        execution
            .threads_ended(tokio::time::Instant::now() + POOL_BOUND)
            .await;
    });
    assert_eq!(execution.threads_running(), 0);
}

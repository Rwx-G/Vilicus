//! Story 5.1, AC3: readiness, the keep-alives of the main loop and what stops them. The process as
//! a whole, its signals included, is tested from its executable (`crates/vilicus/tests/roles.rs`,
//! `testing/vilicus-testbed/tests/watchdog.rs`).

use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use tokio::runtime::Runtime;
use vilicus_proto::egress::{Destination, EgressRequest};
use vilicus_storage::AuditSinkRow;
use vilicus_types::{ModuleName, Partition};

use super::*;
use crate::audit::tests::{Mode, PATIENT, Writer, recording};
use crate::clock::testing::SetClocks;
use crate::core_db::Opening;
use crate::core_db::tests::{new_paths, utc};
use crate::core_db::{self, BesideNewCoreDb};
use crate::deadlines::StartDeadline;
use crate::egress::tests::{proxy, right};
use crate::execution::threads::tests::Destructor;
use crate::keys::tests::key_memory;
use crate::record::tests::{noon, scratch_dir};
use crate::record::tests_call::ella;
use crate::registry::Registry;
use crate::sockets::tests::{runtime, scratch};

const WATCHDOG_OF_TESTS: Duration = Duration::from_millis(500);

fn started() -> (Runtime, Execution) {
    started_with(&Writer::new())
}

fn started_with(writer: &Writer) -> (Runtime, Execution) {
    let registry = Registry::new(&[]).expect("no module");
    let handlers = Handlers::new(registry, &[]).expect("no code");
    let cores = NonZeroUsize::new(2).expect("two");
    let states = Arc::new(ModuleStates::new());
    Execution::start(
        handlers,
        states,
        cores,
        writer.socket.clone(),
        PATIENT,
        Opening::default(),
    )
    .expect("started")
}

// The sockets at the start (Story 5.3)

/// A directory the Core does without, as outside its unit.
fn optional(path: &Path) -> RuntimeDirectory<'_> {
    RuntimeDirectory {
        path,
        is_needed: false,
    }
}

fn prepare_it(
    runtime: &Runtime,
    execution: &Execution,
    paths: &CorePaths,
    directory: &RuntimeDirectory<'_>,
    stop: &Stop,
) -> Result<Option<Sockets>, StartError> {
    let names = setup_of(execution, paths, &Settings::default());
    let parts = Parts::default();
    prepare(runtime, execution, paths, directory, stop, &names, &parts)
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

/// Without its directory the Core opens no socket: outside its unit it goes on, under it it does not
/// start. With one it cannot trust, it never starts.
#[test]
fn a_core_without_its_directory_goes_on_outside_its_unit_only() {
    let (runtime, directory) = (runtime(), scratch());
    let open = |path: &Path, is_needed| {
        let directory = RuntimeDirectory { path, is_needed };
        open_directory(
            runtime.handle(),
            &directory,
            Stop::default(),
            &Arc::default(),
            &recording(runtime.handle()),
        )
    };
    let absent = directory.join("absent");
    assert!(open(&absent, false).expect("goes on").is_none());
    assert!(matches!(
        open(&absent, true),
        Err(SocketError::NoDirectory(path)) if path == absent
    ));
    std::fs::write(directory.join("admin"), "planted").expect("written");
    for is_needed in [false, true] {
        assert!(matches!(
            open(&directory, is_needed),
            Err(SocketError::UnsafeDirectory(_))
        ));
    }
}

#[test]
fn the_unit_is_known_by_the_last_part_of_the_cgroup() {
    for cgroups in [
        "0::/system.slice/vilicus-core.service\n",
        "0::/vilicus-core.service",
        "4:memory:/x\n1:name=systemd:/system.slice/vilicus-core.service\n0::/\n",
    ] {
        assert!(names_the_unit(cgroups), "{cgroups}");
    }
    for cgroups in [
        "",
        "0::/\n",
        "0::/system.slice/run-u1.service\n",
        "0::/system.slice/vilicus-core.service/child\n",
        "0::/system.slice/not-vilicus-core.service\n",
        "0::/user.slice/session-1.scope\n",
    ] {
        assert!(!names_the_unit(cgroups), "{cgroups}");
    }
    assert!(!is_under_its_unit(), "a test is not run by the unit");
}

// The threads that use a database, whose destructors free what an exit handler frees too

/// Longer than it takes the process to end.
const DESTRUCTOR: Duration = Duration::from_millis(500);

/// Whether the writer of `core.db` has run the destructor it is given here.
fn destructor_of_core_db(runtime: &Runtime, execution: &Execution) -> Arc<AtomicBool> {
    let (destructor, is_over) = Destructor::new(DESTRUCTOR);
    let core_db = execution.core_db().expect("open");
    runtime.block_on(core_db.on_its_thread(|| destructor.leave_to_this_thread()));
    is_over
}

#[test]
fn a_stop_outlasts_the_destructors_of_the_threads_that_use_a_database() {
    let (directory, paths) = installed("stop-destructors");
    let (runtime, execution) = started();
    let mut is_over = None;
    let started = until_ended(runtime, &execution, |runtime| {
        let stop = Stop::default();
        let directory = optional(&directory);
        let sockets = prepare_it(runtime, &execution, &paths, &directory, &stop)?;
        is_over = Some(destructor_of_core_db(runtime, &execution));
        Ok(sockets)
    });
    started.expect("started");
    assert!(is_over.expect("asked").load(Ordering::SeqCst));
}

#[test]
fn a_failed_start_outlasts_the_destructors_of_the_threads_that_use_a_database() {
    let (directory, paths) = installed("failed-start-destructors");
    let (runtime, execution) = started();
    let mut is_over = None;
    let refused = until_ended(runtime, &execution, |runtime| {
        let stop = Stop::default();
        let directory = optional(&directory);
        prepare_it(runtime, &execution, &paths, &directory, &stop)?;
        is_over = Some(destructor_of_core_db(runtime, &execution));
        let refused = SocketError::NoDirectory(paths.data.clone());
        Err::<(), _>(StartError::Sockets(refused))
    });
    refused.expect_err("refused");
    assert!(is_over.expect("asked").load(Ordering::SeqCst));
}

/// The runtime joins its own threads, and does not say when one of them kept it from it.
#[test]
fn a_thread_of_the_runtime_that_was_not_joined_is_left() {
    const BOUND: Duration = Duration::from_millis(200);
    let (runtime, execution) = started();
    let (release, released) = mpsc::channel::<()>();
    let (blocked, worker) = mpsc::channel();
    runtime.spawn(async move {
        blocked.send(()).expect("the test waits");
        let _ = released.recv();
    });
    worker.recv().expect("a worker is blocked");
    assert_eq!(end(runtime, &execution, BOUND, BOUND), 1);
    drop(release);
}

// Two Cores, and a start that fails (Story 5.3, second review, M1)

/// A runtime directory, and paths with a `core.db` and its key.
fn installed(label: &str) -> (PathBuf, CorePaths) {
    let paths = new_paths(label);
    let clocks = SetClocks::at(noon());
    core_db::create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &clocks).expect("created");
    (scratch(), paths)
}

/// The files of the data directory.
fn files_of(paths: &CorePaths) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files: Vec<_> = std::fs::read_dir(&paths.data)
        .expect("read")
        .map(|entry| entry.expect("an entry").path())
        .map(|path| (path.clone(), std::fs::read(path).expect("read")))
        .collect();
    files.sort();
    files
}

/// A second Core is refused by the runtime directory where there is one, before it looks at the data, and
/// by the data directory where there is none. Neither changes a file of the first.
#[test]
fn a_second_core_opens_no_file_of_the_first() {
    let (directory, paths) = installed("second-core");
    // The first one has no reason of its own to read or change a file: it is never greeted, so it has no log to
    // compare and no entry recorded.
    let writer = Writer::new();
    writer.set(Mode::NeverGreets);
    let (first_runtime, first) = started_with(&writer);
    let prepare = |runtime: &Runtime, execution: &Execution, directory: &Path| {
        let stop = Stop::default();
        let directory = optional(directory);
        prepare_it(runtime, execution, &paths, &directory, &stop)
    };
    let _first = prepare(&first_runtime, &first, &directory).expect("started");
    assert!(first.core_db().is_some());
    let admin = directory.join("admin/admin.sock");
    assert!(admin.exists(), "made before the loop, so before readiness");
    // It makes its spool once core.db is open.
    let spool = first.core_db().expect("open").spool_state();
    first_runtime.block_on(spool).expect("a spool");
    let before = files_of(&paths);
    let second = |directory: &Path| {
        let (runtime, second) = started();
        let refused = until_ended(runtime, &second, |runtime| {
            prepare(runtime, &second, directory)
        });
        assert!(second.core_db().is_none());
        refused.expect_err("refused")
    };
    let refused = second(&directory);
    assert!(
        matches!(&refused, StartError::Sockets(SocketError::InUse(path)) if *path == directory),
        "{refused}"
    );
    let refused = second(&directory.join("absent"));
    assert!(
        matches!(&refused, StartError::DataInUse(path) if *path == paths.data),
        "{refused}"
    );
    assert!(before == files_of(&paths), "a file of the first changed");
    until_ended(first_runtime, &first, |_| Ok(())).expect("ended");
}

/// AC4 of Story 8.3: how long before its end a certificate is told is the operator's to set.
#[test]
fn the_lead_time_is_that_of_the_settings() {
    let (_directory, paths) = installed("lead-time");
    let (runtime, execution) = started();
    let settings = Settings::from_toml("certificate_alert_lead_time = 30").expect("good");
    let names = setup_of(&execution, &paths, &settings);
    assert_eq!(
        names.setup.lead_time(),
        settings.certificate_alert_lead_time()
    );
    until_ended(runtime, &execution, |_| Ok(())).expect("ended");
}

/// The host of the tests has no directory of the peers: the Core serves its CLI all the same.
#[test]
fn a_core_without_the_directory_of_the_gateway_says_so_and_goes_on() {
    let (directory, paths) = installed("no-gateway");
    let (runtime, execution) = started();
    let started = |runtime: &Runtime| {
        let directory = optional(&directory);
        let names = setup_of(&execution, &paths, &Settings::default());
        let stop = Stop::default();
        let sockets = prepare(
            runtime,
            &execution,
            &paths,
            &directory,
            &stop,
            &names,
            &Parts::default(),
        )?;
        let sockets = sockets.as_ref().expect("open");
        listen_gateway(
            sockets,
            Arc::new(units_helper()),
            &names,
            execution.trail(),
            execution.alerts(),
        );
        // Story 11.1: `vilicus status` has it, whatever became of the alert.
        let health = names.setup.health(std::time::Instant::now(), noon());
        assert_eq!(health, vilicus_proto::health::GatewayHealth::NoSocket);
        Ok(())
    };
    until_ended(runtime, &execution, started).expect("started");
    let lines = crate::log::captured::lines().concat();
    assert!(lines.contains("the Gateway has no socket"), "{lines}");
    let stored = core_db::store_of(&paths).transaction(crate::alert::queue::all);
    let missing = crate::alert::InstanceAdminAlert::GatewaySocketMissing.into();
    let told = stored.expect("read").into_iter();
    let told: Vec<_> = told.filter(|one| one.alert == missing).collect();
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].over_at, None);

    // A Core of a later start, which has it.
    let alerts = Alerts::default();
    tell_listening(Ok(()), &alerts);
    assert!(alerts.raised().is_empty());
    let given: Result<Vec<Over>, ()> = alerts.drain(|_, over| Ok(over.to_vec()));
    assert_eq!(given.expect("given"), [Over::GatewaySocketMissing]);
}

/// The next Core has the data as soon as the last one ended.
#[test]
fn the_data_directory_is_free_once_its_core_ended() {
    let (directory, paths) = installed("next-core");
    for _ in 0..2 {
        let (runtime, execution) = started();
        let started = |runtime: &Runtime| {
            let stop = Stop::default();
            let directory = optional(&directory);
            prepare_it(runtime, &execution, &paths, &directory, &stop)
        };
        until_ended(runtime, &execution, started).expect("started");
        assert!(execution.core_db().is_some());
    }
}

/// `core.db` is open and its writer runs when a socket cannot be made: the start ends only once the file
/// is closed.
#[test]
fn a_start_that_fails_beside_an_open_core_db_waits_for_its_end() {
    let (directory, paths) = installed("failed-start");
    std::fs::create_dir_all(directory.join("admin/admin.sock/in-the-way")).expect("made");
    let (runtime, execution) = started();
    let refused = until_ended(runtime, &execution, |runtime| {
        let stop = Stop::default();
        let directory = optional(&directory);
        prepare_it(runtime, &execution, &paths, &directory, &stop)
    });
    let refused = refused.expect_err("refused");
    assert!(
        matches!(refused, StartError::Sockets(SocketError::Io { .. })),
        "{refused}"
    );
    assert!(execution.core_db().is_some(), "it was open");
    assert_eq!(execution.threads_left(), 0);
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

/// Has the attempt that is due made, and waits for its end.
fn attempted(execution: &Execution) {
    assert!(execution.turn_core_db(), "due");
    // Its writer stays when it opened the file.
    while execution.threads_at_work() > usize::from(execution.core_db().is_some()) {
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Review M3: an opening the host prevents is tried again, off the loop's thread, after a wait that
/// doubles; once it succeeds, what waited is stored and the instance admin told. A wrong key is tried
/// once.
#[test]
fn an_opening_the_host_prevents_is_tried_again() {
    key_memory();
    let data = scratch_dir("retry-core-db");
    let instance_key = data.join("instance-key");
    std::fs::write(&instance_key, [0x42; 32]).expect("written");
    let paths = CorePaths { instance_key, data };
    let clocks = Arc::new(SetClocks::at(noon()));
    let zone = vilicus_types::TimeZoneName::parse("UTC").expect("a name");
    core_db::create(&paths, &zone, BesideNewCoreDb::NewWrappers, &*clocks).expect("created");
    let second = Duration::from_secs(1);
    let wall = noon();

    let (runtime, execution) = started();
    execution
        .alerts()
        .raise(crate::alert::AdultsAlert::WrappersRefused);
    let mut other = core_db::store_of(&paths);
    other
        .transaction(|_| {
            // The write lock is held, so no opening can write.
            let refused = execution.open_core_db(&paths, Arc::<SetClocks>::clone(&clocks));
            assert!(refused.expect_err("locked").may_pass());
            for wait in [1, 2, 4] {
                clocks.pass(second * wait - Duration::from_millis(1));
                assert!(!execution.turn_core_db(), "not due, {wait}");
                clocks.pass(Duration::from_millis(1));
                attempted(&execution);
                assert!(execution.core_db().is_none());
            }
            Ok::<_, vilicus_storage::Error>(())
        })
        .expect("released");
    drop(other);
    let lines = crate::log::captured::lines().concat();
    assert!(lines.contains("core.db is still not open: "), "{lines}");
    clocks.pass(second * 8);
    attempted(&execution);
    let core_db = execution.core_db().expect("open");
    let queued = runtime.block_on(core_db.alerts()).expect("read");
    let alerts: Vec<_> = queued.iter().map(|one| one.alert.clone()).collect();
    assert_eq!(
        alerts,
        [
            crate::alert::Alert::from(crate::alert::AdultsAlert::WrappersRefused),
            crate::alert::InstanceAdminAlert::CoreDbOpenedLate.into(),
        ]
    );
    assert!(queued[0].raised_at > wall);
    assert!(!execution.turn_core_db(), "a turn of the open file");
    assert_eq!(end(runtime, &execution, CLOSE_BOUND, POOL_BOUND), 0);
    // With it goes its lock on the data directory.
    drop(execution);

    let (runtime, execution) = started();
    std::fs::write(&paths.instance_key, [0x43; 32]).expect("another key");
    let refused = execution.open_core_db(&paths, Arc::<SetClocks>::clone(&clocks));
    assert!(!refused.expect_err("another key").may_pass());
    clocks.pass(second * 3600);
    assert!(!execution.turn_core_db());

    // A credential that cannot be read for now, and then holds another key.
    std::fs::remove_file(&paths.instance_key).expect("removed");
    let refused = execution.open_core_db(&paths, Arc::<SetClocks>::clone(&clocks));
    assert!(refused.expect_err("no key").may_pass());
    std::fs::write(&paths.instance_key, [0x43; 32]).expect("another key");
    clocks.pass(second);
    attempted(&execution);
    clocks.pass(second * 3600);
    assert!(!execution.turn_core_db(), "refused for good");
    assert_eq!(end(runtime, &execution, CLOSE_BOUND, POOL_BOUND), 0);
}

/// D162: a `wrappers.db` missing at the start is told once a `core.db` that opened late says there was
/// one.
#[test]
fn a_late_core_db_tells_that_wrappers_is_missing() {
    let paths = core_db::tests::new_paths("retry-wrappers");
    let clocks = Arc::new(SetClocks::at(noon()));
    let zone = vilicus_types::TimeZoneName::parse("UTC").expect("a name");
    core_db::create(&paths, &zone, BesideNewCoreDb::NewWrappers, &*clocks).expect("created");
    let (runtime, execution) = started();
    core_db::store_of(&paths)
        .transaction(|tables| {
            let refused = execution.open_core_db(&paths, Arc::<SetClocks>::clone(&clocks));
            assert!(refused.expect_err("locked").may_pass());
            tables.set_wrapper_counter(vilicus_storage::WrapperCounterRow {
                confirmed: Some(3),
                intended: None,
            })
        })
        .expect("written");
    clocks.pass(Duration::from_secs(1));
    attempted(&execution);
    let core_db = execution.core_db().expect("open");
    let queued = runtime.block_on(core_db.alerts()).expect("read");
    let missing = crate::alert::Alert::from(crate::alert::AdultsAlert::WrappersMissing);
    assert!(queued.iter().any(|one| one.alert == missing), "{queued:?}");
    assert_eq!(end(runtime, &execution, CLOSE_BOUND, POOL_BOUND), 0);
}

/// Review M3: the wait between two attempts has a bound, and the end of the Core ends them.
#[test]
fn the_wait_is_bounded_and_a_stop_ends_the_attempts() {
    key_memory();
    let data = scratch_dir("retry-bounded");
    let instance_key = data.join("instance-key");
    let paths = CorePaths { instance_key, data };
    let clocks = Arc::new(SetClocks::at(noon()));
    let (runtime, execution) = started();
    let refused = execution.open_core_db(&paths, Arc::<SetClocks>::clone(&clocks));
    assert!(refused.expect_err("no key").may_pass());
    let longest = Duration::from_secs(300);
    for _ in 0..20 {
        clocks.pass(longest);
        attempted(&execution);
    }
    clocks.pass(longest);
    assert_eq!(end(runtime, &execution, CLOSE_BOUND, POOL_BOUND), 0);
    assert!(!execution.turn_core_db(), "stopped");
    assert!(matches!(
        execution.open_core_db(&paths, Arc::<SetClocks>::clone(&clocks)),
        Err(core_db::CoreDbUnavailable::AlreadyOpen)
    ));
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
    assert_eq!(execution.clock_trust(), core_db::ClockTrust::Unknown);
    assert!(!execution.clock_trust().is_trusted(), "the strict case");
    let open = || execution.open_core_db(&paths, Arc::<SetClocks>::clone(&clocks));
    open().expect("opened");
    assert!(matches!(
        open(),
        Err(core_db::CoreDbUnavailable::AlreadyOpen)
    ));
    let core_db = execution.core_db().expect("open");
    assert!(execution.clock_trust().is_trusted());
    let veto = StartDeadline::AdultVeto {
        change: ella(),
        by: ella(),
    };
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
    assert_eq!(execution.threads_left(), 0);
}

/// Story 11.6: at the stop the sink that there is then is sent a last record, and only then the way to the network is
/// closed. The sender looks every few seconds, so a sink set just before it is known to the stop alone; the proxy is given
/// it, and the connection to the proxy ends after that.
#[test]
fn the_last_record_goes_before_the_way_to_the_network_ends() {
    let (directory, paths) = installed("reach-out");
    let only_mine = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(&directory, only_mine).expect("set");
    let socket = directory.join("control.sock");
    let asked = proxy(&socket, right);
    let (runtime, execution) = started();
    let clocks = Arc::new(SetClocks::at(noon()));
    execution.open_core_db(&paths, clocks).expect("opened");
    let stop = Stop::default();
    let _way = reach_out(&runtime, &execution, socket, &stop).expect("a thread");
    let allowed = |request| match request {
        EgressRequest::Configure(rules) => Some(rules.callers[0].allow.clone()),
        _ => None,
    };
    let first = asked.recv_timeout(Duration::from_secs(20)).expect("asked");
    assert_eq!(allowed(first), Some(vec![]));
    let set = execution
        .core_db()
        .expect("open")
        .transaction(|tables, now| {
            tables.set_audit_sink(&AuditSinkRow {
                host: "sink.example.org".to_owned(),
                port: 8443,
                path: "/a".to_owned(),
                set_at: now,
                taken: None,
                failing_since: None,
                is_told: false,
            })
        });
    runtime.block_on(set).expect("set");
    // The stop waits for the last look at `core.db`, as for an action.
    assert_eq!(execution.trail().actions().count(), 1);
    stop.begin();
    runtime.block_on(execution.stop(CLOSE_BOUND));
    let sink = Destination {
        host: "sink.example.org".to_owned(),
        port: 8443,
    };
    let given: Vec<_> = asked.try_iter().filter_map(allowed).collect();
    assert_eq!(given, [vec![sink]]);
}

/// Story 11.6: what is done last is done after the last audit entries were sent, and what does not end keeps the end of
/// the Core no longer than its bound. The key of the records is gone then, whether there was a sink or not.
#[test]
fn what_is_done_last_does_not_hold_the_end() {
    for hangs in [false, true] {
        let (directory, paths) = installed("last-work");
        let (runtime, execution) = started();
        let (did, done) = mpsc::channel();
        let ended = until_ended(runtime, &execution, |runtime| {
            let stop = Stop::default();
            let sockets = prepare_it(runtime, &execution, &paths, &optional(&directory), &stop)?;
            execution.do_last(async move {
                did.send(()).expect("the test waits");
                if hangs {
                    std::future::pending::<()>().await;
                }
            });
            Ok(sockets)
        });
        ended.expect("no thread is left");
        done.try_recv().expect("it was done");
        let core_db = execution.core_db().expect("it was open");
        let note = vilicus_proto::audit_sink::SinkNote {
            record: crate::record::tests_call::ella(),
            taken: None,
            at: noon(),
            end: None,
        };
        assert_eq!(core_db.sink_seal().record(&note), None);
    }
}

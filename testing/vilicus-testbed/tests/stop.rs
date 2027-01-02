//! Story 5.1: SIGTERM during a call of module code. The keys are wiped at once. A call that ends
//! commits, its audit entry is acknowledged, its file closes with an empty write-ahead log, and the Core
//! ends with status 0. A call that never ends has the Core abort within its bound, with no core
//! written; a Core whose storage library cannot be initialised never reports readiness.
//! Story 6.2, AC6: a Core that is killed before it knows that the entry of a write is recorded has it recorded
//! once, whatever the writer did of it.
//! Story 6.3, AC1: a write is answered while the writer records nothing, and its entry, which waits in the spool,
//! outlives the Core.
//! Story 11.5: root has the reference module take an event that it kept failing, once it is mended.

use std::io::{BufRead, BufReader, Lines, Read};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Output, Stdio};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use vilicus_proto::audit::{
    AUDIT_HASH_LEN, AuditCompared, AuditEntry, AuditHash, AuditIdentifiers, AuditMessage,
    AuditOutcome, AuditPosition, AuditReceipt, AuditReply, AuditRequest, ParametersHash,
};
use vilicus_proto::message::{FIRST_VERSION, Hello, HelloReply, Message, Request, Response};
use vilicus_proto::{SocketKind, frame};
use vilicus_types::{EVENT_DELIVERY_ATTEMPTS, ErrorCode, Id};

const SIGABRT: i32 = 6;

/// Far above what any step of these tests takes.
const LONG: Duration = Duration::from_secs(30);

/// The id of the writer's log.
const LOG: [u8; 16] = *b"\x01\x7f\x22\xe2\x79\xb0\x7c\xc3\x98\xc4\xdc\x0c\x0c\x07\x39\x00";

fn position(sequence: u64) -> AuditPosition {
    AuditPosition {
        sequence,
        hash: AuditHash([0; AUDIT_HASH_LEN]),
    }
}

/// How the writer of the test does with an entry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Records,
    /// Keeps it, and never answers.
    RecordsUnsaid,
    /// Forgets it, and never answers.
    Forgets,
}

struct Log {
    /// How the writer does with the entries of `testbed.act`, and how many of these it was sent.
    mode: Mode,
    sent: usize,
    entries: Vec<AuditEntry>,
}

/// An audit writer of the test.
#[derive(Clone)]
struct Writer(Arc<(Mutex<Log>, Condvar)>);

impl Writer {
    fn new(socket: &Path) -> Self {
        let writer = Self(Arc::new((
            Mutex::new(Log {
                mode: Mode::Records,
                sent: 0,
                entries: Vec::new(),
            }),
            Condvar::new(),
        )));
        let listener = UnixListener::bind(socket).expect("bound");
        let serving = writer.clone();
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let serving = serving.clone();
                std::thread::spawn(move || serving.serve(client.expect("a client")));
            }
        });
        writer
    }

    fn set(&self, mode: Mode) {
        self.0.0.lock().expect("held").mode = mode;
    }

    fn serve(&self, mut client: UnixStream) -> Option<()> {
        const KIND: SocketKind = SocketKind::Control;
        let _: Hello = frame::read_message(&mut client, KIND).ok()?;
        frame::write_message(&mut client, KIND, &HelloReply::Accepted(FIRST_VERSION)).ok()?;
        loop {
            let asked: AuditMessage = frame::read_message(&mut client, KIND).ok()?;
            let answer: AuditMessage = match asked {
                Message::Request(Request {
                    request_id,
                    body: AuditRequest::Check,
                    ..
                }) => Message::Response(Response {
                    request_id,
                    result: Ok(AuditReply::Ready(Id::from_bytes(LOG).expect("an id"))),
                }),
                Message::Request(Request {
                    request_id,
                    body: AuditRequest::Compare(_),
                    ..
                }) => {
                    let entries = self.0.0.lock().expect("held").entries.len();
                    Message::Response(Response {
                        request_id,
                        result: Ok(AuditReply::Compared(AuditCompared {
                            log: Id::from_bytes(LOG).expect("an id"),
                            end: position(entries as u64),
                            has_seen: true,
                        })),
                    })
                }
                Message::Request(Request {
                    request_id,
                    body: AuditRequest::Append(entry),
                    ..
                }) => {
                    let Some(sequence) = self.record(*entry) else {
                        continue;
                    };
                    Message::Response(Response {
                        request_id,
                        result: Ok(AuditReply::Recorded(AuditReceipt {
                            log: Id::from_bytes(LOG).expect("an id"),
                            position: position(sequence),
                        })),
                    })
                }
                _ => Message::Pong,
            };
            frame::write_message(&mut client, KIND, &answer).ok()?;
        }
    }

    /// The place of `entry`, when it is answered.
    fn record(&self, entry: AuditEntry) -> Option<u64> {
        let mut state = self.0.0.lock().expect("held");
        let Log {
            mode,
            sent,
            entries,
        } = &mut *state;
        let is_of_the_act = entry.action.as_str() == "testbed.act";
        let mode = if is_of_the_act { *mode } else { Mode::Records };
        *sent += usize::from(is_of_the_act);
        self.0.1.notify_all();
        if mode == Mode::Forgets {
            return None;
        }
        let known = entries.iter().position(|known| known.id == entry.id);
        if let Some(place) = known {
            assert_eq!(entries[place], entry, "the same to the byte");
        } else {
            entries.push(entry);
        }
        (mode == Mode::Records).then_some(known.unwrap_or(entries.len() - 1) as u64 + 1)
    }

    /// Returns once `count` entries of the act were sent.
    fn wait_sent(&self, count: usize) {
        let state = self.0.0.lock().expect("held");
        let waited = self
            .0
            .1
            .wait_timeout_while(state, LONG, |state| state.sent < count);
        assert!(!waited.expect("held").1.timed_out(), "{count} entries");
    }

    /// The outcomes recorded of `action`.
    fn outcomes(&self, action: &str) -> Vec<AuditOutcome> {
        let state = self.0.0.lock().expect("held");
        let entries = state.entries.iter();
        let of_action = entries.filter(|entry| entry.action.as_str() == action);
        of_action.map(|entry| entry.outcome.clone()).collect()
    }
}

/// The Core of the testbed with one call running over new files.
struct Core {
    process: Child,
    lines: Lines<BufReader<ChildStdout>>,
    directory: PathBuf,
}

/// A directory of `label` with a new `core.db`, and one of its own for the socket of an audit writer.
fn scratch(label: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!("testbed{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("scratch directory");
    testbed("--create-core-db", &directory);
    directory
}

/// What the testbed prints for `option` on `directory`, in a process of its own.
fn testbed(option: &str, directory: &Path) -> String {
    let output = testbed_output(option, directory);
    assert!(output.status.success(), "{option}: {output:?}");
    String::from_utf8(output.stdout).expect("UTF-8")
}

fn testbed_output(option: &str, directory: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vilicus-testbed"))
        .args(["core", option])
        .arg(directory)
        .output()
        .expect("started")
}

/// The accumulated uptime in what `--read-core-db` printed, in milliseconds.
fn uptime(stored: &str) -> u64 {
    let line = stored.lines().next().expect("a line");
    let value = line.strip_prefix("uptime: ").expect("the uptime");
    let value = value.strip_suffix(" ms").expect("in milliseconds");
    value.parse().expect("a number")
}

/// Returns once an audit entry waits in the spool of the Core that runs on `directory`.
fn wait_spooled(directory: &Path) {
    let begun = Instant::now();
    loop {
        let output = testbed_output("--read-core-db", directory);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        // The Core has the file to itself in the product, and may hold its lock longer than another process waits.
        let is_held = stderr.contains("database is locked");
        assert!(output.status.success() || is_held, "{output:?}");
        if output.status.success() && !stdout.contains("spooled: 0\n") {
            return;
        }
        assert!(begun.elapsed() < LONG, "no entry in the spool: {output:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

impl Core {
    /// Returns once the call runs, whose entry goes to the audit writer that listens on `audit`.
    fn start(option: &str, directory: PathBuf, audit: Option<&Path>) -> Self {
        let mut core = Self::spawn(option, directory, audit);
        assert_eq!(core.line(), "the call runs");
        core
    }

    fn spawn(option: &str, directory: PathBuf, audit: Option<&Path>) -> Self {
        let mut process = Command::new(env!("CARGO_BIN_EXE_vilicus-testbed"))
            .args(["core", option])
            .arg(&directory)
            .args(audit)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("started");
        let lines = BufReader::new(process.stdout.take().expect("piped")).lines();
        Self {
            process,
            lines,
            directory,
        }
    }

    /// Kills the Core after `limit`, unless what this gives is dropped before: a line that does not come then fails the
    /// test.
    fn ends_within(&self, limit: Duration) -> mpsc::Sender<()> {
        let (done, is_done) = mpsc::channel();
        let process = self.process.id().to_string();
        std::thread::spawn(move || {
            if is_done.recv_timeout(limit) == Err(mpsc::RecvTimeoutError::Timeout) {
                let _ = Command::new("sh")
                    .args(["-c", &format!("kill -KILL {process}")])
                    .status();
            }
        });
        done
    }

    fn line(&mut self) -> String {
        self.lines.next().expect("a line").expect("UTF-8")
    }

    fn terminate(&self) {
        let sent = Command::new("sh")
            .args(["-c", &format!("kill -TERM {}", self.process.id())])
            .status()
            .expect("sh");
        assert!(sent.success());
    }

    fn messages(&mut self) -> String {
        let mut messages = String::new();
        let mut stderr = self.process.stderr.take().expect("piped");
        stderr.read_to_string(&mut messages).expect("UTF-8");
        messages
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn a_call_running_at_sigterm_commits_after_the_keys_are_wiped() {
    let directory = scratch("--stop-during-a-call");
    let socket = directory.join("append.sock");
    let writer = Writer::new(&socket);
    let mut core = Core::start("--stop-during-a-call", directory, Some(&socket));
    assert!(writer.outcomes("testbed.act").is_empty());
    core.terminate();
    assert_eq!(core.line(), "committed: true, keys wiped: true");
    let status = core.process.wait().expect("ended");
    let messages = core.messages();
    assert_eq!(status.code(), Some(0), "{messages}");
    assert!(messages.ends_with("vilicus core: stopped\n"), "{messages}");
    assert!(messages.contains("slow action"), "{messages}");
    // A file that did not close in order, or that could not be written, says so, and leaves its log behind.
    for wrong in [
        "closed with a failure",
        "a call still runs",
        "cannot be written",
        "did not end",
        "did not run the end",
    ] {
        assert!(!messages.contains(wrong), "{messages}");
    }
    // Story 6.2, AC5: with the keys wiped, before the process ended.
    assert_eq!(writer.outcomes("testbed.act"), [AuditOutcome::Done]);
    assert_eq!(writer.outcomes("instance.create"), [AuditOutcome::Done]);
    // D176: the key of the parameters outlives the others, or the entry would say nothing of them.
    for entry in &writer.0.0.lock().expect("held").entries {
        assert_ne!(entry.parameters, ParametersHash::NONE, "{}", entry.action);
    }
    // Second review of Story 5.2, N1: the alert was raised after the wipe, and the call took 2 seconds
    // of an uptime that is saved each minute only.
    let stored = testbed("--read-core-db", &core.directory);
    assert!(
        stored.contains("alert: InstanceAdmin(CoreDbOpenedLate)"),
        "{stored}"
    );
    assert!(uptime(&stored) >= 1_900, "{stored}");
    for entry in std::fs::read_dir(&core.directory).expect("read") {
        let entry = entry.expect("an entry");
        let name = entry.file_name().into_string().expect("UTF-8");
        let length = entry.metadata().expect("metadata").len();
        assert!(!name.ends_with("-wal") || length == 0, "{name}: {length}");
    }
}

/// The exit handler of OpenSSL would free what the running call uses, so none runs: the process
/// aborts, within its bound of 16 seconds, after its limit on core files was seen at zero.
#[test]
fn a_call_that_never_ends_has_the_core_abort_without_a_core_file() {
    let option = "--stop-during-an-endless-call";
    let mut core = Core::start(option, scratch(option), None);
    let limits = format!("/proc/{}/limits", core.process.id());
    let limits = std::fs::read_to_string(limits).expect("limits");
    let limit = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max core file size"))
        .expect("the limit");
    assert!(limit.split_whitespace().take(2).all(|value| value == "0"));
    // Story 5.3, second review, M1: no other Core runs on its files. This host has no runtime directory,
    // whose lock would have stopped it before.
    let second = Command::new("timeout")
        .args(["20", env!("CARGO_BIN_EXE_vilicus-testbed"), "core"])
        .arg("--stop-during-an-endless-call")
        .arg(&core.directory)
        .output()
        .expect("started");
    let refused = String::from_utf8(second.stderr).expect("UTF-8");
    assert_eq!(second.status.code(), Some(1), "{refused}");
    assert!(refused.contains("is another Core's"), "{refused}");
    core.terminate();
    let asked = Instant::now();
    let status = core.process.wait().expect("ended");
    let took = asked.elapsed();
    let messages = core.messages();
    assert_eq!(status.signal(), Some(SIGABRT), "{status}: {messages}");
    assert!(!status.core_dumped());
    assert!(messages.contains("aborting: 1 threads"), "{messages}");
    assert!(!messages.contains("stopped"), "{messages}");
    assert!(took < Duration::from_secs(20), "{took:?}");
    // The writer of core.db was not the stuck one: it was told to stop after 10 seconds.
    let stored = testbed("--read-core-db", &core.directory);
    assert!(uptime(&stored) >= 9_900, "{stored}");
}

/// Story 6.2, AC6: SIGKILL between the commit of a write and the acknowledgement of its entry, which the log
/// got or not. The next unlock has it recorded, and the one after does not send it again.
#[test]
fn a_core_killed_before_the_acknowledgement_has_the_entry_recorded_once() {
    for (label, mode) in [
        ("-kill-forgotten", Mode::Forgets),
        ("-kill-unsaid", Mode::RecordsUnsaid),
    ] {
        let directory = scratch(label);
        let socket = directory.join("append.sock");
        let writer = Writer::new(&socket);
        writer.set(mode);
        let unlock = || Core::spawn("--unlock", directory.clone(), Some(&socket));
        let mut killed = unlock();
        assert_eq!(killed.line(), "unlocked");
        writer.wait_sent(1);
        killed.process.kill().expect("killed");
        killed.process.wait().expect("ended");
        // Its directory is that of the next ones.
        std::mem::forget(killed);
        writer.set(Mode::Records);
        let mut sent = Vec::new();
        for _ in 0..2 {
            let mut core = unlock();
            assert_eq!(core.line(), "unlocked");
            writer.wait_sent(2);
            // Time for an entry that is sent once more.
            std::thread::sleep(Duration::from_millis(500));
            core.terminate();
            let status = core.process.wait().expect("ended");
            assert_eq!(status.code(), Some(0), "{}", core.messages());
            std::mem::forget(core);
            sent.push(writer.0.0.lock().expect("held").sent);
        }
        assert_eq!(writer.outcomes("testbed.act"), [AuditOutcome::Done]);
        assert_eq!(sent, [2, 2], "{label}: sent at the first unlock alone");
        std::fs::remove_dir_all(&directory).expect("removed");
    }
}

/// Story 6.3, AC1: the entry waits in the spool as the Core is killed or stopped, and the next Core has it
/// recorded once. After a stop it waits there alone, and is sent once. A killed Core may not have removed it from the
/// file yet, from where it is sent too, and so it is after a call that was answered before the spool had it: on a
/// disk that is slow for longer than a call waits.
#[test]
fn an_entry_in_the_spool_outlives_the_core() {
    for (label, is_killed) in [("-spool-killed", true), ("-spool-stopped", false)] {
        let directory = scratch(label);
        let socket = directory.join("append.sock");
        let writer = Writer::new(&socket);
        writer.set(Mode::Forgets);
        let start = || Core::spawn("--unlock", directory.clone(), Some(&socket));
        let mut first = start();
        assert_eq!(first.line(), "unlocked");
        writer.wait_sent(1);
        wait_spooled(&directory);
        let is_in_the_file_too = first.line() != "answered";
        if is_killed {
            first.process.kill().expect("killed");
            first.process.wait().expect("ended");
        } else {
            first.terminate();
            let status = first.process.wait().expect("ended");
            assert_eq!(status.code(), Some(0), "{}", first.messages());
        }
        // Its directory is that of the next ones.
        std::mem::forget(first);
        assert!(writer.outcomes("testbed.act").is_empty(), "{label}");
        writer.set(Mode::Records);
        let before = writer.0.0.lock().expect("held").sent;
        for _ in 0..2 {
            let mut core = start();
            assert_eq!(core.line(), "unlocked");
            writer.wait_sent(before + 1);
            // Time for an entry that is sent once more.
            std::thread::sleep(Duration::from_millis(500));
            core.terminate();
            let status = core.process.wait().expect("ended");
            assert_eq!(status.code(), Some(0), "{}", core.messages());
            std::mem::forget(core);
            let sent = writer.0.0.lock().expect("held").sent;
            let is_sent_once = sent == before + 1;
            assert!(
                is_sent_once || is_killed || is_in_the_file_too,
                "{label}: {sent}"
            );
        }
        assert_eq!(writer.outcomes("testbed.act"), [AuditOutcome::Done]);
        std::fs::remove_dir_all(&directory).expect("removed");
    }
}

#[test]
fn a_core_without_its_storage_library_never_reports_ready() {
    let path = std::env::temp_dir().join(format!("testbed-storage-{}", std::process::id()));
    let systemd = UnixDatagram::bind(&path).expect("bound");
    systemd.set_nonblocking(true).expect("non-blocking");
    // A Core that started would run until it is stopped.
    let output = Command::new("timeout")
        .args([
            "20",
            env!("CARGO_BIN_EXE_vilicus-testbed"),
            "core",
            "--without-storage",
        ])
        .env("NOTIFY_SOCKET", &path)
        .output()
        .expect("started");
    let messages = String::from_utf8(output.stderr).expect("UTF-8");
    assert_eq!(output.status.code(), Some(1), "{messages}");
    assert!(
        messages.contains("not started: the storage library"),
        "{messages}"
    );
    let told = systemd.recv(&mut [0; 64]);
    assert!(told.is_err(), "systemd was told something");
    let _ = std::fs::remove_file(&path);
}

/// Story 11.5, AC1, AC2, AC4: the event is a dead letter after its last attempt, and stays one while its consumer fails.
/// The later event goes ahead once the consumer is mended, and the replay then has its effect once. Each replay has its
/// entry, with the id.
#[test]
fn an_event_that_the_reference_module_kept_failing_is_replayed_once() {
    let directory = scratch("-replay");
    let socket = directory.join("append.sock");
    let writer = Writer::new(&socket);
    let mut core = Core::spawn("--replay", directory, Some(&socket));
    let _ended = core.ends_within(Duration::from_secs(120));
    let mut line = || {
        let is_of_a_call = |line: &String| line == "answered";
        std::iter::repeat_with(|| core.line())
            .find(|line| !is_of_a_call(line))
            .expect("a line")
    };
    assert_eq!(line(), "waiting: 1, tallies: 0");
    let id = line();
    let id = Id::parse(id.strip_prefix("id: ").expect("the id")).expect("an id");
    assert_eq!(line(), "replay: admin.replay_failed");
    assert_eq!(line(), "the later one: 1");
    assert_eq!(line(), "replay: done");
    assert_eq!(line(), "replay: admin.already_replayed");
    assert_eq!(line(), "waiting: 0, tallies: 2");
    core.terminate();
    let status = core.process.wait().expect("ended");
    assert_eq!(status.code(), Some(0), "{}", core.messages());
    let code = |code| ErrorCode::parse(code).expect("a code");
    assert_eq!(
        writer.outcomes("events.replay"),
        [
            AuditOutcome::Failed(code("admin.replay_failed")),
            AuditOutcome::Done,
            AuditOutcome::Refused(code("admin.already_replayed")),
        ]
    );
    let of_the_letter = AuditIdentifiers::new(vec![id]).expect("one");
    let entries = &writer.0.0.lock().expect("held").entries;
    let replays = entries
        .iter()
        .filter(|entry| entry.action.as_str() == "events.replay");
    for entry in replays {
        assert_eq!(entry.identifiers, of_the_letter);
    }
}

/// Story 10.3, AC9: a consumer that ends the process each time is given its event as often as it may. Then the event is a
/// dead letter, and the next one is delivered.
#[test]
fn an_event_whose_consumer_ends_the_process_becomes_a_dead_letter() {
    let directory = scratch("-ending-consumer");
    let socket = directory.join("append.sock");
    let writer = Writer::new(&socket);
    for attempt in 1..=EVENT_DELIVERY_ATTEMPTS {
        let mut ending = Command::new(env!("CARGO_BIN_EXE_vilicus-testbed"))
            .args(["core", "--ending-consumer"])
            .args([&directory, &socket])
            .spawn()
            .expect("started");
        let begun = Instant::now();
        let status = loop {
            if let Some(status) = ending.try_wait().expect("asked") {
                break status;
            }
            if begun.elapsed() > LONG {
                let _ = ending.kill();
                panic!("attempt {attempt}: the consumer did not run");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(status.signal(), Some(SIGABRT), "attempt {attempt}");
    }
    let mut core = Core::spawn("--ending-consumer", directory, Some(&socket));
    let _ended = core.ends_within(Duration::from_secs(120));
    while core.line() != "the later one is delivered" {}
    let stored = testbed("--read-core-db", &core.directory);
    assert!(stored.contains("DeadLetter"), "{stored}");
    core.terminate();
    assert_eq!(core.process.wait().expect("ended").code(), Some(0));
    // That of the later event.
    let reactions = writer.outcomes("reference.tally_item");
    assert_eq!(reactions, [AuditOutcome::Done]);
}

//! Story 10.1, AC1 and AC7: what the Core takes the answers of the units helper for. The helper and systemd are
//! played here; the release gates have real ones.

use std::collections::HashMap;
use std::fs::Permissions;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex as StdMutex, MutexGuard};

use vilicus_proto::mcp::{Arguments, Fault, Object, Tool};
use vilicus_proto::message::PEER_PROTOCOL;
use vilicus_types::{ClientError, UtcMillis};

use super::*;
use crate::sockets::Connection;
use crate::sockets::tests::{Client, Core, Helper, LIMITS, list, make_peer};

const QUICK: Bounds = Bounds {
    answer: Duration::from_secs(5),
    start: Duration::from_millis(400),
    stop: Duration::from_millis(400),
    again: Duration::from_millis(10),
};

fn plugin() -> Instance {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    Instance::plugin(&format!("played-{number}")).expect("a name")
}

struct NoTools;

impl Tools for NoTools {
    fn list(&self, _: &AiProcess) -> Vec<Tool> {
        Vec::new()
    }

    async fn call(
        &self,
        _: &AiProcess,
        _: &Arc<Connection>,
        _: &str,
        _: Arguments,
    ) -> Result<Result<Object, ClientError>, Fault> {
        Err(Fault::InvalidParams)
    }
}

/// What systemd does with a job, and what the helper says of it.
#[derive(Clone, Copy)]
struct Job {
    said: &'static str,
    is_done: bool,
}

const QUEUED: Job = Job {
    said: "queued\n",
    is_done: true,
};

/// Where systemd has the processes of `unit`.
fn group_of(unit: &str) -> String {
    format!("/vilicus.slice/vilicus-instances.slice/{unit}")
}

/// The units that systemd has, each with the word of the helper for it.
#[derive(Clone)]
struct Units {
    peers: PathBuf,
    cgroups: PathBuf,
    said: Arc<StdMutex<HashMap<String, &'static str>>>,
}

impl Units {
    /// Has `unit` run, with this process in it and a new directory, unless it is there.
    fn run(&self, unit: &str) {
        if self.said().contains_key(unit) {
            return;
        }
        make_peer(&self.peers, unit);
        list(&self.cgroups, &group_of(unit), &[std::process::id()]);
        self.said().insert(unit.to_owned(), "active");
    }

    /// Has `unit` end, if it is there.
    fn end(&self, unit: &str) {
        if self.said().remove(unit).is_none() {
            return;
        }
        let group = self.cgroups.join(&group_of(unit)[1..]);
        for directory in [self.peers.join(unit), group] {
            std::fs::remove_dir_all(directory).expect("removed");
        }
    }

    fn said(&self) -> MutexGuard<'_, HashMap<String, &'static str>> {
        self.said.lock().expect("units")
    }
}

/// A Core on a host whose systemd does `start` and `stop`.
struct Host {
    core: Core,
    helper: Helper,
    instances: Instances<NoTools>,
    units: Units,
}

impl Host {
    fn new(start: Job, stop: Job) -> Self {
        let core = Core::new(LIMITS);
        let units = Units {
            peers: core.peers.clone(),
            cgroups: core.cgroups.clone(),
            said: Arc::default(),
        };
        let systemd = units.clone();
        let helper = Helper::answering(move |line, connection| {
            let (verb, unit) = line.split_once(' ').expect("a verb and a unit");
            let said = match verb {
                "start" => {
                    if start.is_done {
                        systemd.run(unit);
                    }
                    start.said.to_owned()
                }
                "stop" => {
                    if stop.is_done {
                        systemd.end(unit);
                    }
                    stop.said.to_owned()
                }
                "cgroup" => match systemd.said().get(unit) {
                    Some(said) => format!("{said} {}\n", group_of(unit)),
                    None => "inactive\n".to_owned(),
                },
                other => panic!("{other}"),
            };
            let _ = connection.write_all(said.as_bytes());
        });
        let sockets = Arc::clone(&core.sockets);
        let instances = Instances::within(sockets, helper.client(), Arc::new(NoTools), QUICK);
        Self {
            core,
            helper,
            instances,
            units,
        }
    }

    fn start(&self, instance: &Instance) -> Result<(), NotStarted> {
        self.core.block_on(self.instances.start(instance))
    }

    fn stop(&self, instance: &Instance) -> Result<(), NotStopped> {
        self.core.block_on(self.instances.stop(instance))
    }

    fn runs(&self, instance: &Instance) -> bool {
        self.units.said().contains_key(instance.unit().as_str())
    }

    fn connect(&self, instance: &Instance) -> std::io::Result<UnixStream> {
        UnixStream::connect(self.core.path(instance.unit().as_str()))
    }

    /// Whether a client that connects now hears of the Core.
    fn is_served(&self, instance: &Instance) -> bool {
        let connected = self.connect(instance);
        connected.is_ok_and(|socket| !Client(socket).is_closed())
    }

    /// The verbs asked so far.
    fn verbs(&self) -> Vec<String> {
        let verb = |line: String| line.split(' ').next().expect("a verb").to_owned();
        self.helper.asked.try_iter().map(verb).collect()
    }
}

#[test]
fn an_instance_is_served_from_its_start_to_its_stop() {
    let (host, plugin) = (Host::new(QUEUED, QUEUED), plugin());
    host.start(&plugin).expect("started");
    assert_eq!(host.verbs(), ["start", "cgroup"]);
    let unit = plugin.unit().as_str();
    let mut client = Client::connect(&host.core.path(unit));
    client.hello(unit, PEER_PROTOCOL);
    // It runs and has its socket: nothing is asked of systemd but whether it does.
    let _ = host.verbs();
    host.start(&plugin).expect("it runs");
    assert_eq!(host.verbs(), ["cgroup"]);
    // Another name of the socket stays when systemd removes the directory: the Core has to close it.
    let kept = host.core.peers.join("kept.sock");
    std::fs::hard_link(host.core.path(unit), &kept).expect("linked");
    host.stop(&plugin).expect("stopped");
    let deadline = Instant::now() + Duration::from_secs(20);
    while UnixStream::connect(&kept).is_ok() {
        assert!(Instant::now() < deadline, "the socket stays open");
        std::thread::sleep(QUICK.again);
    }
    assert!(!host.runs(&plugin));
    assert!(host.connect(&plugin).is_err());
    assert!(!host.core.sockets.is_listening(plugin.unit()));
    host.start(&plugin).expect("started again");
    host.connect(&plugin).expect("a socket");
}

/// `failed`, a connection closed without an answer and an answer that is none say nothing: the cgroup does.
#[test]
fn an_outcome_that_is_not_known_is_asked_of_the_cgroup() {
    for said in ["failed\n", "", "queue", "active /x\n"] {
        for is_done in [true, false] {
            let unknown = Job { said, is_done };
            let (host, plugin) = (Host::new(unknown, unknown), plugin());
            let started = host.start(&plugin);
            assert_eq!(started.is_ok(), is_done, "{said:?}");
            assert_eq!(host.connect(&plugin).is_ok(), is_done, "{said:?}");
            if is_done {
                host.stop(&plugin).expect("the cgroup is gone");
                assert!(host.connect(&plugin).is_err());
            }
        }
    }
}

/// `queued` is a job. An instance that never runs is no started one, and is stopped in case it runs later.
#[test]
fn a_queued_job_is_not_an_instance_that_runs() {
    let lost = Job {
        is_done: false,
        ..QUEUED
    };
    let (host, plugin) = (Host::new(lost, QUEUED), plugin());
    assert!(matches!(host.start(&plugin), Err(NotStarted::DoesNotRun)));
    assert!(host.connect(&plugin).is_err());
    let verbs = host.verbs();
    assert_eq!(verbs.first().map(String::as_str), Some("start"));
    assert_eq!(verbs.last().map(String::as_str), Some("stop"));
}

/// Whoever stops a compromised instance wants it cut off, whatever systemd and the helper then do.
#[test]
fn an_instance_that_may_still_run_is_served_no_more() {
    for (said, expected) in [
        ("queued\n", NotStopped::MayRun),
        ("failed\n", NotStopped::MayRun),
        ("", NotStopped::MayRun),
        ("refused\n", NotStopped::Refused),
    ] {
        let not_done = Job {
            said,
            is_done: false,
        };
        let (host, plugin) = (Host::new(QUEUED, not_done), plugin());
        host.start(&plugin).expect("started");
        let unit = plugin.unit().as_str();
        let mut open = Client::connect(&host.core.path(unit));
        open.greet(unit);
        assert_eq!(host.stop(&plugin), Err(expected), "{said:?}");
        assert!(host.runs(&plugin));
        assert!(open.is_closed(), "{said:?}");
        assert!(!host.is_served(&plugin), "{said:?}");
    }
}

#[test]
fn what_the_helper_refuses_was_not_done() {
    let refused = Job {
        said: "refused\n",
        is_done: false,
    };
    let (host, plugin) = (Host::new(refused, QUEUED), plugin());
    assert!(matches!(host.start(&plugin), Err(NotStarted::Refused)));
    assert_eq!(host.verbs(), ["start"], "nothing to wait for or to stop");
}

/// systemd refuses a start while the unit ends (`--job-mode=fail`), and it has its cgroup until its last process is
/// gone: 10 seconds, when one ignores the signal.
#[test]
fn an_instance_that_ends_is_none_that_was_started() {
    let refused_by_systemd = Job {
        said: "failed\n",
        is_done: false,
    };
    let (host, plugin) = (Host::new(refused_by_systemd, QUEUED), plugin());
    let unit = plugin.unit().as_str();
    host.units.run(unit);
    host.units.said().insert(unit.to_owned(), "changing");
    assert!(matches!(host.start(&plugin), Err(NotStarted::DoesNotRun)));
    assert!(host.connect(&plugin).is_err());
}

/// An instance without a socket is of no use to anybody.
#[test]
fn an_instance_whose_socket_cannot_be_made_is_stopped() {
    let (host, plugin) = (Host::new(QUEUED, QUEUED), plugin());
    // Nobody but root may write above the directories.
    let peers = Permissions::from_mode(0o777);
    std::fs::set_permissions(&host.core.peers, peers).expect("set");
    assert!(matches!(
        host.start(&plugin),
        Err(NotStarted::Socket(SocketError::UnsafeDirectory(_)))
    ));
    assert!(!host.runs(&plugin));
}

/// It crashed, and its directory went with it: the next start makes a socket where it then looks.
#[test]
fn an_instance_that_ended_by_itself_is_started_with_a_new_socket() {
    let (host, plugin) = (Host::new(QUEUED, QUEUED), plugin());
    host.start(&plugin).expect("started");
    host.units.end(plugin.unit().as_str());
    host.start(&plugin).expect("started again");
    host.connect(&plugin).expect("a socket");
}

/// The one before it, killed for one, had started it: systemd has nothing to do, and the socket is made.
#[test]
fn an_instance_an_earlier_core_started_is_taken_as_it_is() {
    let (host, plugin) = (Host::new(QUEUED, QUEUED), plugin());
    host.units.run(plugin.unit().as_str());
    host.start(&plugin).expect("taken");
    host.connect(&plugin).expect("a socket");
}

fn ai(role: AiRole, member: Id, provider: &str) -> Instance {
    let provider = Provider::parse(provider).expect("a name");
    let process = AiProcess {
        role,
        member,
        provider,
    };
    Instance::ai(process).expect("a name")
}

/// AD-24: several run at once, for one member with one provider.
#[test]
fn a_researcher_is_named_after_its_task_and_any_other_after_its_member() {
    let id = |last| Id::new_v7(UtcMillis::UNIX_EPOCH, [last; 10]).expect("in range");
    let name = |role, member| ai(role, member, "local").unit().clone();
    let researcher = |task| AiRole::Researcher { task };
    assert_ne!(
        name(researcher(id(1)), id(9)),
        name(researcher(id(2)), id(9))
    );
    assert_eq!(
        name(researcher(id(1)), id(8)),
        name(researcher(id(1)), id(9))
    );
    assert_ne!(name(AiRole::Reader, id(1)), name(AiRole::Reader, id(2)));
    assert_ne!(name(AiRole::Reader, id(1)), name(AiRole::Planner, id(1)));
}

/// What the units helper lets through (`crates/vilicus-units/src/request.rs`), and one user name for each.
#[test]
fn every_name_of_an_instance_fits() {
    let member: Id = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f"
        .parse()
        .expect("an id");
    let helper = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vilicus-units/src/request.rs"
    );
    let helper = std::fs::read_to_string(helper).expect("read");
    let longest = format!("const MAX_INSTANCE_LEN: usize = {MAX_NAME_LEN};");
    assert!(helper.contains(&longest), "another bound in the helper");
    let provider = "p".repeat(MAX_PROVIDER_LEN);
    let task = member;
    for (role, expected) in [
        (AiRole::Reader, "reader-bqgaoomp-pppppppp"),
        (AiRole::Planner, "planner-bqgaoomp-pppppppp"),
        (AiRole::Drafter, "drafter-bqgaoomp-pppppppp"),
        (AiRole::Researcher { task }, "researcher-ptbzrrg4bqgaoomp"),
    ] {
        let unit = ai(role, member, &provider);
        assert_eq!(
            unit.unit().as_str(),
            format!("vilicus-ai@{expected}.service")
        );
        assert!(expected.len() <= MAX_NAME_LEN);
    }
    let too_long = "p".repeat(MAX_PROVIDER_LEN + 1);
    for provider in ["", "Local", "lo-cal", "lo cal", "local@", too_long.as_str()] {
        assert_eq!(Provider::parse(provider), None, "{provider:?}");
    }
    let longest = "a".repeat(MAX_NAME_LEN);
    for name in ["tasks", "a-1", longest.as_str()] {
        assert!(Instance::plugin(name).is_some(), "{name}");
    }
    let too_long = "a".repeat(MAX_NAME_LEN + 1);
    for name in ["", "-a", "A", "a.b", "a@b", "a/b", "*", too_long.as_str()] {
        assert_eq!(Instance::plugin(name), None, "{name:?}");
    }
}

/// The templates say how long systemd takes at most.
#[test]
fn the_core_waits_for_longer_than_systemd_takes_to_stop_an_instance() {
    for template in ["ai", "plugin"] {
        let file = format!(
            "{}/../../packaging/systemd/vilicus-{template}@.service",
            env!("CARGO_MANIFEST_DIR")
        );
        let file = std::fs::read_to_string(file).expect("read");
        let seconds = file
            .lines()
            .find_map(|line| line.strip_prefix("TimeoutStopSec="))
            .expect("a bound");
        let seconds: u64 = seconds.parse().expect("seconds");
        // Then the last SIGKILL, and one question.
        assert!(Bounds::CORE.stop.as_secs() >= seconds + 5, "{template}");
    }
}

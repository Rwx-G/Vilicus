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
use vilicus_proto::plugin_state::{StateReply, StateRequest};
use vilicus_types::{CallId, ClientError, UNLOCK_WINDOW_DEFAULT, UtcMillis};

use super::*;
use crate::household::tests::Home;
use crate::plugin_state::StateRefused;
use crate::record::Consumed;
use crate::record::tests_call::{ella, noe};
use crate::sockets::Sealed;
use crate::sockets::race::{First, first};
use crate::sockets::tests::{Client, Core, Helper, LIMITS, list, make_peer};
use crate::tokens::{Caller, Held};

const QUICK: Bounds = Bounds {
    answer: Duration::from_secs(5),
    start: Duration::from_millis(400),
    stop: Duration::from_millis(400),
    again: Duration::from_millis(10),
    strangers: Duration::from_secs(3600),
};

fn plugin() -> Instance {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    Instance::plugin(&format!("played-{number}"), crate::tokens::tests::id(90)).expect("a name")
}

struct NoTools;

impl Sealed for NoTools {}

/// The plugins whose state was removed.
static REMOVED: StdMutex<Vec<OwnedPlugin>> = StdMutex::new(Vec::new());

impl Tools for NoTools {
    type Read = ();

    fn connected(&self, _: Held) {}

    fn list(&self, _: &Caller) -> Vec<Tool> {
        Vec::new()
    }

    fn read(&self, _: &str, _: &Arguments) -> Result<(), Fault> {
        Err(Fault::InvalidParams)
    }

    async fn call(&self, _: &Caller, (): (), _: Option<CallId>) -> Result<Object, ClientError> {
        Ok(Object::new())
    }

    async fn state(
        &self,
        _: OwnedPlugin,
        _: StateRequest,
        _: Consumed,
    ) -> Result<(StateReply, Consumed), StateRefused> {
        Err(StateRefused::Unavailable)
    }

    async fn remove_state(&self, plugin: OwnedPlugin) -> std::io::Result<()> {
        REMOVED.lock().expect("held").push(plugin);
        Ok(())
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
    /// What the helper says of the next one that runs.
    word: Word,
}

#[derive(Clone)]
struct Word(Arc<StdMutex<&'static str>>);

impl Word {
    fn set(&self, word: &'static str) {
        *self.0.lock().expect("word") = word;
    }
}

impl Units {
    /// Has `unit` run, with this process in it and a new directory, unless it is there.
    fn run(&self, unit: &str) {
        if self.said().contains_key(unit) {
            return;
        }
        make_peer(&self.peers, unit);
        list(&self.cgroups, &group_of(unit), &[std::process::id()]);
        let word = *self.word.0.lock().expect("word");
        self.said().insert(unit.to_owned(), word);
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
pub(crate) struct Host {
    core: Core,
    helper: Helper,
    instances: Instances<NoTools>,
    units: Units,
}

impl Host {
    fn new(start: Job, stop: Job) -> Self {
        Self::within(start, stop, QUICK)
    }

    fn within(start: Job, stop: Job, bounds: Bounds) -> Self {
        let core = Core::new(LIMITS);
        let household = core.household();
        Self::of(core, household, start, stop, bounds)
    }

    /// One that does as it is told, whose members are those of `household`.
    pub(crate) fn for_members_of(household: Household) -> Self {
        Self::of(Core::new(LIMITS), household, QUEUED, QUEUED, QUICK)
    }

    /// One whose members are those of `household`.
    fn of(core: Core, household: Household, start: Job, stop: Job, bounds: Bounds) -> Self {
        let units = Units {
            peers: core.peers.clone(),
            cgroups: core.cgroups.clone(),
            said: Arc::default(),
            word: Word(Arc::new(StdMutex::new("active"))),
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
        let (tools, tokens) = (Arc::new(NoTools), core.tokens.clone());
        let instances =
            Instances::within(sockets, helper.client(), tools, tokens, household, bounds);
        Self {
            core,
            helper,
            instances,
            units,
        }
    }

    pub(crate) fn start(&self, instance: &Instance) -> Result<(), NotStarted> {
        self.core.block_on(self.instances.start(instance))
    }

    fn stop(&self, instance: &Instance) -> Result<(), NotStopped> {
        self.core.block_on(self.instances.stop(instance))
    }

    pub(crate) fn runs(&self, instance: &Instance) -> bool {
        self.units.said().contains_key(instance.unit().as_str())
    }

    fn connect(&self, instance: &Instance) -> std::io::Result<UnixStream> {
        UnixStream::connect(self.core.path(instance.unit().as_str()))
    }

    /// The process of `instance` over a new connection, once the Core took its `Hello`.
    pub(crate) fn greeted(&self, instance: &Instance) -> Client {
        let unit = instance.unit().as_str();
        let mut client = Client::connect(&self.core.path(unit));
        client.greet(unit);
        client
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

/// A plugin of Ella.
fn plugin_of_ella() -> Instance {
    let name = plugin().unit().as_str().replace("vilicus-plugin@", "");
    let name = name.trim_end_matches(".service");
    Instance::plugin_of(name, crate::tokens::tests::id(91), ella()).expect("a name")
}

/// Far above what any step of these tests takes.
const LONG: Duration = Duration::from_secs(60);

pub(crate) fn eventually(what: &str, is_so: impl Fn() -> bool) {
    let deadline = Instant::now() + LONG;
    while !is_so() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(QUICK.again);
    }
}

/// AC3 of Story 10.13 (D111): a plugin of a member is not started while they are locked, and is cut off and stopped as
/// they are. One of the household, and one of another member, goes on.
#[test]
fn a_plugin_of_a_member_runs_while_they_are_unlocked() {
    let home = Home::new("instances");
    let household = home.household.clone();
    let host = Host::for_members_of(household);
    let (own, shared) = (plugin_of_ella(), plugin());
    assert!(matches!(host.start(&own), Err(NotStarted::OwnerLocked)));
    assert_eq!(host.verbs(), Vec::<String>::new());
    host.start(&shared).expect("started");

    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    host.start(&own).expect("started");
    let mut open = host.greeted(&own);
    let of_noe = Instance::plugin_of("of-noe", crate::tokens::tests::id(92), noe());
    let started = host.start(&of_noe.expect("a name"));
    assert!(matches!(started, Err(NotStarted::OwnerLocked)));

    assert!(home.lock(ella()));
    eventually("it runs on", || !host.runs(&own));
    assert!(open.is_closed());
    assert!(host.connect(&own).is_err());
    assert!(matches!(host.start(&own), Err(NotStarted::OwnerLocked)));
    assert!(host.runs(&shared));
    host.greeted(&shared);

    // The end of the window locks as well.
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    host.start(&own).expect("started again");
    home.core.clocks.pass(UNLOCK_WINDOW_DEFAULT);
    home.turn();
    eventually("it runs on", || !host.runs(&own));
    assert!(host.runs(&shared));
}

/// A member who locks and unlocks at once has their plugins stopped all the same, and each starts anew: it is asked for
/// before anybody looked, and has another process.
#[test]
fn a_plugin_ends_with_the_opening_it_began_in() {
    let home = Home::new("instances-again");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let household = home.household.clone();
    let host = Host::for_members_of(household);
    let own = plugin_of_ella();
    host.start(&own).expect("started");
    let mut open = host.greeted(&own);
    {
        // Another change is under way, and waited for by the end of the process alone.
        let _held = host.core.block_on(host.instances.changes.served.lock());
        {
            // Whoever hears of the lock looks once she is unlocked again.
            let _unseen = host.instances.changes.ends();
            assert!(home.lock(ella()));
            home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
        }
        assert!(open.is_closed());
        assert!(host.runs(&own));
    }
    eventually("the first process runs on", || !host.runs(&own));
    host.start(&own).expect("started");
    host.greeted(&own);
}

/// One that does not end as its owner is locked is cut off, asked for again, and holds nobody up.
#[test]
fn a_plugin_that_outlives_the_lock_holds_nobody_up() {
    let home = Home::new("instances-outlives");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let (core, household) = (Core::new(LIMITS), home.household.clone());
    let not_done = Job {
        is_done: false,
        ..QUEUED
    };
    let bounds = Bounds {
        stop: LONG,
        ..QUICK
    };
    let host = Host::of(core, household, QUEUED, not_done, bounds);
    let own = plugin_of_ella();
    host.start(&own).expect("started");
    let mut open = host.greeted(&own);
    let begun = Instant::now();
    assert!(home.lock(ella()));
    let served = || {
        host.core
            .block_on(host.instances.changes.served.lock())
            .len()
    };
    eventually("it is served", || served() == 0);
    host.start(&plugin()).expect("started");
    assert!(begun.elapsed() < LONG / 2);
    assert!(open.is_closed());
    assert!(host.runs(&own));
}

/// A lock that comes while the plugin starts leaves it without a socket, and ends it.
#[test]
fn a_plugin_whose_owner_is_locked_as_it_starts_is_stopped() {
    let home = Home::new("instances-meanwhile");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let (core, household) = (Core::new(LIMITS), home.household.clone());
    let patient = Bounds {
        start: LONG,
        ..QUICK
    };
    let host = Host::of(core, household, QUEUED, QUEUED, patient);
    host.units.word.set("changing");
    let own = plugin_of_ella();
    let runtime = host.core.sockets.runtime().clone();
    let (instances, asked) = (&host.instances, &own);
    let started = std::thread::scope(|scope| {
        let starting = scope.spawn(move || runtime.block_on(instances.start(asked)));
        eventually("it is not asked for", || host.runs(&own));
        assert!(home.lock(ella()));
        let unit = own.unit().to_string();
        host.units.said().insert(unit, "active");
        starting.join().expect("no panic")
    });
    assert!(matches!(started, Err(NotStarted::OwnerLocked)));
    assert!(host.connect(&own).is_err());
    eventually("it runs on", || !host.runs(&own));
}

/// Its state goes with it, and not that of another one that has its name.
#[test]
fn a_plugin_that_is_removed_is_stopped_first() {
    let (host, plugin) = (Host::new(QUEUED, QUEUED), plugin());
    host.start(&plugin).expect("started");
    let name = plugin.unit().as_str().replace("vilicus-plugin@", "");
    let name = name.trim_end_matches(".service");
    let other = Instance::plugin(name, crate::tokens::tests::id(93)).expect("a name");
    let is_removed = |one: &Instance| {
        let one = one.owned_plugin().expect("a plugin");
        REMOVED.lock().expect("held").contains(&one)
    };
    let removed = host.core.block_on(host.instances.remove(&other));
    let taken = NotStopped::NameTaken;
    assert!(matches!(removed, Err(NotRemoved::Stop(why)) if why == taken));
    assert!(host.runs(&plugin));
    assert!(!is_removed(&other));
    let removed = host.core.block_on(host.instances.remove(&plugin));
    removed.expect("removed");
    assert!(!host.runs(&plugin));
    assert!(is_removed(&plugin));
}

#[test]
fn an_instance_is_served_from_its_start_to_its_stop() {
    let (host, plugin) = (Host::new(QUEUED, QUEUED), plugin());
    host.start(&plugin).expect("started");
    assert_eq!(host.verbs(), ["cgroup", "start", "cgroup"]);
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
    assert_eq!(verbs[..3], ["cgroup", "start", "cgroup"]);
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
    let verbs = host.verbs();
    assert_eq!(verbs, ["cgroup", "start"], "nothing to wait for or to stop");
}

/// systemd refuses a start while the unit ends (`--job-mode=fail`), and it has its cgroup until its last process is
/// gone: 10 seconds, when one ignores the signal.
#[test]
fn an_instance_that_ends_is_none_that_was_started() {
    let refused_by_systemd = Job {
        said: "failed\n",
        is_done: false,
    };
    let not_done = Job {
        is_done: false,
        ..QUEUED
    };
    for (stop, expected) in [
        (not_done, NotStarted::MayRun),
        (QUEUED, NotStarted::DoesNotRun),
    ] {
        let (host, plugin) = (Host::new(refused_by_systemd, stop), plugin());
        let unit = plugin.unit().as_str();
        host.units.run(unit);
        host.units.said().insert(unit.to_owned(), "changing");
        let started = host.start(&plugin).expect_err("it ends");
        assert_eq!(started.to_string(), expected.to_string());
        assert!(host.connect(&plugin).is_err());
    }
}

/// It has its socket until then, which says nothing of the instance.
#[test]
fn an_instance_that_is_served_and_ends_is_replaced() {
    let (host, plugin) = (Host::new(QUEUED, QUEUED), plugin());
    host.start(&plugin).expect("started");
    let unit = plugin.unit().to_string();
    host.units.said().insert(unit, "changing");
    let _ = host.verbs();
    host.start(&plugin).expect("started again");
    let verbs = host.verbs();
    assert!(verbs.contains(&"start".to_owned()), "{verbs:?}");
    host.connect(&plugin).expect("a socket");
}

/// The start itself finds it ending: a job of systemd, and a cgroup, and no instance.
#[test]
fn an_instance_that_only_ever_changes_did_not_start() {
    let (host, plugin) = (Host::new(QUEUED, QUEUED), plugin());
    host.units.word.set("changing");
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

/// The file system of the directories was unmounted and mounted again: this Core has the old one before it, and
/// only a new Core sees the new one.
#[test]
fn an_instance_whose_directory_is_not_seen_says_how_to_go_on() {
    let (host, plugin) = (Host::new(QUEUED, QUEUED), plugin());
    let unit = plugin.unit().as_str();
    // It runs, and has no directory here.
    host.units.said().insert(unit.to_owned(), "active");
    let listened = host.instances.changes.listen(&plugin);
    let refused = NotStarted::Socket(listened.expect_err("no directory")).to_string();
    let directory = host.core.peers.join(unit).display().to_string();
    assert!(refused.contains(&directory), "{refused}");
    assert!(
        refused.contains("systemctl restart vilicus.target"),
        "{refused}"
    );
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

/// The one before it, killed for one, had started it, for whom nobody knows, and may have left anything in its
/// directory: it is stopped, and one of this Core takes its place.
#[test]
fn an_instance_an_earlier_core_started_is_replaced() {
    let (host, plugin) = (Host::new(QUEUED, QUEUED), plugin());
    let unit = plugin.unit().as_str();
    host.units.run(unit);
    let left = host.core.peers.join(unit).join("left");
    std::fs::write(&left, "").expect("written");
    host.start(&plugin).expect("started");
    let verbs = host.verbs();
    let place = |verb| verbs.iter().position(|asked| asked == verb).expect(verb);
    assert!(place("stop") < place("start"), "{verbs:?}");
    assert!(!left.exists());
    host.connect(&plugin).expect("a socket");
}

/// Nobody may ever ask for it by its name.
#[test]
fn an_instance_that_is_not_served_is_stopped_without_being_asked() {
    let bounds = Bounds {
        strangers: Duration::from_millis(50),
        ..QUICK
    };
    let host = Host::within(QUEUED, QUEUED, bounds);
    let (served, stranger, restarted) = (plugin(), plugin(), plugin());
    host.start(&served).expect("started");
    host.start(&restarted).expect("started");
    // The administrator restarts it: it has another directory.
    let unit = restarted.unit().as_str();
    host.units.end(unit);
    host.units.run(unit);
    host.units.run(stranger.unit().as_str());
    // Of the same slice, and no instance.
    let directory = "vilicus-peer-directory@vilicus-plugin@a.service";
    host.units.run(directory);
    let deadline = Instant::now() + Duration::from_secs(20);
    while host.runs(&stranger) || host.runs(&restarted) {
        assert!(Instant::now() < deadline, "it still runs");
        std::thread::sleep(QUICK.again);
    }
    std::thread::sleep(bounds.strangers * 4);
    assert!(host.runs(&served));
    host.connect(&served).expect("a socket");
    assert!(host.units.said().contains_key(directory));
    // Nor are they looked for once nobody has the instances.
    drop(host.instances);
    std::thread::sleep(bounds.strangers * 2);
    host.units.run(stranger.unit().as_str());
    std::thread::sleep(bounds.strangers * 4);
    assert!(host.units.said().contains_key(stranger.unit().as_str()));
}

/// It ignores the signal, or systemd is slow: what somebody waits for goes on meanwhile.
#[test]
fn a_stranger_that_does_not_end_holds_nobody_up() {
    let not_done = Job {
        is_done: false,
        ..QUEUED
    };
    let bounds = Bounds {
        stop: Duration::from_secs(20),
        strangers: Duration::from_millis(50),
        ..QUICK
    };
    let host = Host::within(QUEUED, not_done, bounds);
    let (wanted, stranger) = (plugin(), plugin());
    host.start(&stranger).expect("started");
    let unit = stranger.unit().as_str();
    let mut open = Client::connect(&host.core.path(unit));
    open.greet(unit);
    // The administrator restarts it.
    host.units.end(unit);
    host.units.run(unit);
    let begun = Instant::now();
    // It is asked for again at the next look.
    let mut stops = 0;
    while stops < 2 {
        assert!(begun.elapsed() < bounds.stop / 2, "{stops} stops");
        std::thread::sleep(QUICK.again);
        stops += host.verbs().iter().filter(|verb| *verb == "stop").count();
    }
    host.start(&wanted).expect("started");
    assert!(begun.elapsed() < bounds.stop / 2);
    assert!(host.runs(&stranger));
    assert!(open.is_closed(), "it reaches nothing of the Core");
}

/// The list of the units is older than the turn of the look.
#[test]
fn an_instance_that_ended_since_it_was_listed_is_not_stopped() {
    let bounds = Bounds {
        strangers: Duration::from_millis(50),
        ..QUICK
    };
    let host = Host::within(QUEUED, QUEUED, bounds);
    let unit = plugin().unit().to_string();
    // The list has it, and systemd says that nothing of it runs.
    list(&host.units.cgroups, &group_of(&unit), &[std::process::id()]);
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut asked = Vec::new();
    while asked.len() < 3 {
        assert!(Instant::now() < deadline, "{asked:?}");
        std::thread::sleep(QUICK.again);
        asked.extend(host.verbs());
    }
    assert!(asked.iter().all(|verb| verb == "cgroup"), "{asked:?}");
}

/// The slice holds what the Core looks for, by the unit files.
#[test]
fn the_core_looks_for_instances_where_the_templates_put_them() {
    for template in [AI, PLUGIN] {
        let slice = format!("Slice={}", SLICE.rsplit('/').next().expect("a slice"));
        assert!(text_of(template).lines().any(|line| line == slice));
    }
}

/// The name has a part of the id of the member only. Two that share it never share a process.
#[test]
fn two_instances_of_one_name_never_share_a_process() {
    let id = |first| Id::new_v7(UtcMillis::UNIX_EPOCH, [first, 0, 0, 0, 0, 1, 2, 3, 4, 5]);
    let of = |first| ai(AiRole::Planner, id(first).expect("in range"), "local");
    let (first, second) = (of(1), of(2));
    assert_eq!(first.unit(), second.unit());
    let host = Host::new(QUEUED, QUEUED);
    host.start(&first).expect("started");
    assert!(matches!(host.start(&second), Err(NotStarted::NameTaken)));
    assert_eq!(host.stop(&second), Err(NotStopped::NameTaken));
    assert!(host.runs(&first));
    host.connect(&first).expect("it is still served");
    host.start(&first).expect("it is still the first one's");
    host.stop(&first).expect("stopped");
    host.start(&second).expect("the name is free");
    assert!(matches!(host.start(&first), Err(NotStarted::NameTaken)));
    // It is free too once the instance ended by itself.
    host.units.end(second.unit().as_str());
    host.start(&first).expect("started");
}

/// Requests of a socket are dropped as their client leaves. Nobody would know of the instance.
#[test]
fn a_start_whose_caller_goes_away_is_undone() {
    let (host, plugin) = (Host::new(QUEUED, QUEUED), plugin());
    // It leaves as the start begins. A start that was over by then is no such case: once more.
    let left = || {
        host.core.block_on(async {
            let starting = host.instances.start(&plugin);
            matches!(first(starting, async {}).await, First::B(()))
        })
    };
    while !left() {
        host.stop(&plugin).expect("stopped");
        let _ = host.verbs();
    }
    let mut asked = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !asked.contains(&"stop".to_owned()) || host.runs(&plugin) {
        assert!(Instant::now() < deadline, "it still runs: {asked:?}");
        std::thread::sleep(QUICK.again);
        asked.extend(host.verbs());
    }
    assert!(asked.contains(&"start".to_owned()), "{asked:?}");
    assert!(!host.core.sockets.is_listening(plugin.unit()));
    // Its place is free, and a start that was heard stays.
    host.start(&plugin).expect("started");
    // One that leaves takes nothing from the one that stays.
    let changes = &host.instances.changes;
    let second = host.core.block_on(changes.start(&plugin)).expect("it runs");
    host.core.block_on(changes.undo(&plugin, &second));
    assert!(host.runs(&plugin));
    host.connect(&plugin).expect("it is served");
    // Nor does a late word from a start that was stopped since.
    host.stop(&plugin).expect("stopped");
    host.start(&plugin).expect("started again");
    host.core.block_on(changes.undo(&plugin, &second));
    assert!(host.runs(&plugin));
}

/// A removal goes on without whoever asked for it.
#[test]
fn a_removal_whose_caller_goes_away_is_done() {
    let (host, plugin) = (Host::new(QUEUED, QUEUED), plugin_of_ella());
    let own = plugin.owned_plugin().expect("a plugin");
    let is_removed = || REMOVED.lock().expect("held").contains(&own);
    host.core.block_on(async {
        // Once, so that the removal begins. It may be over by then.
        let _ = first(host.instances.remove(&plugin), async {}).await;
    });
    eventually("its state is there", is_removed);
}

/// A stop goes on without whoever asked for it.
#[test]
fn a_stop_whose_caller_goes_away_is_done() {
    let (host, plugin) = (Host::new(QUEUED, QUEUED), plugin());
    host.start(&plugin).expect("started");
    host.core.block_on(async {
        // Once, so that the stop begins. It may be over by then.
        let _ = first(host.instances.stop(&plugin), async {}).await;
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while host.runs(&plugin) {
        assert!(Instant::now() < deadline, "it still runs");
        std::thread::sleep(QUICK.again);
    }
}

/// The helper is away: what runs is left alone, and served as before.
#[test]
fn a_start_does_nothing_while_nobody_says_what_runs() {
    let (host, plugin) = (Host::new(QUEUED, QUEUED), plugin());
    host.start(&plugin).expect("started");
    host.units
        .said()
        .insert(plugin.unit().to_string(), "failed");
    let _ = host.verbs();
    assert!(matches!(host.start(&plugin), Err(NotStarted::Unknown)));
    assert_eq!(host.verbs(), ["cgroup"]);
    host.connect(&plugin).expect("it is still served");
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
        assert!(
            Instance::plugin(name, crate::tokens::tests::id(90)).is_some(),
            "{name}"
        );
    }
    let too_long = "a".repeat(MAX_NAME_LEN + 1);
    for name in ["", "-a", "A", "a.b", "a@b", "a/b", "*", too_long.as_str()] {
        assert_eq!(
            Instance::plugin(name, crate::tokens::tests::id(90)),
            None,
            "{name:?}"
        );
    }
}

/// The unit file of `template`.
fn text_of(template: &str) -> String {
    let units = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/systemd");
    std::fs::read_to_string(format!("{units}/{template}.service")).expect("read")
}

/// The templates say how long systemd takes at most.
#[test]
fn the_core_waits_for_longer_than_systemd_takes_to_stop_an_instance() {
    for template in [AI, PLUGIN] {
        let file = text_of(template);
        let seconds = file
            .lines()
            .find_map(|line| line.strip_prefix("TimeoutStopSec="))
            .expect("a bound");
        let seconds: u64 = seconds.parse().expect("seconds");
        // Then the last SIGKILL, and one question.
        assert!(Bounds::CORE.stop.as_secs() >= seconds + 5, "{template}");
    }
}

fn until(mut is_so: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !is_so() {
        assert!(Instant::now() < deadline, "it never is");
        std::thread::sleep(QUICK.again);
    }
}

/// Story 10.9, AC3 and AC4: the connection ends and the process is stopped, without anybody asking for it. None starts
/// until it is lifted, and then one does.
#[test]
fn the_kill_switch_stops_every_instance_and_bars_the_next() {
    let host = Host::new(QUEUED, QUEUED);
    let plugins = [plugin(), plugin(), plugin()];
    let mut open = Vec::new();
    for plugin in &plugins {
        host.start(plugin).expect("started");
        let mut client = Client::connect(&host.core.path(plugin.unit().as_str()));
        client.greet(plugin.unit().as_str());
        open.push(client);
    }
    let switch = crate::tokens::tests::id(20);
    host.core.tokens.stop_all(switch);
    for (plugin, client) in plugins.iter().zip(&mut open) {
        assert!(client.is_closed());
        until(|| !host.runs(plugin));
        assert!(host.connect(plugin).is_err());
        assert!(matches!(host.start(plugin), Err(NotStarted::KillSwitch)));
    }
    assert!(host.core.tokens.lift(switch));
    for plugin in &plugins {
        assert!(!host.runs(plugin), "nobody starts it again by itself");
        host.start(plugin).expect("started");
        let unit = plugin.unit().as_str();
        Client::connect(&host.core.path(unit)).greet(unit);
    }
}

/// Story 10.9: an instance is cut off at once, also while another change waits for systemd.
#[test]
fn the_kill_switch_cuts_off_while_a_change_is_under_way() {
    let not_done = Job {
        is_done: false,
        ..QUEUED
    };
    let patient = Bounds {
        stop: Duration::from_secs(3600),
        ..QUICK
    };
    let host = Host::within(QUEUED, not_done, patient);
    let (served, ends) = (plugin(), plugin());
    host.start(&served).expect("started");
    host.start(&ends).expect("started");
    let mut client = Client::connect(&host.core.path(served.unit().as_str()));
    client.greet(served.unit().as_str());
    let (changes, one) = (Arc::clone(&host.instances.changes), ends.clone());
    let runtime = host.core.sockets.runtime();
    runtime.spawn(async move { changes.stop(&one).await });
    until(|| !host.core.sockets.is_listening(ends.unit()));
    host.core.tokens.stop_all(crate::tokens::tests::id(20));
    assert!(client.is_closed());
    assert!(host.runs(&served), "its turn to be stopped has not come");
    // As systemd ends the other one, it is.
    host.units.end(ends.unit().as_str());
    let stops = |line: &String| line.trim_end() == format!("stop {}", served.unit());
    until(|| host.helper.asked.try_iter().any(|line| stops(&line)));
}

/// Story 10.9: one that is being started ends with it, without waiting for systemd, and is never served.
#[test]
fn an_instance_that_is_being_started_does_not_outlive_the_kill_switch() {
    let lost = Job {
        is_done: false,
        ..QUEUED
    };
    let patient = Bounds {
        start: Duration::from_secs(3600),
        ..QUICK
    };
    let (host, one) = (Host::within(lost, QUEUED, patient), plugin());
    let (changes, asked) = (Arc::clone(&host.instances.changes), one.clone());
    let runtime = host.core.sockets.runtime();
    let started = runtime.spawn(async move { changes.start(&asked).await });
    until(|| {
        let mut asked = host.helper.asked.try_iter();
        asked.any(|line| line.starts_with("start "))
    });
    host.core.tokens.stop_all(crate::tokens::tests::id(20));
    let started = host.core.block_on(async { timeout(LONG, started).await });
    let started = started.expect("it waits for systemd").expect("ended");
    assert!(matches!(started, Err(NotStarted::KillSwitch)));
    assert!(!host.core.sockets.is_listening(one.unit()));
}

/// Story 10.9: what is over, and not cut off yet, is given to nobody: a start that comes first has another process. So it
/// is after a kill switch that was lifted, and after a lock that an unlock followed.
#[test]
fn a_start_that_comes_before_the_cut_has_another_process() {
    let home = Home::new("instances-first");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let host = Host::for_members_of(home.household.clone());
    let switch = crate::tokens::tests::id(20);
    let stopped_and_resumed = || {
        host.core.tokens.stop_all(switch);
        assert!(host.core.tokens.lift(switch));
    };
    let locked_and_unlocked = || {
        assert!(home.lock(ella()));
        home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    };
    let cases: [(Instance, &dyn Fn()); 2] = [
        (plugin(), &stopped_and_resumed),
        (plugin_of_ella(), &locked_and_unlocked),
    ];
    for (one, ends_and_begins) in &cases {
        host.start(one).expect("started");
        let _ = host.verbs();
        // Nobody cuts anything off while this is held.
        let uncut = host.instances.changes.ends();
        ends_and_begins();
        let (changes, asked) = (Arc::clone(&host.instances.changes), one.clone());
        let runtime = host.core.sockets.runtime();
        let started = runtime.spawn(async move { changes.start(&asked).await.map(drop) });
        until(|| host.verbs().contains(&"stop".to_owned()));
        drop(uncut);
        let started = host.core.block_on(async { timeout(LONG, started).await });
        started.expect("in time").expect("ran").expect("started");
        host.greeted(one);
    }
}

/// Story 10.9: whenever it is triggered during a start, the instance is not served after.
#[test]
fn whenever_it_is_triggered_no_start_leaves_an_instance() {
    let host = Host::new(QUEUED, QUEUED);
    let switch = crate::tokens::tests::id(20);
    for round in 0..40_u32 {
        let one = plugin();
        let tokens = host.core.tokens.clone();
        let stopping = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_micros(u64::from(round) * 100));
            tokens.stop_all(switch);
        });
        let _ = host.start(&one);
        stopping.join().expect("triggered");
        until(|| !host.core.sockets.is_listening(one.unit()) && !host.runs(&one));
        assert!(host.core.tokens.lift(switch));
    }
}

/// Story 10.9: before `core.db` said whether it holds, nothing starts.
#[test]
fn nothing_starts_before_it_is_known_whether_everything_is_stopped() {
    let host = Host::new(QUEUED, QUEUED);
    let clocks: Arc<dyn crate::clock::Clocks> = Arc::new(crate::clock::testing::SetClocks::at(
        crate::record::tests::noon(),
    ));
    let trail = crate::audit::tests::trail_to(
        host.core.sockets.runtime(),
        &host.core.writer,
        Arc::default(),
        crate::audit::tests::PATIENT,
    );
    let tokens = Tokens::new(clocks, trail.0);
    let (sockets, helper) = (Arc::clone(&host.core.sockets), host.helper.client());
    let (tools, household) = (Arc::new(NoTools), host.core.household());
    let instances = Instances::within(sockets, helper, tools, tokens.clone(), household, QUICK);
    let one = plugin();
    let start = || host.core.block_on(instances.start(&one));
    assert!(matches!(start(), Err(NotStarted::KillSwitch)));
    tokens.suspended_are([]);
    start().expect("started");
}
